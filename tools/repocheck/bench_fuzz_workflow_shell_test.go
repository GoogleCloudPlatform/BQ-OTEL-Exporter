// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	shellOrOpRE             = regexp.MustCompile(`\|\|`)
	shellAndOpRE            = regexp.MustCompile(`&&`)
	shellExitZeroRE         = regexp.MustCompile(`(?m)(?:^|[;&|({ \t'"])exit[ \t]+(?:--[ \t]+)?(?:"[+-]?0+"|'[+-]?0+'|[+-]?0+)(?:$|[;&|)} \t#'"])|(?m)(?:(?:^|[;&|({'"])[ \t]*|(?:^|[;&|({ \t'"])(?:then|do|else|elif|!|builtin|command)[ \t]+)exit(?:[ \t]+--)?[ \t]*(?:$|[;&|)}#]|['"](?:$|[;&|)} \t#]))`)
	shellExitNumericArgRE   = regexp.MustCompile(`(?m)(?:^|[;&|({ \t'"])exit[ \t]+(?:--[ \t]+)?(?:"([+-]?[0-9]+)"|'([+-]?[0-9]+)'|([+-]?[0-9]+))(?:$|[;&|)} \t#'"])`)
	shellCondStartRE        = regexp.MustCompile(`(?m)(?:^|[;&|(){]|(?:^|[;&|({ \t])(?:\$?'|")|(?:^|[;&|({ \t'"])(?:(?:then|else|do|time(?:[ \t]+-p)?)[ \t]+|![ \t]*))[ \t]*(?:if|elif|while|until)(?:[ \t(<>]|$)`)
	shellCondEndRE          = regexp.MustCompile(`(^|[;&|(])[ \t]*(?:then|do)($|[;&|) \t])`)
	simpleShellBraceParamRE = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_]*\}|\{[ \t]*github\.event_name[ \t]*\}\})`)
	shellDisableErrRE       = regexp.MustCompile(`(?m)(^|[;&|({ \t'"])(?:set[ \t]+(?:[^#\n;&|()]*[ \t])?(?:\+[A-Za-z]*e[A-Za-z]*($|[;&|)} \t#'"])|\+[A-Za-z]*o[A-Za-z]*[ \t]+(?:"errexit"|'errexit'|errexit)($|[;&|)} \t#'"]))|shopt[ \t]+(?:[^#\n;&|()]*[ \t])?(?:-uo|-ou|-u[ \t]+-o|-o[ \t]+-u)[ \t]+(?:[^#\n;&|()]*[ \t])?(?:"errexit"|'errexit'|errexit)($|[;&|)} \t#'"]))`)
	shellDisablePipefailRE  = regexp.MustCompile(`(?m)(^|[;&|({ \t'"])(?:set[ \t]+(?:[^#\n;&|()]*[ \t])?\+[A-Za-z]*o[A-Za-z]*[ \t]+(?:"pipefail"|'pipefail'|pipefail)($|[;&|)} \t#'"])|shopt[ \t]+(?:[^#\n;&|()]*[ \t])?(?:-uo|-ou|-u[ \t]+-o|-o[ \t]+-u)[ \t]+(?:[^#\n;&|()]*[ \t])?(?:"pipefail"|'pipefail'|pipefail)($|[;&|)} \t#'"]))`)
)

// findBalancedShellSubshellEndCommentAware scans a bash "$(...)" command
// substitution starting at openParenIdx ('(') to its matching ')', tracking
// quotes, ANSI-C quotes, nested expansions, case ... esac pattern arms,
// '[[ ... ]]' tests, and unquoted word-start '#' comments.
func findBalancedShellSubshellEndCommentAware(s string, openParenIdx int) (int, bool) {
	if openParenIdx >= len(s) || s[openParenIdx] != '(' {
		return 0, false
	}
	type caseFrame struct {
		state          byte // 'W' waiting for subject + `in`, 'P' pattern arm, 'B' body
		depth          int
		wordsAfterCase int
		atPatternStart bool
	}
	depth := 1
	subSingle := false
	subAnsiSingle := false
	subDouble := false
	subEsc := false
	expectingCmd := true
	inDoubleBracket := false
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
		if inDoubleBracket {
			if w == "]]" {
				inDoubleBracket = false
				expectingCmd = false
			}
			return
		}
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
		if w == "[[" && expectingCmd {
			inDoubleBracket = true
			expectingCmd = false
			return
		}
		if w == "case" && expectingCmd {
			caseStack = append(caseStack, caseFrame{state: 'W', depth: depth})
			expectingCmd = false
			return
		}
		if expectingCmd {
			switch w {
			case "then", "do", "else", "elif", "if", "while", "until", "!", "time", "-p", "--", "coproc", "{":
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
		if subAnsiSingle {
			if ch == '\\' && j+1 < len(s) {
				j++
				continue
			}
			if ch == '\'' {
				subAnsiSingle = false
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
				endIdx, ok := findBalancedShellBacktickEnd(s, j)
				if !ok {
					return 0, false
				}
				j = endIdx
			case '$':
				if j+1 < len(s) && s[j+1] == '[' {
					if endIdx, ok := matchBalancedShellBracketArithEnd(s, j+1); ok {
						j = endIdx
						continue
					}
				}
				if j+1 < len(s) && s[j+1] == '{' {
					endIdx, ok := findBalancedShellBraceParamEnd(s, j+1)
					if !ok {
						return 0, false
					}
					j = endIdx
					continue
				}
				if j+1 < len(s) && s[j+1] == '(' {
					if j+2 < len(s) && s[j+2] == '(' {
						if endIdx, ok := matchBalancedShellArithEnd(s, j+1); ok {
							j = endIdx
							continue
						}
					}
					endIdx, ok := findBalancedShellSubshellEndCommentAware(s, j+1)
					if !ok {
						return 0, false
					}
					j = endIdx
				}
			}
			continue
		}
		switch ch {
		case '#':
			if !inDoubleBracket && wordStart < 0 && !hadWordToken {
				nl := strings.IndexByte(s[j+1:], '\n')
				if nl < 0 {
					return 0, false
				}
				popIncompleteCaseAtDepth()
				if len(caseStack) == 0 || caseStack[len(caseStack)-1].depth != depth || caseStack[len(caseStack)-1].state != 'P' {
					expectingCmd = true
				}
				j += 1 + nl
				continue
			}
			hadWordToken = true
			if wordStart < 0 {
				wordStart = j
			}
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
			endIdx, ok := findBalancedShellBacktickEnd(s, j)
			if !ok {
				return 0, false
			}
			j = endIdx
		case '$':
			hadWordToken = true
			if j+1 < len(s) && s[j+1] == '\'' {
				subAnsiSingle = true
				j++
				continue
			}
			if j+1 < len(s) && s[j+1] == '{' {
				endIdx, ok := findBalancedShellBraceParamEnd(s, j+1)
				if !ok {
					return 0, false
				}
				j = endIdx
				continue
			}
			if j+1 < len(s) && s[j+1] == '(' {
				if j+2 < len(s) && s[j+2] == '(' {
					if endIdx, ok := matchBalancedShellArithEnd(s, j+1); ok {
						j = endIdx
						continue
					}
				}
				endIdx, ok := findBalancedShellSubshellEndCommentAware(s, j+1)
				if !ok {
					return 0, false
				}
				j = endIdx
				continue
			}
			if wordStart < 0 {
				wordStart = j
			}
		case ' ', '\t', '\r':
			flushWord(j)
		case '\n':
			flushWord(j)
			popIncompleteCaseAtDepth()
			if len(caseStack) == 0 || caseStack[len(caseStack)-1].depth != depth || caseStack[len(caseStack)-1].state != 'P' {
				expectingCmd = true
			}
		case '|', '&':
			flushWord(j)
			popIncompleteCaseAtDepth()
			if !inDoubleBracket && (len(caseStack) == 0 || caseStack[len(caseStack)-1].depth != depth || caseStack[len(caseStack)-1].state != 'P') {
				expectingCmd = true
			}
		case ';':
			flushWord(j)
			inDoubleBracket = false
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
			if inDoubleBracket {
				continue
			}
			if len(caseStack) > 0 && caseStack[len(caseStack)-1].state == 'P' && caseStack[len(caseStack)-1].depth == depth &&
				(j == 0 || s[j-1] != '$') {
				caseStack[len(caseStack)-1].atPatternStart = false
				continue
			}
			depth++
			expectingCmd = true
		case ')':
			flushWord(j)
			if inDoubleBracket {
				continue
			}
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

// findBalancedShellBraceParamEnd scans a bash parameter expansion starting at
// the '{' of "${...}" to its matching '}', tracking nested "${...}", quotes,
// backslash escapes, "$(...)", and backtick command substitutions.
func findBalancedShellBraceParamEnd(s string, openBraceIdx int) (int, bool) {
	if openBraceIdx >= len(s) || s[openBraceIdx] != '{' {
		return 0, false
	}
	depth := 1
	subSingle := false
	subAnsiSingle := false
	subDouble := false
	for i := openBraceIdx + 1; i < len(s); i++ {
		ch := s[i]
		switch {
		case subSingle:
			if ch == '\'' {
				subSingle = false
			}
		case subAnsiSingle:
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '\'' {
				subAnsiSingle = false
			}
		case subDouble:
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
				endIdx, ok := findBalancedShellSubshellEndCommentAware(s, i+1)
				if !ok {
					return 0, false
				}
				i = endIdx
				continue
			}
			if ch == '`' {
				endIdx, ok := findBalancedShellBacktickEnd(s, i)
				if !ok {
					return 0, false
				}
				i = endIdx
				continue
			}
			if ch == '$' && i+1 < len(s) && s[i+1] == '{' {
				endIdx, ok := findBalancedShellBraceParamEnd(s, i+1)
				if !ok {
					return 0, false
				}
				i = endIdx
				continue
			}
			if ch == '"' {
				subDouble = false
			}
		case ch == '\\':
			if i+1 < len(s) {
				i++
			}
		case ch == '\'':
			subSingle = true
		case ch == '$' && i+1 < len(s) && s[i+1] == '\'':
			subAnsiSingle = true
			i++
		case ch == '"':
			subDouble = true
		case ch == '$' && i+1 < len(s) && s[i+1] == '(':
			endIdx, ok := findBalancedShellSubshellEndCommentAware(s, i+1)
			if !ok {
				return 0, false
			}
			i = endIdx
		case ch == '`':
			endIdx, ok := findBalancedShellBacktickEnd(s, i)
			if !ok {
				return 0, false
			}
			i = endIdx
		case ch == '$' && i+1 < len(s) && s[i+1] == '{':
			depth++
			i++
		case ch == '}':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

// hasRawBackgroundAmpersand reports whether cmd contains a '&' that is not part
// of '&&', '|&', '>&', '<&', or '&>'.
func hasRawBackgroundAmpersand(cmd string) bool {
	for i := 0; i < len(cmd); i++ {
		if cmd[i] != '&' {
			continue
		}
		if (i > 0 && cmd[i-1] == '&') || (i+1 < len(cmd) && cmd[i+1] == '&') {
			continue
		}
		if i > 0 && (cmd[i-1] == '|' || cmd[i-1] == '>' || cmd[i-1] == '<') {
			continue
		}
		if i+1 < len(cmd) && cmd[i+1] == '>' {
			continue
		}
		return true
	}
	return false
}

// scanBlankQuotedShellSpans replaces quoted spans, escaped bytes, "${...}"
// parameter expansions, and "$(...)" or backtick command substitutions with
// same-length 'x' placeholders and reports whether s ends inside an unclosed
// single- or double-quoted span. When stopAtComment is true, scanning stops at
// an unquoted word-leading '#' comment.
func scanBlankQuotedShellSpans(s string, stopAtComment bool) (blanked string, inSingle, inDouble bool) {
	return scanBlankQuotedShellSpansMode(s, stopAtComment, false)
}

func scanBlankQuotedShellSpansMode(s string, stopAtComment, preserveUnclosedCmdSubst bool) (blanked string, inSingle, inDouble bool) {
	out := []byte(s)
	inAnsiSingle := false
	atWord := true
	for i := 0; i < len(out); i++ {
		ch := out[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			}
			out[i] = 'x'
		case inAnsiSingle:
			if ch == '\\' && i+1 < len(out) {
				out[i] = 'x'
				out[i+1] = 'x'
				i++
				continue
			}
			if ch == '\'' {
				inAnsiSingle = false
			}
			out[i] = 'x'
		case inDouble:
			if ch == '\\' && i+1 < len(out) {
				out[i] = 'x'
				out[i+1] = 'x'
				i++
				continue
			}
			if ch == '$' && i+1 < len(out) && out[i+1] == '(' {
				endIdx, ok := findBalancedShellSubshellEndCommentAware(s, i+1)
				if !ok {
					if preserveUnclosedCmdSubst {
						inDouble = false
						atWord = true
						i++
						continue
					}
					endIdx = len(out) - 1
				}
				for j := i; j <= endIdx; j++ {
					out[j] = 'x'
				}
				i = endIdx
				continue
			}
			if ch == '$' && i+1 < len(out) && out[i+1] == '{' {
				endIdx, ok := findBalancedShellBraceParamEnd(s, i+1)
				if !ok {
					if preserveUnclosedCmdSubst {
						inDouble = false
						atWord = true
						i++
						continue
					}
					endIdx = len(out) - 1
				}
				for j := i; j <= endIdx; j++ {
					out[j] = 'x'
				}
				i = endIdx
				continue
			}
			if ch == '`' {
				endIdx, ok := findBalancedShellBacktickEnd(s, i)
				if !ok {
					endIdx = len(out) - 1
				}
				for j := i; j <= endIdx; j++ {
					out[j] = 'x'
				}
				i = endIdx
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			out[i] = 'x'
		case stopAtComment && ch == '#' && atWord:
			return string(out), false, false
		case ch == '\\':
			atWord = false
			out[i] = 'x'
			if i+1 < len(out) {
				out[i+1] = 'x'
				i++
			}
		case ch == '\'':
			inSingle = true
			atWord = false
			out[i] = 'x'
		case ch == '"':
			inDouble = true
			atWord = false
			out[i] = 'x'
		case ch == '$' && i+1 < len(out) && out[i+1] == '\'':
			inAnsiSingle = true
			atWord = false
			out[i] = 'x'
			out[i+1] = 'x'
			i++
		case ch == '$' && i+1 < len(out) && out[i+1] == '(':
			atWord = false
			endIdx, ok := findBalancedShellSubshellEndCommentAware(s, i+1)
			if !ok {
				if preserveUnclosedCmdSubst {
					atWord = true
					i++
					continue
				}
				endIdx = len(out) - 1
			}
			for j := i; j <= endIdx; j++ {
				out[j] = 'x'
			}
			i = endIdx
		case ch == '$' && i+1 < len(out) && out[i+1] == '{':
			atWord = false
			endIdx, ok := findBalancedShellBraceParamEnd(s, i+1)
			if !ok {
				if preserveUnclosedCmdSubst {
					atWord = true
					i++
					continue
				}
				endIdx = len(out) - 1
			}
			for j := i; j <= endIdx; j++ {
				out[j] = 'x'
			}
			i = endIdx
		case ch == '`':
			atWord = false
			endIdx, ok := findBalancedShellBacktickEnd(s, i)
			if !ok {
				if preserveUnclosedCmdSubst {
					atWord = true
					continue
				}
				endIdx = len(out) - 1
			}
			for j := i; j <= endIdx; j++ {
				out[j] = 'x'
			}
			i = endIdx
		default:
			atWord = isShellCommentWordStartBoundary(ch)
		}
	}
	return string(out), inSingle || inAnsiSingle, inDouble
}

func blankQuotedShellSpans(s string) string {
	blanked, _, _ := scanBlankQuotedShellSpans(s, false)
	return blanked
}

func blankQuotedShellSpansPreservingUnclosedCmdSubst(s string) string {
	blanked, _, _ := scanBlankQuotedShellSpansMode(s, false, true)
	return blanked
}

func shellLineOpenQuoteState(s string) (inSingle, inDouble bool) {
	_, inSingle, inDouble = scanBlankQuotedShellSpansMode(s, true, true)
	if !inSingle && !inDouble {
		_, _, inDouble = scanBlankQuotedShellSpansMode(s, true, false)
	}
	return inSingle, inDouble
}

func hasShellHeredoc(cmd string) bool {
	return strings.Contains(blankQuotedShellSpans(cmd), "<<")
}

func isRunBenchStepRun(run string) bool {
	return runBenchStepWriteIndex(run) >= 0
}

func isRunBenchStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	run, ok := yamlMapLookup(step, "run")
	return ok && run != nil && isRunBenchStepRun(run.Value)
}

type benchFuzzLineScan struct {
	codeEnd       int
	hasComment    bool
	trailingPipe  bool
	ambiguous     bool
	stickyUnsafe  bool
	unsafeForBang bool
	inSingle      bool
	inDouble      bool
}

func hasRawBackslashSuffix(s string) bool {
	return strings.HasSuffix(s, `\`) && (len(s)-len(strings.TrimRight(s, `\`)))%2 == 1
}

func hasRawTrailingShellPipe(line string) bool {
	s := strings.TrimRight(line, " \t")
	switch {
	case strings.HasSuffix(s, "|&"):
		s = s[:len(s)-2]
	case strings.HasSuffix(s, "&&") && !strings.HasSuffix(s, ">&&") && !strings.HasSuffix(s, "<&&"):
		s = s[:len(s)-2]
	case strings.HasSuffix(s, "|") && !strings.HasSuffix(s, ">|"):
		s = s[:len(s)-1]
	default:
		return false
	}
	return (len(s)-len(strings.TrimRight(s, `\`)))%2 == 0
}

type shellDoubleBracketFrame struct {
	kind    byte // '$' for unclosed $(, 'B' for unclosed ${
	savedDB bool
}

type shellDoubleBracketLineTracker struct {
	inDoubleBracket bool
	frames          []shellDoubleBracketFrame
}

func (t *shellDoubleBracketLineTracker) clone() shellDoubleBracketLineTracker {
	return shellDoubleBracketLineTracker{
		inDoubleBracket: t.inDoubleBracket,
		frames:          slices.Clone(t.frames),
	}
}

func (t *shellDoubleBracketLineTracker) active() bool {
	return t.inDoubleBracket || len(t.frames) > 0
}

func (t *shellDoubleBracketLineTracker) stripTrailingPipeInlineComment(s string) (string, bool) {
	blanked := blankQuotedShellSpansPreservingUnclosedCmdSubst(s)
	expectingCmd, afterTime := true, false
	for i := 0; i < len(blanked); i++ {
		switch blanked[i] {
		case ' ', '\t', '\r':
		case ';', '\n':
			t.inDoubleBracket = false
			expectingCmd, afterTime = true, false
		case '|', '&':
			if !t.inDoubleBracket {
				expectingCmd, afterTime = true, false
			}
		case '(':
			if i > 0 && blanked[i-1] == '$' {
				if t.active() {
					t.frames = append(t.frames, shellDoubleBracketFrame{kind: '$', savedDB: t.inDoubleBracket})
					t.inDoubleBracket = false
				}
				expectingCmd, afterTime = true, false
				continue
			}
			if !t.inDoubleBracket {
				expectingCmd, afterTime = true, false
			}
		case ')':
			if t.inDoubleBracket {
				continue
			}
			if n := len(t.frames); n > 0 && t.frames[n-1].kind == '$' {
				t.inDoubleBracket = t.frames[n-1].savedDB
				t.frames = t.frames[:n-1]
				expectingCmd, afterTime = false, false
				continue
			}
			expectingCmd, afterTime = true, false
		case '#':
			if !t.inDoubleBracket && (i == 0 || isShellCommentWordStartBoundary(blanked[i-1])) {
				prefix := strings.TrimRight(s[:i], " \t")
				if hasRawTrailingShellPipe(prefix) {
					return prefix, true
				}
				return s, false
			}
		default:
			ws := i
			for i+1 < len(blanked) && !isShellCommentWordStartBoundary(blanked[i+1]) && blanked[i+1] != '\r' {
				i++
			}
			w := blanked[ws : i+1]
			if t.active() && strings.Contains(w, "${") {
				for k := 0; k+1 < len(w); k++ {
					if w[k] == '$' && w[k+1] == '{' {
						t.frames = append(t.frames, shellDoubleBracketFrame{kind: 'B', savedDB: t.inDoubleBracket})
						t.inDoubleBracket = false
						k++
					}
				}
			}
			if n := len(t.frames); n > 0 && t.frames[n-1].kind == 'B' && strings.Contains(w, "}") {
				for k := 0; k < len(w); k++ {
					if w[k] == '}' && len(t.frames) > 0 && t.frames[len(t.frames)-1].kind == 'B' {
						t.inDoubleBracket = t.frames[len(t.frames)-1].savedDB
						t.frames = t.frames[:len(t.frames)-1]
					}
				}
				expectingCmd, afterTime = false, false
				continue
			}
			if !t.inDoubleBracket && expectingCmd && afterTime && (w == "-p" || w == "--") {
				if w == "--" {
					afterTime = false
				}
				continue
			}
			afterTime = false
			switch {
			case t.inDoubleBracket:
				if w == "]]" {
					t.inDoubleBracket = false
					expectingCmd = false
				}
			case expectingCmd && w == "[[":
				t.inDoubleBracket = true
				expectingCmd = false
			case expectingCmd && w == "time":
				afterTime = true
				expectingCmd = true
			case expectingCmd && slices.Contains([]string{"!", "{", "if", "elif", "while", "until", "then", "do", "else", "coproc"}, w):
				expectingCmd = true
			default:
				expectingCmd = false
			}
		}
	}
	if hasRawTrailingShellPipe(s) {
		return strings.TrimRight(s, " \t"), true
	}
	return s, false
}

// stripTrailingPipeInlineComment reports whether s ends with a trailing shell
// pipe/list operator ('|', '|&', '||', '&&'), optionally followed by an
// unquoted word-start '#' comment outside command-position '[[ ... ]]' tests,
// and returns s with any such trailing comment removed while preserving quoted
// '#' characters before the operator.
func stripTrailingPipeInlineComment(s string) (string, bool) {
	if hasRawTrailingShellPipe(s) {
		return strings.TrimRight(s, " \t"), true
	}
	var tr shellDoubleBracketLineTracker
	return tr.stripTrailingPipeInlineComment(s)
}

func hasRawTrailingShellPipeOrComment(line string) bool {
	_, ok := stripTrailingPipeInlineComment(line)
	return ok
}

// scanBenchFuzzShellLine locates an unquoted inline '#' comment (under-stripping
// on ambiguous constructs), trailing '|' / '|&' / '||' / '&&', heredocs, and
// quote/grouping state.
func scanBenchFuzzShellLine(line string) benchFuzzLineScan {
	var inSingle, inDouble, trailingEsc, prevRedir, prevMetaNoStrip, lastPipe, noCommentStrip, stickyBracket, hasGrouping bool
	atWord := true
	lastCodeEnd := 0
	bail := func() benchFuzzLineScan {
		return benchFuzzLineScan{
			codeEnd:       len(line),
			trailingPipe:  hasRawTrailingShellPipeOrComment(line),
			ambiguous:     true,
			stickyUnsafe:  true,
			unsafeForBang: true,
		}
	}
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			}
		case ch == '\\':
			if i+1 < len(line) {
				i++
			} else {
				trailingEsc = true
			}
		case ch == '`':
			return bail()
		case ch == '$':
			if i+1 < len(line) {
				switch line[i+1] {
				case '(':
					return bail()
				case '\'':
					if !inDouble {
						return bail()
					}
				case '{':
					if m := simpleShellBraceParamRE.FindStringIndex(line[i+2:]); m != nil {
						i += 1 + m[1]
					} else {
						return bail()
					}
				}
			}
		case inDouble:
			if ch == '"' {
				inDouble = false
			}
		default:
			switch ch {
			case ' ', '\t', '\n':
				atWord, prevRedir, prevMetaNoStrip = true, false, false
				continue
			case ';':
				atWord, prevRedir, prevMetaNoStrip, lastPipe, lastCodeEnd = true, false, false, false, i+1
				continue
			case '&':
				wasRedir := prevRedir
				isAnd := !prevRedir && i+1 < len(line) && line[i+1] == '&'
				if isAnd {
					i++
				}
				atWord = !wasRedir
				prevMetaNoStrip = wasRedir
				prevRedir, lastPipe, lastCodeEnd = false, isAnd, i+1
				continue
			case '#':
				if atWord && !noCommentStrip {
					return benchFuzzLineScan{
						codeEnd:       lastCodeEnd,
						hasComment:    true,
						trailingPipe:  lastPipe,
						unsafeForBang: hasGrouping,
					}
				}
				if !atWord && prevMetaNoStrip {
					noCommentStrip = true
				}
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				return bail()
			case '[':
				noCommentStrip = true
				if !atWord || (i+1 < len(line) && line[i+1] == '[') {
					stickyBracket = true
				}
			case ')':
				hasGrouping, prevMetaNoStrip, atWord, prevRedir, lastPipe, lastCodeEnd = true, true, false, false, false, i+1
				continue
			case '{', '}':
				hasGrouping = true
			case '<':
				if i+1 < len(line) && line[i+1] == '<' {
					return bail()
				}
				prevRedir, prevMetaNoStrip, lastPipe, lastCodeEnd, atWord = true, true, false, i+1, false
				continue
			case '>':
				prevRedir, prevMetaNoStrip, lastPipe, lastCodeEnd, atWord = true, true, false, i+1, false
				continue
			case '|':
				wasRedir := prevRedir
				switch {
				case prevRedir:
					lastPipe = false
				case i+1 < len(line) && line[i+1] == '|':
					i++
					lastPipe = true
				default:
					if i+1 < len(line) && line[i+1] == '&' {
						i++
					}
					lastPipe = true
				}
				atWord = !wasRedir
				prevMetaNoStrip = wasRedir
				prevRedir, lastCodeEnd = false, i+1
				continue
			}
		}
		lastCodeEnd, atWord, prevRedir, prevMetaNoStrip, lastPipe = i+1, false, false, false, false
	}
	unclosed := inSingle || inDouble || trailingEsc
	codeEnd := lastCodeEnd
	trailingPipe := !unclosed && lastPipe
	if noCommentStrip {
		codeEnd = len(line)
		trailingPipe = trailingPipe || hasRawTrailingShellPipeOrComment(line)
	}
	return benchFuzzLineScan{
		codeEnd:       codeEnd,
		trailingPipe:  trailingPipe,
		ambiguous:     noCommentStrip,
		stickyUnsafe:  stickyBracket || (noCommentStrip && unclosed),
		unsafeForBang: hasGrouping || unclosed,
		inSingle:      inSingle,
		inDouble:      inDouble,
	}
}

func isShellCommentWordStartBoundary(b byte) bool {
	switch b {
	case ' ', '\t', '\n', ';', '&', '|', '(', ')', '<', '>':
		return true
	default:
		return false
	}
}

// stripShellCommentOver over-strips '#' comments for allow/presence checks and
// condition closers on ambiguous or unsafe commands: full-line '#' comments
// become empty, and any word-leading '#' (at index 0 or immediately after
// whitespace or a shell metacharacter) truncates the remainder of cmd.
func stripShellCommentOver(cmd string) string {
	trimmed := strings.TrimLeft(cmd, " \t")
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '#' && (i == 0 || isShellCommentWordStartBoundary(trimmed[i-1])) {
			return strings.TrimRight(trimmed[:i], " \t")
		}
	}
	return strings.TrimRight(trimmed, " \t")
}

// benchFuzzShellCommandViews returns monotonic dual views of a logical shell
// command: denyView under-strips on ambiguous/unsafe constructs (for deny
// checks and condition openers), while allowView over-strips word-leading '#'
// and full-line '#' comments on ambiguous/unsafe constructs (for presence
// checks and condition closers). allowView is always a prefix of denyView so
// byte offsets remain directly comparable.
func benchFuzzShellCommandViews(cmd string, stripComments bool) (denyView, allowView string, nextStrip bool) {
	base := strings.TrimLeft(cmd, " \t")
	if stripComments {
		sc := scanBenchFuzzShellLine(base)
		if !sc.stickyUnsafe {
			if !sc.ambiguous {
				stripped := base[:sc.codeEnd]
				return stripped, stripped, true
			}
			return base, stripShellCommentOver(base), true
		}
		return base, stripShellCommentOver(base), false
	}
	return base, stripShellCommentOver(base), false
}

func stripShellInlineComment(cmd string) string {
	return strings.TrimLeft(cmd[:scanBenchFuzzShellLine(cmd).codeEnd], " \t")
}

func hasRawShellBackslashContinuation(rawLine string) bool {
	if !hasRawBackslashSuffix(rawLine) {
		return false
	}
	sc := scanBenchFuzzShellLine(rawLine)
	if sc.hasComment || (sc.ambiguous && strings.Contains(rawLine, "#")) {
		return false
	}
	return true
}

func shellCommandBangFlags(cmd string) (leadingBang, hasCompound, invokesShell bool) {
	prefix := true
	for _, tok := range shellTokens(cmd) {
		switch path.Base(tok.text) {
		case "eval", "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "source":
			invokesShell = true
		case ".":
			if prefix {
				invokesShell = true
			}
		}
		if tok.quoted {
			prefix = false
			continue
		}
		if prefix {
			switch tok.text {
			case "!":
				leadingBang = true
				continue
			case "then", "do", "else", "elif", "time", "-p", "--", "builtin", "command":
				continue
			}
			prefix = false
		}
		switch tok.text {
		case "if", "while", "until", "for", "select", "case", "coproc":
			hasCompound = true
		}
	}
	return leadingBang, hasCompound, invokesShell
}

func benchCommandInvokesShell(cmd string) bool {
	for _, sc := range splitShellSimpleCommands(cmd, true) {
		_, _, invokesShell := shellCommandBangFlags(sc.cmd)
		if invokesShell {
			return true
		}
	}
	_, _, invokesShell := shellCommandBangFlags(cmd)
	return invokesShell
}

func isShellListOrPipeSep(blanked string, i int) (bool, int) {
	ch := blanked[i]
	if (ch == '|' && i > 0 && blanked[i-1] == '>' && (i+1 >= len(blanked) || blanked[i+1] != '|')) ||
		(ch == '&' && ((i > 0 && (blanked[i-1] == '>' || blanked[i-1] == '<')) || (i+1 < len(blanked) && blanked[i+1] == '>'))) {
		return false, 0
	}
	if i+1 < len(blanked) && (blanked[i+1] == ch || (ch == '|' && blanked[i+1] == '&')) {
		return true, 1
	}
	return true, 0
}

// visitBalancedShellCmdSubst calls fn for each balanced "$(...)" (and backticks
// when includeBackticks is true) outside single quotes with no unquoted '#'.
func visitBalancedShellCmdSubst(s string, includeBackticks bool, fn func(start, innerStart, end int)) {
	inS, inAnsi, inD := false, false, false
	match := func(i int) (int, bool) {
		endIdx, innerStart, ok := 0, 0, false
		switch {
		case includeBackticks && s[i] == '`':
			endIdx, ok = findBalancedShellBacktickEnd(s, i)
			innerStart = i + 1
		case s[i] == '$' && i+1 < len(s) && s[i+1] == '(':
			endIdx, ok = findBalancedShellSubshellEndCommentAware(s, i+1)
			innerStart = i + 2
		}
		if !ok || strings.Contains(blankQuotedShellSpans(s[innerStart:endIdx]), "#") {
			return i, false
		}
		fn(i, innerStart, endIdx)
		return endIdx, true
	}
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case inS:
			inS = ch != '\''
		case inAnsi:
			if ch == '\\' && i+1 < len(s) {
				i++
			} else {
				inAnsi = ch != '\''
			}
		case inD:
			if ch == '\\' && i+1 < len(s) {
				i++
			} else if next, ok := match(i); ok {
				i = next
			} else if ch == '"' {
				inD = false
			}
		case ch == '\\' && i+1 < len(s):
			i++
		case ch == '\'':
			inS = true
		case ch == '$' && i+1 < len(s) && s[i+1] == '\'':
			inAnsi, i = true, i+1
		case ch == '"':
			inD = true
		default:
			i, _ = match(i)
		}
	}
}

// isShellCaseArmCloseToken reports whether tok is an unquoted case-arm pattern
// token ending in ')' (for example "foo)" or "(foo)").
func isShellCaseArmCloseToken(tok shellToken) bool {
	return !tok.quoted && strings.HasSuffix(tok.text, ")") && !strings.Contains(tok.text[1:], "(")
}

// isShellAwkOrWrapperName reports whether name is an awk implementation or a
// command-dispatch wrapper whose redefinition can subvert awk blanking.
func isShellAwkOrWrapperName(name string) bool {
	return isAwkCommandName(name) || slices.Contains([]string{"command", "builtin", "exec", "env"}, name)
}

// splitShellUnquotedNewlines splits cmd only at newline bytes that lie outside
// quoted spans, parameter expansions, and balanced command substitutions.
func splitShellUnquotedNewlines(cmd string) []string {
	blanked := blankQuotedShellSpans(cmd)
	var parts []string
	start := 0
	for i := 0; i < len(blanked); i++ {
		if blanked[i] == '\n' {
			parts = append(parts, cmd[start:i])
			start = i + 1
		}
	}
	parts = append(parts, cmd[start:])
	return parts
}

// stripGluedCaseArmPrefix strips repeated leading "case <word> in" headers
// (after optional leading command-prefix keywords) and/or leading single-word
// case patterns ending at an unquoted ')' (including glued forms like "x)eval"
// or "\"x\")awk() { ... }") while preserving subshells and "name()" functions.
func stripGluedCaseArmPrefix(seg string) string {
	s := strings.TrimSpace(seg)
	// Cap repeated glued case-arm prefix stripping to 8 nesting levels.
	for range 8 {
		prev := s
		blanked := blankQuotedShellSpans(s)
		// Skip optional leading command-prefix keywords before "case <word> in".
		if toks := shellTokens(s); len(toks) >= 3 {
			kwSkip := 0
			for kwSkip < len(toks) && !toks[kwSkip].quoted &&
				slices.Contains([]string{"then", "do", "else", "elif", "if", "!", "{"}, toks[kwSkip].text) {
				kwSkip++
			}
			if kwSkip+2 < len(toks) && !toks[kwSkip].quoted && toks[kwSkip].text == "case" &&
				!toks[kwSkip+2].quoted && toks[kwSkip+2].text == "in" {
				i, seen := 0, 0
				for i < len(blanked) && seen < kwSkip+3 {
					for i < len(blanked) && (blanked[i] == ' ' || blanked[i] == '\t') {
						i++
					}
					for i < len(blanked) && blanked[i] != ' ' && blanked[i] != '\t' {
						i++
					}
					seen++
				}
				s = strings.TrimSpace(s[i:])
				blanked = blankQuotedShellSpans(s)
			}
		}
		if s == "" {
			return s
		}
		i := 0
		hasOpenParen := false
		if blanked[i] == '(' {
			hasOpenParen = true
			i++
			for i < len(blanked) && (blanked[i] == ' ' || blanked[i] == '\t') {
				i++
			}
		}
		patStart := i
		for i < len(blanked) && blanked[i] != ')' && blanked[i] != '(' && blanked[i] != ' ' && blanked[i] != '\t' {
			i++
		}
		if i > patStart && (i >= len(blanked) || blanked[i] != '(') {
			for i < len(blanked) && (blanked[i] == ' ' || blanked[i] == '\t') {
				i++
			}
			if i < len(blanked) && blanked[i] == ')' {
				rest := strings.TrimSpace(s[i+1:])
				if !hasOpenParen || rest != "" {
					s = rest
				}
			}
		}
		if s == prev {
			break
		}
	}
	return s
}

// isSafeCmdSubstForAwkBlanking reports whether a $(...) command substitution
// starting at substStart in cmd sits in an assignment or safe argument position
// (never in command position or as an argument to eval/trap/shell/xargs).
func isSafeCmdSubstForAwkBlanking(cmd string, substStart int) bool {
	blanked := blankQuotedShellSpans(cmd[:substStart])
	segStart := 0
	for i := 0; i < len(blanked); i++ {
		switch blanked[i] {
		case ';', '\n', ')':
			segStart = i + 1
		case '(':
			if i == 0 || (blanked[i-1] != '<' && blanked[i-1] != '>' && blanked[i-1] != '$') {
				segStart = i + 1
			}
		case '{':
			if (i == 0 || isShellCommentWordStartBoundary(blanked[i-1])) &&
				(i+1 >= len(blanked) || isShellCommentWordStartBoundary(blanked[i+1])) {
				segStart = i + 1
			}
		case '|', '&':
			if sep, skip := isShellListOrPipeSep(blanked, i); sep {
				i += skip
				segStart = i + 1
			}
		}
	}
	prefix := cmd[segStart:substStart]
	wordStart := len(prefix)
	for wordStart > 0 && !isShellCommentWordStartBoundary(prefix[wordStart-1]) {
		wordStart--
	}
	wordHead := strings.TrimLeft(prefix[wordStart:], "\"'")
	beforeWord := strings.TrimSpace(prefix[:wordStart])

	cmdWord, sawEnv, sawWrapper, sawTime, skipArg, skipRedirTarget := "", false, "", false, false, false
	for _, tok := range shellTokens(beforeWord) {
		if skipRedirTarget {
			skipRedirTarget = false
			continue
		}
		if opLen, isRedir := matchShellRedirectionPrefix(tok.text); isRedir && opLen <= tok.unquotedPrefixLen {
			skipRedirTarget = opLen == len(tok.text)
			continue
		}
		if skipArg {
			skipArg = false
			continue
		}
		if !tok.quoted && sawWrapper == "" && !sawEnv {
			if sawTime && (tok.text == "-p" || tok.text == "--") {
				if tok.text == "--" {
					sawTime = false
				}
				continue
			}
			sawTime = false
			if tok.text == "time" {
				sawTime = true
				continue
			}
			if slices.Contains([]string{"if", "elif", "while", "until", "then", "do", "else", "!", "(", "{"}, tok.text) {
				continue
			}
			if eq := strings.IndexByte(tok.text, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(tok.text[:eq], "+")) {
				continue
			}
		}
		if sawEnv {
			if tok.text == "--" {
				sawEnv = false
				continue
			}
			if tok.text == "-S" || tok.text == "--split-string" || strings.HasPrefix(tok.text, "-S") || strings.HasPrefix(tok.text, "--split-string=") {
				return false
			}
			if strings.HasPrefix(tok.text, "-") {
				skipArg = slices.Contains([]string{"-u", "-C"}, tok.text)
				continue
			}
			if eq := strings.IndexByte(tok.text, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(tok.text[:eq], "+")) {
				continue
			}
			sawEnv = false
		}
		if sawWrapper != "" {
			if tok.text == "--" {
				sawWrapper = ""
				continue
			}
			if strings.HasPrefix(tok.text, "-") {
				if sawWrapper == "exec" && tok.text == "-a" {
					skipArg = true
				}
				continue
			}
			sawWrapper = ""
		}
		switch {
		case tok.text == "command" || tok.text == "builtin" || tok.text == "exec":
			sawWrapper = tok.text
			continue
		case path.Base(tok.text) == "env":
			sawEnv = true
			continue
		}
		cmdWord = path.Base(tok.text)
		break
	}
	if cmdWord == "" {
		if eq := strings.IndexByte(wordHead, '='); eq > 0 {
			return isValidShellVarIdent(strings.TrimSuffix(wordHead[:eq], "+"))
		}
		return false
	}
	if strings.HasSuffix(cmdWord, "()") {
		return false
	}
	switch cmdWord {
	case "eval", "trap", "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "source", ".", "xargs", "function":
		return false
	default:
		return true
	}
}

// shellCommandInvokesEval reports whether cmd invokes bash's eval builtin in
// command position (including through quoted/escaped builtin/command/exec/env
// wrappers, leading redirections, case arms, function bodies, env -S, or
// balanced command substitutions).
func shellCommandInvokesEval(cmd string) bool {
	found := false
	visitBalancedShellCmdSubst(cmd, true, func(_, innerStart, end int) {
		if !found && shellCommandInvokesEval(cmd[innerStart:end]) {
			found = true
		}
	})
	if found {
		return true
	}
	for _, line := range splitShellUnquotedNewlines(cmd) {
		for _, sc := range splitShellSimpleCommands(line, true) {
			toks := shellTokens(stripGluedCaseArmPrefix(sc.cmd))
			prefix, sawEnv, sawWrapper, sawTime, skipArg, skipRedirTarget, nextEnvSplit := true, false, "", false, false, false, false
			for idx := 0; idx < len(toks); idx++ {
				tok := toks[idx]
				if skipRedirTarget {
					skipRedirTarget = false
					continue
				}
				if opLen, isRedir := matchShellRedirectionPrefix(tok.text); isRedir && opLen <= tok.unquotedPrefixLen {
					skipRedirTarget = opLen == len(tok.text)
					continue
				}
				if isShellCaseArmCloseToken(tok) {
					prefix, sawEnv, sawWrapper, sawTime, skipArg, nextEnvSplit = true, false, "", false, false, false
					continue
				}
				if !prefix {
					continue
				}
				if nextEnvSplit {
					if shellCommandInvokesEval(tok.text) {
						return true
					}
					nextEnvSplit = false
					continue
				}
				if skipArg {
					skipArg = false
					continue
				}
				w := tok.text
				if !tok.quoted && strings.HasPrefix(w, "(") && len(w) > 1 {
					w = strings.TrimLeft(w, "(")
					if w == "" {
						continue
					}
				}
				if !tok.quoted && sawWrapper == "" && !sawEnv {
					if sawTime && (w == "-p" || w == "--") {
						if w == "--" {
							sawTime = false
						}
						continue
					}
					sawTime = false
					if w == "time" {
						sawTime = true
						continue
					}
					if slices.Contains([]string{"!", "then", "do", "else", "elif", "if", "while", "until", "coproc", "(", "{"}, w) {
						continue
					}
					if eq := strings.IndexByte(w, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
						continue
					}
				}
				if sawEnv {
					switch {
					case w == "--":
						sawEnv = false
						continue
					case w == "-S" || w == "--split-string":
						nextEnvSplit = true
						continue
					case strings.HasPrefix(w, "-S"):
						if shellCommandInvokesEval(strings.TrimPrefix(w, "-S")) {
							return true
						}
						continue
					case strings.HasPrefix(w, "--split-string="):
						if shellCommandInvokesEval(strings.TrimPrefix(w, "--split-string=")) {
							return true
						}
						continue
					case strings.HasPrefix(w, "-"):
						skipArg = slices.Contains([]string{"-u", "-C"}, w)
						continue
					case strings.Contains(w, "="):
						eq := strings.IndexByte(w, '=')
						if eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
							continue
						}
					}
					sawEnv = false
				}
				if sawWrapper != "" {
					if w == "--" {
						sawWrapper = ""
						continue
					}
					if strings.HasPrefix(w, "-") {
						if sawWrapper == "exec" && w == "-a" {
							skipArg = true
						}
						continue
					}
					sawWrapper = ""
				}
				// Advance through nested function headers while keeping command position.
				hdrConsumed := false
				for range 8 {
					_, nextIdx, inlineCmd, ok := consumeShellFuncHeader(toks, idx, w)
					if !ok {
						break
					}
					idx = nextIdx
					if inlineCmd == "" {
						hdrConsumed = true
						break
					}
					if inlineCmd == w || isNonCmdPosCompoundOpener(inlineCmd) {
						w = inlineCmd
						break
					}
					w = inlineCmd
				}
				if hdrConsumed {
					continue
				}
				switch {
				case w == "builtin" || w == "command" || w == "exec":
					sawWrapper = w
					continue
				case path.Base(w) == "env":
					sawEnv = true
					continue
				case w == "eval":
					return true
				}
				prefix = false
			}
		}
	}
	return false
}

func isAwkCommandName(name string) bool {
	return slices.Contains([]string{"awk", "gawk", "mawk", "nawk"}, name)
}

func isNonCmdPosCompoundOpener(tok string) bool {
	switch tok {
	case "for", "select", "case", "[[":
		return true
	}
	return strings.HasPrefix(tok, "for(")
}

func consumeShellFuncAfterParens(after string) (inlineCmd string, ok bool) {
	if after == "" || after == "{" {
		return "", true
	}
	if strings.HasPrefix(after, "(") {
		return strings.TrimLeft(after, "("), true
	}
	switch after {
	case "if", "while", "until":
		return "", true
	case "for", "select", "case", "[[":
		// Matched as a function header; returning the opener lets callers exit
		// command position after checking funcName so operands are not commands.
		return after, true
	}
	for _, kw := range []string{"if(", "while(", "until("} {
		if strings.HasPrefix(after, kw) {
			return strings.TrimLeft(after[len(kw):], "("), true
		}
	}
	if strings.HasPrefix(after, "for(") {
		return after, true
	}
	return "", false
}

// consumeShellFuncHeader checks whether toks[idx:] starts a bash function
// header ("function f [() | ( )] [{|(|<kw>]", "f()[{|(|<kw>]",
// "f( )[{|(|<kw>]", "f ()[{|(|<kw>]", or "f ( )[{|(|<kw>]"), including glued
// compound-command openers (if, while, until, for, select, case, [[). When
// matched, it returns the declared function name, the updated token index, any
// inline body token glued after an opening '(' or non-command-position opener,
// and matched=true.
func consumeShellFuncHeader(toks []shellToken, idx int, w string) (funcName string, nextIdx int, inlineCmd string, matched bool) {
	if !toks[idx].quoted && w == "function" {
		for j := idx + 1; j < len(toks); j++ {
			if opLen, isRedir := matchShellRedirectionPrefix(toks[j].text); isRedir && opLen <= toks[j].unquotedPrefixLen {
				if opLen == len(toks[j].text) {
					j++
				}
				continue
			}
			raw := toks[j].text
			switch {
			case strings.Index(raw, "()") > 0:
				paren := strings.Index(raw, "()")
				if inline, ok := consumeShellFuncAfterParens(raw[paren+2:]); ok {
					return raw[:paren], j, inline, true
				}
				return raw[:paren], j, "", true
			case strings.HasSuffix(raw, "(") && len(raw) > 1:
				name := raw[:len(raw)-1]
				if j+1 < len(toks) && toks[j+1].unquotedPrefixLen > 0 && strings.HasPrefix(toks[j+1].text, ")") {
					if inline, ok := consumeShellFuncAfterParens(toks[j+1].text[1:]); ok {
						return name, j + 1, inline, true
					}
				}
				return name, j, "", true
			default:
				if j+1 < len(toks) && !toks[j+1].quoted && strings.HasPrefix(toks[j+1].text, "()") {
					if inline, ok := consumeShellFuncAfterParens(toks[j+1].text[2:]); ok {
						return raw, j + 1, inline, true
					}
				} else if j+1 < len(toks) && toks[j+1].unquotedPrefixLen > 0 && toks[j+1].text == "(" &&
					j+2 < len(toks) && toks[j+2].unquotedPrefixLen > 0 && strings.HasPrefix(toks[j+2].text, ")") {
					if inline, ok := consumeShellFuncAfterParens(toks[j+2].text[1:]); ok {
						return raw, j + 2, inline, true
					}
				}
				return raw, j, "", true
			}
		}
		return "", idx, "", true
	}
	if paren := strings.Index(w, "()"); paren > 0 && !strings.Contains(w[:paren], "=") {
		if inline, ok := consumeShellFuncAfterParens(w[paren+2:]); ok {
			return w[:paren], idx, inline, true
		}
		return "", idx, "", false
	}
	if strings.HasSuffix(w, "(") && len(w) > 1 && !strings.Contains(w[:len(w)-1], "=") {
		name := w[:len(w)-1]
		if idx+1 < len(toks) && toks[idx+1].unquotedPrefixLen > 0 && strings.HasPrefix(toks[idx+1].text, ")") {
			if inline, ok := consumeShellFuncAfterParens(toks[idx+1].text[1:]); ok {
				return name, idx + 1, inline, true
			}
		} else if idx+1 == len(toks) {
			return name, idx, "", true
		}
		return "", idx, "", false
	}
	if idx+1 < len(toks) && toks[idx+1].unquotedPrefixLen > 0 && strings.HasPrefix(toks[idx+1].text, "(") && !strings.Contains(w, "=") {
		if !toks[idx+1].quoted && strings.HasPrefix(toks[idx+1].text, "()") {
			if inline, ok := consumeShellFuncAfterParens(toks[idx+1].text[2:]); ok {
				return w, idx + 1, inline, true
			}
		} else if toks[idx+1].text == "(" {
			if idx+2 < len(toks) && toks[idx+2].unquotedPrefixLen > 0 && strings.HasPrefix(toks[idx+2].text, ")") {
				if inline, ok := consumeShellFuncAfterParens(toks[idx+2].text[1:]); ok {
					return w, idx + 2, inline, true
				}
			} else if idx+2 == len(toks) {
				return w, idx + 1, "", true
			}
		}
	}
	return "", idx, "", false
}

// shellCommandDisablesAwkBlanking reports whether cmd may shadow awk/gawk/mawk/
// nawk or command/builtin/exec/env wrappers (via function definitions, aliases,
// BASH_ALIASES, shopt expand_aliases, POSIX mode, or dot/source), disabling awk
// program blanking for the step.
func shellCommandDisablesAwkBlanking(cmd string) bool {
	for _, line := range splitShellUnquotedNewlines(cmd) {
		for _, sc := range splitShellSimpleCommands(line, true) {
			toks := shellTokens(stripGluedCaseArmPrefix(sc.cmd))
			for _, tok := range toks {
				if strings.Contains(tok.text, "BASH_ALIASES") {
					return true
				}
			}
			prefix, sawEnv, sawWrapper, sawTime, skipArg, skipRedirTarget := true, false, "", false, false, false
			for idx := 0; idx < len(toks); idx++ {
				tok := toks[idx]
				if skipRedirTarget {
					skipRedirTarget = false
					continue
				}
				if opLen, isRedir := matchShellRedirectionPrefix(tok.text); isRedir && opLen <= tok.unquotedPrefixLen {
					skipRedirTarget = opLen == len(tok.text)
					continue
				}
				if isShellCaseArmCloseToken(tok) {
					prefix, sawEnv, sawWrapper, sawTime, skipArg = true, false, "", false, false
					continue
				}
				if !prefix {
					continue
				}
				if skipArg {
					skipArg = false
					continue
				}
				w := tok.text
				if !tok.quoted && strings.HasPrefix(w, "(") && len(w) > 1 {
					w = strings.TrimLeft(w, "(")
					if w == "" {
						continue
					}
				}
				if !tok.quoted && sawWrapper == "" && !sawEnv {
					if sawTime && (w == "-p" || w == "--") {
						if w == "--" {
							sawTime = false
						}
						continue
					}
					sawTime = false
					if w == "time" {
						sawTime = true
						continue
					}
					if slices.Contains([]string{"!", "then", "do", "else", "elif", "if", "while", "until", "coproc", "(", "{"}, w) {
						continue
					}
					if eq := strings.IndexByte(w, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
						if strings.TrimSuffix(w[:eq], "+") == "POSIXLY_CORRECT" {
							return true
						}
						continue
					}
				}
				if sawEnv {
					if w == "--" {
						sawEnv = false
						continue
					}
					if strings.HasPrefix(w, "-") {
						skipArg = slices.Contains([]string{"-u", "-C"}, w)
						continue
					}
					if eq := strings.IndexByte(w, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
						if strings.TrimSuffix(w[:eq], "+") == "POSIXLY_CORRECT" {
							return true
						}
						continue
					}
					sawEnv = false
				}
				if sawWrapper != "" {
					if w == "--" {
						sawWrapper = ""
						continue
					}
					if strings.HasPrefix(w, "-") {
						if sawWrapper == "exec" && w == "-a" {
							skipArg = true
						}
						continue
					}
					sawWrapper = ""
				}
				hdrConsumed := false
				for range 8 {
					funcName, nextIdx, inlineCmd, ok := consumeShellFuncHeader(toks, idx, w)
					if !ok {
						break
					}
					if funcName != "" && isShellAwkOrWrapperName(path.Base(funcName)) {
						return true
					}
					idx = nextIdx
					if inlineCmd == "" {
						hdrConsumed = true
						break
					}
					if inlineCmd == w || isNonCmdPosCompoundOpener(inlineCmd) {
						w = inlineCmd
						break
					}
					w = inlineCmd
				}
				if hdrConsumed {
					continue
				}
				switch {
				case w == "alias" || w == "." || w == "source":
					return true
				// Intentionally fail closed on alias/POSIX options (including
				// brace/substring expansions like "{expand_aliases,nullglob}",
				// "shopt -o posix", any shopt argument containing "$"/backtick,
				// and any set argument before "--"/"-" containing "$"/backtick
				// that may resolve to expand_aliases or posix at runtime).
				case w == "shopt":
					for _, arg := range toks[idx+1:] {
						if strings.Contains(arg.text, "expand_aliases") ||
							strings.Contains(arg.text, "posix") ||
							strings.Contains(arg.text, "$") ||
							strings.Contains(arg.text, "`") {
							return true
						}
					}
				case w == "set":
					for j := idx + 1; j < len(toks); j++ {
						arg := toks[j].text
						if arg == "--" || arg == "-" {
							break
						}
						if strings.Contains(arg, "$") || strings.Contains(arg, "`") {
							return true
						}
						if strings.HasPrefix(arg, "-") && strings.Contains(arg[1:], "o") && j+1 < len(toks) {
							opt := toks[j+1].text
							if opt == "posix" || strings.Contains(opt, "$") || strings.Contains(opt, "`") {
								return true
							}
							j++
						}
					}
				case w == "export" || w == "declare" || w == "typeset" || w == "local" || w == "readonly":
					for _, arg := range toks[idx+1:] {
						if arg.text == "POSIXLY_CORRECT" ||
							strings.HasPrefix(arg.text, "POSIXLY_CORRECT=") ||
							strings.HasPrefix(arg.text, "POSIXLY_CORRECT+=") {
							return true
						}
					}
				case w == "command" || w == "builtin" || w == "exec":
					sawWrapper = w
					continue
				case path.Base(w) == "env":
					sawEnv = true
					continue
				}
				prefix = false
			}
		}
	}
	return false
}

// stepDisablesAwkBlanking prescans all non-heredoc commands in a step to decide
// whether awk program blanking must be disabled for the whole step.
func stepDisablesAwkBlanking(cmds []benchFuzzLogicalCmd, unsafeFrom int) bool {
	stripComments := true
	for i, c := range cmds {
		if unsafeFrom >= 0 && i >= unsafeFrom {
			stripComments = false
		}
		denyView, _, nextStrip := benchFuzzShellCommandViews(c.text, stripComments)
		stripComments = nextStrip
		if !c.heredocBody && shellCommandDisablesAwkBlanking(denyView) {
			return true
		}
	}
	return false
}

// blankAwkQuotedPrograms blanks balanced quoted arguments (single-quoted, or
// double-quoted without command substitutions) of awk/gawk/mawk/nawk simple
// commands so awk "exit" statements do not trigger hasShellExitZero, while
// keeping real shell "exit" commands outside awk, after '#', or in $(...).
func blankAwkQuotedPrograms(cmd string) string {
	out := []byte(cmd)
	if !benchCommandInvokesShell(cmd) {
		visitBalancedShellCmdSubst(cmd, false, func(start, innerStart, end int) {
			if inner := cmd[innerStart:end]; strings.Contains(inner, "awk") && isSafeCmdSubstForAwkBlanking(cmd, start) {
				copy(out[innerStart:end], blankAwkQuotedPrograms(inner))
			}
		})
	}
	blankSegment := func(start, end int) {
		seg, i, isAwk := cmd[start:end], 0, false
		for i < len(seg) {
			for i < len(seg) && strings.IndexByte(" \t({", seg[i]) >= 0 {
				i++
			}
			ws := i
			for i < len(seg) && !isShellCommentWordStartBoundary(seg[i]) && strings.IndexByte("'\"\\$`", seg[i]) < 0 {
				i++
			}
			if ws == i || (i < len(seg) && strings.IndexByte(" \t<>", seg[i]) < 0) {
				break
			}
			w := seg[ws:i]
			if eq := strings.IndexByte(w, '='); (eq > 0 && isValidShellVarIdent(w[:eq])) ||
				slices.Contains([]string{"if", "elif", "while", "until", "then", "do", "else", "!", "time", "-p", "command", "builtin", "env"}, w) {
				continue
			}
			isAwk = slices.Contains([]string{"awk", "gawk", "mawk", "nawk"}, path.Base(w))
			break
		}
		if !isAwk {
			return
		}
		for atWord := true; i < len(seg); i++ {
			switch ch := seg[i]; ch {
			case ')':
				return
			case '#':
				if atWord {
					return
				}
				atWord = false
			case '\\':
				if i+1 < len(seg) {
					i++
				}
				atWord = false
			case '$':
				if i+1 < len(seg) && seg[i+1] == '\'' {
					return
				}
				if i+1 < len(seg) && seg[i+1] == '(' {
					endIdx, ok := findBalancedShellSubshellEndCommentAware(seg, i+1)
					if !ok {
						return
					}
					i = endIdx
				}
				atWord = false
			case '`':
				endIdx, ok := findBalancedShellBacktickEnd(seg, i)
				if !ok {
					return
				}
				i, atWord = endIdx, false
			case '\'':
				rel := strings.IndexByte(seg[i+1:], '\'')
				if rel < 0 {
					return
				}
				for j := i + 1; j < i+1+rel; j++ {
					out[start+j] = 'x'
				}
				i, atWord = i+1+rel, false
			case '"':
				j, hasSubst := i+1, false
				for ; j < len(seg) && seg[j] != '"'; j++ {
					if seg[j] == '\\' && j+1 < len(seg) {
						j++
						continue
					}
					hasSubst = hasSubst || seg[j] == '`' || (seg[j] == '$' && j+1 < len(seg) && seg[j+1] == '(')
				}
				if j >= len(seg) {
					return
				}
				if !hasSubst {
					for k := i + 1; k < j; k++ {
						out[start+k] = 'x'
					}
				}
				i, atWord = j, false
			default:
				atWord = isShellCommentWordStartBoundary(ch)
			}
		}
	}
	blanked, openS, openD := scanBlankQuotedShellSpans(cmd, false)
	segStart := 0
	for i := 0; i < len(blanked); i++ {
		switch blanked[i] {
		case ';', '\n':
			blankSegment(segStart, i)
			segStart = i + 1
		case '|', '&':
			if sep, skip := isShellListOrPipeSep(blanked, i); sep {
				blankSegment(segStart, i)
				i += skip
				segStart = i + 1
			}
		}
	}
	if !openS && !openD {
		blankSegment(segStart, len(cmd))
	}
	return string(out)
}

func hasShellExitZero(cmd string) bool {
	return hasShellExitZeroWithAwkBlanking(cmd, true)
}

func hasShellExitZeroWithAwkBlanking(cmd string, allowAwkBlanking bool) bool {
	if allowAwkBlanking && strings.Contains(cmd, "awk") {
		cmd = blankAwkQuotedPrograms(cmd)
	}
	if shellExitZeroRE.MatchString(cmd) {
		return true
	}
	for _, m := range shellExitNumericArgRE.FindAllStringSubmatch(cmd, -1) {
		raw := m[1] + m[2] + m[3]
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n%256 == 0 {
			return true
		}
	}
	return false
}

// blankBalancedShellCmdSubst replaces balanced "$(...)" and backtick command
// substitutions without a benchmark write or unquoted '#' comment with
// same-length 'x' placeholders so a completed "if ... fi" inside a command
// substitution cannot leak into outer conditional state, while unclosed
// substitutions fail closed.
func blankBalancedShellCmdSubst(s string) string {
	out := []byte(s)
	visitBalancedShellCmdSubst(s, true, func(start, _, end int) {
		if runBenchStepWriteIndex(s[start:end+1]) < 0 {
			for j := start; j <= end; j++ {
				out[j] = 'x'
			}
		}
	})
	return string(out)
}

type benchShellGroupFrame struct {
	kind                 byte // '{', '(', '$' (non-subshell parens like $(, <(, >(), 'A' (compound array x=(...)), 'B' (unclosed ${), or '`' (unclosed backtick)
	hasBench, negated    bool
	benchInside          bool
	coproc               bool
	swallowsExit         bool
	fromAssign           bool
	savedInDoubleBracket bool
}

// shellTextHasSubstOutsideSingleQuotes reports whether raw contains a command
// or process substitution ("$(", "`", "<(", ">(") outside single quotes.
func shellTextHasSubstOutsideSingleQuotes(raw string) bool {
	inSingle, inAnsiSingle, inDouble := false, false, false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			}
		case inAnsiSingle:
			if ch == '\\' && i+1 < len(raw) {
				i++
			} else if ch == '\'' {
				inAnsiSingle = false
			}
		case inDouble:
			switch {
			case ch == '\\' && i+1 < len(raw):
				i++
			case ch == '"':
				inDouble = false
			case ch == '`' || (ch == '$' && i+1 < len(raw) && raw[i+1] == '('):
				return true
			}
		case ch == '\\' && i+1 < len(raw):
			i++
		case ch == '\'':
			inSingle = true
		case ch == '$' && i+1 < len(raw) && raw[i+1] == '\'':
			inAnsiSingle = true
			i++
		case ch == '"':
			inDouble = true
		case ch == '`' || ((ch == '$' || ch == '<' || ch == '>') && i+1 < len(raw) && raw[i+1] == '('):
			return true
		}
	}
	return false
}

// assignSubstTailSwallowsExit reports whether the remainder of a simple
// command after a benchmark-containing substitution or compound array
// assignment (e.g. "x=$(<bench>) ..." or "$(<bench>) true") executes a command
// or another command/process substitution, overwriting the benchmark's exit
// status in bash.
func assignSubstTailSwallowsExit(rawTail string, allowTrailingAssign bool) bool {
	if shellTextHasSubstOutsideSingleQuotes(rawTail) {
		return true
	}
	// Skip any value-continuation suffix glued directly to the closing token
	// (e.g. x=$(...)/suffix), stopping at whitespace or redirection operators.
	i := 0
	inSingle, inAnsiSingle, inDouble := false, false, false
	for i < len(rawTail) {
		ch := rawTail[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			}
		case inAnsiSingle:
			if ch == '\\' && i+1 < len(rawTail) {
				i++
			} else if ch == '\'' {
				inAnsiSingle = false
			}
		case inDouble:
			if ch == '\\' && i+1 < len(rawTail) {
				i++
			} else if ch == '"' {
				inDouble = false
			}
		case ch == '\\' && i+1 < len(rawTail):
			i++
		case ch == '\'':
			inSingle = true
		case ch == '$' && i+1 < len(rawTail) && rawTail[i+1] == '\'':
			inAnsiSingle = true
			i++
		case ch == '"':
			inDouble = true
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '<' || ch == '>':
			goto checkTokens
		}
		i++
	}
checkTokens:
	skipRedirTarget := false
	for _, tok := range shellTokens(rawTail[i:]) {
		if skipRedirTarget {
			skipRedirTarget = false
			continue
		}
		if opLen, isRedir := matchShellRedirectionPrefix(tok.text); isRedir && opLen <= tok.unquotedPrefixLen {
			skipRedirTarget = opLen == len(tok.text)
			continue
		}
		if allowTrailingAssign {
			if eq := strings.IndexByte(tok.text, '='); eq > 0 && eq < tok.unquotedPrefixLen &&
				isValidShellVarIdent(strings.TrimSuffix(tok.text[:eq], "+")) {
				continue
			}
		}
		return true
	}
	return false
}

type benchShellCaseFrame struct {
	state            byte // 'W' waiting for subject+'in', 'P' pattern, 'B' body
	depth, afterCase int
	atPatternStart   bool
}

// benchShellGroupTracker tracks multi-line '{ ... }' brace groups,
// '( ... )' subshells, unclosed '$(...)' / '<(...)' / '${...' frames,
// multi-line '[[ ... ]]' tests, and asynchronous 'coproc' commands across
// statements in checkRunBenchStepPipefail so trailing '||', '&&', '&', leading
// '!', or 'coproc' on an enclosing group or benchmark pipeline is rejected.
type benchShellGroupTracker struct {
	groups              []benchShellGroupFrame
	cases               []benchShellCaseFrame
	inDoubleBracket     bool
	coprocCompoundDepth int
}

func (tr *benchShellGroupTracker) processStatement(cmd, denyView string, benchPos int) error {
	blanked := blankQuotedShellSpansPreservingUnclosedCmdSubst(denyView)
	topIsBenchArrayOrBrace := func() bool {
		if n := len(tr.groups); n > 0 {
			top := tr.groups[n-1]
			return (top.kind == 'A' || top.kind == 'B') && top.benchInside
		}
		return false
	}
	if topIsBenchArrayOrBrace() {
		topKind := tr.groups[len(tr.groups)-1].kind
		insideEnd := len(blanked)
		parenDepth, braceDepth := 0, 0
		for p := 0; p < len(blanked); p++ {
			switch blanked[p] {
			case '(':
				parenDepth++
			case ')':
				if topKind == 'A' && parenDepth == 0 {
					insideEnd = p
					goto checkEnclosingInside
				}
				if parenDepth > 0 {
					parenDepth--
				}
			case '{':
				if topKind == 'B' {
					braceDepth++
				}
			case '}':
				if topKind == 'B' && braceDepth == 0 {
					insideEnd = p
					goto checkEnclosingInside
				}
				if braceDepth > 0 {
					braceDepth--
				}
			}
		}
	checkEnclosingInside:
		if shellTextHasSubstOutsideSingleQuotes(denyView[:insideEnd]) {
			return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
		}
	}
	expectingCmd, pendingBang, sawAssign, afterTime := true, false, false, false
	pendingCoproc, sawCoprocName, stmtCoproc := false, false, false
	stmtHasBench, stmtClosedSubstBench, markedBench := false, false, benchPos < 0
	resetCmdStart := func(expect bool) {
		expectingCmd, pendingBang, sawAssign, afterTime, pendingCoproc, sawCoprocName = expect, false, false, false, false, false
	}
	topCase := func() *benchShellCaseFrame {
		if n := len(tr.cases); n > 0 && tr.cases[n-1].depth == len(tr.groups) {
			return &tr.cases[n-1]
		}
		return nil
	}
	popW := func() {
		if top := topCase(); top != nil && top.state == 'W' {
			tr.cases = tr.cases[:len(tr.cases)-1]
		}
	}
	markBench := func(pos int) error {
		if !markedBench && pos >= benchPos {
			markedBench = true
			stmtHasBench = true
			if stmtCoproc || tr.coprocCompoundDepth > 0 {
				return fmt.Errorf("must not run benchmark command in background with coproc: %s", cmd)
			}
			for k := range tr.groups {
				tr.groups[k].hasBench = true
				tr.groups[k].benchInside = true
				if tr.groups[k].coproc {
					return fmt.Errorf("must not run benchmark command in background with coproc: %s", cmd)
				}
				if tr.groups[k].swallowsExit {
					return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
				}
			}
		}
		return nil
	}
	closeGroup := func(kind byte, closeIdx int) error {
		n := len(tr.groups)
		if n == 0 || tr.groups[n-1].kind != kind {
			return nil
		}
		g := tr.groups[n-1]
		tr.groups = tr.groups[:n-1]
		resetCmdStart(false)
		if kind == '$' || kind == 'B' || kind == '`' {
			tr.inDoubleBracket = g.savedInDoubleBracket
		}
		if !g.hasBench {
			return nil
		}
		isSubstOrArray := kind == '$' || kind == 'B' || kind == '`' || kind == 'A'
		if isSubstOrArray {
			stmtHasBench = true
		}
		if g.coproc {
			return fmt.Errorf("must not run benchmark command in background with coproc: %s", cmd)
		}
		if g.negated {
			return fmt.Errorf("must not suppress benchmark failure in conditional: %s", cmd)
		}
		end := len(blanked)
		if rel := strings.IndexAny(blanked[closeIdx+1:], ";\n"); rel >= 0 {
			end = closeIdx + 1 + rel
		}
		// Intentionally inspect under-stripped denyView so unsafe-mode group
		// closers stay fail-closed (even if a trailing '#' comment holds '&').
		tail := denyView[closeIdx+1 : end]
		switch {
		case shellOrOpRE.MatchString(tail):
			return fmt.Errorf("must not suppress benchmark failure with ||: %s", cmd)
		case shellAndOpRE.MatchString(tail):
			return fmt.Errorf("must not chain benchmark command with &&: %s", cmd)
		case hasRawBackgroundAmpersand(tail):
			return fmt.Errorf("must not run benchmark command in background with &: %s", cmd)
		}
		if isSubstOrArray && g.benchInside {
			stmtClosedSubstBench = true
			enclosing := byte(0)
			if len(tr.groups) > 0 {
				enclosing = tr.groups[len(tr.groups)-1].kind
			}
			stmtEnd := end
			parenDepth, braceDepth := 0, 0
			for p := closeIdx + 1; p < end; p++ {
				ch := blanked[p]
				switch {
				case ch == '(':
					parenDepth++
				case ch == ')':
					if parenDepth == 0 {
						stmtEnd = p
						goto checkTail
					}
					parenDepth--
				case enclosing == 'B' && ch == '{':
					braceDepth++
				case enclosing == 'B' && ch == '}':
					if braceDepth == 0 {
						stmtEnd = p
						goto checkTail
					}
					braceDepth--
				case parenDepth == 0 && braceDepth == 0 && (ch == ';' || ch == '\n'):
					stmtEnd = p
					goto checkTail
				case parenDepth == 0 && braceDepth == 0 && ch == '#' && !tr.inDoubleBracket && (p == 0 || isShellCommentWordStartBoundary(blanked[p-1])):
					stmtEnd = p
					goto checkTail
				case parenDepth == 0 && braceDepth == 0 && (ch == '|' || ch == '&'):
					if sep, _ := isShellListOrPipeSep(blanked, p); sep {
						stmtEnd = p
						goto checkTail
					}
				}
			}
		checkTail:
			tailSlice := denyView[closeIdx+1 : stmtEnd]
			if enclosing == 'A' || enclosing == 'B' {
				if shellTextHasSubstOutsideSingleQuotes(tailSlice) {
					return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
				}
			} else if assignSubstTailSwallowsExit(tailSlice, g.fromAssign) {
				return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
			}
		}
		return nil
	}
	for i := 0; i < len(blanked); i++ {
		if err := markBench(i); err != nil {
			return err
		}
		switch blanked[i] {
		case ' ', '\t', '\r', '<', '>':
		case '#':
			if !tr.inDoubleBracket && (i == 0 || isShellCommentWordStartBoundary(blanked[i-1])) {
				if nl := strings.IndexByte(blanked[i:], '\n'); nl >= 0 {
					i += nl - 1
				} else {
					i = len(blanked)
				}
			}
		case '\n':
			popW()
			stmtHasBench, stmtClosedSubstBench, stmtCoproc = false, false, false
			if top := topCase(); top == nil || top.state != 'P' {
				resetCmdStart(true)
			}
		case ';':
			tr.inDoubleBracket = false
			popW()
			stmtHasBench, stmtClosedSubstBench, stmtCoproc = false, false, false
			if top := topCase(); top != nil && top.state == 'B' && i+1 < len(blanked) && (blanked[i+1] == ';' || blanked[i+1] == '&') {
				top.state, top.atPatternStart = 'P', true
				resetCmdStart(false)
				if i++; i+1 < len(blanked) && blanked[i] == ';' && blanked[i+1] == '&' {
					i++
				}
				continue
			}
			resetCmdStart(true)
		case '|', '&':
			if sep, skip := isShellListOrPipeSep(blanked, i); sep {
				opStart := i
				i += skip
				popW()
				if !tr.inDoubleBracket {
					stmtClosedSubstBench = false
					if blanked[opStart] == '&' || (skip > 0 && blanked[opStart] == '|' && blanked[opStart+1] == '|') {
						stmtCoproc = false
					}
					if top := topCase(); top == nil || top.state != 'P' {
						resetCmdStart(true)
					}
				}
			}
		case '(':
			if i > 0 && blanked[i-1] == '$' {
				if stmtClosedSubstBench || topIsBenchArrayOrBrace() {
					return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
				}
				savedDB := tr.inDoubleBracket
				tr.inDoubleBracket = false
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '$', hasBench: stmtHasBench, negated: pendingBang, swallowsExit: !expectingCmd && !stmtHasBench, fromAssign: sawAssign && expectingCmd && !stmtHasBench, savedInDoubleBracket: savedDB})
				if i+1 < len(blanked) && blanked[i+1] == '(' {
					tr.groups = append(tr.groups, benchShellGroupFrame{kind: '$'})
					i++
					resetCmdStart(false)
				} else {
					resetCmdStart(true)
				}
				continue
			}
			if tr.inDoubleBracket {
				continue
			}
			switch {
			case topCase() != nil && topCase().state == 'P':
				topCase().atPatternStart = false
			case i > 0 && (blanked[i-1] == '<' || blanked[i-1] == '>'):
				if stmtClosedSubstBench || topIsBenchArrayOrBrace() {
					return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
				}
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '$', hasBench: stmtHasBench, swallowsExit: !stmtHasBench})
				resetCmdStart(true)
			case i > 0 && blanked[i-1] == '=':
				if stmtClosedSubstBench || topIsBenchArrayOrBrace() {
					return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
				}
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: 'A', swallowsExit: !expectingCmd && !stmtHasBench, fromAssign: sawAssign && expectingCmd && !stmtHasBench})
				resetCmdStart(true)
			case expectingCmd:
				if i+1 < len(blanked) && blanked[i+1] == '(' {
					if endIdx, ok := matchBalancedShellArithEnd(blanked, i); ok {
						i = endIdx
						resetCmdStart(false)
						continue
					}
				}
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '(', negated: pendingBang, coproc: pendingCoproc})
				resetCmdStart(true)
			default:
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '$'})
			}
		case '`':
			if n := len(tr.groups); n > 0 && tr.groups[n-1].kind == '`' {
				if err := closeGroup('`', i); err != nil {
					return err
				}
				continue
			}
			if stmtClosedSubstBench || topIsBenchArrayOrBrace() {
				return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
			}
			savedDB := tr.inDoubleBracket
			tr.inDoubleBracket = false
			tr.groups = append(tr.groups, benchShellGroupFrame{kind: '`', hasBench: stmtHasBench, negated: pendingBang, swallowsExit: !expectingCmd && !stmtHasBench, fromAssign: sawAssign && expectingCmd && !stmtHasBench, savedInDoubleBracket: savedDB})
			resetCmdStart(true)
		case ')':
			if tr.inDoubleBracket {
				continue
			}
			popW()
			if top := topCase(); top != nil && top.state == 'P' {
				top.state, top.atPatternStart = 'B', false
				resetCmdStart(true)
			} else if n := len(tr.groups); n > 0 && (tr.groups[n-1].kind == '$' || tr.groups[n-1].kind == 'A') {
				if err := closeGroup(tr.groups[n-1].kind, i); err != nil {
					return err
				}
				if i > 0 && blanked[i-1] == '(' {
					resetCmdStart(true)
				}
			} else if err := closeGroup('(', i); err != nil {
				return err
			}
		default:
			ws := i
			for i < len(blanked) && !isShellCommentWordStartBoundary(blanked[i]) && blanked[i] != '\r' && blanked[i] != '`' {
				i++
			}
			w, endIdx := blanked[ws:i], i-1
			i = endIdx
			if w == "]]" && tr.inDoubleBracket {
				tr.inDoubleBracket = false
				resetCmdStart(false)
				continue
			}
			if strings.Contains(w, "${") {
				eq := strings.IndexByte(w, '=')
				wordAssign := eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+"))
				for k := 0; k+1 < len(w); k++ {
					if w[k] == '$' && w[k+1] == '{' {
						if stmtClosedSubstBench || topIsBenchArrayOrBrace() {
							return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
						}
						savedDB := tr.inDoubleBracket
						tr.inDoubleBracket = false
						tr.groups = append(tr.groups, benchShellGroupFrame{kind: 'B', hasBench: stmtHasBench, negated: pendingBang, swallowsExit: !expectingCmd && !stmtHasBench, fromAssign: (sawAssign || (wordAssign && eq < k)) && expectingCmd && !stmtHasBench, savedInDoubleBracket: savedDB})
						k++
					}
				}
			}
			if n := len(tr.groups); n > 0 && tr.groups[n-1].kind == 'B' && strings.Contains(w, "}") {
				for k := 0; k < len(w); k++ {
					if w[k] == '}' {
						if err := closeGroup('B', ws+k); err != nil {
							return err
						}
					}
				}
				continue
			}
			if tr.inDoubleBracket {
				continue
			}
			if top := topCase(); top != nil {
				switch {
				case top.state == 'W' && top.afterCase == 0:
					top.afterCase = 1
					resetCmdStart(false)
					continue
				case top.state == 'W' && top.afterCase == 1 && w == "in":
					top.state, top.atPatternStart = 'P', true
					resetCmdStart(false)
					continue
				case top.state == 'W':
					tr.cases = tr.cases[:len(tr.cases)-1]
				case top.state == 'P':
					if w == "esac" && top.atPatternStart {
						tr.cases = tr.cases[:len(tr.cases)-1]
						if tr.coprocCompoundDepth > 0 {
							tr.coprocCompoundDepth--
						}
						resetCmdStart(true)
					} else {
						top.atPatternStart = false
						resetCmdStart(false)
					}
					continue
				case top.state == 'B' && w == "esac" && expectingCmd:
					tr.cases = tr.cases[:len(tr.cases)-1]
					if tr.coprocCompoundDepth > 0 {
						tr.coprocCompoundDepth--
					}
					resetCmdStart(true)
					continue
				}
			}
			if !expectingCmd {
				continue
			}
			if afterTime && (w == "-p" || w == "--") {
				if w == "--" {
					afterTime = false
				}
				continue
			}
			afterTime = false
			if sawAssign {
				if w == "$" {
					continue
				}
				if eq := strings.IndexByte(w, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
					continue
				}
				resetCmdStart(false)
				continue
			}
			switch w {
			case "[[":
				tr.inDoubleBracket = true
				resetCmdStart(false)
			case "{":
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '{', negated: pendingBang, coproc: pendingCoproc})
				resetCmdStart(true)
			case "}":
				if err := closeGroup('{', endIdx); err != nil {
					return err
				}
			case "!":
				pendingBang = !pendingBang
			case "time":
				afterTime = true
				expectingCmd = true
			case "coproc":
				pendingCoproc, sawCoprocName, stmtCoproc = true, false, true
				pendingBang = false
				expectingCmd = true
			case "case":
				if pendingCoproc || tr.coprocCompoundDepth > 0 {
					tr.coprocCompoundDepth++
				}
				tr.cases = append(tr.cases, benchShellCaseFrame{state: 'W', depth: len(tr.groups)})
				resetCmdStart(false)
			case "for", "select":
				if pendingCoproc || tr.coprocCompoundDepth > 0 {
					tr.coprocCompoundDepth++
				}
				resetCmdStart(false)
			case "if", "while", "until":
				if pendingCoproc || tr.coprocCompoundDepth > 0 {
					tr.coprocCompoundDepth++
				}
				resetCmdStart(true)
			case "fi", "done":
				if tr.coprocCompoundDepth > 0 {
					tr.coprocCompoundDepth--
				}
				resetCmdStart(true)
			case "then", "do", "else", "elif":
				resetCmdStart(true)
			default:
				if w == "$" {
					continue
				}
				if pendingCoproc && !sawCoprocName && isValidShellVarIdent(w) {
					sawCoprocName = true
					continue
				}
				if eq := strings.IndexByte(w, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
					sawAssign = true
					pendingCoproc, sawCoprocName = false, false
					continue
				}
				resetCmdStart(false)
			}
		}
	}
	return markBench(len(blanked))
}

// isBenchPipelineNegated fails closed on any '!' byte inside the benchmark
// pipeline, negated compound pipelines, grouping/expansions, or nested shells.
func isBenchPipelineNegated(stripped string) bool {
	if !strings.Contains(stripped, "!") {
		return false
	}
	if scanBenchFuzzShellLine(stripped).unsafeForBang {
		return true
	}
	cmds := splitShellSimpleCommands(stripped, true)
	matched := false
	for i := 0; i < len(cmds); {
		j := i
		hasBench := runBenchStepWriteIndex(cmds[j].cmd) >= 0
		for (cmds[j].nextOp == "|" || cmds[j].nextOp == "|&") && j+1 < len(cmds) {
			j++
			hasBench = hasBench || runBenchStepWriteIndex(cmds[j].cmd) >= 0
		}
		var pipeNegated, pipeHasCompound bool
		for k := i; k <= j; k++ {
			leadingBang, hasCompound, invokesShell := shellCommandBangFlags(cmds[k].cmd)
			if invokesShell || (hasBench && (strings.Contains(cmds[k].cmd, "!") || isNegatedShellCommand(cmds[k].cmd))) {
				return true
			}
			pipeNegated = pipeNegated || leadingBang || isNegatedShellCommand(cmds[k].cmd)
			pipeHasCompound = pipeHasCompound || hasCompound
		}
		if !hasBench && pipeNegated && pipeHasCompound {
			return true
		}
		matched = matched || hasBench
		i = j + 1
	}
	return !matched
}

func condTestStateAt(inCondTest bool, startMatches, endMatches [][]int, limit int) bool {
	lastStart := -1
	for _, m := range startMatches {
		if m[0] < limit {
			lastStart = m[1]
		}
	}
	lastEnd := -1
	for _, m := range endMatches {
		if m[0] < limit {
			lastEnd = m[1]
		}
	}
	if lastStart > lastEnd {
		return true
	}
	if lastEnd > lastStart {
		return false
	}
	return inCondTest
}

func isActiveSetPipefailCommand(cmd string) bool {
	cmd = stripShellInlineComment(cmd)
	if strings.ContainsAny(cmd, ";|&()") {
		return false
	}
	fields := strings.Fields(cmd)
	if len(fields) < 3 || fields[0] != "set" {
		return false
	}
	enables := false
	for i := 1; i < len(fields); i++ {
		tok := fields[i]
		if tok == "--" || tok == "-" {
			break
		}
		if strings.HasPrefix(tok, "+") {
			return false
		}
		if !strings.HasPrefix(tok, "-") {
			// POSIX/bash set stops option parsing at the first non-option operand.
			break
		}
		flags := tok[1:]
		if flags == "" || strings.ContainsFunc(flags, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
		}) {
			return false
		}
		if count := strings.Count(flags, "o"); count > 0 {
			if count != 1 || i+1 >= len(fields) {
				return false
			}
			i++
			if fields[i] == "pipefail" {
				enables = true
			}
		}
	}
	return enables
}

func checkRunBenchStepPipefail(step ciWorkflowStep) error {
	if shell := strings.TrimSpace(step.Shell); shell != "" && shell != "bash" {
		return fmt.Errorf("shell = %q, want empty (default bash) or \"bash\"", step.Shell)
	}
	if continueOnErrorSet(step.ContinueOnError) {
		return errors.New("must not set continue-on-error")
	}
	cmds, unsafeFrom, ambiguousHeredoc := benchFuzzLogicalShellCommandsDetailed(step.Run)
	if ambiguousHeredoc {
		return errors.New("ambiguous heredoc delimiter or syntax in benchmark step")
	}
	// Require pipefail to be enabled as the first top-level statement so it
	// cannot be buried inside a PR-only if branch, function, or heredoc.
	pipefailActive := len(cmds) > 0 && !cmds[0].heredocBody && unsafeFrom != 0 && isActiveSetPipefailCommand(cmds[0].text)
	sawBenchWrite := false
	inCondTest := false
	nestedShellWrapper := false
	awkRedefined := stepDisablesAwkBlanking(cmds, unsafeFrom)
	stripComments := true
	var groups benchShellGroupTracker
	for i, c := range cmds {
		cmd := c.text
		if unsafeFrom >= 0 && i >= unsafeFrom {
			stripComments = false
		}
		denyView, allowView, nextStrip := benchFuzzShellCommandViews(cmd, stripComments)
		stripComments = nextStrip
		if hasShellExitZeroWithAwkBlanking(denyView, !awkRedefined) {
			return fmt.Errorf("must not short-circuit with exit 0: %s", cmd)
		}
		if shellDisablePipefailRE.MatchString(denyView) {
			return fmt.Errorf("must not disable pipefail: %s", cmd)
		}
		if shellDisableErrRE.MatchString(denyView) {
			return fmt.Errorf("must not disable errexit: %s", cmd)
		}
		startMatches := shellCondStartRE.FindAllStringIndex(blankBalancedShellCmdSubst(denyView), -1)
		endMatches := shellCondEndRE.FindAllStringIndex(blankQuotedShellSpans(allowView), -1)
		benchPos := runBenchStepWriteIndex(denyView)
		if benchPos >= 0 {
			if condTestStateAt(inCondTest, startMatches, endMatches, benchPos) || isBenchPipelineNegated(denyView) {
				return fmt.Errorf("must not suppress benchmark failure in conditional: %s", cmd)
			}
			if nestedShellWrapper || benchCommandInvokesShell(denyView) {
				return fmt.Errorf("must not wrap benchmark command in nested shell: %s", cmd)
			}
			if shellOrOpRE.MatchString(denyView) {
				return fmt.Errorf("must not suppress benchmark failure with ||: %s", cmd)
			}
			if shellAndOpRE.MatchString(denyView) {
				return fmt.Errorf("must not chain benchmark command with &&: %s", cmd)
			}
			if hasRawBackgroundAmpersand(denyView) {
				return fmt.Errorf("must not run benchmark command in background with &: %s", cmd)
			}
			if strings.Contains(denyView, "|") && !pipefailActive {
				return errors.New(`missing active "set -o pipefail" before piped benchmark command`)
			}
		}
		if shellCommandInvokesEval(denyView) {
			return fmt.Errorf("must not use eval in benchmark step: %s", cmd)
		}
		// Heredoc body lines are deny-only: they must never satisfy active-bench
		// presence checks or mutate group/conditional/wrapper parser state.
		if c.heredocBody {
			continue
		}
		if err := groups.processStatement(cmd, denyView, benchPos); err != nil {
			return err
		}
		if benchCommandInvokesShell(denyView) {
			inS, inD := shellLineOpenQuoteState(denyView)
			if hasShellHeredoc(denyView) || inS || inD {
				nestedShellWrapper = true
			}
		}
		if runBenchStepExactWriteIndex(allowView) >= 0 {
			sawBenchWrite = true
		}
		inCondTest = condTestStateAt(inCondTest, startMatches, endMatches, len(denyView))
	}
	if !sawBenchWrite {
		return errors.New("missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt")
	}
	return nil
}

func isTrailingShellPipe(s string) bool {
	return scanBenchFuzzShellLine(s).trailingPipe
}

// benchFuzzLogicalShellCommands strips unambiguous full-line comments and joins
// backslash-continued, unambiguous multiline-quoted, and trailing-pipe-continued
// lines into logical shell statements. Single-line balanced word-start '['
// (including '${{ github.event_name }}') disables '#' stripping only for that
// line; heredocs, '[[', non-word-start '[', unclosed-quote/partial-line '[',
// and other bailout constructs disable comment stripping from that command
// onward via benchFuzzLogicalShellCommandsWithUnsafe.
func benchFuzzLogicalShellCommands(script string) []string {
	cmds, _ := benchFuzzLogicalShellCommandsWithUnsafe(script)
	return cmds
}

type shellHeredocSpec struct {
	delimiter string
	stripTabs bool
}

type benchFuzzLogicalCmd struct {
	text        string
	heredocBody bool
}

type shellHeredocMaskKind uint8

const (
	heredocMaskArithParen shellHeredocMaskKind = iota
	heredocMaskArithBracket
	heredocMaskParamBrace
	heredocMaskCompoundArray
	heredocMaskCmdSubst
	heredocMaskBacktick
	heredocMaskSingleQuote
	heredocMaskAnsiQuote
	heredocMaskDoubleQuote
)

// consumeShellRedirOp checks whether s[i:] starts a shell redirection operator
// ('<', '>', '<<', '<<-', '<<<', '>>', '<&', '>&', '<>', '>|', '&>', '&>>')
// excluding process substitutions '<(' / '>(' and returns the index of the
// operator's last byte.
func consumeShellRedirOp(s string, i int) (int, bool) {
	if i >= len(s) {
		return i, false
	}
	switch s[i] {
	case '<':
		if i+1 < len(s) && s[i+1] == '(' {
			return i, false
		}
		if i+2 < len(s) && s[i+1] == '<' && (s[i+2] == '<' || s[i+2] == '-') {
			return i + 2, true
		}
		if i+1 < len(s) && (s[i+1] == '<' || s[i+1] == '&' || s[i+1] == '>') {
			return i + 1, true
		}
		return i, true
	case '>':
		if i+1 < len(s) && s[i+1] == '(' {
			return i, false
		}
		if i+1 < len(s) && (s[i+1] == '>' || s[i+1] == '&' || s[i+1] == '|') {
			return i + 1, true
		}
		return i, true
	case '&':
		if i+1 < len(s) && s[i+1] == '>' {
			if i+2 < len(s) && s[i+2] == '>' {
				return i + 2, true
			}
			return i + 1, true
		}
	}
	return i, false
}

type shellArithFrame struct {
	kind         shellHeredocMaskKind
	depth        int
	mask         byte
	isForArith   bool
	fromPrevLine bool
	inBracket    bool
	brDepth      int
	atElemStart  bool
	caseStage    uint8 // 0=none, 1=expect subject, 2=expect "in", 3=in pattern arm, 4=in case body
	caseDepth    int
}

// scanSingleLineDoubleParen classifies "((" starting at start on a single line:
//   - +1: balanced arithmetic "((...))" ending at end;
//   - -1: nested subshell (hit ')' at inner paren depth 0 not followed by ')');
//   - -2: closed or unclosed non-for "((" containing ';' (ambiguous with '<<');
//   - 0: unclosed multi-line arithmetic spanning into subsequent lines.
func scanSingleLineDoubleParen(s string, start int, allowSemi bool) (end int, status int) {
	inS, inD, esc, sawSemi := false, false, false, false
	innerDepth := 0
	for i := start + 2; i < len(s); i++ {
		ch := s[i]
		if esc {
			esc = false
			continue
		}
		if inS {
			if ch == '\'' {
				inS = false
			}
			continue
		}
		if inD {
			switch ch {
			case '\\':
				esc = true
			case '"':
				inD = false
			}
			continue
		}
		switch ch {
		case '\\':
			esc = true
		case '\'':
			inS = true
		case '"':
			inD = true
		case ';':
			sawSemi = true
		case '(':
			innerDepth++
		case ')':
			if innerDepth > 0 {
				innerDepth--
				continue
			}
			if i+1 < len(s) && s[i+1] == ')' {
				if sawSemi && !allowSemi {
					return i + 1, -2
				}
				return i + 1, 1
			}
			return 0, -1
		}
	}
	if sawSemi && !allowSemi {
		return 0, -2
	}
	return 0, 0
}

// maskMultilineShellArith updates arithStack across line and returns a copy of
// line with multi-line '((...))' / '$((...))' / '$[...]' / '${...}' /
// compound-array subscript / carried-quote spans masked so '<<' inside those
// constructs does not open phantom heredocs. It also reports ambiguous=true on
// nested-subshell / non-for ';' "((" lines containing '<<' so callers fail
// closed.
func maskMultilineShellArith(arithStack *[]shellArithFrame, line string) (string, bool) {
	out := []byte(line)
	atWord, atAssignPos, inDeclareCmd, skipRedirTarget := true, true, false, false
	prevWord := ""
	ambiguous := false
	lineHasShift := strings.Contains(line, "<<")
	for i := 0; i < len(out); i++ {
		if n := len(*arithStack); n > 0 {
			top := &(*arithStack)[n-1]
			ch := out[i]
			switch top.kind {
			case heredocMaskArithParen:
				mask := top.mask
				out[i] = mask
				switch ch {
				case ';':
					if !top.isForArith && mask == ' ' && lineHasShift {
						ambiguous = true
					}
				case '(':
					top.depth++
				case ')':
					switch {
					case top.depth > 0:
						top.depth--
					case i+1 < len(out) && out[i+1] == ')':
						out[i+1] = mask
						i++
						*arithStack = (*arithStack)[:n-1]
						atWord = mask == ' '
					default:
						// Single ')' at inner depth 0: this "((" was a nested subshell.
						*arithStack = (*arithStack)[:n-1]
						ambiguous = true
						atWord = true
					}
				}
				continue
			case heredocMaskArithBracket:
				out[i] = 'x'
				switch {
				case ch == '\\' && i+1 < len(out):
					out[i+1] = 'x'
					i++
				case ch == '[':
					top.depth++
				case ch == ']':
					top.depth--
					if top.depth == 0 {
						*arithStack = (*arithStack)[:n-1]
						atWord = false
					}
				}
				continue
			case heredocMaskParamBrace:
				mask := top.fromPrevLine
				if mask {
					out[i] = 'x'
				}
				switch {
				case ch == '\\' && i+1 < len(out):
					if mask {
						out[i+1] = 'x'
					}
					i++
				case ch == '\'':
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskSingleQuote, fromPrevLine: mask})
				case ch == '$' && i+1 < len(out) && out[i+1] == '\'':
					if mask {
						out[i+1] = 'x'
					}
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskAnsiQuote, fromPrevLine: mask})
					i++
				case ch == '"':
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskDoubleQuote, fromPrevLine: mask})
				case ch == '$' && i+1 < len(out) && out[i+1] == '[':
					out[i], out[i+1] = 'x', 'x'
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithBracket, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+2 < len(out) && out[i+1] == '(' && out[i+2] == '(':
					end, st := scanSingleLineDoubleParen(line, i+1, true)
					switch st {
					case 1:
						for m := i; m <= end; m++ {
							out[m] = 'x'
						}
						i = end
					case 0:
						out[i], out[i+1], out[i+2] = 'x', 'x', 'x'
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithParen, mask: 'x'})
						i += 2
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '(':
					if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
						if mask {
							for m := i; m <= endIdx; m++ {
								out[m] = 'x'
							}
						}
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCmdSubst, depth: 1, atElemStart: true})
						i++
					}
				case ch == '`':
					if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
						if mask {
							for m := i; m <= endIdx; m++ {
								out[m] = 'x'
							}
						}
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskBacktick, fromPrevLine: mask})
						if lineHasShift {
							ambiguous = true
						}
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '{':
					if mask {
						out[i+1] = 'x'
					}
					top.depth++
					i++
				case ch == '}':
					top.depth--
					if top.depth == 0 {
						*arithStack = (*arithStack)[:n-1]
						atWord = false
					}
				}
				continue
			case heredocMaskCompoundArray:
				if top.inBracket {
					out[i] = 'x'
					switch {
					case ch == '\\' && i+1 < len(out):
						out[i+1] = 'x'
						i++
					case ch == '[':
						top.brDepth++
					case ch == ']':
						top.brDepth--
						if top.brDepth == 0 {
							top.inBracket = false
							top.atElemStart = false
						}
					}
					continue
				}
				switch {
				case ch == '\\' && i+1 < len(out):
					i++
					top.atElemStart = false
				case ch == '\'':
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskSingleQuote})
				case ch == '$' && i+1 < len(out) && out[i+1] == '\'':
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskAnsiQuote})
					i++
				case ch == '"':
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskDoubleQuote})
				case ch == '#' && top.atElemStart:
					if nl := strings.IndexByte(line[i:], '\n'); nl >= 0 {
						i += nl
						top.atElemStart = true
					} else {
						i = len(out)
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '[':
					out[i], out[i+1] = 'x', 'x'
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithBracket, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+1 < len(out) && out[i+1] == '{':
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskParamBrace, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+2 < len(out) && out[i+1] == '(' && out[i+2] == '(':
					top.atElemStart = false
					end, st := scanSingleLineDoubleParen(line, i+1, true)
					switch st {
					case 1:
						for m := i; m <= end; m++ {
							out[m] = 'x'
						}
						i = end
					case 0:
						out[i], out[i+1], out[i+2] = 'x', 'x', 'x'
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithParen, mask: 'x'})
						i += 2
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '(':
					top.atElemStart = false
					if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCmdSubst, depth: 1, atElemStart: true})
						i++
					}
				case ch == '`':
					top.atElemStart = false
					if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskBacktick})
						if lineHasShift {
							ambiguous = true
						}
					}
				case ch == '[' && top.atElemStart && top.depth == 0:
					out[i] = 'x'
					top.inBracket = true
					top.brDepth = 1
					top.atElemStart = false
				case ch == '(':
					top.depth++
					top.atElemStart = false
				case ch == ')':
					if top.depth > 0 {
						top.depth--
						top.atElemStart = false
					} else {
						*arithStack = (*arithStack)[:n-1]
						atWord = false
					}
				case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
					top.atElemStart = true
				default:
					top.atElemStart = false
				}
				continue
			case heredocMaskCmdSubst:
				switch {
				case ch == '\\' && i+1 < len(out):
					i++
					top.atElemStart = false
				case ch == '\'':
					if top.caseStage == 1 {
						top.caseStage = 2
					}
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskSingleQuote})
				case ch == '$' && i+1 < len(out) && out[i+1] == '\'':
					if top.caseStage == 1 {
						top.caseStage = 2
					}
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskAnsiQuote})
					i++
				case ch == '"':
					if top.caseStage == 1 {
						top.caseStage = 2
					}
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskDoubleQuote})
				case ch == '#' && top.atElemStart:
					if nl := strings.IndexByte(line[i:], '\n'); nl >= 0 {
						i += nl
						top.atElemStart = true
					} else {
						i = len(out)
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '[':
					out[i], out[i+1] = 'x', 'x'
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithBracket, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+1 < len(out) && out[i+1] == '{':
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskParamBrace, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+2 < len(out) && out[i+1] == '(' && out[i+2] == '(':
					top.atElemStart = false
					end, st := scanSingleLineDoubleParen(line, i+1, true)
					switch st {
					case 1:
						for m := i; m <= end; m++ {
							out[m] = 'x'
						}
						i = end
					case 0:
						out[i], out[i+1], out[i+2] = 'x', 'x', 'x'
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithParen, mask: 'x'})
						i += 2
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '(':
					top.atElemStart = false
					if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCmdSubst, depth: 1, atElemStart: true})
						i++
					}
				case ch == '`':
					top.atElemStart = false
					if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskBacktick})
						if lineHasShift {
							ambiguous = true
						}
					}
				case ch == ';' && i+1 < len(out) && (out[i+1] == ';' || out[i+1] == '&'):
					if top.caseDepth > 0 && top.caseStage == 4 {
						top.caseStage = 3
					}
					i++
					top.atElemStart = true
				case ch == '(':
					if top.caseStage != 3 || top.depth != 1 {
						top.depth++
					}
					top.atElemStart = true
				case ch == ')':
					if top.caseStage == 3 && top.depth == 1 {
						top.caseStage = 4
						top.atElemStart = true
						continue
					}
					top.depth--
					if top.depth == 0 {
						*arithStack = (*arithStack)[:n-1]
						atWord = false
					} else {
						top.atElemStart = true
					}
				case top.atElemStart && !isShellCommentWordStartBoundary(ch) && strings.IndexByte("'\"\\$`", ch) < 0:
					ws := i
					for i+1 < len(out) && !isShellCommentWordStartBoundary(out[i+1]) && strings.IndexByte("'\"\\$`", out[i+1]) < 0 {
						i++
					}
					w := line[ws : i+1]
					top.atElemStart = false
					switch {
					case top.caseStage == 1:
						top.caseStage = 2
					case top.caseStage == 2 && w == "in":
						top.caseStage = 3
						top.caseDepth++
					case top.caseStage == 2:
						top.caseStage = 0
					case w == "case" && top.depth == 1:
						top.caseStage = 1
					case w == "esac" && top.caseDepth > 0 && top.depth == 1:
						top.caseDepth--
						if top.caseDepth == 0 {
							top.caseStage = 0
						} else {
							top.caseStage = 4
						}
					}
				default:
					top.atElemStart = isShellCommentWordStartBoundary(ch)
				}
				continue
			case heredocMaskBacktick:
				if lineHasShift {
					ambiguous = true
				}
				if top.fromPrevLine {
					out[i] = 'x'
				}
				if ch == '\\' && i+1 < len(out) {
					if top.fromPrevLine {
						out[i+1] = 'x'
					}
					i++
				} else if ch == '`' {
					*arithStack = (*arithStack)[:n-1]
					atWord = false
				}
				continue
			case heredocMaskSingleQuote:
				if top.fromPrevLine {
					out[i] = 'x'
				}
				if ch == '\'' {
					*arithStack = (*arithStack)[:n-1]
					atWord = false
				}
				continue
			case heredocMaskAnsiQuote:
				if top.fromPrevLine {
					out[i] = 'x'
				}
				if ch == '\\' && i+1 < len(out) {
					if top.fromPrevLine {
						out[i+1] = 'x'
					}
					i++
				} else if ch == '\'' {
					*arithStack = (*arithStack)[:n-1]
					atWord = false
				}
				continue
			case heredocMaskDoubleQuote:
				mask := top.fromPrevLine
				if mask {
					out[i] = 'x'
				}
				switch {
				case ch == '\\' && i+1 < len(out):
					if mask {
						out[i+1] = 'x'
					}
					i++
				case ch == '$' && i+1 < len(out) && out[i+1] == '[':
					out[i], out[i+1] = 'x', 'x'
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithBracket, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+1 < len(out) && out[i+1] == '{':
					if mask {
						out[i+1] = 'x'
					}
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskParamBrace, depth: 1, mask: 'x', fromPrevLine: mask})
					i++
				case ch == '$' && i+2 < len(out) && out[i+1] == '(' && out[i+2] == '(':
					end, st := scanSingleLineDoubleParen(line, i+1, true)
					switch st {
					case 1:
						for m := i; m <= end; m++ {
							out[m] = 'x'
						}
						i = end
					case 0:
						out[i], out[i+1], out[i+2] = 'x', 'x', 'x'
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithParen, mask: 'x'})
						i += 2
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '(':
					if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
						if mask {
							for m := i; m <= endIdx; m++ {
								out[m] = 'x'
							}
						}
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCmdSubst, depth: 1, atElemStart: true})
						i++
					}
				case ch == '`':
					if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
						if mask {
							for m := i; m <= endIdx; m++ {
								out[m] = 'x'
							}
						}
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskBacktick, fromPrevLine: mask})
						if lineHasShift {
							ambiguous = true
						}
					}
				case ch == '"':
					*arithStack = (*arithStack)[:n-1]
					atWord = false
				}
				continue
			}
		}
		ch := out[i]
		if (ch == '<' || ch == '>') && i+1 < len(out) && out[i+1] == '(' {
			if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
				i, atWord = endIdx, false
				if skipRedirTarget {
					skipRedirTarget = false
				} else {
					atAssignPos, inDeclareCmd, prevWord = false, false, ""
				}
				continue
			}
		}
		if endIdx, ok := consumeShellRedirOp(line, i); ok {
			i, atWord, skipRedirTarget = endIdx, true, true
			continue
		}
		switch {
		case ch == '\\' && i+1 < len(out):
			i, atWord = i+1, false
		case ch == '\'':
			*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskSingleQuote})
			atWord = false
		case ch == '$' && i+1 < len(out) && out[i+1] == '\'':
			*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskAnsiQuote})
			atWord, i = false, i+1
		case ch == '"':
			*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskDoubleQuote})
			atWord = false
		case ch == '#' && atWord:
			if nl := strings.IndexByte(line[i:], '\n'); nl >= 0 {
				i += nl
				atWord, atAssignPos, inDeclareCmd, skipRedirTarget, prevWord = true, true, false, false, ""
			} else {
				i = len(out)
			}
		case ch == '$' && i+1 < len(out) && out[i+1] == '[':
			out[i], out[i+1] = 'x', 'x'
			*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithBracket, depth: 1, mask: 'x'})
			atWord, i = false, i+1
		case ch == '$' && i+1 < len(out) && out[i+1] == '{':
			*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskParamBrace, depth: 1, mask: 'x'})
			atWord, i = false, i+1
		case ch == '$' && i+1 < len(out) && out[i+1] == '(' && (i+2 >= len(out) || out[i+2] != '('):
			if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
				i = endIdx
			} else {
				*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCmdSubst, depth: 1, atElemStart: true})
				i++
			}
			atWord = false
		case ch == '`':
			if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
				i = endIdx
			} else {
				*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskBacktick})
				if lineHasShift {
					ambiguous = true
				}
			}
			atWord = false
		case ch == '(' && i+1 < len(out) && out[i+1] == '(':
			mask := byte(' ')
			if i > 0 && line[i-1] == '$' {
				mask = 'x'
			}
			isFor := mask == ' ' && prevWord == "for"
			end, st := scanSingleLineDoubleParen(line, i, isFor || mask == 'x')
			switch st {
			case 1:
				for m := i; m <= end; m++ {
					out[m] = mask
				}
				i, atWord = end, mask == ' '
			case 0:
				*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithParen, mask: mask, isForArith: isFor})
				out[i], out[i+1] = mask, mask
				i++
			case -2:
				if lineHasShift {
					ambiguous = true
				}
				atWord = true
			default:
				// Nested subshell ((cmd1) ; cmd2): leave unmasked so real heredocs work.
				atWord = true
			}
		case ch == ';' || ch == '\n' || ch == '|' || ch == '&' || ch == '(' || ch == ')':
			atWord, atAssignPos, inDeclareCmd, skipRedirTarget, prevWord = true, true, false, false, ""
		case ch == ' ' || ch == '\t' || ch == '\r':
			atWord = true
		case atWord && !isShellCommentWordStartBoundary(ch) && strings.IndexByte("'\"\\$`", ch) < 0:
			ws := i
			for i+1 < len(out) && !isShellCommentWordStartBoundary(out[i+1]) && strings.IndexByte("'\"\\$`", out[i+1]) < 0 {
				i++
			}
			w := line[ws : i+1]
			atWord = false
			if skipRedirTarget {
				skipRedirTarget = false
				continue
			}
			if isAllASCIIDigits(w) && i+1 < len(out) && (out[i+1] == '<' || out[i+1] == '>') {
				continue
			}
			if (atAssignPos || inDeclareCmd) && i+1 < len(out) && out[i+1] == '(' && strings.HasSuffix(w, "=") {
				lhs := strings.TrimSuffix(strings.TrimSuffix(w, "="), "+")
				if isValidShellVarIdent(lhs) {
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCompoundArray, atElemStart: true})
					i++ // consume '('
					prevWord = ""
					continue
				}
			}
			switch {
			case atAssignPos && w == "for":
				prevWord = "for"
			case atAssignPos && slices.Contains([]string{"declare", "typeset", "local", "readonly", "export"}, w):
				inDeclareCmd, atAssignPos, prevWord = true, false, ""
			case atAssignPos && slices.Contains([]string{"{", "if", "elif", "while", "until", "then", "do", "else", "!", "time", "-p"}, w):
				prevWord = ""
			case atAssignPos && strings.Contains(w, "="):
				eq := strings.IndexByte(w, '=')
				lhs := strings.TrimSuffix(w[:eq], "+")
				if !isValidShellVarIdent(lhs) {
					atAssignPos = false
				}
				prevWord = ""
			case inDeclareCmd && (strings.HasPrefix(w, "-") || strings.HasPrefix(w, "+")):
				prevWord = ""
			default:
				atAssignPos, inDeclareCmd, prevWord = false, false, ""
			}
		default:
			atWord = isShellCommentWordStartBoundary(ch)
		}
	}
	for k := range *arithStack {
		switch (*arithStack)[k].kind {
		case heredocMaskParamBrace, heredocMaskBacktick, heredocMaskSingleQuote, heredocMaskAnsiQuote, heredocMaskDoubleQuote:
			(*arithStack)[k].fromPrevLine = true
		case heredocMaskCompoundArray, heredocMaskCmdSubst:
			(*arithStack)[k].atElemStart = true
		}
	}
	return string(out), ambiguous
}

// blankShellArithmeticSpans masks balanced "((...))" arithmetic commands with
// spaces (preserving word-start boundaries before glued '#'), "$[...]"
// arithmetic expansions, assignment-LHS "ident[...]=" / "ident[...]+="
// subscripts, and compound-assignment "( [k]=v )" subscripts with 'x' so
// arithmetic '<<' shifts are not parsed as heredocs, while keeping real
// heredocs on non-assignment words like "echo a[1<<2]" and "x=a[1<<2]".
func blankShellArithmeticSpans(blanked string) string {
	bb := []byte(blanked)
	atAssignPos, inDeclareCmd, atWord, skipRedirTarget := true, false, true, false
	prevWord := ""
	for k := 0; k < len(bb); k++ {
		if k+1 < len(bb) && bb[k] == '(' && bb[k+1] == '(' {
			isDollar := k > 0 && bb[k-1] == '$'
			allowSemi := isDollar || prevWord == "for"
			if end, st := scanSingleLineDoubleParen(blanked, k, allowSemi); st == 1 {
				mask := byte(' ')
				if isDollar {
					mask = 'x'
				}
				for m := k; m <= end; m++ {
					bb[m] = mask
				}
				k, atWord = end, mask == ' '
				prevWord = ""
				continue
			}
		}
		if k+1 < len(bb) && bb[k] == '$' && bb[k+1] == '[' {
			if end, ok := matchBalancedShellBracketArithEnd(blanked, k+1); ok {
				for m := k; m <= end; m++ {
					bb[m] = 'x'
				}
				k, atWord = end, false
				continue
			}
		}
		ch := bb[k]
		if (ch == '<' || ch == '>') && k+1 < len(bb) && bb[k+1] == '(' {
			if end, ok := findBalancedShellSubshellEndCommentAware(blanked, k+1); ok {
				k, atWord = end, false
				if skipRedirTarget {
					skipRedirTarget = false
				} else {
					atAssignPos, inDeclareCmd, prevWord = false, false, ""
				}
				continue
			}
		}
		if end, ok := consumeShellRedirOp(blanked, k); ok {
			k, atWord, skipRedirTarget = end, true, true
			continue
		}
		switch ch {
		case ';', '\n', '|', '&', '(', ')':
			atAssignPos, inDeclareCmd, atWord, skipRedirTarget, prevWord = true, false, true, false, ""
		case ' ', '\t', '\r':
			atWord = true
		default:
			if !atWord {
				atWord = isShellCommentWordStartBoundary(ch)
				continue
			}
			ws := k
			for k+1 < len(bb) && !isShellCommentWordStartBoundary(bb[k+1]) {
				k++
			}
			w := blanked[ws : k+1]
			atWord = false
			if skipRedirTarget {
				skipRedirTarget = false
				continue
			}
			if isAllASCIIDigits(w) && k+1 < len(bb) && (bb[k+1] == '<' || bb[k+1] == '>') {
				continue
			}
			// Assignment-LHS array subscript: ident[...]= or ident[...]+=.
			if atAssignPos || inDeclareCmd {
				if brRel := strings.IndexByte(w, '['); brRel > 0 && isValidShellVarIdent(w[:brRel]) {
					brIdx := ws + brRel
					if end, ok := matchBalancedShellBracketArithEnd(blanked, brIdx); ok {
						if (end+1 < len(bb) && bb[end+1] == '=') || (end+2 < len(bb) && bb[end+1] == '+' && bb[end+2] == '=') {
							for m := brIdx; m <= end; m++ {
								bb[m] = 'x'
							}
							if end > k {
								k = end
								for k+1 < len(bb) && !isShellCommentWordStartBoundary(bb[k+1]) {
									k++
								}
							}
							prevWord = ""
							continue
						}
					}
				}
			}
			// Compound array assignment: ident=( [k]=v ) or declare -a/-A ident=( [k]=v ).
			if (atAssignPos || inDeclareCmd) && k+1 < len(bb) && bb[k+1] == '(' && strings.HasSuffix(w, "=") {
				lhs := strings.TrimSuffix(strings.TrimSuffix(w, "="), "+")
				if isValidShellVarIdent(lhs) {
					m, depth, atElem := k+2, 0, true
					for m < len(bb) {
						if bb[m] == ')' && depth == 0 {
							break
						}
						switch {
						case bb[m] == '(':
							depth++
							atElem = false
						case bb[m] == ')':
							depth--
							atElem = false
						case bb[m] == '[' && atElem && depth == 0:
							if end, ok := matchBalancedShellBracketArithEnd(blanked, m); ok {
								if (end+1 < len(bb) && bb[end+1] == '=') || (end+2 < len(bb) && bb[end+1] == '+' && bb[end+2] == '=') {
									for j := m; j <= end; j++ {
										bb[j] = 'x'
									}
									m = end + 1
									atElem = false
									continue
								}
							}
							atElem = false
						case bb[m] == ' ' || bb[m] == '\t' || bb[m] == '\n' || bb[m] == '\r':
							atElem = true
						default:
							atElem = false
						}
						m++
					}
					if m < len(bb) && bb[m] == ')' {
						k = m
					}
					prevWord = ""
					continue
				}
			}
			switch {
			case atAssignPos && w == "for":
				prevWord = "for"
			case atAssignPos && slices.Contains([]string{"declare", "typeset", "local", "readonly", "export"}, w):
				inDeclareCmd, atAssignPos, prevWord = true, false, ""
			case atAssignPos && slices.Contains([]string{"{", "if", "elif", "while", "until", "then", "do", "else", "!", "time", "-p"}, w):
				prevWord = ""
			case atAssignPos && strings.Contains(w, "="):
				eq := strings.IndexByte(w, '=')
				lhs := strings.TrimSuffix(w[:eq], "+")
				if !isValidShellVarIdent(lhs) {
					atAssignPos = false
				}
				prevWord = ""
			case inDeclareCmd && (strings.HasPrefix(w, "-") || strings.HasPrefix(w, "+")):
				prevWord = ""
			default:
				atAssignPos, inDeclareCmd, prevWord = false, false, ""
			}
		}
	}
	return string(bb)
}

// parseShellHeredocDelimiters extracts unquoted '<<' / '<<-' heredoc
// delimiters from line (skipping '<<<' here-strings, quotes, expansions,
// '((...))' / '$[...]' / assignment-subscript arithmetic spans, and comments).
// Returns nil on an unclosed quote or unsupported ANSI-C escape inside a
// delimiter.
func parseShellHeredocDelimiters(line string) []shellHeredocSpec {
	specs, ambiguous := parseShellHeredocDelimitersStrict(line)
	if ambiguous {
		return nil
	}
	return specs
}

// parseShellHeredocDelimitersStrict extracts unquoted '<<' / '<<-' heredoc
// delimiters from line and explicitly signals ambiguous=true on an unclosed
// quote or unsupported ANSI-C escape inside a delimiter so callers fail closed.
func parseShellHeredocDelimitersStrict(line string) ([]shellHeredocSpec, bool) {
	blanked := blankShellArithmeticSpans(blankQuotedShellSpans(line))
	var specs []shellHeredocSpec
	for i, atWord := 0, true; i < len(blanked); i++ {
		if blanked[i] == '#' && atWord {
			return specs, false
		}
		if blanked[i] != '<' || i+1 >= len(blanked) || blanked[i+1] != '<' {
			atWord = isShellCommentWordStartBoundary(blanked[i])
			continue
		}
		if i+2 < len(blanked) && blanked[i+2] == '<' {
			i, atWord = i+2, false
			continue
		}
		j := i + 2
		stripTabs := j < len(line) && line[j] == '-'
		if stripTabs {
			j++
		}
		for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
			j++
		}
		var delim strings.Builder
		sawQuote := false
		for j < len(line) && !isShellCommentWordStartBoundary(line[j]) && (line[j] != '#' || delim.Len() > 0 || sawQuote) {
			switch line[j] {
			case '$':
				if j+1 < len(line) && line[j+1] == '\'' {
					sawQuote = true
					j += 2
					for ; j < len(line) && line[j] != '\''; j++ {
						if line[j] == '\\' && j+1 < len(line) {
							if strings.IndexByte(`'"\`, line[j+1]) < 0 {
								return nil, true
							}
							j++
						}
						delim.WriteByte(line[j])
					}
					if j >= len(line) {
						return nil, true
					}
					j++
					continue
				}
				if j+1 < len(line) && line[j+1] == '"' {
					sawQuote = true
					j += 2
					for ; j < len(line) && line[j] != '"'; j++ {
						if line[j] == '\\' && j+1 < len(line) && strings.IndexByte("\"\\$`", line[j+1]) >= 0 {
							j++
						}
						delim.WriteByte(line[j])
					}
					if j >= len(line) {
						return nil, true
					}
					j++
					continue
				}
				delim.WriteByte(line[j])
				j++
			case '\'':
				sawQuote = true
				rel := strings.IndexByte(line[j+1:], '\'')
				if rel < 0 {
					return nil, true
				}
				delim.WriteString(line[j+1 : j+1+rel])
				j += rel + 2
			case '"':
				sawQuote = true
				j++
				for ; j < len(line) && line[j] != '"'; j++ {
					if line[j] == '\\' && j+1 < len(line) && strings.IndexByte("\"\\$`", line[j+1]) >= 0 {
						j++
					}
					delim.WriteByte(line[j])
				}
				if j >= len(line) {
					return nil, true
				}
				j++
			case '\\':
				if j++; j < len(line) {
					delim.WriteByte(line[j])
					j++
				}
			default:
				delim.WriteByte(line[j])
				j++
			}
		}
		if delim.Len() > 0 {
			specs = append(specs, shellHeredocSpec{delimiter: delim.String(), stripTabs: stripTabs})
		} else if sawQuote {
			return nil, true
		}
		i, atWord = j-1, false
	}
	return specs, false
}

func benchFuzzLogicalShellCommandsWithUnsafe(script string) ([]string, int) {
	detailed, unsafeFrom, _ := benchFuzzLogicalShellCommandsDetailed(script)
	cmds := make([]string, len(detailed))
	for i, c := range detailed {
		cmds[i] = c.text
	}
	return cmds, unsafeFrom
}

func benchFuzzLogicalShellCommandsDetailed(script string) ([]benchFuzzLogicalCmd, int, bool) {
	rawLines := strings.Split(strings.ReplaceAll(script, "\r\n", "\n"), "\n")
	var (
		cmds             []benchFuzzLogicalCmd
		cur              strings.Builder
		heredocCur       strings.Builder
		ambigBS          string
		pendingHeredocs  []shellHeredocSpec
		arithStack       []shellArithFrame
		dbTrack          shellDoubleBracketLineTracker
		heredocScanned   int
		continuingPipe   bool
		inSingle         bool
		inDouble         bool
		unsafeComments   bool
		ambiguousHeredoc bool
	)
	unsafeFrom := -1
	stripTrailingPipe := func(s string) (string, bool) {
		cp := dbTrack.clone()
		return cp.stripTrailingPipeInlineComment(s)
	}
	appendCmd := func(text string) {
		cmds = append(cmds, benchFuzzLogicalCmd{text: text})
	}
	appendHeredocBody := func(text string) {
		cmds = append(cmds, benchFuzzLogicalCmd{text: text, heredocBody: true})
	}
	flushHeredocBody := func() {
		if heredocCur.Len() > 0 {
			appendHeredocBody(strings.TrimRight(heredocCur.String(), " \t"))
			heredocCur.Reset()
		}
	}
	markUnsafe := func() {
		if !unsafeComments {
			unsafeComments = true
			if unsafeFrom < 0 {
				unsafeFrom = len(cmds)
			}
		}
	}
	for _, rawLine := range rawLines {
		if len(pendingHeredocs) > 0 {
			cand := rawLine
			if pendingHeredocs[0].stripTabs {
				cand = strings.TrimLeft(cand, "\t")
			}
			if cand == pendingHeredocs[0].delimiter {
				flushHeredocBody()
				pendingHeredocs = pendingHeredocs[1:]
				continue
			}
			if hasRawBackslashSuffix(rawLine) {
				heredocCur.WriteString(strings.TrimSuffix(rawLine, `\`))
				continue
			}
			if heredocCur.Len() > 0 {
				heredocCur.WriteString(rawLine)
				flushHeredocBody()
			} else {
				appendHeredocBody(strings.TrimRight(rawLine, " \t"))
			}
			continue
		}
		inQuote := inSingle || inDouble
		trimmed := strings.Trim(rawLine, " \t")
		if !inQuote && (cur.Len() == 0 || continuingPipe) {
			switch {
			case trimmed == "":
				if !hasRawTrailingShellPipeOrComment(ambigBS) {
					ambigBS = ""
				}
				continue
			case !unsafeComments && strings.HasPrefix(trimmed, "#"):
				continue
			case unsafeComments && continuingPipe && strings.HasPrefix(trimmed, "#"):
				// The '#' may continue a multiline quote that the unsafe joiner
				// cannot track, so also shadow-join the line verbatim.
				shadow := ambigBS
				if shadow == "" {
					shadow = cur.String()
				}
				switch {
				case hasRawBackslashSuffix(rawLine):
					ambigBS = shadow + strings.TrimSuffix(rawLine, `\`)
				case hasRawTrailingShellPipeOrComment(rawLine):
					ambigBS = strings.TrimRight(shadow+rawLine, " \t") + " "
				default:
					appendCmd(strings.TrimRight(shadow+rawLine, " \t"))
					if !hasRawTrailingShellPipeOrComment(ambigBS) {
						ambigBS = ""
					}
				}
				appendCmd(trimmed)
				continue
			}
		}
		if ambigBS != "" {
			switch {
			case hasRawBackslashSuffix(rawLine):
				ambigBS += strings.TrimSuffix(rawLine, `\`)
			case strings.HasPrefix(trimmed, "#") && hasRawTrailingShellPipeOrComment(ambigBS):
				appendCmd(strings.TrimRight(ambigBS+rawLine, " \t"))
			default:
				joined := strings.TrimRight(ambigBS+rawLine, " \t")
				appendCmd(joined)
				if hasRawTrailingShellPipeOrComment(joined) {
					ambigBS = joined + " "
				} else {
					ambigBS = ""
				}
			}
		}
		piece := rawLine
		if !inQuote && (cur.Len() == 0 || continuingPipe || strings.HasSuffix(cur.String(), " ") || strings.HasSuffix(cur.String(), "\t")) {
			piece = strings.TrimLeft(rawLine, " \t")
		}
		continuingPipe = false
		combined := cur.String() + piece
		var sc benchFuzzLineScan
		if unsafeComments {
			inS, inD := shellLineOpenQuoteState(combined)
			_, tp := stripTrailingPipe(combined)
			sc = benchFuzzLineScan{
				codeEnd:      len(combined),
				trailingPipe: !inS && !inD && tp,
				ambiguous:    true,
				stickyUnsafe: true,
				inSingle:     inS,
				inDouble:     inD,
			}
		} else {
			sc = scanBenchFuzzShellLine(combined)
			if sc.ambiguous && !sc.inSingle && !sc.inDouble {
				sc.inSingle, sc.inDouble = shellLineOpenQuoteState(combined)
			}
			if sc.trailingPipe && dbTrack.active() {
				_, sc.trailingPipe = stripTrailingPipe(combined)
			}
		}
		if !sc.inSingle && hasRawBackslashSuffix(rawLine) && !sc.hasComment {
			if (unsafeComments || sc.ambiguous) && strings.Contains(rawLine, "#") {
				markUnsafe()
				inSingle, inDouble = false, false
				if ambigBS == "" {
					ambigBS = strings.TrimSuffix(combined, `\`)
				}
				appendCmd(strings.TrimRight(combined, " \t"))
				cur.Reset()
				heredocScanned = 0
				continue
			}
			cur.WriteString(strings.TrimSuffix(piece, `\`))
			if unsafeComments {
				continuingPipe = hasRawTrailingShellPipeOrComment(cur.String())
				continue
			}
			sc2 := scanBenchFuzzShellLine(cur.String())
			if sc2.stickyUnsafe {
				markUnsafe()
			}
			if !unsafeComments && !sc2.ambiguous {
				inSingle, inDouble = sc2.inSingle, sc2.inDouble
			} else {
				inSingle, inDouble = false, false
			}
			continuingPipe = !inSingle && !inDouble && sc2.trailingPipe
			continue
		}
		if sc.stickyUnsafe {
			markUnsafe()
		}
		if sc.inSingle || sc.inDouble {
			cur.WriteString(piece)
			cur.WriteByte('\n')
			inSingle, inDouble = sc.inSingle, sc.inDouble
			continue
		}
		inSingle, inDouble = false, false
		if heredocScanned < len(combined) {
			arithMasked, arithAmbig := maskMultilineShellArith(&arithStack, combined[heredocScanned:])
			if arithAmbig {
				ambiguousHeredoc = true
			}
			if strings.Contains(arithMasked, "<<") {
				specs, delimAmbig := parseShellHeredocDelimitersStrict(arithMasked)
				if delimAmbig {
					ambiguousHeredoc = true
				}
				if len(specs) > 0 {
					pendingHeredocs = append(pendingHeredocs, specs...)
				}
			}
		}
		if sc.trailingPipe {
			raw := strings.TrimRight(combined, " \t")
			prefix := combined[:sc.codeEnd]
			if stripped, ok := stripTrailingPipe(prefix); ok {
				prefix = stripped
			}
			// In unsafe/ambiguous mode, emit the stripped tail verbatim (even if
			// comment-only) so fail-closed deny checks still inspect text that may
			// sit inside an untracked multi-line quote.
			if (unsafeComments || sc.ambiguous) && len(prefix) < len(raw) {
				if tail := strings.TrimSpace(raw[len(prefix):]); tail != "" {
					appendCmd(tail)
				}
			}
			cur.Reset()
			cur.WriteString(prefix)
			cur.WriteByte(' ')
			heredocScanned = cur.Len()
			continuingPipe = true
			continue
		}
		out := combined[:sc.codeEnd]
		if sc.hasComment || unsafeComments || sc.ambiguous {
			out = strings.TrimRight(combined, " \t")
		}
		dbTrack.stripTrailingPipeInlineComment(out)
		appendCmd(out)
		cur.Reset()
		heredocScanned = 0
	}
	flushHeredocBody()
	if cur.Len() > 0 {
		appendCmd(strings.TrimLeft(cur.String(), " \t"))
	}
	return cmds, unsafeFrom, ambiguousHeredoc
}
