// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

type prepareReleaseStep struct {
	Name             string            `yaml:"name"`
	If               any               `yaml:"if,omitempty"`
	ContinueOnError  any               `yaml:"continue-on-error,omitempty"`
	Uses             string            `yaml:"uses"`
	With             map[string]any    `yaml:"with"`
	Shell            string            `yaml:"shell"`
	WorkingDirectory string            `yaml:"working-directory"`
	Run              string            `yaml:"run"`
	Env              map[string]string `yaml:"env"`
}

// prepareReleaseRunDefaults mirrors a workflow- or job-level `defaults.run`
// block. Every step that leaves its own `shell` or `working-directory` unset
// inherits these values, so the gate must police them as strictly as the
// step-level fields.
type prepareReleaseRunDefaults struct {
	Run struct {
		Shell            string `yaml:"shell"`
		WorkingDirectory string `yaml:"working-directory"`
	} `yaml:"run"`
}

type prepareReleaseJob struct {
	RunsOn     string                    `yaml:"runs-on"`
	TimeoutMin int                       `yaml:"timeout-minutes"`
	Defaults   prepareReleaseRunDefaults `yaml:"defaults"`
	Steps      []prepareReleaseStep      `yaml:"steps"`
}

// prepareReleaseGateShellAllowed reports whether a security-gate step runs
// under a shell that executes its script with errexit. GitHub Actions runs an
// unset shell as `bash -e {0}` and the `bash` keyword as
// `bash --noprofile --norc -eo pipefail {0}`; any other value (`sh`, `python`,
// or a custom template such as `true {0}`) can ignore the script or its exit
// status, so the gate rejects it.
func prepareReleaseGateShellAllowed(shell string) bool {
	return shell == "" || shell == "bash"
}

// prepareReleaseScriptLines returns the active lines of a run block while
// omitting blank lines and `#` comments only when outside multiline quotes,
// backticks, heredoc bodies, and backslash-newline continuations.
func prepareReleaseScriptLines(run string) []string {
	lines, _, _, _, _ := scanBashScriptLines(run, true, true, true)
	return lines
}

// prepareReleaseWorkflow parses prepare-release.yml for invariant checks.
type prepareReleaseWorkflow struct {
	On struct {
		WorkflowDispatch struct {
			Inputs map[string]struct {
				Description string `yaml:"description"`
				Required    any    `yaml:"required"`
				Type        string `yaml:"type"`
				Default     any    `yaml:"default"`
			} `yaml:"inputs"`
		} `yaml:"workflow_dispatch"`
	} `yaml:"on"`
	Permissions map[string]string            `yaml:"permissions"`
	Defaults    prepareReleaseRunDefaults    `yaml:"defaults"`
	Jobs        map[string]prepareReleaseJob `yaml:"jobs"`
}

func readPrepareReleaseWorkflow(t *testing.T) prepareReleaseWorkflow {
	t.Helper()
	var wf prepareReleaseWorkflow
	if err := yaml.Unmarshal([]byte(testsupport.ReadRepoText(t, ".github/workflows/prepare-release.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	return wf
}

func stepRunsLine(run, needle string) bool {
	for _, trimmed := range prepareReleaseScriptLines(run) {
		if strings.Contains(trimmed, needle) {
			return true
		}
	}
	return false
}

func stepRunsExactLine(run, want string) bool {
	for _, trimmed := range prepareReleaseScriptLines(run) {
		if trimmed == want {
			return true
		}
	}
	return false
}

func scanBashBacktick(src string, btIdx int, inDoubleQuote bool, onBacktick func(string)) int {
	closeIdx, ok := findClosingRawBacktick(src, btIdx+1)
	endIdx := len(src) - 1
	rawEnd := len(src)
	if ok {
		endIdx = closeIdx
		rawEnd = closeIdx
	}
	if onBacktick != nil {
		onBacktick(unescapeBashBacktick(src[btIdx+1:rawEnd], inDoubleQuote))
	}
	return endIdx
}

type bashLineIndex struct {
	lines                []string
	starts               []int
	inline               [1]string
	onePos               [1]int
	arithMemo            map[uint64]int8
	failedDoubleParen    map[uint64]bool
	failedForDoubleParen map[uint64]bool
}

func newBashLineIndex(src string) *bashLineIndex {
	idx := &bashLineIndex{arithMemo: make(map[uint64]int8)}
	if strings.IndexByte(src, '\n') < 0 {
		idx.inline[0] = src
		idx.lines = idx.inline[:]
		idx.starts = idx.onePos[:]
		return idx
	}
	nLines := strings.Count(src, "\n") + 1
	lines := make([]string, 0, nLines)
	starts := make([]int, 0, nLines)
	pos := 0
	for {
		nl := strings.IndexByte(src[pos:], '\n')
		starts = append(starts, pos)
		if nl < 0 {
			lines = append(lines, src[pos:])
			break
		}
		lines = append(lines, src[pos:pos+nl])
		pos += nl + 1
	}
	idx.lines = lines
	idx.starts = starts
	return idx
}

func (idx *bashLineIndex) posToLineCol(pos int) (lineIdx, col int) {
	if len(idx.lines) <= 1 {
		return 0, pos
	}
	lo, hi := 0, len(idx.starts)
	for lo+1 < hi {
		mid := lo + (hi-lo)/2
		if idx.starts[mid] <= pos {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo, pos - idx.starts[lo]
}

func ensureBashLineIndex(src string, cache **bashLineIndex, builds *int) *bashLineIndex {
	var idx *bashLineIndex
	if cache != nil && *cache != nil {
		idx = *cache
	} else {
		idx = newBashLineIndex(src)
		if builds != nil {
			*builds++
		}
		if cache != nil {
			*cache = idx
		}
	}
	if idx.arithMemo == nil {
		idx.arithMemo = make(map[uint64]int8)
	}
	return idx
}

type bashParamScanOpts struct {
	allowSingleInDouble    bool
	sawSingleInDoubleParam *bool
	sawUnclosed            *bool
	dropUnclosedOnEOF      bool
	lineCache              **bashLineIndex
	lineIndexBuilds        *int
}

func (o *bashParamScanOpts) ensureLineCache() **bashLineIndex {
	if o.lineCache == nil {
		var cached *bashLineIndex
		o.lineCache = &cached
	}
	return o.lineCache
}

func scanBashDoubleQuoteWithOpts(src string, openIdx int, opts bashParamScanOpts, onCmdSubst, onBacktick func(string)) (int, bool) {
	opts.ensureLineCache()
	for i := openIdx + 1; i < len(src); i++ {
		switch src[i] {
		case '\\':
			if i+1 < len(src) {
				i++
			}
		case '"':
			return i, true
		case '`':
			i = scanBashBacktick(src, i, true, onBacktick)
		case '$':
			if i+1 < len(src) {
				switch src[i+1] {
				case '{':
					endIdx, closed := scanBashParamExpansionWithOpts(src, i, true, opts, onCmdSubst, onBacktick)
					i = endIdx
					if !closed {
						return len(src) - 1, false
					}
				case '(':
					endIdx, inner, ok := scanBashCmdSubstWithCacheBuilds(src, opts.lineCache, opts.lineIndexBuilds, i, opts.allowSingleInDouble, opts.sawSingleInDoubleParam)
					if ok {
						if onCmdSubst != nil {
							onCmdSubst(inner)
						}
						i = endIdx
					}
				}
			}
		}
	}
	if opts.sawUnclosed != nil {
		*opts.sawUnclosed = true
	}
	return len(src) - 1, false
}

func scanBashParamExpansion(src string, dollarIdx int, inOuterDouble bool, onCmdSubst, onBacktick func(string)) int {
	endIdx, _ := scanBashParamExpansionWithOpts(src, dollarIdx, inOuterDouble, bashParamScanOpts{allowSingleInDouble: true}, onCmdSubst, onBacktick)
	return endIdx
}

func scanBashParamExpansionWithOpts(src string, dollarIdx int, inOuterDouble bool, opts bashParamScanOpts, onCmdSubst, onBacktick func(string)) (int, bool) {
	opts.ensureLineCache()
	var inInnerSingle bool
	for i := dollarIdx + 2; i < len(src); i++ {
		switch src[i] {
		case '\\':
			if i+1 < len(src) && (!inOuterDouble || !inInnerSingle || src[i+1] != '\'') {
				i++
			}
		case '\'':
			if !inOuterDouble {
				for i+1 < len(src) {
					i++
					if src[i] == '\'' {
						break
					}
				}
			} else if opts.allowSingleInDouble {
				inInnerSingle = !inInnerSingle
				if opts.sawSingleInDoubleParam != nil {
					*opts.sawSingleInDoubleParam = true
				}
			}
		case '"':
			if !inOuterDouble || !inInnerSingle {
				endIdx, closed := scanBashDoubleQuoteWithOpts(src, i, opts, onCmdSubst, onBacktick)
				i = endIdx
				if !closed {
					return len(src) - 1, false
				}
			}
		case '`':
			if !inOuterDouble || !inInnerSingle {
				i = scanBashBacktick(src, i, false, onBacktick)
			}
		case '$':
			if (!inOuterDouble || !inInnerSingle) && i+1 < len(src) {
				switch src[i+1] {
				case '\'':
					if !inOuterDouble {
						if _, nextIdx, ok := parseBashAnsiCDelim(src, i+2); ok {
							i = nextIdx - 1
						}
					}
				case '"':
					if !inOuterDouble {
						endIdx, _ := scanBashDoubleQuoteWithOpts(src, i+1, opts, onCmdSubst, onBacktick)
						i = endIdx
					}
				case '{':
					endIdx, closed := scanBashParamExpansionWithOpts(src, i, inOuterDouble, opts, onCmdSubst, onBacktick)
					i = endIdx
					if !closed {
						return len(src) - 1, false
					}
				case '(':
					endIdx, inner, ok := scanBashCmdSubstWithCacheBuilds(src, opts.lineCache, opts.lineIndexBuilds, i, opts.allowSingleInDouble, opts.sawSingleInDoubleParam)
					if ok {
						if onCmdSubst != nil {
							onCmdSubst(inner)
						}
						i = endIdx
					}
				}
			}
		case '}':
			if !inOuterDouble || !inInnerSingle {
				return i, true
			}
		}
	}
	if opts.sawUnclosed != nil {
		*opts.sawUnclosed = true
	}
	return len(src) - 1, false
}

func scanBashCmdSubstWithCache(src string, cache **bashLineIndex, dollarIdx int, allowSingleInDouble bool, sawSingleInDoubleParam *bool) (endIdx int, inner string, ok bool) {
	return scanBashCmdSubstWithCacheBuilds(src, cache, nil, dollarIdx, allowSingleInDouble, sawSingleInDoubleParam)
}

func scanBashCmdSubstWithCacheBuilds(src string, cache **bashLineIndex, builds *int, dollarIdx int, allowSingleInDouble bool, sawSingleInDoubleParam *bool) (endIdx int, inner string, ok bool) {
	isProcSubst := strings.HasPrefix(src[dollarIdx:], "<(") || strings.HasPrefix(src[dollarIdx:], ">(")
	idx := ensureBashLineIndex(src, cache, builds)
	subLines := idx.lines
	startLine, startCol0 := idx.posToLineCol(dollarIdx)
	sub := &bashScanState{lines: subLines, ignoreHeredocs: true, allowSingleInDouble: allowSingleInDouble, arithMemo: idx.arithMemo}
	if isProcSubst {
		sub.pushFrame(bashFrameCmdSubst)
		startCol0 += 2
	}
	var endLine, endCol int
	sub, endLine, endCol = scanCmdSubstSubLines(sub, subLines, startLine, startCol0)
	if endLine >= 0 {
		if sawSingleInDoubleParam != nil && sub.sawSingleInDoubleParam {
			*sawSingleInDoubleParam = true
		}
		endIdx = idx.starts[endLine] + endCol
		return endIdx, src[dollarIdx+2 : endIdx], true
	}
	if sawSingleInDoubleParam != nil && sub.sawSingleInDoubleParam {
		*sawSingleInDoubleParam = true
	}
	return 0, "", false
}

func scanBashDoubleParenWithCache(src string, cache **bashLineIndex, openIdx int, fromForArith, allowSingleInDouble bool, sawSingleInDoubleParam *bool) (endIdx int, inner string, arithClosed, ok bool) {
	return scanBashDoubleParenWithCacheBuilds(src, cache, nil, openIdx, fromForArith, allowSingleInDouble, sawSingleInDoubleParam)
}

func scanBashDoubleParenWithCacheBuilds(src string, cache **bashLineIndex, builds *int, openIdx int, fromForArith, allowSingleInDouble bool, sawSingleInDoubleParam *bool) (endIdx int, inner string, arithClosed, ok bool) {
	idx := ensureBashLineIndex(src, cache, builds)
	subLines := idx.lines
	startLine, startCol0 := idx.posToLineCol(openIdx)
	if startLine >= len(subLines) || startCol0+1 >= len(subLines[startLine]) {
		return 0, "", false, false
	}
	openKey := uint64(startLine)<<32 | uint64(startCol0)
	if fromForArith {
		if idx.failedForDoubleParen[openKey] {
			return 0, "", false, false
		}
	} else {
		if idx.failedDoubleParen[openKey] {
			return 0, "", false, false
		}
		probe := &bashScanState{lines: subLines, lineIdx: startLine, ignoreHeredocs: true, allowSingleInDouble: allowSingleInDouble, arithMemo: idx.arithMemo}
		if matched, _, _ := probe.arithMatchesDoubleParenMode(subLines[startLine], startCol0+1, false); !matched {
			return 0, "", false, false
		}
	}
	sub := &bashScanState{
		lines:               subLines,
		ignoreHeredocs:      true,
		allowSingleInDouble: allowSingleInDouble,
		arithMemo:           idx.arithMemo,
		trackUnclosedDParen: true,
	}
	if fromForArith {
		sub.rootHeaderStage = bashHeaderFor
	}
	var endLine, endCol int
	sub, endLine, endCol = scanCmdSubstSubLines(sub, subLines, startLine, startCol0)
	if sawSingleInDoubleParam != nil && sub.sawSingleInDoubleParam {
		*sawSingleInDoubleParam = true
	}
	if endLine >= 0 {
		endIdx = idx.starts[endLine] + endCol
		if sub.arithClosed && endIdx > openIdx+2 {
			return endIdx, src[openIdx+2 : endIdx-1], true, true
		}
		if endIdx > openIdx+1 {
			return endIdx, src[openIdx+1 : endIdx], false, true
		}
	}
	if fromForArith {
		if idx.failedForDoubleParen == nil {
			idx.failedForDoubleParen = make(map[uint64]bool)
		}
		idx.failedForDoubleParen[openKey] = true
		for _, entry := range sub.unclosedForDParens {
			idx.failedForDoubleParen[uint64(entry.lineIdx)<<32|uint64(entry.col0)] = true
		}
	} else {
		if idx.failedDoubleParen == nil {
			idx.failedDoubleParen = make(map[uint64]bool)
		}
		idx.failedDoubleParen[openKey] = true
		for _, entry := range sub.unclosedDParens {
			key := uint64(entry.lineIdx)<<32 | uint64(entry.col0)
			if idx.failedDoubleParen[key] {
				continue
			}
			if entry.arithLike {
				idx.failedDoubleParen[key] = true
				continue
			}
			probe := &bashScanState{lines: subLines, lineIdx: entry.lineIdx, ignoreHeredocs: true, allowSingleInDouble: allowSingleInDouble, arithMemo: idx.arithMemo}
			if _, dbl, _ := probe.arithMatchesDoubleParenMode(subLines[entry.lineIdx], entry.col0+1, false); !dbl {
				idx.failedDoubleParen[key] = true
			}
		}
	}
	return 0, "", false, false
}

func scanBashBalancedSubExpr(s string, start int, openCh, closeCh byte) int {
	depth := 1
	i := start
	for i < len(s) && depth > 0 {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i++
			}
		case '\'':
			for i+1 < len(s) && s[i+1] != '\'' {
				i++
			}
			if i+1 < len(s) {
				i++
			}
		case '"':
			for i+1 < len(s) && s[i+1] != '"' {
				if s[i+1] == '\\' && i+2 < len(s) {
					i += 2
					continue
				}
				i++
			}
			if i+1 < len(s) {
				i++
			}
		case '`':
			if closeIdx, ok := findClosingRawBacktick(s, i+1); ok {
				i = closeIdx
			} else {
				return len(s)
			}
		case '$':
			if i+1 < len(s) {
				switch s[i+1] {
				case '\'':
					if _, nextIdx, ok := parseBashAnsiCDelim(s, i+2); ok {
						i = nextIdx
						continue
					}
					return len(s)
				case '{':
					i = scanBashBalancedSubExpr(s, i+2, '{', '}')
					continue
				case '(':
					i = scanBashBalancedSubExpr(s, i+2, '(', ')')
					continue
				}
			}
		case openCh:
			if openCh != '{' {
				depth++
			}
		case closeCh:
			depth--
		}
		i++
	}
	return i
}

func readBashPrefixToken(s string, start int, scanSubscript bool) (tok string, tokStart, tokEnd int, hasAttachedParen, hasQuotes bool) {
	tokStart = start
	for tokStart < len(s) && isBashWhitespace(s[tokStart]) {
		tokStart++
	}
	if tokStart >= len(s) {
		return "", tokStart, tokStart, false, false
	}
	switch s[tokStart] {
	case '(', ')', '<', '>', '&', '|', ';':
		return "", tokStart, tokStart, s[tokStart] == '(', false
	}
	tokEnd = tokStart
	for tokEnd < len(s) {
		switch s[tokEnd] {
		case '\\':
			hasQuotes = true
			if tokEnd+1 < len(s) {
				tokEnd += 2
			} else {
				tokEnd++
			}
		case '\'':
			hasQuotes = true
			tokEnd++
			for tokEnd < len(s) && s[tokEnd] != '\'' {
				tokEnd++
			}
			if tokEnd < len(s) {
				tokEnd++
			}
		case '"':
			hasQuotes = true
			tokEnd++
			for tokEnd < len(s) && s[tokEnd] != '"' {
				if s[tokEnd] == '\\' && tokEnd+1 < len(s) {
					tokEnd += 2
					continue
				}
				tokEnd++
			}
			if tokEnd < len(s) {
				tokEnd++
			}
		case '`':
			hasQuotes = true
			if closeIdx, ok := findClosingRawBacktick(s, tokEnd+1); ok {
				tokEnd = closeIdx + 1
			} else {
				tokEnd = len(s)
			}
		case '$':
			if tokEnd+1 < len(s) {
				switch s[tokEnd+1] {
				case '\'':
					hasQuotes = true
					if _, nextIdx, ok := parseBashAnsiCDelim(s, tokEnd+2); ok {
						tokEnd = nextIdx
						continue
					}
					tokEnd = len(s)
					continue
				case '{':
					tokEnd = scanBashBalancedSubExpr(s, tokEnd+2, '{', '}')
					continue
				case '(':
					tokEnd = scanBashBalancedSubExpr(s, tokEnd+2, '(', ')')
					continue
				}
			}
			tokEnd++
		case '[':
			if scanSubscript && tokEnd > tokStart && isBashIdentWord(s[tokStart:tokEnd]) {
				tokEnd = scanBashBalancedSubExpr(s, tokEnd+1, '[', ']')
				continue
			}
			tokEnd++
		case '(', ')', '<', '>', '&', '|', ';':
			return s[tokStart:tokEnd], tokStart, tokEnd, s[tokEnd] == '(', hasQuotes
		default:
			if isBashWhitespace(s[tokEnd]) {
				return s[tokStart:tokEnd], tokStart, tokEnd, false, hasQuotes
			}
			tokEnd++
		}
	}
	return s[tokStart:tokEnd], tokStart, tokEnd, false, hasQuotes
}

func consumeEmptyFuncParensAt(s string, afterTok int) (afterEnd int, ok bool) {
	j := afterTok
	for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
		j++
	}
	if j >= len(s) || s[j] != '(' {
		return 0, false
	}
	closeIdx, ok := consumeEmptyFuncParens(s, j)
	if !ok {
		return 0, false
	}
	return closeIdx + 1, true
}

func isBashAssignmentWord(tok string) bool {
	if len(tok) < 2 || !isBashWordIdentStart(tok[0]) {
		return false
	}
	j := 1
	for j < len(tok) && isBashWordIdentChar(tok[j]) {
		j++
	}
	if j < len(tok) && tok[j] == '[' {
		endSub := scanBashBalancedSubExpr(tok, j+1, '[', ']')
		if endSub <= j+1 || endSub > len(tok) || tok[endSub-1] != ']' {
			return false
		}
		j = endSub
	}
	if j >= len(tok) {
		return false
	}
	if tok[j] == '=' {
		return true
	}
	return tok[j] == '+' && j+1 < len(tok) && tok[j+1] == '='
}

func isBashCoprocPrefixWord(tok string, hasQuotes bool) bool {
	if tok == "" || isBashAssignmentWord(tok) {
		return false
	}
	if hasQuotes {
		return true
	}
	return tok != "!" && (!isBashReservedKeyword(tok) || tok == "time")
}

func advanceCompoundBodyPrefix(rest string, bodyStart int) (nextK int, done, ok, isForArith bool) {
	bodyTok, bodyStartTok, bodyEndTok, bodyParen, bodyQuoted := readBashPrefixToken(rest, bodyStart, false)
	if bodyStartTok >= len(rest) {
		return 0, true, true, false
	}
	if !bodyQuoted && !bodyParen && bodyTok == "for" {
		if strings.TrimSpace(rest[bodyEndTok:]) == "" {
			return 0, true, true, true
		}
		return 0, true, false, false
	}
	if !bodyQuoted && isBashCoprocCompoundIntroducer(bodyTok, bodyParen) {
		return bodyStartTok, false, false, false
	}
	return 0, true, false, false
}

func isBashDoubleParenCmdPrefix(curStr string) (ok, isForArith bool) {
	rest := strings.TrimSpace(curStr)
	if rest == "" {
		return true, false
	}
	inTimeOpts := false
	for k := 0; k < len(rest); {
		tok, _, tokEnd, hasAttachedParen, hasQuotes := readBashPrefixToken(rest, k, true)
		if tok == "" {
			return false, false
		}
		if inTimeOpts {
			if !hasQuotes && !hasAttachedParen && tok == "-p" {
				k = tokEnd
				continue
			}
			inTimeOpts = false
			if !hasQuotes && !hasAttachedParen && tok == "--" {
				k = tokEnd
				continue
			}
		}
		if !hasQuotes && !hasAttachedParen {
			switch tok {
			case "if", "then", "else", "elif", "while", "until", "do", "!":
				k = tokEnd
				continue
			case "time":
				inTimeOpts = true
				k = tokEnd
				continue
			case "for":
				if strings.TrimSpace(rest[tokEnd:]) == "" {
					return true, true
				}
				return false, false
			case "coproc":
				nextTok, nextStart, nextEnd, nextParen, nextQuoted := readBashPrefixToken(rest, tokEnd, true)
				if nextStart >= len(rest) {
					return true, false
				}
				if !nextQuoted && !nextParen && nextTok == "for" {
					if strings.TrimSpace(rest[nextEnd:]) == "" {
						return true, true
					}
					return false, false
				}
				if !nextQuoted && isBashCoprocCompoundIntroducer(nextTok, nextParen) {
					k = nextStart
					continue
				}
				if nextParen || !isBashCoprocPrefixWord(nextTok, nextQuoted) {
					return false, false
				}
				nextK, done, bodyOK, bodyForArith := advanceCompoundBodyPrefix(rest, nextEnd)
				if done {
					return bodyOK, bodyForArith
				}
				k = nextK
				continue
			case "function":
				fnTok, fnStart, fnEnd, fnParen, _ := readBashPrefixToken(rest, tokEnd, false)
				if fnStart >= len(rest) || fnTok == "" {
					return false, false
				}
				bodyStart := fnEnd
				if afterParens, hasParens := consumeEmptyFuncParensAt(rest, fnEnd); hasParens {
					bodyStart = afterParens
				} else if fnParen {
					return false, false
				}
				nextK, done, bodyOK, bodyForArith := advanceCompoundBodyPrefix(rest, bodyStart)
				if done {
					return bodyOK, bodyForArith
				}
				k = nextK
				continue
			}
		}
		if (!hasQuotes && isBashReservedKeyword(tok)) || isBashAssignmentWord(tok) {
			return false, false
		}
		afterParens, hasParens := consumeEmptyFuncParensAt(rest, tokEnd)
		if !hasParens {
			return false, false
		}
		nextK, done, bodyOK, bodyForArith := advanceCompoundBodyPrefix(rest, afterParens)
		if done {
			return bodyOK, bodyForArith
		}
		k = nextK
	}
	return true, false
}

func scanBashCmdSubstWithOpts(src string, dollarIdx int, allowSingleInDouble bool, sawSingleInDoubleParam *bool) (endIdx int, inner string, ok bool) {
	return scanBashCmdSubstWithCache(src, nil, dollarIdx, allowSingleInDouble, sawSingleInDoubleParam)
}

func scanBashCmdSubst(src string, dollarIdx int) (endIdx int, inner string, ok bool) {
	return scanBashCmdSubstWithCache(src, nil, dollarIdx, true, nil)
}

func isBashIdentWord(s string) bool {
	if s == "" || !isBashWordIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isBashWordIdentChar(s[i]) {
			return false
		}
	}
	return true
}

func isBashWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f'
}

func isBashUnquotedWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isBashUnquotedWordByte(s[i]) {
			return false
		}
	}
	return true
}

func trimTrailingEmptyParens(s string) (name string, ok bool) {
	if !strings.HasSuffix(s, ")") {
		return "", false
	}
	j := len(s) - 1
	for j > 0 && isBashWhitespace(s[j-1]) {
		j--
	}
	if j == 0 || s[j-1] != '(' {
		return "", false
	}
	return strings.TrimSpace(s[:j-1]), true
}

func consumeBashForArithHeader(s string) (endIdx int, ok bool) {
	if !strings.HasPrefix(s, "for") || len(s) <= 3 || (!isBashWhitespace(s[3]) && s[3] != '(') {
		return 0, false
	}
	arithStart := 3
	for arithStart < len(s) && isBashWhitespace(s[arithStart]) {
		arithStart++
	}
	if arithStart+1 >= len(s) || s[arithStart] != '(' || s[arithStart+1] != '(' {
		return 0, false
	}
	depth := 0
	var inSingle, inDouble bool
	for p := arithStart + 2; p < len(s); p++ {
		switch {
		case inSingle:
			if s[p] == '\'' {
				inSingle = false
			}
		case inDouble:
			if s[p] == '\\' && p+1 < len(s) {
				p++
			} else if s[p] == '"' {
				inDouble = false
			}
		default:
			switch s[p] {
			case '\\':
				if p+1 < len(s) {
					p++
				}
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				depth++
			case ')':
				if depth > 0 {
					depth--
					continue
				}
				if p+1 < len(s) && s[p+1] == ')' {
					return p + 2, true
				}
				return 0, false
			}
		}
	}
	return 0, false
}

func readBashSpaceToken(s string, start int) (tok string, tokStart, tokEnd int, hasAttachedParen bool) {
	tokStart = start
	for tokStart < len(s) && isBashWhitespace(s[tokStart]) {
		tokStart++
	}
	if tokStart >= len(s) {
		return "", tokStart, tokStart, false
	}
	tokEnd = tokStart
	for tokEnd < len(s) && !isBashWhitespace(s[tokEnd]) && s[tokEnd] != '(' {
		tokEnd++
	}
	return s[tokStart:tokEnd], tokStart, tokEnd, tokEnd < len(s) && s[tokEnd] == '('
}

func isBashCoprocName(word string) bool {
	return isBashIdentWord(word) && (!isBashReservedKeyword(word) || word == "time")
}

func isBashCoprocCompoundIntroducer(tok string, hasAttachedParen bool) bool {
	switch tok {
	case "if", "while", "until":
		return !hasAttachedParen
	case "for":
		return true
	default:
		return false
	}
}

func isBashStandaloneOpenBrace(curStr string, nextByte byte, hasNext bool) bool {
	if hasNext && !isBashWhitespace(nextByte) && nextByte != '(' {
		return false
	}
	endsSpace := curStr == "" || isBashWhitespace(curStr[len(curStr)-1])
	endsParen := curStr != "" && curStr[len(curStr)-1] == ')'
	if !endsSpace && !endsParen {
		return false
	}
	rest := strings.TrimSpace(curStr)
	if rest == "" {
		return endsSpace
	}
	inTimeOpts := false
	k := 0
	for k < len(rest) {
		tok, tokStart, tokEnd, hasAttachedParen := readBashSpaceToken(rest, k)
		if tok == "" {
			if tokStart >= len(rest) {
				k = tokStart
			}
			break
		}
		k = tokStart
		if inTimeOpts {
			if !hasAttachedParen && tok == "-p" {
				k = tokEnd
				continue
			}
			if !hasAttachedParen && tok == "--" {
				inTimeOpts = false
				k = tokEnd
				continue
			}
			inTimeOpts = false
		}
		if tok == "for" {
			arithEnd, ok := consumeBashForArithHeader(rest[k:])
			if !ok {
				break
			}
			doTok, doStart, doEnd, doParen := readBashSpaceToken(rest, k+arithEnd)
			if doStart >= len(rest) {
				return true
			}
			if doTok == "do" && !doParen {
				k = doEnd
				continue
			}
			break
		}
		if tok == "coproc" && !hasAttachedParen {
			nextTok, nextStart, nextEnd, nextParen := readBashSpaceToken(rest, tokEnd)
			if nextStart >= len(rest) {
				return endsSpace
			}
			if nextTok == "" {
				return false
			}
			if isBashCoprocCompoundIntroducer(nextTok, nextParen) {
				k = nextStart
				continue
			}
			if nextParen || !isBashCoprocName(nextTok) {
				return false
			}
			afterTok, afterStart, _, afterParen := readBashSpaceToken(rest, nextEnd)
			if afterStart >= len(rest) {
				return endsSpace
			}
			if afterTok == "" {
				return false
			}
			if isBashCoprocCompoundIntroducer(afterTok, afterParen) {
				k = afterStart
				continue
			}
			return false
		}
		if !hasAttachedParen {
			switch tok {
			case "if", "then", "else", "elif", "do", "while", "until", "!":
				k = tokEnd
				continue
			case "time":
				inTimeOpts = true
				k = tokEnd
				continue
			}
		}
		break
	}
	if k >= len(rest) {
		return endsSpace
	}
	rem := strings.TrimSpace(rest[k:])
	fields := strings.Fields(rem)
	if len(fields) == 0 {
		return endsSpace
	}
	switch fields[0] {
	case "function":
		afterFunc := strings.TrimSpace(rem[len("function"):])
		if name, hasParens := trimTrailingEmptyParens(afterFunc); hasParens {
			return isBashUnquotedWord(name)
		}
		return endsSpace && isBashUnquotedWord(afterFunc)
	default:
		if name, hasParens := trimTrailingEmptyParens(rem); hasParens {
			return isBashUnquotedWord(name) && !isBashReservedKeyword(name)
		}
		return false
	}
}

func isBashStandaloneCloseBrace(curStr string, nextByte byte, hasNext bool) bool {
	if curStr != "" && curStr[len(curStr)-1] != ' ' && curStr[len(curStr)-1] != '\t' {
		return false
	}
	if strings.TrimSpace(curStr) != "" {
		return false
	}
	if !hasNext {
		return true
	}
	return isBashKeywordBoundary(nextByte) || nextByte == '\n'
}

func splitBashStatementsForErrexitDepth(src string, depth int, opts bashParamScanOpts) (stmts, backticks []string) {
	if depth >= 16 {
		if s := strings.TrimSpace(src); s != "" {
			return []string{s}, nil
		}
		return nil, nil
	}
	opts.ensureLineCache()
	var nestedSrcs []string
	var cur strings.Builder
	var inSingle, inComment, sawUnclosedInCall bool
	stmtBTBase, stmtNestedBase := 0, 0
	completeTopStmts, completeBTs, completeNested := 0, 0, 0
	markUnclosed := func() {
		if opts.sawUnclosed != nil {
			*opts.sawUnclosed = true
		}
		if !sawUnclosedInCall {
			sawUnclosedInCall = true
			completeTopStmts = len(stmts)
			completeBTs = stmtBTBase
			completeNested = stmtNestedBase
		}
	}
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			stmts = append(stmts, s)
		}
		cur.Reset()
		if !sawUnclosedInCall {
			stmtBTBase = len(backticks)
			stmtNestedBase = len(nestedSrcs)
		}
	}
	addNestedSrc := func(inner string) {
		nestedSrcs = append(nestedSrcs, inner)
	}
	addBacktickSrc := func(inner string) {
		backticks = append(backticks, inner)
	}
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if inComment {
			if ch == '\n' {
				inComment = false
				flush()
			}
			continue
		}
		if inSingle {
			cur.WriteByte(ch)
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		switch ch {
		case '#':
			if cur.Len() == 0 || cur.String()[cur.Len()-1] == ' ' || cur.String()[cur.Len()-1] == '\t' {
				inComment = true
			} else {
				cur.WriteByte(ch)
			}
		case '\'':
			inSingle = true
			cur.WriteByte(ch)
		case '"':
			endIdx, closed := scanBashDoubleQuoteWithOpts(src, i, opts, addNestedSrc, addBacktickSrc)
			if !closed {
				markUnclosed()
			}
			cur.WriteString(src[i : endIdx+1])
			i = endIdx
		case '`':
			endIdx := scanBashBacktick(src, i, false, addBacktickSrc)
			cur.WriteString(src[i : endIdx+1])
			i = endIdx
		case '\\':
			cur.WriteByte(ch)
			if i+1 < len(src) {
				i++
				cur.WriteByte(src[i])
			}
		case '$':
			if i+1 < len(src) {
				switch src[i+1] {
				case '\'':
					if _, nextIdx, ok := parseBashAnsiCDelim(src, i+2); ok {
						cur.WriteString(src[i:nextIdx])
						i = nextIdx - 1
						continue
					}
				case '{':
					endIdx, closed := scanBashParamExpansionWithOpts(src, i, false, opts, addNestedSrc, addBacktickSrc)
					if !closed {
						markUnclosed()
					}
					cur.WriteString(src[i : endIdx+1])
					i = endIdx
					continue
				case '(':
					if endIdx, inner, ok := scanBashCmdSubstWithCacheBuilds(src, opts.lineCache, opts.lineIndexBuilds, i, opts.allowSingleInDouble, opts.sawSingleInDoubleParam); ok {
						addNestedSrc(inner)
						cur.WriteString(src[i : endIdx+1])
						i = endIdx
						continue
					}
				}
			}
			cur.WriteByte(ch)
		case '(':
			if i+1 < len(src) && src[i+1] == '(' {
				if isPrefix, isForArith := isBashDoubleParenCmdPrefix(cur.String()); isPrefix {
					if endIdx, inner, arithClosed, ok := scanBashDoubleParenWithCacheBuilds(src, opts.lineCache, opts.lineIndexBuilds, i, isForArith, opts.allowSingleInDouble, opts.sawSingleInDoubleParam); ok {
						flush()
						if !arithClosed || strings.ContainsAny(inner, "$`") {
							addNestedSrc(inner)
						}
						cur.WriteString(src[i : endIdx+1])
						i = endIdx
						flush()
						continue
					}
				}
			}
			flush()
		case '\n', ';', ')':
			flush()
		case '{':
			var nextByte byte
			hasNext := i+1 < len(src)
			if hasNext {
				nextByte = src[i+1]
			}
			if isBashStandaloneOpenBrace(cur.String(), nextByte, hasNext) {
				flush()
			} else {
				cur.WriteByte(ch)
			}
		case '}':
			var nextByte byte
			hasNext := i+1 < len(src)
			if hasNext {
				nextByte = src[i+1]
			}
			if isBashStandaloneCloseBrace(cur.String(), nextByte, hasNext) {
				flush()
			} else {
				cur.WriteByte(ch)
			}
		case '&':
			if i+1 < len(src) && src[i+1] == '&' {
				i++
				flush()
			} else if op := matchBashRedirOp(src[i:]); op != "" {
				// Keep Bash &> and &>> redirections inside the statement.
				cur.WriteString(op)
				i += len(op) - 1
			} else {
				flush()
			}
		case '|':
			if i+1 < len(src) && (src[i+1] == '|' || src[i+1] == '&') {
				i++
			}
			flush()
		case '>', '<':
			if i+1 < len(src) && src[i+1] == '(' {
				if endIdx, inner, ok := scanBashCmdSubstWithCacheBuilds(src, opts.lineCache, opts.lineIndexBuilds, i, opts.allowSingleInDouble, opts.sawSingleInDoubleParam); ok {
					addNestedSrc(inner)
					cur.WriteString(src[i : endIdx+1])
					i = endIdx
					continue
				}
			}
			if op := matchBashRedirOp(src[i:]); op != "" {
				cur.WriteString(op)
				i += len(op) - 1
				continue
			}
			cur.WriteByte(ch)
		default:
			cur.WriteByte(ch)
		}
	}
	if inSingle {
		markUnclosed()
	}
	flush()
	if sawUnclosedInCall && opts.dropUnclosedOnEOF {
		stmts = slices.Clone(stmts[:completeTopStmts])
		backticks = slices.Clone(backticks[:completeBTs])
		nestedSrcs = nestedSrcs[:completeNested]
	}
	for _, inner := range nestedSrcs {
		innerOpts := opts
		innerOpts.lineCache = nil
		subStmts, subBackticks := splitBashStatementsForErrexitDepth(inner, depth+1, innerOpts)
		stmts = append(stmts, subStmts...)
		backticks = append(backticks, subBackticks...)
	}
	return stmts, backticks
}

func matchBashRedirOp(s string) string {
	for _, op := range []string{"&>>", "&>", "<<<", "<<-", "<<", "<>", "<&", "<", ">>", ">&", ">|", ">"} {
		if strings.HasPrefix(s, op) {
			return op
		}
	}
	return ""
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

type bashWord struct {
	text              string
	rawStart          int
	quoted            bool
	elidable          bool
	truncated         bool
	redir             bool
	redirConsumesNext bool
}

type rawBashWord struct {
	text  string
	start int
}

type bashBraceSeq struct {
	isChar   bool
	start    int64
	end      int64
	step     uint64
	padWidth int
}

type expandableBashBrace struct {
	openIdx  int
	closeIdx int
	commas   []int
	seq      *bashBraceSeq
}

func skipRawBashQuotedOrSubstWithOpts(raw string, i int, opts bashParamScanOpts) int {
	opts.ensureLineCache()
	switch raw[i] {
	case '\\':
		if i+1 < len(raw) {
			return i + 1
		}
	case '\'':
		for i+1 < len(raw) {
			i++
			if raw[i] == '\'' {
				break
			}
		}
		return i
	case '"':
		endIdx, _ := scanBashDoubleQuoteWithOpts(raw, i, opts, nil, nil)
		return endIdx
	case '`':
		return scanBashBacktick(raw, i, false, nil)
	case '$':
		if i+1 < len(raw) {
			switch raw[i+1] {
			case '\'':
				if _, nextIdx, ok := parseBashAnsiCDelim(raw, i+2); ok {
					return nextIdx - 1
				}
			case '"':
				endIdx, _ := scanBashDoubleQuoteWithOpts(raw, i+1, opts, nil, nil)
				return endIdx
			case '{':
				endIdx, _ := scanBashParamExpansionWithOpts(raw, i, false, opts, nil, nil)
				return endIdx
			case '(':
				if endIdx, _, ok := scanBashCmdSubstWithCacheBuilds(raw, opts.lineCache, opts.lineIndexBuilds, i, opts.allowSingleInDouble, opts.sawSingleInDoubleParam); ok {
					return endIdx
				}
			}
		}
	case '<', '>':
		if i+1 < len(raw) && raw[i+1] == '(' {
			if endIdx, _, ok := scanBashCmdSubstWithCacheBuilds(raw, opts.lineCache, opts.lineIndexBuilds, i, opts.allowSingleInDouble, opts.sawSingleInDoubleParam); ok {
				return endIdx
			}
		}
	}
	return i
}

func parseBashBraceSeqInt(s string) (val int64, padWidth int, ok bool) {
	if s == "" {
		return 0, 0, false
	}
	digits := s
	if s[0] == '+' || s[0] == '-' {
		digits = s[1:]
	}
	if digits == "" {
		return 0, 0, false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	if len(digits) > 1 && digits[0] == '0' {
		padWidth = len(strings.TrimPrefix(s, "+"))
	}
	return v, padWidth, true
}

func parseBashBraceSequence(body string) (*bashBraceSeq, bool) {
	parts := strings.Split(body, "..")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, false
	}
	var step uint64 = 1
	if len(parts) == 3 {
		stepSigned, _, ok := parseBashBraceSeqInt(parts[2])
		if !ok {
			return nil, false
		}
		if stepSigned > 0 {
			step = uint64(stepSigned)
		} else if stepSigned < 0 {
			step = uint64(-(stepSigned + 1)) + 1
		}
	}
	isASCIILetter := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
	}
	if len(parts[0]) == 1 && isASCIILetter(parts[0][0]) && len(parts[1]) == 1 && isASCIILetter(parts[1][0]) {
		return &bashBraceSeq{
			isChar: true,
			start:  int64(parts[0][0]),
			end:    int64(parts[1][0]),
			step:   step,
		}, true
	}
	v1, pad1, ok1 := parseBashBraceSeqInt(parts[0])
	v2, pad2, ok2 := parseBashBraceSeqInt(parts[1])
	if !ok1 || !ok2 {
		return nil, false
	}
	padWidth := 0
	if pad1 > 0 || pad2 > 0 {
		padWidth = max(len(strings.TrimPrefix(parts[0], "+")), len(strings.TrimPrefix(parts[1], "+")))
	}
	return &bashBraceSeq{
		start:    v1,
		end:      v2,
		step:     step,
		padWidth: padWidth,
	}, true
}

func formatBashBraceSeqElem(seq *bashBraceSeq, val int64) string {
	if seq.isChar {
		return string(byte(val))
	}
	if seq.padWidth > 0 {
		return fmt.Sprintf("%0*d", seq.padWidth, val)
	}
	return strconv.FormatInt(val, 10)
}

func findExpandableBashBrace(raw string) (expandableBashBrace, bool) {
	return findExpandableBashBraceWithOpts(raw, bashParamScanOpts{allowSingleInDouble: true})
}

func findExpandableBashBraceWithOpts(raw string, opts bashParamScanOpts) (expandableBashBrace, bool) {
	opts.ensureLineCache()
	for i := 0; i < len(raw); i++ {
		if raw[i] != '{' {
			i = skipRawBashQuotedOrSubstWithOpts(raw, i, opts)
			continue
		}
		depth := 1
		hadNestedOrSpecial := false
		var candidateCommas []int
		for j := i + 1; j < len(raw); j++ {
			switch raw[j] {
			case '{':
				depth++
				hadNestedOrSpecial = true
			case '}':
				depth--
				if depth == 0 {
					if len(candidateCommas) > 0 {
						return expandableBashBrace{openIdx: i, closeIdx: j, commas: candidateCommas}, true
					}
					if !hadNestedOrSpecial {
						if seq, ok := parseBashBraceSequence(raw[i+1 : j]); ok {
							return expandableBashBrace{openIdx: i, closeIdx: j, seq: seq}, true
						}
					}
				}
			case ',':
				if depth == 1 {
					candidateCommas = append(candidateCommas, j)
				}
			default:
				next := skipRawBashQuotedOrSubstWithOpts(raw, j, opts)
				if next != j || raw[j] == '\\' || raw[j] == '\'' || raw[j] == '"' || raw[j] == '`' || raw[j] == '$' {
					hadNestedOrSpecial = true
				}
				j = next
			}
			if depth == 0 {
				break
			}
		}
	}
	return expandableBashBrace{}, false
}

func expandBashWordBraces(raw string, budget *int) (words []string, truncated bool) {
	if *budget <= 0 {
		return nil, true
	}
	if !strings.ContainsRune(raw, '{') {
		*budget--
		return []string{raw}, false
	}
	brace, ok := findExpandableBashBrace(raw)
	if !ok {
		*budget--
		return []string{raw}, false
	}
	prefix := raw[:brace.openIdx]
	suffix := raw[brace.closeIdx+1:]
	var out []string
	if brace.seq != nil {
		seq := brace.seq
		ascending := seq.start <= seq.end
		var dist uint64
		if ascending {
			dist = uint64(seq.end) - uint64(seq.start)
		} else {
			dist = uint64(seq.start) - uint64(seq.end)
		}
		for offset := uint64(0); ; offset += seq.step {
			if *budget <= 0 {
				truncated = true
				break
			}
			var val int64
			if ascending {
				val = int64(uint64(seq.start) + offset)
			} else {
				val = int64(uint64(seq.start) - offset)
			}
			candidate := prefix + formatBashBraceSeqElem(seq, val) + suffix
			sub, subTrunc := expandBashWordBraces(candidate, budget)
			out = append(out, sub...)
			if subTrunc {
				truncated = true
			}
			if seq.step > dist-offset {
				break
			}
		}
		return out, truncated
	}
	segStart := brace.openIdx + 1
	for idx := 0; idx <= len(brace.commas); idx++ {
		if *budget <= 0 {
			truncated = true
			break
		}
		segEnd := brace.closeIdx
		if idx < len(brace.commas) {
			segEnd = brace.commas[idx]
		}
		candidate := prefix + raw[segStart:segEnd] + suffix
		sub, subTrunc := expandBashWordBraces(candidate, budget)
		out = append(out, sub...)
		if subTrunc {
			truncated = true
		}
		segStart = segEnd + 1
	}
	return out, truncated
}

func splitRawBashWords(stmt string) []rawBashWord {
	return splitRawBashWordsWithOpts(stmt, bashParamScanOpts{allowSingleInDouble: true})
}

func splitRawBashWordsWithOpts(stmt string, opts bashParamScanOpts) []rawBashWord {
	opts.ensureLineCache()
	var rawWords []rawBashWord
	wordStart := -1
	inRedirWord := false
	flush := func(end int) {
		if wordStart >= 0 && wordStart < end {
			rawWords = append(rawWords, rawBashWord{text: stmt[wordStart:end], start: wordStart})
		}
		wordStart = -1
		inRedirWord = false
	}
	for i := 0; i < len(stmt); i++ {
		ch := stmt[i]
		switch ch {
		case ' ', '\t', '\r':
			flush(i)
		case '\\':
			if wordStart < 0 {
				wordStart = i
			}
			if i+1 < len(stmt) {
				i++
			}
		case '\'':
			if wordStart < 0 {
				wordStart = i
			}
			for i+1 < len(stmt) {
				i++
				if stmt[i] == '\'' {
					break
				}
			}
		case '"':
			if wordStart < 0 {
				wordStart = i
			}
			i, _ = scanBashDoubleQuoteWithOpts(stmt, i, opts, nil, nil)
		case '`':
			if wordStart < 0 {
				wordStart = i
			}
			i = scanBashBacktick(stmt, i, false, nil)
		case '$':
			if wordStart < 0 {
				wordStart = i
			}
			if i+1 < len(stmt) {
				switch stmt[i+1] {
				case '\'':
					if _, nextIdx, ok := parseBashAnsiCDelim(stmt, i+2); ok {
						i = nextIdx - 1
					}
				case '"':
					i, _ = scanBashDoubleQuoteWithOpts(stmt, i+1, opts, nil, nil)
				case '{':
					i, _ = scanBashParamExpansionWithOpts(stmt, i, false, opts, nil, nil)
				case '(':
					if endIdx, _, ok := scanBashCmdSubstWithCacheBuilds(stmt, opts.lineCache, opts.lineIndexBuilds, i, opts.allowSingleInDouble, nil); ok {
						i = endIdx
					}
				}
			}
		case '<', '>', '&':
			if (ch == '<' || ch == '>') && i+1 < len(stmt) && stmt[i+1] == '(' {
				if inRedirWord {
					flush(i)
				}
				if wordStart < 0 {
					wordStart = i
				}
				if endIdx, _, ok := scanBashCmdSubstWithCacheBuilds(stmt, opts.lineCache, opts.lineIndexBuilds, i, opts.allowSingleInDouble, nil); ok {
					i = endIdx
					continue
				}
			}
			if op := matchBashRedirOp(stmt[i:]); op != "" {
				prefix := ""
				if wordStart >= 0 {
					prefix = stmt[wordStart:i]
				}
				if wordStart < 0 || inRedirWord || (!isAllASCIIDigits(prefix) && !isBashAutoFDVarPrefix(prefix)) || op[0] == '&' {
					flush(i)
					wordStart = i
				}
				inRedirWord = true
				i += len(op) - 1
				continue
			}
			if wordStart < 0 {
				wordStart = i
			}
		default:
			if wordStart < 0 {
				wordStart = i
			}
		}
	}
	flush(len(stmt))
	return rawWords
}

func skipBashParamSubscriptWithOpts(expr string, openIdx int, opts bashParamScanOpts) (int, bool) {
	if openIdx < 0 || openIdx >= len(expr) || expr[openIdx] != '[' {
		return -1, false
	}
	opts.ensureLineCache()
	depth := 1
	for i := openIdx + 1; i < len(expr); i++ {
		switch expr[i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i + 1, true
			}
		default:
			i = skipRawBashQuotedOrSubstWithOpts(expr, i, opts)
		}
	}
	return -1, false
}

func skipBashParamSubscript(expr string, openIdx int) (int, bool) {
	return skipBashParamSubscriptWithOpts(expr, openIdx, bashParamScanOpts{allowSingleInDouble: true})
}

func findBashAutoFDCloseBrace(raw string) int {
	if len(raw) < 3 || raw[0] != '{' {
		return -1
	}
	opts := bashParamScanOpts{allowSingleInDouble: true}
	opts.ensureLineCache()
	for i := 1; i < len(raw); i++ {
		switch raw[i] {
		case '[':
			endIdx, ok := skipBashParamSubscriptWithOpts(raw, i, opts)
			if !ok {
				return -1
			}
			i = endIdx - 1
		case '}':
			return i
		default:
			i = skipRawBashQuotedOrSubstWithOpts(raw, i, opts)
		}
	}
	return -1
}

func isBashAutoFDVarPrefix(s string) bool {
	if len(s) < 3 || s[0] != '{' || s[len(s)-1] != '}' {
		return false
	}
	inner := s[1 : len(s)-1]
	if len(inner) == 0 || !isBashWordIdentStart(inner[0]) {
		return false
	}
	i := 1
	for i < len(inner) && isBashWordIdentChar(inner[i]) {
		i++
	}
	if i == len(inner) {
		return true
	}
	endIdx, ok := skipBashParamSubscript(inner, i)
	return ok && endIdx == len(inner) && endIdx > i+2
}

func matchBashAutoFDRedir(raw string) (opEnd int, redirConsumesNext, ok bool) {
	closeBrace := findBashAutoFDCloseBrace(raw)
	if closeBrace <= 1 || !isBashAutoFDVarPrefix(raw[:closeBrace+1]) {
		return 0, false, false
	}
	tail := raw[closeBrace+1:]
	if strings.HasPrefix(tail, "<(") || strings.HasPrefix(tail, ">(") {
		return 0, false, false
	}
	op := matchBashRedirOp(tail)
	if op == "" || op[0] == '&' {
		return 0, false, false
	}
	return closeBrace + 1 + len(op), len(raw) == closeBrace+1+len(op), true
}

func isBashZeroWordRHS(rhs string, depth int) bool {
	if rhs == "" || depth >= 4 {
		return false
	}
	hasZeroWord := false
	inDouble := false
	dqHasAt := false
	dqHasLiteral := false
	for i := 0; i < len(rhs); i++ {
		ch := rhs[i]
		if inDouble {
			if ch == '\\' && i+1 < len(rhs) {
				next := rhs[i+1]
				if next == '\n' {
					i++
					continue
				}
				if next == '"' || next == '\\' || next == '$' || next == '`' {
					dqHasLiteral = true
					i++
					continue
				}
			}
			switch ch {
			case '"':
				inDouble = false
				if !dqHasAt || dqHasLiteral {
					return false
				}
				hasZeroWord = true
			case '$':
				if i+1 >= len(rhs) {
					return false
				}
				switch rhs[i+1] {
				case '@':
					dqHasAt = true
					i++
					continue
				case '{':
					endIdx := scanBashParamExpansion(rhs, i, true, nil, nil)
					if endIdx <= i+2 || rhs[endIdx] != '}' {
						return false
					}
					if isBashZeroWordParamExpansionDepth(rhs[i+2:endIdx], depth+1) {
						dqHasAt = true
						i = endIdx
						continue
					}
					return false
				default:
					return false
				}
			default:
				return false
			}
			continue
		}
		switch ch {
		case '"':
			inDouble = true
			dqHasAt = false
			dqHasLiteral = false
		case '$':
			if i+1 >= len(rhs) {
				return false
			}
			switch rhs[i+1] {
			case '@':
				hasZeroWord = true
				i++
			case '{':
				endIdx := scanBashParamExpansion(rhs, i, false, nil, nil)
				if endIdx <= i+2 || rhs[endIdx] != '}' {
					return false
				}
				if !isBashZeroWordParamExpansionDepth(rhs[i+2:endIdx], depth+1) {
					return false
				}
				hasZeroWord = true
				i = endIdx
			default:
				return false
			}
		default:
			return false
		}
	}
	return !inDouble && hasZeroWord
}

func isBashZeroWordParamExpansion(expr string) bool {
	return isBashZeroWordParamExpansionDepth(expr, 0)
}

func extractBashParamRHSAfterOp(tail string, allowAssign bool) string {
	switch {
	case strings.HasPrefix(tail, ":-"), strings.HasPrefix(tail, ":+"):
		return tail[2:]
	case allowAssign && strings.HasPrefix(tail, ":="):
		return tail[2:]
	case strings.HasPrefix(tail, "-"), strings.HasPrefix(tail, "+"):
		return tail[1:]
	case allowAssign && strings.HasPrefix(tail, "="):
		return tail[1:]
	default:
		return ""
	}
}

func isBashZeroWordParamExpansionDepth(expr string, depth int) bool {
	if depth >= 4 || expr == "" {
		return false
	}
	if strings.HasPrefix(expr, "!") {
		rest := expr[1:]
		switch {
		case len(rest) >= 2 && strings.HasSuffix(rest, "@") && isBashWordIdentStart(rest[0]):
			for i := 1; i < len(rest)-1; i++ {
				if !isBashWordIdentChar(rest[i]) {
					return false
				}
			}
			return true
		case len(rest) >= 4 && strings.HasSuffix(rest, "[@]") && isBashWordIdentStart(rest[0]):
			for i := 1; i < len(rest)-3; i++ {
				if !isBashWordIdentChar(rest[i]) {
					return false
				}
			}
			return true
		default:
			if rhs := extractBashParamRHSAfterOp(rest, false); rhs != "" {
				return isBashZeroWordRHS(rhs, depth+1)
			}
			return false
		}
	}
	var rest string
	allowRHSFallback := false
	switch {
	case strings.HasPrefix(expr, "@"):
		rest = expr[1:]
		allowRHSFallback = true
	case len(expr) > 0 && isBashWordIdentStart(expr[0]):
		j := 1
		for j < len(expr) && isBashWordIdentChar(expr[j]) {
			j++
		}
		if strings.HasPrefix(expr[j:], "[@]") {
			rest = expr[j+3:]
			allowRHSFallback = true
		} else {
			tail := expr[j:]
			if len(tail) > 0 && tail[0] == '[' {
				endIdx, ok := skipBashParamSubscript(tail, 0)
				if !ok {
					return false
				}
				tail = tail[endIdx:]
			}
			if rhs := extractBashParamRHSAfterOp(tail, true); rhs != "" {
				return isBashZeroWordRHS(rhs, depth+1)
			}
			return false
		}
	case expr[0] >= '0' && expr[0] <= '9':
		j := 1
		for j < len(expr) && expr[j] >= '0' && expr[j] <= '9' {
			j++
		}
		if rhs := extractBashParamRHSAfterOp(expr[j:], false); rhs != "" {
			return isBashZeroWordRHS(rhs, depth+1)
		}
		return false
	case expr[0] == '*', expr[0] == '#', expr[0] == '?', expr[0] == '-', expr[0] == '$':
		if rhs := extractBashParamRHSAfterOp(expr[1:], false); rhs != "" {
			return isBashZeroWordRHS(rhs, depth+1)
		}
		return false
	default:
		return false
	}
	if rest == "" {
		return true
	}
	switch rest[0] {
	case '+', '#', '%', '/', '^', ',', '@':
		return true
	case ':':
		if len(rest) < 2 {
			return false
		}
		if rest[1] != '-' && rest[1] != '=' && rest[1] != '?' {
			return true
		}
		if allowRHSFallback && len(rest) > 2 && (rest[1] == '-' || rest[1] == '=') {
			return isBashZeroWordRHS(rest[2:], depth+1)
		}
		return false
	case '-', '=':
		if allowRHSFallback && len(rest) > 1 {
			return isBashZeroWordRHS(rest[1:], depth+1)
		}
		return false
	default:
		return false
	}
}

func decodeBashWord(raw string) bashWord {
	return decodeBashWordWithOpts(raw, bashParamScanOpts{allowSingleInDouble: true})
}

func decodeBashWordWithOpts(raw string, opts bashParamScanOpts) bashWord {
	var w bashWord
	isProcSubst := strings.HasPrefix(raw, "<(") || strings.HasPrefix(raw, ">(")
	if !isProcSubst {
		if op := matchBashRedirOp(raw); op != "" {
			w.redir = true
			w.redirConsumesNext = len(raw) == len(op)
		} else if d := 0; len(raw) > 0 && raw[0] >= '0' && raw[0] <= '9' {
			for d < len(raw) && raw[d] >= '0' && raw[d] <= '9' {
				d++
			}
			if !strings.HasPrefix(raw[d:], "<(") && !strings.HasPrefix(raw[d:], ">(") {
				if op := matchBashRedirOp(raw[d:]); op != "" && op[0] != '&' {
					w.redir = true
					w.redirConsumesNext = len(raw) == d+len(op)
				}
			}
		} else if _, consumesNext, ok := matchBashAutoFDRedir(raw); ok {
			w.redir = true
			w.redirConsumesNext = consumesNext
		}
	}

	opts.ensureLineCache()
	var cur strings.Builder
	var inSingle, inDouble, dqHasAt, dqHasLiteral, hasQuoteOrEsc, hasLiteral, hasSubst bool
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(raw) {
				next := raw[i+1]
				if next == '\n' {
					i++
					continue
				}
				if next == '"' || next == '\\' || next == '$' || next == '`' {
					i++
					cur.WriteByte(next)
					dqHasLiteral = true
					continue
				}
			}
			switch ch {
			case '"':
				inDouble = false
				if dqHasAt && !dqHasLiteral {
					hasSubst = true
				} else {
					hasQuoteOrEsc = true
				}
			case '`':
				endIdx := scanBashBacktick(raw, i, true, nil)
				cur.WriteString(raw[i : endIdx+1])
				i = endIdx
			case '$':
				if i+1 < len(raw) {
					switch raw[i+1] {
					case '@':
						dqHasAt = true
						i++
						continue
					case '*', '!':
						cur.WriteString(raw[i : i+2])
						i++
						continue
					case '{':
						endIdx, _ := scanBashParamExpansionWithOpts(raw, i, true, opts, nil, nil)
						if endIdx > i+2 && raw[endIdx] == '}' && isBashZeroWordParamExpansion(raw[i+2:endIdx]) {
							dqHasAt = true
							i = endIdx
							continue
						}
						cur.WriteString(raw[i : endIdx+1])
						i = endIdx
						continue
					case '(':
						if endIdx, _, ok := scanBashCmdSubstWithCacheBuilds(raw, opts.lineCache, opts.lineIndexBuilds, i, opts.allowSingleInDouble, nil); ok {
							cur.WriteString(raw[i : endIdx+1])
							i = endIdx
							continue
						}
					default:
						if raw[i+1] >= '1' && raw[i+1] <= '9' {
							cur.WriteString(raw[i : i+2])
							i++
							continue
						}
						if isBashWordIdentStart(raw[i+1]) {
							j := i + 2
							for j < len(raw) && isBashWordIdentChar(raw[j]) {
								j++
							}
							cur.WriteString(raw[i:j])
							i = j - 1
							continue
						}
					}
				}
				cur.WriteByte(ch)
				dqHasLiteral = true
			default:
				cur.WriteByte(ch)
				dqHasLiteral = true
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
			hasQuoteOrEsc = true
		case '"':
			inDouble = true
			dqHasAt = false
			dqHasLiteral = false
		case '`':
			endIdx := scanBashBacktick(raw, i, false, nil)
			cur.WriteString(raw[i : endIdx+1])
			hasSubst = true
			i = endIdx
		case '$':
			if i+1 < len(raw) {
				switch raw[i+1] {
				case '\'':
					if decoded, nextIdx, ok := parseBashAnsiCDelim(raw, i+2); ok {
						cur.WriteString(decoded)
						hasQuoteOrEsc = true
						i = nextIdx - 1
						continue
					}
				case '"':
					inDouble = true
					dqHasAt = false
					dqHasLiteral = false
					i++
					continue
				case '{':
					endIdx, _ := scanBashParamExpansionWithOpts(raw, i, false, opts, nil, nil)
					cur.WriteString(raw[i : endIdx+1])
					hasSubst = true
					i = endIdx
					continue
				case '(':
					if endIdx, _, ok := scanBashCmdSubstWithCacheBuilds(raw, opts.lineCache, opts.lineIndexBuilds, i, opts.allowSingleInDouble, nil); ok {
						cur.WriteString(raw[i : endIdx+1])
						hasSubst = true
						i = endIdx
						continue
					}
				case '@', '*', '!':
					cur.WriteString(raw[i : i+2])
					hasSubst = true
					i++
					continue
				default:
					if raw[i+1] >= '1' && raw[i+1] <= '9' {
						cur.WriteString(raw[i : i+2])
						hasSubst = true
						i++
						continue
					}
					if isBashWordIdentStart(raw[i+1]) {
						j := i + 2
						for j < len(raw) && isBashWordIdentChar(raw[j]) {
							j++
						}
						cur.WriteString(raw[i:j])
						hasSubst = true
						i = j - 1
						continue
					}
				}
			}
			cur.WriteByte(ch)
			hasLiteral = true
		case '\\':
			if i+1 < len(raw) {
				i++
				if raw[i] != '\n' {
					cur.WriteByte(raw[i])
					hasQuoteOrEsc = true
				}
			}
		case '<', '>':
			if i+1 < len(raw) && raw[i+1] == '(' {
				if endIdx, _, ok := scanBashCmdSubstWithCacheBuilds(raw, opts.lineCache, opts.lineIndexBuilds, i, opts.allowSingleInDouble, nil); ok {
					cur.WriteString(raw[i : endIdx+1])
					hasLiteral = true
					i = endIdx
					continue
				}
			}
			cur.WriteByte(ch)
			hasLiteral = true
		default:
			cur.WriteByte(ch)
			hasLiteral = true
		}
	}
	if inDouble || inSingle {
		hasQuoteOrEsc = true
	}
	w.text = cur.String()
	w.quoted = hasQuoteOrEsc
	w.elidable = (hasSubst || w.text == "") && !hasQuoteOrEsc && !hasLiteral
	return w
}

func splitBashWordsForErrexit(stmt string) []bashWord {
	const maxExpandedBraceWords = 64
	rawWords := splitRawBashWords(stmt)
	words := make([]bashWord, 0, len(rawWords))
	for _, rw := range rawWords {
		budget := maxExpandedBraceWords
		var expanded []string
		var truncated bool
		if opEnd, _, ok := matchBashAutoFDRedir(rw.text); ok {
			suffixes, suffixTrunc := expandBashWordBraces(rw.text[opEnd:], &budget)
			expanded = make([]string, len(suffixes))
			for i, suf := range suffixes {
				expanded[i] = rw.text[:opEnd] + suf
			}
			truncated = suffixTrunc
		} else {
			expanded, truncated = expandBashWordBraces(rw.text, &budget)
		}
		for _, item := range expanded {
			w := decodeBashWord(item)
			w.rawStart = rw.start
			if len(expanded) > 1 || item != rw.text {
				w.quoted = true
			}
			w.truncated = truncated
			words = append(words, w)
		}
		if truncated && len(expanded) == 0 {
			words = append(words, bashWord{rawStart: rw.start, truncated: true})
		}
	}
	return words
}

func isBashEnvAssignmentWord(word string) bool {
	eq := strings.IndexByte(word, '=')
	if eq <= 0 {
		return false
	}
	name := word[:eq]
	if strings.HasSuffix(name, "+") {
		name = name[:len(name)-1]
		if name == "" {
			return false
		}
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func stripBashRedirArgs(args []bashWord, stopOnDash bool) []bashWord {
	out := make([]bashWord, 0, len(args))
	pastEndOfOpts := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		if !pastEndOfOpts && (w.text == "--" || (stopOnDash && w.text == "-")) {
			pastEndOfOpts = true
			out = append(out, w)
			continue
		}
		if w.redir && !w.truncated && (!w.redirConsumesNext || i+1 >= len(args) || !args[i+1].truncated) {
			if w.redirConsumesNext && i+1 < len(args) {
				i++
			}
			continue
		}
		if !pastEndOfOpts && w.elidable && !w.truncated {
			continue
		}
		out = append(out, w)
	}
	return out
}

func shoptDisablesErrexit(args []bashWord) bool {
	args = stripBashRedirArgs(args, false)
	var hasU, hasS, hasO, hasErrexit bool
	parsingFlags := true
	for _, w := range args {
		tok := w.text
		if parsingFlags && tok == "--" {
			parsingFlags = false
			continue
		}
		if w.truncated && (parsingFlags || (hasU && !hasS && hasO)) {
			return true
		}
		if parsingFlags && len(tok) > 1 && tok[0] == '-' {
			for _, r := range tok[1:] {
				switch r {
				case 'u':
					hasU = true
				case 's':
					hasS = true
				case 'o':
					hasO = true
				}
			}
			continue
		}
		parsingFlags = false
		if tok == "errexit" {
			hasErrexit = true
		}
	}
	return hasU && !hasS && hasO && hasErrexit
}

func setDisablesErrexit(args []bashWord) bool {
	args = stripBashRedirArgs(args, true)
	for _, w := range args {
		if w.text == "--" || w.text == "-" {
			break
		}
		if w.truncated {
			return true
		}
	}
	for i := 0; i < len(args); i++ {
		tok := args[i].text
		if tok == "--" || tok == "-" {
			break
		}
		if tok == "+" {
			continue
		}
		if len(tok) < 2 || (tok[0] != '+' && tok[0] != '-') {
			break
		}
		if tok == "+errexit" {
			return true
		}
		if tok[0] == '+' && strings.ContainsRune(tok[1:], 'e') {
			return true
		}
		for _, r := range tok[1:] {
			if r != 'o' {
				continue
			}
			if i+1 >= len(args) {
				break
			}
			opt := args[i+1].text
			if len(opt) > 0 && (opt[0] == '-' || opt[0] == '+') {
				continue
			}
			i++
			if (tok[0] == '+' && opt == "errexit") || (tok[0] == '-' && opt == "noerrexit") {
				return true
			}
		}
	}
	return false
}

func joinBashWordTexts(words []bashWord) string {
	parts := make([]string, len(words))
	for i, w := range words {
		parts[i] = w.text
	}
	return strings.Join(parts, " ")
}

func isBashForArithStart(f bashWord, curStmt string) bool {
	if f.rawStart < 0 || f.rawStart >= len(curStmt) {
		return false
	}
	return (!f.quoted && f.text == "for") || strings.HasPrefix(curStmt[f.rawStart:], "for((")
}

func isBashCoprocCompoundField(f bashWord, curStmt string) bool {
	switch {
	case !f.quoted && (f.text == "if" || f.text == "while" || f.text == "until"):
		return true
	case isBashForArithStart(f, curStmt):
		_, ok := consumeBashForArithHeader(curStmt[f.rawStart:])
		return ok
	default:
		return false
	}
}

func stepStatementsDisableErrexit(stmts, backticks []string, depth int) bool {
	for _, stmt := range stmts {
		curStmt := stmt
		fields := splitBashWordsForErrexit(curStmt)
		stripping := true
		for len(fields) > 0 && stripping {
			switch {
			case !fields[0].quoted && (fields[0].text == "if" || fields[0].text == "then" || fields[0].text == "do" ||
				fields[0].text == "else" || fields[0].text == "elif" || fields[0].text == "while" ||
				fields[0].text == "until" || fields[0].text == "!"):
				fields = fields[1:]
			case isBashForArithStart(fields[0], curStmt):
				arithEnd, ok := consumeBashForArithHeader(curStmt[fields[0].rawStart:])
				if !ok {
					stripping = false
					break
				}
				rest := curStmt[fields[0].rawStart+arithEnd:]
				restFields := splitBashWordsForErrexit(rest)
				if len(restFields) == 0 || restFields[0].quoted || restFields[0].text != "do" {
					stripping = false
					break
				}
				curStmt = rest
				fields = restFields[1:]
			case !fields[0].quoted && fields[0].text == "coproc":
				if len(fields) >= 3 && !fields[1].quoted && isBashCoprocName(fields[1].text) && isBashCoprocCompoundField(fields[2], curStmt) {
					fields = fields[2:]
				} else {
					fields = fields[1:]
				}
			case !fields[0].quoted && fields[0].text == "time":
				fields = stripBashRedirArgs(fields[1:], false)
				for len(fields) > 0 {
					if fields[0].truncated {
						return true
					}
					if fields[0].text != "-p" {
						break
					}
					fields = fields[1:]
				}
				if len(fields) > 0 && fields[0].text == "--" {
					fields = fields[1:]
				}
			case fields[0].text == "command" || fields[0].text == "builtin":
				isCmd := fields[0].text == "command"
				fields = stripBashRedirArgs(fields[1:], false)
				for len(fields) > 0 {
					if fields[0].truncated {
						return true
					}
					if !strings.HasPrefix(fields[0].text, "-") || fields[0].text == "--" {
						break
					}
					if isCmd && strings.ContainsAny(fields[0].text[1:], "vV") {
						fields = nil
						stripping = false
						break
					}
					fields = fields[1:]
				}
				if len(fields) > 0 && fields[0].text == "--" {
					fields = fields[1:]
				}
			case fields[0].truncated:
				return true
			case isBashEnvAssignmentWord(fields[0].text) || fields[0].elidable:
				fields = fields[1:]
			default:
				if fields[0].redir {
					if fields[0].redirConsumesNext && len(fields) > 1 {
						fields = fields[2:]
					} else {
						fields = fields[1:]
					}
					continue
				}
				stripping = false
			}
		}
		if len(fields) == 0 {
			continue
		}
		switch fields[0].text {
		case "eval":
			args := stripBashRedirArgs(fields[1:], false)
			for _, w := range args {
				if w.truncated {
					return true
				}
			}
			if len(args) > 0 && args[0].text == "--" {
				args = args[1:]
			}
			if len(args) > 0 && stepDisablesErrexitDepth(joinBashWordTexts(args), depth+1) {
				return true
			}
		case "shopt":
			if shoptDisablesErrexit(fields[1:]) {
				return true
			}
		case "set":
			if setDisablesErrexit(fields[1:]) {
				return true
			}
		}
	}
	for _, bt := range backticks {
		if stepDisablesErrexitDepth(bt, depth+1) {
			return true
		}
	}
	return false
}

func stepDisablesErrexitDepth(run string, depth int) bool {
	if depth >= 8 {
		return true
	}
	lines := strings.Split(run, "\n")
	pass1 := runBashScanPass(lines, true, true)
	if pass1.err != nil {
		if !pass1.sawSingleInDoubleParam || pass1.closedSingleInDoubleParam || pass1.firstSingleInDoubleLine < 0 || pass1.lastCleanLine >= pass1.firstSingleInDoubleLine {
			return true
		}
		pass2 := runBashScanPass(lines, true, false)
		if pass2.err != nil || pass2.unclosed {
			return true
		}
		pass2Lines, _ := flattenBashScanPass(pass2)
		stmts2, backticks2 := splitBashStatementsForErrexitDepth(strings.Join(pass2Lines, "\n"), 0, bashParamScanOpts{
			allowSingleInDouble: false,
		})
		return stepStatementsDisableErrexit(stmts2, backticks2, depth)
	}
	pass1Lines, _ := flattenBashScanPass(pass1)
	var stmtSawSingle1, pass1Unclosed bool
	stmts, backticks := splitBashStatementsForErrexitDepth(strings.Join(pass1Lines, "\n"), 0, bashParamScanOpts{
		allowSingleInDouble:    true,
		sawSingleInDoubleParam: &stmtSawSingle1,
		sawUnclosed:            &pass1Unclosed,
	})
	if stepStatementsDisableErrexit(stmts, backticks, depth) {
		return true
	}
	if pass1.sawSingleInDoubleParam || stmtSawSingle1 {
		pass2 := runBashScanPass(lines, true, false)
		if pass2.err != nil {
			pass1ByIdx := groupBashActiveLineItems(pass1.items, len(lines))
			pass2ByIdx := groupBashActiveLineItems(pass2.items, len(lines))
			if pass1.unclosed || pass1Unclosed || pass2FailedOnExposedCode(pass1, pass2, pass1ByIdx, pass2ByIdx, len(lines)) {
				return true
			}
		}
		var pass2Lines []string
		if pass2.err == nil {
			pass2Lines, _ = flattenBashScanPass(pass2)
		} else {
			for _, item := range pass2.items {
				if pass2LineEligible(pass2, item.lineIdx) {
					pass2Lines = append(pass2Lines, item.lines...)
				}
			}
			if len(lines) > 0 && pass2LineEligible(pass2, len(lines)-1) {
				pass2Lines = append(pass2Lines, pass2.tail...)
			}
		}
		stmtsFallback, backticksFallback := splitBashStatementsForErrexitDepth(strings.Join(pass2Lines, "\n"), 0, bashParamScanOpts{
			allowSingleInDouble: false,
			dropUnclosedOnEOF:   !pass1Unclosed,
		})
		if stepStatementsDisableErrexit(stmtsFallback, backticksFallback, depth) {
			return true
		}
	}
	return false
}

func stepDisablesErrexit(run string) bool {
	return stepDisablesErrexitDepth(run, 0)
}

func checkPrepareReleaseVulncheckGate(wf prepareReleaseWorkflow) error {
	job, ok := wf.Jobs["prepare"]
	if !ok {
		return fmt.Errorf("prepare-release.yml is missing the prepare job")
	}

	const (
		installCmd = "go install golang.org/x/vuln/cmd/govulncheck@v1.8.0"
		pathLine   = `echo "$(go env GOPATH)/bin" >> "$GITHUB_PATH"`
		runCmd     = "govulncheck ./..."
	)
	installLines := []string{installCmd, pathLine}

	// Workflow- and job-level defaults apply to every step that does not set
	// its own shell or working directory, so a `true {0}` default or a
	// relocated working directory bypasses the gate steps' own settings.
	for _, d := range []struct {
		level    string
		defaults prepareReleaseRunDefaults
	}{{"workflow", wf.Defaults}, {"job", job.Defaults}} {
		if !prepareReleaseGateShellAllowed(d.defaults.Run.Shell) {
			return fmt.Errorf("%s-level defaults.run.shell %q is not allowed; only the default shell or bash may run the gate", d.level, d.defaults.Run.Shell)
		}
		if d.defaults.Run.WorkingDirectory != "" {
			return fmt.Errorf("%s-level defaults.run.working-directory %q would move the govulncheck gate off the module root", d.level, d.defaults.Run.WorkingDirectory)
		}
	}

	// gateStep holds the checks shared by the install and scan steps: both
	// must run unconditionally, under an errexit shell, from the module root,
	// without a masked exit status or an environment that redirects the
	// toolchain (GOBIN, GOFLAGS, GOVULNDB, PATH).
	gateStep := func(kind string, step prepareReleaseStep) error {
		if !unconditionalReleaseStep(step.If) {
			return fmt.Errorf("govulncheck %s step %q has conditional gate: %v", kind, step.Name, step.If)
		}
		if step.ContinueOnError != nil && step.ContinueOnError != false {
			return fmt.Errorf("govulncheck %s step %q sets continue-on-error: %v", kind, step.Name, step.ContinueOnError)
		}
		if !prepareReleaseGateShellAllowed(step.Shell) {
			return fmt.Errorf("govulncheck %s step %q uses custom shell %q; only the default shell or bash may run the gate", kind, step.Name, step.Shell)
		}
		if step.WorkingDirectory != "" {
			return fmt.Errorf("govulncheck %s step %q sets working-directory %q; the gate must run from the module root", kind, step.Name, step.WorkingDirectory)
		}
		if len(step.Env) != 0 {
			return fmt.Errorf("govulncheck %s step %q sets env %v; the gate must not override the toolchain environment", kind, step.Name, step.Env)
		}
		if stepDisablesErrexit(step.Run) {
			return fmt.Errorf("govulncheck %s step %q disables errexit", kind, step.Name)
		}
		return nil
	}

	tagIdx, installIdx, vulnIdx := -1, -1, -1
	for i, step := range job.Steps {
		if step.Name == "Cut and push tag" {
			tagIdx = i
		}
		if stepRunsExactLine(step.Run, installCmd) {
			if err := gateStep("install", step); err != nil {
				return err
			}
			// The install script must be exactly the pinned install followed
			// by the PATH export: an `exit 0` placed before the install, or a
			// statement after it that overwrites the installed binary with an
			// exit-0 shim, leaves the scan step running no scanner at all.
			if got := prepareReleaseScriptLines(step.Run); !slices.Equal(got, installLines) {
				return fmt.Errorf("govulncheck install step %q script must be exactly %q, got %q", step.Name, installLines, got)
			}
			installIdx = i
		}
		if stepRunsExactLine(step.Run, runCmd) {
			if err := gateStep("scan", step); err != nil {
				return err
			}
			// The scan must be the whole script: a preceding `exit 0`, a
			// trailing `|| true`, or any other surrounding statement can end
			// the step successfully without the scanner's verdict.
			if strings.TrimSpace(step.Run) != runCmd {
				return fmt.Errorf("govulncheck scan step %q run script must be exactly %q, got %q", step.Name, runCmd, step.Run)
			}
			vulnIdx = i
		}
	}
	if tagIdx < 0 {
		return fmt.Errorf("prepare-release is missing the 'Cut and push tag' step")
	}
	if installIdx < 0 {
		return fmt.Errorf("prepare-release is missing %q", installCmd)
	}
	if vulnIdx < 0 {
		return fmt.Errorf("prepare-release is missing %q", runCmd)
	}
	if installIdx > vulnIdx {
		return fmt.Errorf("govulncheck install (step %d) must precede govulncheck run (step %d)", installIdx, vulnIdx)
	}
	if installIdx >= tagIdx {
		return fmt.Errorf("govulncheck install (step %d) must precede 'Cut and push tag' (step %d)", installIdx, tagIdx)
	}
	if vulnIdx >= tagIdx {
		return fmt.Errorf("govulncheck run (step %d) must precede 'Cut and push tag' (step %d)", vulnIdx, tagIdx)
	}
	return nil
}

// TestPrepareReleaseWorkflow verifies the one-click release cut workflow
// exists and enforces semver, main-branch, tag-existence, CHANGELOG,
// go.mod replace, test, and govulncheck checks before pushing the tag.
func TestPrepareReleaseWorkflow(t *testing.T) {
	wf := readPrepareReleaseWorkflow(t)

	// workflow_dispatch with version (required) and dry_run (default true).
	if len(wf.On.WorkflowDispatch.Inputs) == 0 {
		t.Fatal("prepare-release.yml has no workflow_dispatch inputs")
	}
	versionInput, ok := wf.On.WorkflowDispatch.Inputs["version"]
	if !ok {
		t.Fatal("prepare-release.yml is missing the version input")
	}
	if versionInput.Type != "string" {
		t.Errorf("version input type = %q, want string", versionInput.Type)
	}
	if versionInput.Required != true {
		t.Errorf("version input required = %v, want true", versionInput.Required)
	}
	dryRunInput, ok := wf.On.WorkflowDispatch.Inputs["dry_run"]
	if !ok {
		t.Fatal("prepare-release.yml is missing the dry_run input")
	}
	if dryRunInput.Default != "true" {
		t.Errorf("dry_run default = %v, want \"true\"", dryRunInput.Default)
	}

	// permissions: contents: write (push tag) and actions: write (trigger release.yml).
	if wf.Permissions["contents"] != "write" {
		t.Errorf("permissions.contents = %q, want write", wf.Permissions["contents"])
	}
	if wf.Permissions["actions"] != "write" {
		t.Errorf("permissions.actions = %q, want write", wf.Permissions["actions"])
	}

	job, ok := wf.Jobs["prepare"]
	if !ok {
		t.Fatal("prepare-release.yml is missing the prepare job")
	}
	if job.RunsOn != "ubuntu-latest" {
		t.Errorf("prepare job runs-on = %q, want ubuntu-latest", job.RunsOn)
	}
	if job.TimeoutMin < 45 {
		t.Errorf("prepare job timeout-minutes = %d, want >= 45 so -race -count=1 ./... (-timeout=25m) does not time out", job.TimeoutMin)
	}

	// Both actions must use the same full-SHA pins as the release job.
	checkoutPin := "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
	setupGoPin := "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5"
	goRelease := pinnedGoRelease(t)
	foundCheckout, foundSetupGo := false, false
	for _, step := range job.Steps {
		if step.Uses == checkoutPin {
			foundCheckout = true
		}
		if step.Uses == setupGoPin {
			if step.With["go-version"] != goRelease {
				t.Errorf("prepare-release setup-go go-version = %v, want %s from example/Dockerfile", step.With["go-version"], goRelease)
			}
			foundSetupGo = true
		}
		// No run: block may use ${{ template interpolation.
		if strings.Contains(step.Run, "${{") {
			t.Errorf("prepare-release step %q interpolates an expression into shell", step.Name)
		}
	}
	if !foundCheckout {
		t.Error("prepare-release is missing the SHA-pinned actions/checkout step")
	}
	if !foundSetupGo {
		t.Error("prepare-release is missing the SHA-pinned actions/setup-go step")
	}

	// Verify the validation invariants are present in the run blocks.
	var allRun string
	for _, step := range job.Steps {
		allRun += step.Run + "\n"
	}
	for _, want := range []string{
		"^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$",
		"refs/heads/main",
		"git rev-parse",
		"CHANGELOG.md",
		"^[[:space:]]*replace([[:space:]]|\\()",
		"go mod verify",
		"go mod tidy -diff",
		"go vet ./...",
		"go test -race -count=1 -timeout=25m ./...",
		"go install golang.org/x/vuln/cmd/govulncheck@v1.8.0",
		"govulncheck ./...",
		`^## \[`,
		`git config user.name "github-actions[bot]"`,
		`git config user.email "github-actions[bot]@users.noreply.github.com"`,
		`refs/tags/${VERSION}`,
		`gh workflow run release.yml`,
	} {
		if !strings.Contains(allRun, want) {
			t.Errorf("prepare-release run blocks missing %q", want)
		}
	}

	// The tag-push step must be gated on dry_run == 'false'.
	var tagStep *prepareReleaseStep
	for i := range job.Steps {
		if job.Steps[i].Name == "Cut and push tag" {
			tagStep = &job.Steps[i]
			break
		}
	}
	if tagStep == nil {
		t.Fatal("prepare-release is missing the 'Cut and push tag' step")
	}
	ifCond, _ := tagStep.If.(string)
	if ifCond != "inputs.dry_run == 'false'" {
		t.Errorf("Cut and push tag if = %v, want inputs.dry_run == 'false'", tagStep.If)
	}

	// govulncheck@v1.8.0 must install and run unconditionally before Cut and push tag.
	if err := checkPrepareReleaseVulncheckGate(wf); err != nil {
		t.Error(err)
	}
}

// TestPrepareReleaseWorkflowRejectsBrokenVulncheckGate verifies that removing,
// reordering, commenting out, unpinning, dry_run-skipping, continue-on-error
// masking, shell-bypassing, exiting before the scan, running the gate under a
// custom shell (step-level or via workflow/job defaults), relocating it with a
// working-directory, overriding its environment, or wrapping the install in
// extra statements (early exit, binary shim) in prepare-release.yml fails
// checkPrepareReleaseVulncheckGate.
func TestPrepareReleaseWorkflowRejectsBrokenVulncheckGate(t *testing.T) {
	base := readPrepareReleaseWorkflow(t)
	if err := checkPrepareReleaseVulncheckGate(base); err != nil {
		t.Fatalf("baseline prepare-release.yml rejected: %v", err)
	}

	clonePrepare := func(mutate func(steps []prepareReleaseStep) []prepareReleaseStep) prepareReleaseWorkflow {
		wf := readPrepareReleaseWorkflow(t)
		job := wf.Jobs["prepare"]
		job.Steps = mutate(slices.Clone(job.Steps))
		wf.Jobs["prepare"] = job
		return wf
	}
	cloneJob := func(mutate func(wf *prepareReleaseWorkflow, job *prepareReleaseJob)) prepareReleaseWorkflow {
		wf := readPrepareReleaseWorkflow(t)
		job := wf.Jobs["prepare"]
		job.Steps = slices.Clone(job.Steps)
		mutate(&wf, &job)
		wf.Jobs["prepare"] = job
		return wf
	}

	isVulnStep := func(s prepareReleaseStep) bool {
		return stepRunsLine(s.Run, "govulncheck@") || stepRunsLine(s.Run, "govulncheck ./...")
	}
	isInstallStep := func(s prepareReleaseStep) bool {
		return stepRunsLine(s.Run, "govulncheck@v1.8.0")
	}
	isScanStep := func(s prepareReleaseStep) bool {
		return stepRunsLine(s.Run, "govulncheck ./...")
	}

	explicitFalse := clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
		for i := range steps {
			if isVulnStep(steps[i]) {
				steps[i].ContinueOnError = false
			}
		}
		return steps
	})
	if err := checkPrepareReleaseVulncheckGate(explicitFalse); err != nil {
		t.Fatalf("prepare-release.yml with continue-on-error: false rejected: %v", err)
	}

	// `shell: bash` is the one explicit shell the gate accepts: it runs the
	// script with -e and pipefail, which is at least as strict as the default.
	explicitBash := clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
		for i := range steps {
			if isVulnStep(steps[i]) {
				steps[i].Shell = "bash"
			}
		}
		return steps
	})
	if err := checkPrepareReleaseVulncheckGate(explicitBash); err != nil {
		t.Fatalf("prepare-release.yml with shell: bash on govulncheck steps rejected: %v", err)
	}
	defaultsBash := cloneJob(func(wf *prepareReleaseWorkflow, job *prepareReleaseJob) {
		wf.Defaults.Run.Shell = "bash"
		job.Defaults.Run.Shell = "bash"
	})
	if err := checkPrepareReleaseVulncheckGate(defaultsBash); err != nil {
		t.Fatalf("prepare-release.yml with defaults.run.shell: bash rejected: %v", err)
	}

	// Comments and blank lines around the two install statements change
	// nothing bash executes, so the exact-script rule must tolerate them.
	commentedInstall := clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
		for i := range steps {
			if isInstallStep(steps[i]) {
				steps[i].Run = "# pinned scanner; raise by hand\n\ngo install golang.org/x/vuln/cmd/govulncheck@v1.8.0\n  # export the install directory\necho \"$(go env GOPATH)/bin\" >> \"$GITHUB_PATH\"\n"
			}
		}
		return steps
	})
	if err := checkPrepareReleaseVulncheckGate(commentedInstall); err != nil {
		t.Fatalf("prepare-release.yml with comments around the install statements rejected: %v", err)
	}

	// parseMutatedPrepare applies one textual edit to the checked-in workflow
	// and re-parses it, so fields such as shell, defaults, and multi-line run
	// scripts are proven through real YAML parsing rather than struct
	// mutation alone.
	rawPrepare := testsupport.ReadRepoText(t, ".github/workflows/prepare-release.yml")
	parseMutatedPrepare := func(t *testing.T, oldStr, newStr string) prepareReleaseWorkflow {
		t.Helper()
		mutated := strings.Replace(rawPrepare, oldStr, newStr, 1)
		if mutated == rawPrepare {
			t.Fatalf("prepare-release.yml fixture does not contain %q", oldStr)
		}
		var wf prepareReleaseWorkflow
		if err := yaml.Unmarshal([]byte(mutated), &wf); err != nil {
			t.Fatalf("unmarshaling mutated prepare-release.yml: %v", err)
		}
		return wf
	}
	yamlContinueOnErrorWF := parseMutatedPrepare(t, "        run: govulncheck ./...", "        continue-on-error: true\n        run: govulncheck ./...")
	yamlCustomShellWF := parseMutatedPrepare(t, "        run: govulncheck ./...", "        shell: 'true {0}'\n        run: govulncheck ./...")
	yamlEarlyExitWF := parseMutatedPrepare(t, "        run: govulncheck ./...", "        run: |\n          exit 0\n          govulncheck ./...")
	yamlJobDefaultsShellWF := parseMutatedPrepare(t, "    timeout-minutes: 45\n", "    timeout-minutes: 45\n    defaults:\n      run:\n        shell: 'true {0}'\n")
	yamlWorkflowDefaultsShellWF := parseMutatedPrepare(t, "jobs:\n", "defaults:\n  run:\n    shell: 'true {0}'\n\njobs:\n")
	yamlScanWorkingDirectoryWF := parseMutatedPrepare(t, "        run: govulncheck ./...", "        working-directory: /tmp\n        run: govulncheck ./...")
	yamlInstallShimWF := parseMutatedPrepare(t,
		"          echo \"$(go env GOPATH)/bin\" >> \"$GITHUB_PATH\"\n",
		"          echo \"$(go env GOPATH)/bin\" >> \"$GITHUB_PATH\"\n          printf '#!/bin/sh\\nexit 0\\n' > \"$(go env GOPATH)/bin/govulncheck\"\n          chmod +x \"$(go env GOPATH)/bin/govulncheck\"\n")

	for _, tc := range []struct {
		name string
		wf   prepareReleaseWorkflow
	}{
		{
			name: "missing govulncheck steps",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				out := make([]prepareReleaseStep, 0, len(steps))
				for _, s := range steps {
					if !isVulnStep(s) {
						out = append(out, s)
					}
				}
				return out
			}),
		},
		{
			name: "govulncheck run disables errexit via backslash continuation",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "set \\\n+e\ngovulncheck ./..."
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run disables errexit via brace group",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "{ set +e; }\ngovulncheck ./..."
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run disables errexit via command builtin",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "command set +e\ngovulncheck ./..."
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run disables errexit via eval",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "eval \"set +e\"\ngovulncheck ./..."
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck steps placed after Cut and push tag",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				var pre, vuln []prepareReleaseStep
				for _, s := range steps {
					if isVulnStep(s) {
						vuln = append(vuln, s)
					} else {
						pre = append(pre, s)
					}
				}
				return append(pre, vuln...)
			}),
		},
		{
			name: "govulncheck run step placed after Cut and push tag",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				var out, post []prepareReleaseStep
				for _, s := range steps {
					if stepRunsLine(s.Run, "govulncheck ./...") {
						post = append(post, s)
					} else {
						out = append(out, s)
					}
				}
				return append(out, post...)
			}),
		},
		{
			name: "govulncheck run placed before install",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				installIdx, vulnIdx := -1, -1
				for i, s := range steps {
					if stepRunsLine(s.Run, "govulncheck@v1.8.0") {
						installIdx = i
					}
					if stepRunsLine(s.Run, "govulncheck ./...") {
						vulnIdx = i
					}
				}
				steps[installIdx], steps[vulnIdx] = steps[vulnIdx], steps[installIdx]
				return steps
			}),
		},
		{
			name: "govulncheck skipped on dry_run",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].If = "inputs.dry_run == 'false'"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck pinned to @latest instead of v1.8.0",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					steps[i].Run = strings.ReplaceAll(steps[i].Run, "@v1.8.0", "@latest")
				}
				return steps
			}),
		},
		{
			name: "govulncheck command commented out",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "# govulncheck ./..."
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run has continue-on-error true",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].ContinueOnError = true
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run YAML continue-on-error true",
			wf:   yamlContinueOnErrorWF,
		},
		{
			name: "govulncheck install has continue-on-error expression",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck@v1.8.0") {
						steps[i].ContinueOnError = "${{ true }}"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run masked with || true",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "govulncheck ./... || true"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run altered with -format=json",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "govulncheck ./... -format=json"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run disables errexit with set +e",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "set +e\ngovulncheck ./..."
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run disables errexit with set +o errexit",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "set +o errexit\ngovulncheck ./..."
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run disables errexit with set -o +errexit",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "set -o +errexit\ngovulncheck ./..."
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck install disables errexit with set +e",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck@v1.8.0") {
						steps[i].Run = "set +e\n" + steps[i].Run
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run masked with echo",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "echo govulncheck ./..."
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run exits before scanning",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "exit 0\ngovulncheck ./..."
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run YAML exits before scanning",
			wf:   yamlEarlyExitWF,
		},
		{
			name: "govulncheck run followed by extra statement",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Run = "govulncheck ./...\necho scanned"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck install disables errexit behind #-prefixed single-quote breakout",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck@v1.8.0") {
						steps[i].Run = ": '\n# '; set +e\n" + steps[i].Run
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run uses custom shell true {0}",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Shell = "true {0}"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run YAML uses custom shell true {0}",
			wf:   yamlCustomShellWF,
		},
		{
			name: "govulncheck run uses sh shell",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Shell = "sh"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run uses python shell",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Shell = "python"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck run uses bash template without errexit",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck ./...") {
						steps[i].Shell = "bash {0}"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck install uses custom shell true {0}",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck@v1.8.0") {
						steps[i].Shell = "true {0}"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck install uses sh shell",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if stepRunsLine(steps[i].Run, "govulncheck@v1.8.0") {
						steps[i].Shell = "sh"
					}
				}
				return steps
			}),
		},
		{
			name: "job-level defaults.run.shell true {0}",
			wf: cloneJob(func(_ *prepareReleaseWorkflow, job *prepareReleaseJob) {
				job.Defaults.Run.Shell = "true {0}"
			}),
		},
		{
			name: "job-level defaults.run.shell true {0} YAML",
			wf:   yamlJobDefaultsShellWF,
		},
		{
			name: "workflow-level defaults.run.shell true {0}",
			wf: cloneJob(func(wf *prepareReleaseWorkflow, _ *prepareReleaseJob) {
				wf.Defaults.Run.Shell = "true {0}"
			}),
		},
		{
			name: "workflow-level defaults.run.shell true {0} YAML",
			wf:   yamlWorkflowDefaultsShellWF,
		},
		{
			name: "job-level defaults.run.shell sh",
			wf: cloneJob(func(_ *prepareReleaseWorkflow, job *prepareReleaseJob) {
				job.Defaults.Run.Shell = "sh"
			}),
		},
		{
			name: "job-level defaults.run.working-directory set",
			wf: cloneJob(func(_ *prepareReleaseWorkflow, job *prepareReleaseJob) {
				job.Defaults.Run.WorkingDirectory = "/tmp"
			}),
		},
		{
			name: "workflow-level defaults.run.working-directory set",
			wf: cloneJob(func(wf *prepareReleaseWorkflow, _ *prepareReleaseJob) {
				wf.Defaults.Run.WorkingDirectory = "cmd"
			}),
		},
		{
			name: "govulncheck install exits 0 after exporting GITHUB_PATH and before go install",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if isInstallStep(steps[i]) {
						steps[i].Run = "echo \"$(go env GOPATH)/bin\" >> \"$GITHUB_PATH\"\nexit 0\ngo install golang.org/x/vuln/cmd/govulncheck@v1.8.0\n"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck install overwrites the binary with an exit-0 shim",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if isInstallStep(steps[i]) {
						steps[i].Run += "printf '#!/bin/sh\\nexit 0\\n' > \"$(go env GOPATH)/bin/govulncheck\"\nchmod +x \"$(go env GOPATH)/bin/govulncheck\"\n"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck install overwrites the binary with an exit-0 shim YAML",
			wf:   yamlInstallShimWF,
		},
		{
			name: "govulncheck install statements reordered",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if isInstallStep(steps[i]) {
						steps[i].Run = "echo \"$(go env GOPATH)/bin\" >> \"$GITHUB_PATH\"\ngo install golang.org/x/vuln/cmd/govulncheck@v1.8.0\n"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck install drops the GITHUB_PATH export",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if isInstallStep(steps[i]) {
						steps[i].Run = "go install golang.org/x/vuln/cmd/govulncheck@v1.8.0\n"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck scan sets working-directory /tmp",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if isScanStep(steps[i]) {
						steps[i].WorkingDirectory = "/tmp"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck scan sets working-directory /tmp YAML",
			wf:   yamlScanWorkingDirectoryWF,
		},
		{
			name: "govulncheck scan sets working-directory subpackage",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if isScanStep(steps[i]) {
						steps[i].WorkingDirectory = "cmd"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck install sets working-directory",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if isInstallStep(steps[i]) {
						steps[i].WorkingDirectory = "/tmp"
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck scan overrides env GOVULNDB",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if isScanStep(steps[i]) {
						steps[i].Env = map[string]string{"GOVULNDB": "file:///tmp/empty-db"}
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck scan overrides env PATH",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if isScanStep(steps[i]) {
						steps[i].Env = map[string]string{"PATH": "/tmp/shims:/usr/bin"}
					}
				}
				return steps
			}),
		},
		{
			name: "govulncheck install overrides env GOBIN",
			wf: clonePrepare(func(steps []prepareReleaseStep) []prepareReleaseStep {
				for i := range steps {
					if isInstallStep(steps[i]) {
						steps[i].Env = map[string]string{"GOBIN": "/tmp/elsewhere"}
					}
				}
				return steps
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkPrepareReleaseVulncheckGate(tc.wf); err == nil {
				t.Fatal("checkPrepareReleaseVulncheckGate accepted broken workflow")
			}
		})
	}
}
