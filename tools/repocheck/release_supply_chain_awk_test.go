// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

var releaseScriptBash4OnlyPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(^|[^#\n])\b(?:declare|local)\s+-[A-Za-z]*[Alu]\b`),
	regexp.MustCompile(`(^|[^#\n])\b(?:mapfile|readarray|coproc)\b`),
	regexp.MustCompile(`(^|[^#\n])(\|&|&>>)`),
	regexp.MustCompile(`(^|[^#\n])\bwait\s+-n\b`),
	regexp.MustCompile(`\$\{[^}\n]*(?:,,|\^\^|\[-[0-9]+\])\}`),
}

var releaseScriptGNUOnlyAwkOrSedPattern = regexp.MustCompile(`\b(?:gensub|asort|asorti|strftime|systime|mktime)\s*\(`)

var releaseScriptAwkProgramStartPattern = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])awk\b`)

const wantBash44InheritGuard = `if [ "${BASH_VERSINFO[0]:-0}" -gt 4 ] || { [ "${BASH_VERSINFO[0]:-0}" -eq 4 ] && [ "${BASH_VERSINFO[1]:-0}" -ge 4 ]; }; then`

func advanceShellToken(text string, i int) int {
	for i < len(text) && text[i] != ' ' && text[i] != '\t' && text[i] != '\n' && text[i] != ';' && text[i] != '|' && text[i] != '&' {
		switch text[i] {
		case '\'':
			end := strings.IndexByte(text[i+1:], '\'')
			if end < 0 {
				return len(text)
			}
			i = i + 1 + end + 1
		case '"':
			i++
			for i < len(text) && text[i] != '"' {
				if text[i] == '\\' && i+1 < len(text) {
					i += 2
					continue
				}
				i++
			}
			if i < len(text) {
				i++
			}
		default:
			i++
		}
	}
	return i
}

func extractAwkPrograms(text string) []string {
	var progs []string
	searchFrom := 0
	for {
		loc := releaseScriptAwkProgramStartPattern.FindStringIndex(text[searchFrom:])
		if loc == nil {
			break
		}
		i := searchFrom + loc[1]
		for i < len(text) {
			switch text[i] {
			case ' ', '\t':
				i++
			case '\\':
				if i+1 < len(text) && text[i+1] == '\n' {
					i += 2
					continue
				}
				i = len(text)
			case '-', 'v', 'F':
				if text[i] != '-' {
					i = advanceShellToken(text, i)
					continue
				}
				optStart := i
				for i < len(text) && text[i] != ' ' && text[i] != '\t' && text[i] != '\n' {
					i++
				}
				opt := text[optStart:i]
				if opt == "-v" || opt == "-F" {
					for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
						i++
					}
					i = advanceShellToken(text, i)
				}
			case '\'':
				end := strings.IndexByte(text[i+1:], '\'')
				if end < 0 {
					i = len(text)
					break
				}
				prog := text[i+1 : i+1+end]
				i = i + 1 + end + 1
				progs = append(progs, prog)
				goto doneAwk
			default:
				i = len(text)
			}
			if i < len(text) && (text[i] == '\n' || text[i] == ';' || text[i] == '|' || text[i] == '&') {
				break
			}
		}
	doneAwk:
		if i <= searchFrom+loc[1] {
			searchFrom += loc[1]
		} else {
			searchFrom = i
		}
	}
	return progs
}

type awkLexKind uint8

const (
	awkLexCode awkLexKind = iota
	awkLexString
	awkLexRegex
	awkLexComment
)

func walkAwkTokens(prog string, visit func(idx int, b byte, kind awkLexKind, inBracket bool) error) error {
	canStartRegex := true
	pendingCtrlParen := false
	var parenIsCtrl []bool
	inString := false
	inComment := false
	inRegex := false
	inBracket := false
	bracketStart := false
	escaped := false
	for i := 0; i < len(prog); i++ {
		ch := prog[i]
		if inComment {
			if ch == '\n' {
				inComment = false
				canStartRegex = true
				if err := visit(i, ch, awkLexCode, false); err != nil {
					return err
				}
				continue
			}
			if err := visit(i, ch, awkLexComment, false); err != nil {
				return err
			}
			continue
		}
		if inString {
			if err := visit(i, ch, awkLexString, false); err != nil {
				return err
			}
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
				canStartRegex = false
				pendingCtrlParen = false
			}
			continue
		}
		if inRegex {
			if err := visit(i, ch, awkLexRegex, inBracket && !escaped); err != nil {
				return err
			}
			if escaped {
				escaped = false
				if inBracket {
					bracketStart = false
				}
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if inBracket {
				if bracketStart && ch == '^' && i > 0 && prog[i-1] == '[' {
					continue
				}
				if bracketStart && ch == ']' {
					bracketStart = false
					continue
				}
				bracketStart = false
				if ch == '[' && i+1 < len(prog) && (prog[i+1] == ':' || prog[i+1] == '.' || prog[i+1] == '=') {
					delim := prog[i+1]
					closeIdx := strings.Index(prog[i+2:], string([]byte{delim, ']'}))
					if closeIdx >= 0 {
						for j := 1; j <= 2+closeIdx+1; j++ {
							if err := visit(i+j, prog[i+j], awkLexRegex, false); err != nil {
								return err
							}
						}
						i += 2 + closeIdx + 1
						continue
					}
				}
				if ch == ']' {
					inBracket = false
				}
				continue
			}
			if ch == '[' {
				inBracket = true
				bracketStart = true
				continue
			}
			if ch == '/' {
				inRegex = false
				canStartRegex = false
				pendingCtrlParen = false
			}
			continue
		}
		switch {
		case ch == '#':
			inComment = true
			if err := visit(i, ch, awkLexComment, false); err != nil {
				return err
			}
		case ch == '"':
			inString = true
			pendingCtrlParen = false
			if err := visit(i, ch, awkLexString, false); err != nil {
				return err
			}
		case ch == '/' && canStartRegex:
			inRegex = true
			pendingCtrlParen = false
			if err := visit(i, ch, awkLexRegex, false); err != nil {
				return err
			}
		default:
			if err := visit(i, ch, awkLexCode, false); err != nil {
				return err
			}
			switch {
			case ch == ' ' || ch == '\t' || ch == '\r':
			case ch == '\\' && i+1 < len(prog) && prog[i+1] == '\n':
				i++
				if err := visit(i, prog[i], awkLexCode, false); err != nil {
					return err
				}
			case (ch == '+' || ch == '-') && i+1 < len(prog) && prog[i+1] == ch:
				i++
				if err := visit(i, prog[i], awkLexCode, false); err != nil {
					return err
				}
				canStartRegex = false
				pendingCtrlParen = false
			case ch == '(':
				parenIsCtrl = append(parenIsCtrl, pendingCtrlParen)
				pendingCtrlParen = false
				canStartRegex = true
			case ch == ')':
				isCtrl := false
				if n := len(parenIsCtrl); n > 0 {
					isCtrl = parenIsCtrl[n-1]
					parenIsCtrl = parenIsCtrl[:n-1]
				}
				pendingCtrlParen = false
				canStartRegex = isCtrl
			case ch == '\n' || strings.ContainsRune("~,;=?&|!{}:[*%^<>+-/", rune(ch)):
				pendingCtrlParen = false
				canStartRegex = true
			case (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_':
				start := i
				for i+1 < len(prog) && ((prog[i+1] >= 'A' && prog[i+1] <= 'Z') || (prog[i+1] >= 'a' && prog[i+1] <= 'z') || (prog[i+1] >= '0' && prog[i+1] <= '9') || prog[i+1] == '_') {
					i++
					if err := visit(i, prog[i], awkLexCode, false); err != nil {
						return err
					}
				}
				ident := prog[start : i+1]
				pendingCtrlParen = ident == "if" || ident == "while" || ident == "for"
				canStartRegex = awkIdentStartsRegex(ident)
			default:
				pendingCtrlParen = false
				canStartRegex = false
			}
		}
	}
	return nil
}

func awkIdentStartsRegex(ident string) bool {
	switch ident {
	case "else", "do", "return", "print", "printf", "in", "delete", "exit":
		return true
	default:
		return false
	}
}

func checkAwkProgramPosixPortability(rel, prog string) error {
	if releaseScriptGNUOnlyAwkOrSedPattern.MatchString(prog) {
		return fmt.Errorf("%s uses GNU-only awk extension in program: %s", rel, prog)
	}
	return walkAwkTokens(prog, func(_ int, b byte, kind awkLexKind, inBracket bool) error {
		if kind == awkLexRegex && inBracket && b == '/' {
			return fmt.Errorf("%s uses unescaped '/' inside [...] in awk regex literal, which breaks macOS BSD awk", rel)
		}
		return nil
	})
}

var (
	awkCodeSpaceRE                 = regexp.MustCompile(`\s+`)
	awkParseTEFuncRE               = regexp.MustCompile(`\bfunction\s+parse_te_header\s*\([^)]*\)\s*\{`)
	awkPctDecodeFuncRE             = regexp.MustCompile(`\bfunction\s+pct_decode\s*\([^)]*\)\s*\{`)
	awkValidRawPathFuncRE          = regexp.MustCompile(`\bfunction\s+valid_rfc3986_raw_path\s*\([^)]*\)\s*\{`)
	awkLinkRuleRE                  = regexp.MustCompile(`\btolower\s*\(\s*\$0\s*\)\s*~\s*/\^link:(?:\\.|[^/\n])*/\s*\{`)
	awkWhileObaseLenRE             = regexp.MustCompile(`\bwhile\s*\(\s*obase\s*<=\s*len\s*\)\s*\{`)
	awkWhileObaseLenLRE            = regexp.MustCompile(`\bwhile\s*\(\s*obase\s*<=\s*len_l\s*\)\s*\{`)
	awkOwinAssignRE                = regexp.MustCompile(`\bowin\s*=(?:[^=]|$)`)
	awkLoopEarlyExitRE             = regexp.MustCompile(`^(?:break|continue|return|exit|next|nextfile)(?:$|[^A-Za-z0-9_])`)
	awkFuncOrProgExitRE            = regexp.MustCompile(`^(?:return|exit|next|nextfile)(?:$|[^A-Za-z0-9_])`)
	awkBreakOrContinueRE           = regexp.MustCompile(`^(?:break|continue)(?:$|[^A-Za-z0-9_])`)
	extractFinalHdrFuncRE          = regexp.MustCompile(`(?m)^extract_final_http_headers\(\)\s*\{`)
	extractNextReferrersFuncRE     = regexp.MustCompile(`(?m)^extract_next_referrers_url\(\)\s*\{`)
	validateExistingManifestFuncRE = regexp.MustCompile(`(?m)^validate_existing_manifest\(\)\s*\{`)
)

type awkProgIndex struct {
	prog       string
	maskedCode string
	maskedRE   string
	kinds      []awkLexKind
}

func newAwkProgIndex(prog string) awkProgIndex {
	codeBuf := []byte(prog)
	reBuf := []byte(prog)
	kinds := make([]awkLexKind, len(prog))
	_ = walkAwkTokens(prog, func(idx int, b byte, kind awkLexKind, _ bool) error {
		kinds[idx] = kind
		if kind != awkLexCode && b != '\n' {
			codeBuf[idx] = ' '
			if kind != awkLexRegex {
				reBuf[idx] = ' '
			}
		}
		return nil
	})
	return awkProgIndex{
		prog:       prog,
		maskedCode: string(codeBuf),
		maskedRE:   string(reBuf),
		kinds:      kinds,
	}
}

func (a awkProgIndex) findBlockStarts(re *regexp.Regexp, preserveRegex bool) []int {
	haystack := a.maskedCode
	if preserveRegex {
		haystack = a.maskedRE
	}
	locs := re.FindAllStringIndex(haystack, -1)
	starts := make([]int, 0, len(locs))
	for _, loc := range locs {
		if preserveRegex && (a.kinds[loc[0]] != awkLexCode || a.kinds[loc[1]-1] != awkLexCode) {
			continue
		}
		starts = append(starts, loc[1]-1)
	}
	return starts
}

func (a awkProgIndex) braceSpan(openBraceIdx int) (int, int, error) {
	if openBraceIdx < 0 || openBraceIdx >= len(a.prog) || a.prog[openBraceIdx] != '{' || a.kinds[openBraceIdx] != awkLexCode {
		return 0, 0, errors.New("expected '{' at block start")
	}
	depth := 0
	for i := openBraceIdx; i < len(a.prog); i++ {
		if a.kinds[i] != awkLexCode {
			continue
		}
		switch a.prog[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return openBraceIdx + 1, i, nil
			}
		}
	}
	return 0, 0, errors.New("unclosed awk brace block")
}

func isAwkIdentByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func awkLineContinuesOnNewline(masked string) bool {
	trimmed := strings.TrimRight(masked, " \t\r")
	if trimmed == "" {
		return false
	}
	switch trimmed[len(trimmed)-1] {
	case ',', '?', ':':
		return true
	case '&':
		return len(trimmed) >= 2 && trimmed[len(trimmed)-2] == '&'
	case '|':
		return len(trimmed) >= 2 && trimmed[len(trimmed)-2] == '|'
	default:
		return false
	}
}

const maxAwkStmtDepth = 64

type awkTopLevelStmt struct {
	raw    string
	masked string
}

type awkStmtOutcome struct {
	stmts              []awkTopLevelStmt
	mayBreakOrContinue bool
	alwaysExits        bool
	alwaysTransfers    bool
}

type awkStmtParser struct {
	a   awkProgIndex
	pos int
	end int
}

func (p *awkStmtParser) skipSpaceAndComments(skipNewlines bool) {
	for p.pos < p.end {
		kind := p.a.kinds[p.pos]
		if kind == awkLexComment {
			p.pos++
			continue
		}
		if kind == awkLexCode {
			b := p.a.prog[p.pos]
			if b == ' ' || b == '\t' || b == '\r' || (skipNewlines && b == '\n') {
				p.pos++
				continue
			}
			if b == '\\' && p.pos+1 < p.end && p.a.kinds[p.pos+1] == awkLexCode && p.a.prog[p.pos+1] == '\n' {
				p.pos += 2
				continue
			}
		}
		break
	}
}

func (p *awkStmtParser) matchKeyword(kw string) bool {
	if p.pos+len(kw) > p.end || p.a.prog[p.pos:p.pos+len(kw)] != kw {
		return false
	}
	for idx := p.pos; idx < p.pos+len(kw); idx++ {
		if p.a.kinds[idx] != awkLexCode {
			return false
		}
	}
	next := p.pos + len(kw)
	if next < p.end && p.a.kinds[next] == awkLexCode && isAwkIdentByte(p.a.prog[next]) {
		return false
	}
	p.pos = next
	return true
}

func (p *awkStmtParser) consumeParenGroup() bool {
	p.skipSpaceAndComments(true)
	if p.pos >= p.end || p.a.kinds[p.pos] != awkLexCode || p.a.prog[p.pos] != '(' {
		return false
	}
	depth := 0
	for i := p.pos; i < p.end; i++ {
		if p.a.kinds[i] != awkLexCode {
			continue
		}
		switch p.a.prog[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				p.pos = i + 1
				return true
			}
		}
	}
	p.pos = p.end
	return false
}

func (p *awkStmtParser) parseStmtList(stopAtBrace bool, depth int) awkStmtOutcome {
	var out awkStmtOutcome
	for p.pos < p.end {
		p.skipSpaceAndComments(true)
		for p.pos < p.end && p.a.kinds[p.pos] == awkLexCode && p.a.prog[p.pos] == ';' {
			p.pos++
			p.skipSpaceAndComments(true)
		}
		if p.pos >= p.end || (stopAtBrace && p.a.kinds[p.pos] == awkLexCode && p.a.prog[p.pos] == '}') {
			break
		}
		prevPos := p.pos
		res := p.parseStmt(depth)
		if !out.alwaysTransfers {
			if len(res.stmts) > 0 {
				out.stmts = append(out.stmts, res.stmts...)
			} else if res.alwaysTransfers {
				out.stmts = append(out.stmts, awkTopLevelStmt{raw: "exit", masked: "exit"})
			}
			if res.alwaysExits && !out.mayBreakOrContinue {
				out.alwaysExits = true
			}
			if res.mayBreakOrContinue {
				out.mayBreakOrContinue = true
			}
			if res.alwaysTransfers {
				out.alwaysTransfers = true
			}
		}
		if p.pos <= prevPos {
			break
		}
	}
	return out
}

func (p *awkStmtParser) parseStmt(depth int) awkStmtOutcome {
	p.skipSpaceAndComments(true)
	if p.pos >= p.end {
		return awkStmtOutcome{}
	}
	if depth >= maxAwkStmtDepth {
		p.pos = p.end
		return awkStmtOutcome{}
	}
	if p.a.kinds[p.pos] == awkLexCode {
		switch p.a.prog[p.pos] {
		case ';':
			p.pos++
			return awkStmtOutcome{}
		case '{':
			p.pos++
			res := p.parseStmtList(true, depth+1)
			if p.pos < p.end && p.a.kinds[p.pos] == awkLexCode && p.a.prog[p.pos] == '}' {
				p.pos++
			}
			return res
		case '}':
			p.pos++
			return awkStmtOutcome{}
		}
		switch {
		case p.matchKeyword("if"):
			if !p.consumeParenGroup() {
				return awkStmtOutcome{}
			}
			thenRes := p.parseStmt(depth + 1)
			hasElse := false
			var elseRes awkStmtOutcome
			p.skipSpaceAndComments(true)
			if p.matchKeyword("else") {
				hasElse = true
				elseRes = p.parseStmt(depth + 1)
			}
			return awkStmtOutcome{
				mayBreakOrContinue: thenRes.mayBreakOrContinue || (hasElse && elseRes.mayBreakOrContinue),
				alwaysExits:        hasElse && thenRes.alwaysExits && elseRes.alwaysExits,
				alwaysTransfers:    hasElse && thenRes.alwaysTransfers && elseRes.alwaysTransfers,
			}
		case p.matchKeyword("while"), p.matchKeyword("for"):
			if !p.consumeParenGroup() {
				return awkStmtOutcome{}
			}
			_ = p.parseStmt(depth + 1)
			return awkStmtOutcome{}
		case p.matchKeyword("do"):
			body := p.parseStmt(depth + 1)
			p.skipSpaceAndComments(true)
			if p.matchKeyword("while") {
				_ = p.consumeParenGroup()
				p.skipSpaceAndComments(false)
				if p.pos < p.end && p.a.kinds[p.pos] == awkLexCode && p.a.prog[p.pos] == ';' {
					p.pos++
				}
			}
			if body.alwaysExits {
				return awkStmtOutcome{
					stmts:           []awkTopLevelStmt{{raw: "exit", masked: "exit"}},
					alwaysExits:     true,
					alwaysTransfers: true,
				}
			}
			return awkStmtOutcome{}
		}
	}
	return p.parseSimpleStmt()
}

func (p *awkStmtParser) parseSimpleStmt() awkStmtOutcome {
	var cur, curMasked strings.Builder
	parenDepth := 0
	lastSigKind := awkLexCode
	hasSigByte := false
	for p.pos < p.end {
		kind := p.a.kinds[p.pos]
		if kind == awkLexComment {
			p.pos++
			continue
		}
		b := p.a.prog[p.pos]
		if kind == awkLexCode {
			if b == '\\' && p.pos+1 < p.end && p.a.kinds[p.pos+1] == awkLexCode && p.a.prog[p.pos+1] == '\n' {
				cur.WriteByte(' ')
				curMasked.WriteByte(' ')
				p.pos += 2
				continue
			}
			if (b == '{' || b == '}') && parenDepth == 0 {
				break
			}
			if b == ';' && parenDepth == 0 {
				p.pos++
				break
			}
			if b == '\n' {
				if parenDepth == 0 && (!hasSigByte || lastSigKind != awkLexCode || !awkLineContinuesOnNewline(curMasked.String())) {
					break
				}
				cur.WriteByte(' ')
				curMasked.WriteByte(' ')
				p.pos++
				continue
			}
			switch b {
			case '(':
				parenDepth++
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
			}
		}
		switch kind {
		case awkLexString, awkLexRegex:
			lastSigKind = kind
			hasSigByte = true
		case awkLexCode:
			if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
				lastSigKind = awkLexCode
				hasSigByte = true
			}
		}
		cur.WriteByte(b)
		curMasked.WriteByte(p.a.maskedCode[p.pos])
		p.pos++
	}
	s := strings.TrimSpace(awkCodeSpaceRE.ReplaceAllString(cur.String(), " "))
	ms := strings.TrimSpace(awkCodeSpaceRE.ReplaceAllString(curMasked.String(), " "))
	if s == "" {
		return awkStmtOutcome{}
	}
	mayBreak := awkBreakOrContinueRE.MatchString(ms)
	exits := awkFuncOrProgExitRE.MatchString(ms)
	return awkStmtOutcome{
		stmts:              []awkTopLevelStmt{{raw: s, masked: ms}},
		mayBreakOrContinue: mayBreak,
		alwaysExits:        exits,
		alwaysTransfers:    exits || mayBreak,
	}
}

// topLevelStatements returns unconditional top-level statements inside [start, end),
// descending into bare '{ ... }' blocks, emitting a sentinel exit when an unguarded
// top-level 'do' body unconditionally exits (return/exit/next/nextfile) without an
// earlier break/continue targeting that 'do' loop, and skipping guarded blocks and
// unbraced 'if'/'else'/'for'/'while' bodies.
func (a awkProgIndex) topLevelStatements(start, end int) []awkTopLevelStmt {
	parser := awkStmtParser{a: a, pos: start, end: end}
	return parser.parseStmtList(false, 0).stmts
}

func extractAwkBraceBlock(prog string, openBraceIdx int) (string, error) {
	if openBraceIdx < 0 || openBraceIdx >= len(prog) || prog[openBraceIdx] != '{' {
		return "", errors.New("expected '{' at block start")
	}
	depth := 0
	endIdx := -1
	errStop := errors.New("stop")
	_ = walkAwkTokens(prog[openBraceIdx:], func(idx int, b byte, kind awkLexKind, _ bool) error {
		if kind != awkLexCode {
			return nil
		}
		switch b {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				endIdx = openBraceIdx + idx
				return errStop
			}
		}
		return nil
	})
	if endIdx < 0 {
		return "", errors.New("unclosed awk brace block")
	}
	return prog[openBraceIdx+1 : endIdx], nil
}

type awkBoundedWindowSpec struct {
	bashFuncName   string
	bashFuncRE     *regexp.Regexp
	awkRuleName    string
	awkRuleRE      *regexp.Regexp
	allowHeaderRE  bool
	progNeedle     string
	globalToken    string
	whileLoopRE    *regexp.Regexp
	whileLoopDesc  string
	wantOuterSlice string
}

var commonAwkBoundedWindowSpecs = []awkBoundedWindowSpec{
	{
		bashFuncName:   "extract_final_http_headers",
		bashFuncRE:     extractFinalHdrFuncRE,
		awkRuleName:    "parse_te_header",
		awkRuleRE:      awkParseTEFuncRE,
		progNeedle:     "parse_te_header",
		globalToken:    "parse_te_header",
		whileLoopRE:    awkWhileObaseLenRE,
		whileLoopDesc:  "while (obase <= len)",
		wantOuterSlice: "owin = substr(fval, obase, 4096)",
	},
	{
		bashFuncName:   "extract_next_referrers_url",
		bashFuncRE:     extractNextReferrersFuncRE,
		awkRuleName:    "pct_decode",
		awkRuleRE:      awkPctDecodeFuncRE,
		progNeedle:     "pct_decode",
		globalToken:    "pct_decode",
		whileLoopRE:    awkWhileObaseLenRE,
		whileLoopDesc:  "while (obase <= len)",
		wantOuterSlice: "owin = substr(s, obase, 4096)",
	},
	{
		bashFuncName:   "extract_next_referrers_url",
		bashFuncRE:     extractNextReferrersFuncRE,
		awkRuleName:    "valid_rfc3986_raw_path",
		awkRuleRE:      awkValidRawPathFuncRE,
		progNeedle:     "valid_rfc3986_raw_path",
		globalToken:    "valid_rfc3986_raw_path",
		whileLoopRE:    awkWhileObaseLenRE,
		whileLoopDesc:  "while (obase <= len)",
		wantOuterSlice: "owin = substr(raw_p, obase, 4096)",
	},
	{
		bashFuncName:   "extract_next_referrers_url",
		bashFuncRE:     extractNextReferrersFuncRE,
		awkRuleName:    "Link pattern action",
		awkRuleRE:      awkLinkRuleRE,
		allowHeaderRE:  true,
		progNeedle:     "^link:",
		globalToken:    "^link:",
		whileLoopRE:    awkWhileObaseLenLRE,
		whileLoopDesc:  "while (obase <= len_l)",
		wantOuterSlice: "owin = substr(line, obase, 4096)",
	},
}

func checkBoundedAwkWindows(commonScript string) error {
	type parsedBashFunc struct {
		body    string
		progs   []string
		indexed map[int]awkProgIndex
	}
	parsedFuncs := make(map[string]parsedBashFunc, 2)
	var globalProgs []string
	var globalIndexed map[int]awkProgIndex
	hasGlobalProgs := false

	indexProg := func(progs []string, cache map[int]awkProgIndex, idx int) awkProgIndex {
		if p, ok := cache[idx]; ok {
			return p
		}
		p := newAwkProgIndex(progs[idx])
		cache[idx] = p
		return p
	}

	for _, spec := range commonAwkBoundedWindowSpecs {
		fn, ok := parsedFuncs[spec.bashFuncName]
		if !ok {
			body, err := extractBashFunctionBody(commonScript, spec.bashFuncName, spec.bashFuncRE)
			if err != nil {
				return err
			}
			fn = parsedBashFunc{
				body:    body,
				progs:   extractActiveBashAwkPrograms(body),
				indexed: make(map[int]awkProgIndex, 2),
			}
			parsedFuncs[spec.bashFuncName] = fn
		}

		var ruleIdx awkProgIndex
		var ruleStart, ruleEnd int
		ruleCount := 0
		for i, prog := range fn.progs {
			if !strings.Contains(prog, spec.progNeedle) {
				continue
			}
			idxed := indexProg(fn.progs, fn.indexed, i)
			for _, openBraceIdx := range idxed.findBlockStarts(spec.awkRuleRE, spec.allowHeaderRE) {
				ruleCount++
				s, e, err := idxed.braceSpan(openBraceIdx)
				if err != nil {
					return fmt.Errorf("%s: %w", spec.awkRuleName, err)
				}
				ruleIdx = idxed
				ruleStart = s
				ruleEnd = e
			}
		}
		if ruleCount != 1 {
			return fmt.Errorf("expected exactly 1 %s awk rule in %s, found %d", spec.awkRuleName, spec.bashFuncName, ruleCount)
		}

		// Reject duplicate awk rule definitions elsewhere in common.sh, scanning
		// outside fn.body only when the identifying token appears outside it.
		if strings.Count(commonScript, spec.globalToken) != strings.Count(fn.body, spec.globalToken) {
			if !hasGlobalProgs {
				globalProgs = extractActiveBashAwkPrograms(commonScript)
				globalIndexed = make(map[int]awkProgIndex, 2)
				hasGlobalProgs = true
			}
			allCount := 0
			for i, prog := range globalProgs {
				if !strings.Contains(prog, spec.progNeedle) {
					continue
				}
				idxed := indexProg(globalProgs, globalIndexed, i)
				allCount += len(idxed.findBlockStarts(spec.awkRuleRE, spec.allowHeaderRE))
			}
			if allCount != 1 {
				return fmt.Errorf("expected 1 global %s awk rule in common.sh, found %d", spec.awkRuleName, allCount)
			}
		}

		ruleMasked := ruleIdx.maskedCode[ruleStart:ruleEnd]
		totalOwinAssigns := len(awkOwinAssignRE.FindAllStringIndex(ruleMasked, -1))
		if totalOwinAssigns != 1 {
			return fmt.Errorf("%s has %d owin assignments, want exactly 1", spec.awkRuleName, totalOwinAssigns)
		}
		loopLocs := spec.whileLoopRE.FindAllStringIndex(ruleMasked, -1)
		if len(loopLocs) != 1 {
			return fmt.Errorf("%s has %d %s loops, want exactly 1", spec.awkRuleName, len(loopLocs), spec.whileLoopDesc)
		}
		loopStart, loopEnd, err := ruleIdx.braceSpan(ruleStart + loopLocs[0][1] - 1)
		if err != nil {
			return fmt.Errorf("%s while loop: %w", spec.awkRuleName, err)
		}
		loopMasked := ruleIdx.maskedCode[loopStart:loopEnd]
		loopOwinAssigns := len(awkOwinAssignRE.FindAllStringIndex(loopMasked, -1))
		if loopOwinAssigns != 1 {
			return fmt.Errorf("%s while loop has %d owin assignments, want exactly 1", spec.awkRuleName, loopOwinAssigns)
		}
		foundStmt := false
		for _, stmt := range ruleIdx.topLevelStatements(loopStart, loopEnd) {
			if awkLoopEarlyExitRE.MatchString(stmt.masked) {
				break
			}
			if awkOwinAssignRE.MatchString(stmt.masked) {
				if stmt.raw != spec.wantOuterSlice {
					return fmt.Errorf("%s outer window = %q, want %q", spec.awkRuleName, stmt.raw, spec.wantOuterSlice)
				}
				foundStmt = true
				break
			}
		}
		if !foundStmt {
			return fmt.Errorf("%s while loop missing %s", spec.awkRuleName, spec.wantOuterSlice)
		}
	}
	return nil
}

func checkReleaseScriptsBash32Compatibility(scripts map[string]string) error {
	for _, rel := range releaseScriptPaths {
		text, ok := scripts[rel]
		if !ok || strings.TrimSpace(text) == "" {
			return fmt.Errorf("missing checked-in release script %s", rel)
		}
		if _, err := activeBashCodeLinesChecked(text); err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		lines := strings.Split(text, "\n")
		for idx, raw := range lines {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			for _, pat := range releaseScriptBash4OnlyPatterns {
				if pat.MatchString(raw) {
					return fmt.Errorf("%s:%d uses Bash 4+-only construct matching %q: %s", rel, idx+1, pat.String(), trimmed)
				}
			}
			if strings.Contains(trimmed, "inherit_errexit") {
				if trimmed != "shopt -s inherit_errexit" {
					return fmt.Errorf("%s:%d uses unexpected inherit_errexit form: %s", rel, idx+1, trimmed)
				}
				if idx == 0 || idx+1 >= len(lines) ||
					strings.TrimSpace(lines[idx-1]) != wantBash44InheritGuard ||
					strings.TrimSpace(lines[idx+1]) != "fi" {
					return fmt.Errorf("%s:%d enables inherit_errexit without strict BASH_VERSINFO >= 4.4 guard", rel, idx+1)
				}
			}
		}
		for _, prog := range extractAwkPrograms(text) {
			if err := checkAwkProgramPosixPortability(rel, prog); err != nil {
				return err
			}
		}
	}
	return nil
}

const requireGawkEnv = "REPOCHECK_REQUIRE_GAWK"

type awkFlavor uint8

const (
	awkFlavorUnknown awkFlavor = iota
	awkFlavorGNU
	awkFlavorMawk
	awkFlavorBWK
)

func classifyAwkVersionOutput(out string) awkFlavor {
	switch {
	case strings.Contains(out, "GNU Awk"):
		return awkFlavorGNU
	case strings.Contains(strings.ToLower(out), "mawk"):
		return awkFlavorMawk
	case strings.HasPrefix(strings.TrimSpace(out), "awk version "):
		return awkFlavorBWK
	default:
		return awkFlavorUnknown
	}
}

type awkParityInterpreters struct {
	awkBin     string
	awkLookErr error
	awkFlavor  awkFlavor
	gawkBin    string
	gawkErr    error
	bwkBin     string
	requireGNU bool
}

func resolveAwkParityInterpreters(tb testing.TB) awkParityInterpreters {
	tb.Helper()
	return resolveAwkParityInterpretersWithTimeouts(tb, 30*time.Second, defaultBoundedWaitDelay)
}

func resolveAwkParityInterpretersWithTimeouts(tb testing.TB, probeTimeout, waitDelay time.Duration) awkParityInterpreters {
	tb.Helper()
	return resolveAwkParityInterpretersWithContext(tb.Context(), tb, probeTimeout, waitDelay)
}

func resolveAwkParityInterpretersWithContext(parentCtx context.Context, tb testing.TB, probeTimeout, waitDelay time.Duration) awkParityInterpreters {
	tb.Helper()
	if parentCtx == nil {
		parentCtx = tb.Context()
	}
	res := awkParityInterpreters{
		requireGNU: os.Getenv(requireGawkEnv) == "1",
	}
	res.awkBin, res.awkLookErr = exec.LookPath("awk")
	if res.awkLookErr == nil {
		func() {
			verCtx, verCancel := context.WithTimeout(parentCtx, probeTimeout)
			defer verCancel()
			verOut, verErr := newBoundedCommandWithWaitDelay(verCtx, waitDelay, res.awkBin, "--version").CombinedOutput()
			failIfBoundedCommandTimedOut(verCtx, tb, "awk --version probe", verErr, verOut)
			if verErr == nil {
				res.awkFlavor = classifyAwkVersionOutput(string(verOut))
			}
		}()
	}
	res.gawkBin, res.gawkErr = exec.LookPath("gawk")
	if res.gawkErr != nil && res.awkFlavor == awkFlavorGNU {
		res.gawkBin = res.awkBin
		res.gawkErr = nil
	}
	if origBin, err := exec.LookPath("original-awk"); err == nil {
		res.bwkBin = origBin
	} else if res.awkFlavor == awkFlavorBWK {
		res.bwkBin = res.awkBin
	}
	return res
}

type awkParityScope uint8

const (
	awkScopePortable awkParityScope = iota
	awkScopeBWKOrGawk
	awkScopeGawkOnly
)

func selectAwkParityBins(interps awkParityInterpreters, scope awkParityScope) (bins []string, skipReason string, err error) {
	switch scope {
	case awkScopeGawkOnly:
		if interps.gawkErr != nil {
			if interps.requireGNU {
				return nil, "", fmt.Errorf("%s=1 is set, but gawk binary is not available in PATH (and default awk is not GNU Awk): %w", requireGawkEnv, interps.gawkErr)
			}
			msg := fmt.Sprintf("gawk binary not available in PATH (and default awk is not GNU Awk): %v", interps.gawkErr)
			return nil, msg, nil
		}
		return []string{interps.gawkBin}, "", nil
	case awkScopeBWKOrGawk:
		if interps.requireGNU && interps.gawkErr != nil {
			return nil, "", fmt.Errorf("%s=1 is set, but gawk binary is not available in PATH (and default awk is not GNU Awk): %w", requireGawkEnv, interps.gawkErr)
		}
		if interps.gawkErr == nil {
			bins = append(bins, interps.gawkBin)
		}
		if interps.bwkBin != "" && interps.bwkBin != interps.gawkBin {
			bins = append(bins, interps.bwkBin)
		}
		if len(bins) == 0 {
			return nil, fmt.Sprintf("neither gawk nor BWK awk available in PATH (gawk: %v)", interps.gawkErr), nil
		}
		return bins, "", nil
	default:
		if interps.awkLookErr != nil {
			return nil, fmt.Sprintf("awk binary not available in PATH on %s: %v", runtime.GOOS, interps.awkLookErr), nil
		}
		return []string{interps.awkBin}, "", nil
	}
}

func TestReleaseScriptsBaseline(t *testing.T) {
	root := testsupport.RepoRoot(t)
	scripts := make(map[string]string, len(releaseScriptPaths))
	for _, rel := range releaseScriptPaths {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		info, err := os.Stat(abs)
		if err != nil {
			t.Fatalf("stat %s: %v", rel, err)
		}
		if slices.Contains(executableReleaseScriptPaths, rel) && info.Mode().Perm()&0o111 == 0 {
			t.Errorf("%s must be executable (got mode %#o)", rel, info.Mode().Perm())
		}
		body, err := os.ReadFile(abs)
		if err != nil {
			t.Fatal(err)
		}
		text := string(body)
		scripts[rel] = text
		if !strings.HasPrefix(text, "#!/usr/bin/env bash\n") {
			t.Errorf("%s must start with #!/usr/bin/env bash", rel)
		}
		if slices.Contains(executableReleaseScriptPaths, rel) && !strings.Contains(text, "set -euo pipefail") {
			t.Errorf("%s must enable set -euo pipefail", rel)
		}
		syntaxCtx, syntaxCancel := context.WithTimeout(context.Background(), 30*time.Second)
		out, err := newCleanBashCmd(syntaxCtx, "bash", "-n", abs).CombinedOutput()
		syntaxCancel()
		if err != nil {
			t.Errorf("bash -n %s failed: %v\n%s", rel, err, out)
		}
	}
	if err := checkReleaseScriptsBash32Compatibility(scripts); err != nil {
		t.Error(err)
	}

	// Verify extract_final_http_headers, probe_ghcr_manifest_digest,
	// extract_next_referrers_url, and check_referrers_filters_applied awk
	// programs compile and behave identically across POSIX/BSD/mawk engines.
	commonProgs := extractAwkPrograms(scripts[releaseCommonScriptPath])
	var hexAwkProg, digestAwkProg, finalHdrAwkProg, linkAwkProg, filtersAwkProg string
	for _, p := range commonProgs {
		if hexAwkProg == "" && strings.Contains(p, `tok == "00"`) && strings.Contains(p, `last != "0a"`) {
			hexAwkProg = p
		}
		if digestAwkProg == "" && strings.Contains(p, "docker-content-digest:") && strings.Contains(p, "seen && v != val") {
			digestAwkProg = p
		}
		if finalHdrAwkProg == "" && strings.Contains(p, "saw_status") && strings.Contains(p, "in_hdr") {
			finalHdrAwkProg = p
		}
		if linkAwkProg == "" && strings.Contains(p, "expected_repo") && strings.Contains(p, "expected_digest") {
			linkAwkProg = p
		}
		if filtersAwkProg == "" && strings.Contains(p, "^oci-filters-applied") {
			filtersAwkProg = p
		}
	}
	if hexAwkProg == "" {
		t.Fatalf("could not locate extract_final_http_headers hex pre-check awk program in %s", releaseCommonScriptPath)
	}
	if digestAwkProg == "" {
		t.Fatalf("could not locate probe_ghcr_manifest_digest awk program in %s", releaseCommonScriptPath)
	}
	if finalHdrAwkProg == "" {
		t.Fatalf("could not locate extract_final_http_headers awk program in %s", releaseCommonScriptPath)
	}
	if linkAwkProg == "" {
		t.Fatalf("could not locate extract_next_referrers_url awk program in %s", releaseCommonScriptPath)
	}
	if filtersAwkProg == "" {
		t.Fatalf("could not locate check_referrers_filters_applied awk program in %s", releaseCommonScriptPath)
	}
	commonAbs := filepath.Join(root, filepath.FromSlash(releaseCommonScriptPath))
	missingHdrCtx, missingHdrCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer missingHdrCancel()
	if out, err := newCleanBashCmd(missingHdrCtx, "bash", "-c", `source "$1" || exit 2; if extract_final_http_headers "$2" >/dev/null 2>&1; then exit 1; fi`, "bash", commonAbs, filepath.Join(t.TempDir(), "missing.hdr")).CombinedOutput(); err != nil {
		t.Fatalf("extract_final_http_headers failed open on unreadable header file: err=%v out=%s", err, string(out))
	}
	wantDigest := "sha256:" + strings.Repeat("a", 64)
	// Verify pipefail independence (set +o pipefail), locale safety (LC_ALL=en_US.UTF-8 with 0xe9 obs-text),
	// trailer value/EOF validation, framing eligibility, and headerless current_url checks.
	t.Run("bash_header_helpers_pipefail_off_and_utf8_locale", func(t *testing.T) {
		tmpDir := t.TempDir()
		missingHdr := filepath.Join(tmpDir, "missing.hdr")
		corruptHdr := filepath.Join(tmpDir, "corrupt.hdr")
		trunc103Hdr := filepath.Join(tmpDir, "trunc103.hdr")
		cleanObsHdr := filepath.Join(tmpDir, "clean_obstext.hdr")
		linkObsHdr := filepath.Join(tmpDir, "link_obstext.hdr")
		trailerHdr := filepath.Join(tmpDir, "trailer_ok.hdr")
		headerless200Hdr := filepath.Join(tmpDir, "headerless_200.hdr")
		delTrailerHdr := filepath.Join(tmpDir, "del_trailer.hdr")
		sohTrailerHdr := filepath.Join(tmpDir, "soh_trailer.hdr")
		vtContTrailerHdr := filepath.Join(tmpDir, "vt_cont_trailer.hdr")
		nulTrailerHdr := filepath.Join(tmpDir, "nul_trailer.hdr")
		bareCREofHdr := filepath.Join(tmpDir, "bare_cr_eof.hdr")
		noLFEofHdr := filepath.Join(tmpDir, "no_lf_eof.hdr")
		cl0StrayHdr := filepath.Join(tmpDir, "cl0_stray.hdr")
		emptyClosedStrayHdr := filepath.Join(tmpDir, "empty_closed_stray.hdr")
		eofBlankChunkedHdr := filepath.Join(tmpDir, "eof_blank_chunked.hdr")
		validTabObsTrailerHdr := filepath.Join(tmpDir, "tab_obs_trailer.hdr")
		trunc200Hdr := filepath.Join(tmpDir, "trunc_200.hdr")
		truncHdrBlock := filepath.Join(tmpDir, "trunc_hdr_block.hdr")
		teGzipCommaHdr := filepath.Join(tmpDir, "te_gzip_comma.hdr")
		teEmptyOnlyHdr := filepath.Join(tmpDir, "te_empty_only.hdr")
		teDupCommaHdr := filepath.Join(tmpDir, "te_dup_comma.hdr")
		teDupRepeatHdr := filepath.Join(tmpDir, "te_dup_repeat.hdr")
		teMalformedBeforeHdr := filepath.Join(tmpDir, "te_malformed_before.hdr")
		teChunkedParamHdr := filepath.Join(tmpDir, "te_chunked_param.hdr")
		teChunkedCommaHdr := filepath.Join(tmpDir, "te_chunked_comma.hdr")
		teChunkedCommaSpHdr := filepath.Join(tmpDir, "te_chunked_comma_sp.hdr")
		teEmptyRepeatHdr := filepath.Join(tmpDir, "te_empty_repeat.hdr")
		teSparseListHdr := filepath.Join(tmpDir, "te_sparse_list.hdr")
		teUnclosedQuoteHdr := filepath.Join(tmpDir, "te_unclosed_quote.hdr")
		teBadParamHdr := filepath.Join(tmpDir, "te_bad_param.hdr")
		teEmptyParamHdr := filepath.Join(tmpDir, "te_empty_param.hdr")
		teTrailingQuoteHdr := filepath.Join(tmpDir, "te_trailing_quote.hdr")
		teChunkedNotLastQuotedHdr := filepath.Join(tmpDir, "te_chunked_not_last_quoted.hdr")
		teGzipQ0ChunkedHdr := filepath.Join(tmpDir, "te_gzip_q0_chunked.hdr")
		teDeflateParamChunkedHdr := filepath.Join(tmpDir, "te_deflate_param_chunked.hdr")
		teCompressParamChunkedHdr := filepath.Join(tmpDir, "te_compress_param_chunked.hdr")
		teXGzipParamChunkedHdr := filepath.Join(tmpDir, "te_x_gzip_param_chunked.hdr")
		teXCompressParamChunkedHdr := filepath.Join(tmpDir, "te_x_compress_param_chunked.hdr")
		teMixedGZipParamChunkedHdr := filepath.Join(tmpDir, "te_mixed_gzip_param_chunked.hdr")
		teMixedXGzipParamChunkedHdr := filepath.Join(tmpDir, "te_mixed_xgzip_param_chunked.hdr")
		teQuotesAcrossFieldsHdr := filepath.Join(tmpDir, "te_quotes_across_fields.hdr")
		teEmptyTokenValHdr := filepath.Join(tmpDir, "te_empty_token_val.hdr")
		teExampleQ0ChunkedHdr := filepath.Join(tmpDir, "te_example_q0_chunked.hdr")
		teQuotedCommaChunkedHdr := filepath.Join(tmpDir, "te_quoted_comma_chunked.hdr")
		teQuotedEscChunkedHdr := filepath.Join(tmpDir, "te_quoted_esc_chunked.hdr")
		teObsFoldQuoteHdr := filepath.Join(tmpDir, "te_obs_fold_quote.hdr")
		teEmptyQuotedHdr := filepath.Join(tmpDir, "te_empty_quoted.hdr")
		teLarge200kCodingHdr := filepath.Join(tmpDir, "te_large_200k_coding.hdr")
		teLarge200kObsFoldHdr := filepath.Join(tmpDir, "te_large_200k_obs_fold.hdr")

		for path, body := range map[string][]byte{
			corruptHdr:                  []byte("HTTP/1.1 200 OK\r\nBad Header\r\n\r\n"),
			trunc103Hdr:                 []byte("HTTP/1.1 103 Early Hints\r\nLink: </bad>; rel=\"next\"\r\n\r\n"),
			cleanObsHdr:                 []byte("HTTP/1.1 200 OK\r\nX-Note: caf\xe9\r\nContent-Type: application/vnd.oci.image.index.v1+json\r\n\r\n"),
			linkObsHdr:                  []byte("HTTP/1.1 200 OK\r\nX-Note: caf\xe9\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n"),
			trailerHdr:                  []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Server-Timing\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n"),
			headerless200Hdr:            []byte("HTTP/2 200\r\n\r\n"),
			delTrailerHdr:               []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: a\x7fb\r\n\r\n"),
			sohTrailerHdr:               []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: ok\r\nX-Extra: \x01bad\r\n\r\n"),
			vtContTrailerHdr:            []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: ok\r\n \x0bcont\r\n\r\n"),
			nulTrailerHdr:               []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: a\x00b\r\n\r\n"),
			bareCREofHdr:                []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r"),
			noLFEofHdr:                  []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7"),
			cl0StrayHdr:                 []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n"),
			emptyClosedStrayHdr:         []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n"),
			eofBlankChunkedHdr:          []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\n\r\n\r\n"),
			validTabObsTrailerHdr:       []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: caf\xe9;\tdur=7\r\n \textra=\xe9\r\n\r\n"),
			trunc200Hdr:                 []byte("HTTP/2 200\r\n"),
			truncHdrBlock:               []byte("HTTP/1.1 200 OK\r\nX-Foo: bar\r\n"),
			teGzipCommaHdr:              []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip,\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teEmptyOnlyHdr:              []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: , ,\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teDupCommaHdr:               []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teDupRepeatHdr:              []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: Chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teMalformedBeforeHdr:        []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: bad coding, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teChunkedParamHdr:           []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked;q=1\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teChunkedCommaHdr:           []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teChunkedCommaSpHdr:         []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,   \r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teEmptyRepeatHdr:            []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding:\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teSparseListHdr:             []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: , gzip , , chunked , \r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teUnclosedQuoteHdr:          []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;mode=\"unclosed, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teBadParamHdr:               []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;badparam, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teEmptyParamHdr:             []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teTrailingQuoteHdr:          []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;mode=\"a\"trailing, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teChunkedNotLastQuotedHdr:   []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, example;mode=\"a,b\"\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teGzipQ0ChunkedHdr:          []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip;q=0, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teDeflateParamChunkedHdr:    []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: deflate;level=1, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teCompressParamChunkedHdr:   []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: compress;v=1, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teXGzipParamChunkedHdr:      []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: x-gzip;q=0, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teXCompressParamChunkedHdr:  []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: x-compress;v=1, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teMixedGZipParamChunkedHdr:  []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: GZip;q=0, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teMixedXGzipParamChunkedHdr: []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: X-Gzip;level=1, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teQuotesAcrossFieldsHdr:     []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;a=\"foo\r\nTransfer-Encoding: bar\", chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teEmptyTokenValHdr:          []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;mode=, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teExampleQ0ChunkedHdr:       []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;q=0, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teQuotedCommaChunkedHdr:     []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;mode=\"a,b\", chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teQuotedEscChunkedHdr:       []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;mode=\"a\\\"b,c\";v=1, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teObsFoldQuoteHdr:           []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;a=\"foo\r\n bar\", chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teEmptyQuotedHdr:            []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;mode=\"\", chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teLarge200kCodingHdr:        []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: cstart" + strings.Repeat("a", 200000) + "cend, chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
			teLarge200kObsFoldHdr:       []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: example;q=\"a" + strings.Repeat("\r\n b12\r\n c34", 100000) + "\r\n end\", chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"),
		} {
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		stubBin := filepath.Join(tmpDir, "bin")
		failOdBin := filepath.Join(tmpDir, "fail_od_bin")
		failHexOdBin := filepath.Join(tmpDir, "fail_hex_od_bin")
		emptyOdBin := filepath.Join(tmpDir, "empty_od_bin")
		starOdBin := filepath.Join(tmpDir, "star_od_bin")
		failAwkBin := filepath.Join(tmpDir, "fail_awk_bin")
		for _, dir := range []string{stubBin, failOdBin, failHexOdBin, emptyOdBin, starOdBin, failAwkBin} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		realAwk, err := exec.LookPath("awk")
		if err != nil {
			t.Fatalf("required system awk binary not found in PATH: %v", err)
		}
		curlObsStub := "#!/usr/bin/env bash\nhdr=\"\"\nwhile [[ $# -gt 0 ]]; do\n  case \"$1\" in -D) shift; hdr=\"$1\" ;; esac\n  shift\ndone\nprintf 'HTTP/1.1 200 OK\\r\\nX-Note: caf\\xe9\\r\\nTransfer-Encoding: chunked\\r\\nDocker-Content-Digest: " + wantDigest + "\\r\\n\\r\\nServer-Timing: origin;dur=7\\r\\n\\r\\n' > \"$hdr\"\nprintf '200'\n"
		if err := os.WriteFile(filepath.Join(stubBin, "curl"), []byte(curlObsStub), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(failOdBin, "od"), []byte("#!/usr/bin/env bash\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(failHexOdBin, "od"), []byte("#!/usr/bin/env bash\nprintf '48 54 54 50 2f 32 20 32 30 30 0d 0a 0d 0a\\n'\nexit 1\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(emptyOdBin, "od"), []byte("#!/usr/bin/env bash\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(starOdBin, "od"), []byte("#!/usr/bin/env bash\nprintf '48 * 0a\\n'\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		failByteAwkStub := `#!/usr/bin/env bash
is_byte_validator=0
for arg in "$@"; do
  case "${arg}" in
    *'last != "0a"'*|*'tok == "00"'*)
      is_byte_validator=1
      break
      ;;
  esac
done
if [[ "${is_byte_validator}" -eq 1 ]]; then
  if [[ -n "${FAIL_BYTE_AWK_LOG:-}" ]]; then
    printf 'byte_validator_failed\n' >> "${FAIL_BYTE_AWK_LOG}"
  fi
  exit 1
fi
if [[ -n "${FAIL_BYTE_AWK_LOG:-}" ]]; then
  printf 'delegated_to_real_awk\n' >> "${FAIL_BYTE_AWK_LOG}"
fi
exec "${REAL_AWK_BIN}" "$@"
`
		if err := os.WriteFile(filepath.Join(failAwkBin, "awk"), []byte(failByteAwkStub), 0o700); err != nil {
			t.Fatal(err)
		}
		bashCheck := `
set +o pipefail
source "$1" || exit 10
d="$2"
stub_bin="$3"
fail_od_bin="$4"
fail_hex_od_bin="$5"
empty_od_bin="$6"
star_od_bin="$7"
fail_awk_bin="$8"
nul_hdr="$9"
shift 9
while [ $# -gt 0 ] && [ "$1" != "--" ]; do
  bad_f="$1"
  shift
  if extract_final_http_headers "$bad_f" >/dev/null 2>&1; then exit 11; fi
  if extract_next_referrers_url "$bad_f" "$d" >/dev/null 2>&1; then exit 12; fi
  if check_referrers_filters_applied "$bad_f" "$d" >/dev/null 2>&1; then exit 13; fi
done
[ "$1" = "--" ] || exit 10
shift
clean_obs="$1"
link_obs="$2"
trailer_ok="$3"
headerless_200="$4"
eof_blank_chunked="$5"
tab_obs_trailer="$6"
shift 6

# Baseline valid header dump must succeed with real awk before stubbing tools.
extract_final_http_headers "$clean_obs" >/dev/null 2>&1 || exit 14

# Stubbed failing / valid-hex+exit1 / empty / non-hex od under set +o pipefail must fail closed,
# and caller pipefail must remain off afterwards.
for tool_dir in "$fail_od_bin" "$fail_hex_od_bin" "$empty_od_bin" "$star_od_bin"; do
  if PATH="$tool_dir:$PATH" extract_final_http_headers "$nul_hdr" >/dev/null 2>&1; then exit 14; fi
  if PATH="$tool_dir:$PATH" extract_final_http_headers "$clean_obs" >/dev/null 2>&1; then exit 15; fi
done

# Pin byte-validator awk failure: stub fails ONLY the od|awk pre-check invocation and
# delegates all other awk invocations (including the final header parser) to real awk.
byte_awk_log="${TMP_CHECK_DIR}/byte_awk.log"
: > "$byte_awk_log"
if PATH="$fail_awk_bin:$PATH" FAIL_BYTE_AWK_LOG="$byte_awk_log" extract_final_http_headers "$nul_hdr" >/dev/null 2>&1; then exit 14; fi
[ "$(cat "$byte_awk_log")" = "byte_validator_failed" ] || exit 14
: > "$byte_awk_log"
if PATH="$fail_awk_bin:$PATH" FAIL_BYTE_AWK_LOG="$byte_awk_log" extract_final_http_headers "$clean_obs" >/dev/null 2>&1; then exit 15; fi
[ "$(cat "$byte_awk_log")" = "byte_validator_failed" ] || exit 15
: > "$byte_awk_log"
PATH="$fail_awk_bin:$PATH" FAIL_BYTE_AWK_LOG="$byte_awk_log" LC_ALL=C awk "${FINAL_HDR_AWK_PROG}" < "$clean_obs" >/dev/null 2>&1 || exit 15
[ "$(cat "$byte_awk_log")" = "delegated_to_real_awk" ] || exit 15
shopt -po pipefail | grep -q "set +o pipefail" || exit 16

out_clean="$(extract_next_referrers_url "$clean_obs" "$d")" || exit 17
shopt -po pipefail | grep -q "set +o pipefail" || exit 16
[ -z "$out_clean" ] || exit 18
check_referrers_filters_applied "$clean_obs" "$d" || exit 19
out_next="$(extract_next_referrers_url "$link_obs" "$d")" || exit 20
[ "$out_next" = "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/${d}?page=2" ] || exit 21
check_referrers_filters_applied "$link_obs" "$d" || exit 22
out_hdrs="$(extract_final_http_headers "$trailer_ok")" || exit 23
case "$out_hdrs" in
  *"Server-Timing: origin"*) exit 24 ;;
esac
probe_out="$(PATH="$stub_bin:$PATH" probe_ghcr_manifest_digest tok v0.2.0)" || exit 25
[ "$probe_out" = "exists	${d}" ] || exit 26

# Headerless HTTP/2 200 validates current_url unconditionally (repo, digest path, query, artifactType).
out_empty_valid="$(extract_next_referrers_url "$headerless_200" "$d" "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/${d}?page=1")" || exit 27
[ -z "$out_empty_valid" ] || exit 28
out_empty_at="$(extract_next_referrers_url "$headerless_200" "$d" "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/${d}?artifactType=application/spdx+json")" || exit 28
[ -z "$out_empty_at" ] || exit 28
for bad_cur in \
  "https://evil.example/v2/googlecloudplatform/bq-otel-collector/referrers/${d}" \
  "https://ghcr.io/v2/other/repo/referrers/${d}" \
  "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/sha256:0000000000000000000000000000000000000000000000000000000000000000" \
  "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/${d}/extra" \
  "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/${d}#frag" \
  "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/${d}?" \
  "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/${d}?artifactType%ZZ=foo"
do
  if extract_next_referrers_url "$headerless_200" "$d" "$bad_cur" >/dev/null 2>&1; then exit 29; fi
done

extract_final_http_headers "$eof_blank_chunked" >/dev/null || exit 30
out_tab_obs="$(extract_final_http_headers "$tab_obs_trailer")" || exit 31
case "$out_tab_obs" in
  *"Server-Timing:"*) exit 32 ;;
esac
check_referrers_filters_applied "$tab_obs_trailer" "$d" || exit 33
out_tab_next="$(extract_next_referrers_url "$tab_obs_trailer" "$d")" || exit 34
[ -z "$out_tab_next" ] || exit 35

for good_te in "$@"; do
  out_te="$(extract_final_http_headers "$good_te")" || exit 36
  case "$out_te" in
    *"Server-Timing:"*) exit 37 ;;
  esac
  check_referrers_filters_applied "$good_te" "$d" || exit 38
  out_te_next="$(extract_next_referrers_url "$good_te" "$d")" || exit 39
  [ -z "$out_te_next" ] || exit 40
done
`
		bashCheckCtx, bashCheckCancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer bashCheckCancel()
		cmd := newCleanBashCmd(bashCheckCtx,
			"bash", "--noprofile", "--norc", "-c", bashCheck, "bash",
			commonAbs, wantDigest, stubBin, failOdBin, failHexOdBin, emptyOdBin, starOdBin, failAwkBin, nulTrailerHdr,
			missingHdr, corruptHdr, trunc103Hdr,
			delTrailerHdr, sohTrailerHdr, vtContTrailerHdr, nulTrailerHdr,
			bareCREofHdr, noLFEofHdr, cl0StrayHdr, emptyClosedStrayHdr,
			trunc200Hdr, truncHdrBlock, teGzipCommaHdr, teEmptyOnlyHdr,
			teDupCommaHdr, teDupRepeatHdr, teMalformedBeforeHdr, teChunkedParamHdr,
			teUnclosedQuoteHdr, teBadParamHdr, teEmptyParamHdr, teTrailingQuoteHdr, teChunkedNotLastQuotedHdr,
			teGzipQ0ChunkedHdr, teDeflateParamChunkedHdr, teCompressParamChunkedHdr,
			teXGzipParamChunkedHdr, teXCompressParamChunkedHdr, teMixedGZipParamChunkedHdr, teMixedXGzipParamChunkedHdr,
			teQuotesAcrossFieldsHdr, teEmptyTokenValHdr,
			"--",
			cleanObsHdr, linkObsHdr, trailerHdr, headerless200Hdr, eofBlankChunkedHdr, validTabObsTrailerHdr,
			teChunkedCommaHdr, teChunkedCommaSpHdr, teEmptyRepeatHdr, teSparseListHdr,
			teExampleQ0ChunkedHdr, teQuotedCommaChunkedHdr, teQuotedEscChunkedHdr,
			teObsFoldQuoteHdr, teEmptyQuotedHdr, teLarge200kCodingHdr, teLarge200kObsFoldHdr,
		)
		cmd.Env = cleanBashEnv(
			"LC_ALL=en_US.UTF-8",
			"LANG=en_US.UTF-8",
			"REAL_AWK_BIN="+realAwk,
			"FINAL_HDR_AWK_PROG="+finalHdrAwkProg,
			"TMP_CHECK_DIR="+tmpDir,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("pipefail-off / UTF-8 locale helper check failed: err=%v out=%s", err, string(out))
		}
	})
	type awkRunner struct {
		name string
		bin  string
		args []string
	}
	// CI ubuntu-latest runners only run awk engines already installed on the
	// runner (without unpinned apt-get steps) and visibly record absent optional
	// engines via t.Skipf; the full matrix (mawk, gawk, original-awk) runs locally.
	runners := []awkRunner{
		{name: "awk", bin: "awk"},
		{name: "mawk", bin: "mawk"},
		{name: "gawk", bin: "gawk"},
		{name: "gawk-posix", bin: "gawk", args: []string{"--posix"}},
		{name: "gawk-traditional", bin: "gawk", args: []string{"--traditional"}},
		{name: "original-awk", bin: "original-awk"},
	}
	baseRefURL := "https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest
	validHdr := "HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?last=sha256:abcd1234&cursor=a/b>; title=\"a;b\"; rel=\"next\"\n\n"
	wantURL := baseRefURL + "?last=sha256:abcd1234&cursor=a/b"
	relQueryHdr := "HTTP/2 200\nLink: <?page=2>; rel=\"next\"\n\n"
	wantRelURL := baseRefURL + "?page=2"
	emptyRelHdr := "HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?last=next>; rel=\"\"\n\n"
	interps := resolveAwkParityInterpreters(t)
	for _, r := range runners {
		t.Run("awk_posix_"+r.name, func(t *testing.T) {
			resolvedBin, lookErr := exec.LookPath(r.bin)
			if lookErr != nil {
				if r.name == "awk" {
					t.Fatalf("required system awk binary not found in PATH: %v", lookErr)
				}
				if r.bin == "gawk" {
					if interps.gawkErr == nil {
						resolvedBin = interps.gawkBin
						lookErr = nil
					} else if interps.requireGNU {
						t.Fatalf("%s=1 is set, but %s binary not found in PATH (%v)", requireGawkEnv, r.bin, lookErr)
					}
				}
				if lookErr != nil {
					t.Skipf("%s binary not found in PATH (%v); skipping %s POSIX awk checks", r.bin, lookErr, r.name)
				}
			}
			r.bin = resolvedBin
			// runAwkProg runs one awk program over stdin through
			// newBoundedCommand. A timeout or exec.ErrWaitDelay fails this
			// subtest at once, so the fail-open checks below never count a
			// hung awk as the expected rejection.
			runAwkProg := func(label, stdin string, progArgs ...string) (string, error) {
				awkCtx, awkCancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer awkCancel()
				args := append(append([]string(nil), r.args...), progArgs...)
				c := newBoundedCommand(awkCtx, r.bin, args...)
				c.Env = append(os.Environ(), "LC_ALL=C")
				c.Stdin = strings.NewReader(stdin)
				out, err := c.CombinedOutput()
				failIfBoundedCommandTimedOut(awkCtx, t, r.name+" "+label+" awk program", err, out)
				return string(out), err
			}
			runHexCheck := func(hexInput string) error {
				if out, err := runAwkProg("hex pre-check", hexInput, hexAwkProg); err != nil {
					return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
				}
				return nil
			}
			for _, goodHex := range []string{
				" 48 54 54 50 0d 0a 0d 0a\n",
				"   48  54  0D  0A\n",
			} {
				if err := runHexCheck(goodHex); err != nil {
					t.Fatalf("%s hex pre-check rejected valid hex %q: %v", r.name, goodHex, err)
				}
			}
			for _, badHex := range []string{
				"",
				"   \n",
				" 48 00 0a\n",
				" 48 54 0d\n",
				" 48 * 0a\n",
				" 4 0a\n",
				" zz 0a\n",
			} {
				if err := runHexCheck(badHex); err == nil {
					t.Fatalf("%s hex pre-check failed open on %q", r.name, badHex)
				}
			}
			runFinalHdr := func(rawDump string) (string, error) {
				return runAwkProg("final-header", rawDump, finalHdrAwkProg)
			}
			runAwk := func(input, curURL string) (string, error) {
				finalHdrs, err := runFinalHdr(input)
				if err != nil {
					return strings.TrimSpace(finalHdrs), err
				}
				out, err := runAwkProg("next-Link", finalHdrs, "-v", "expected_repo=googlecloudplatform/bq-otel-collector", "-v", "expected_digest="+wantDigest, "-v", "current_url="+curURL, linkAwkProg)
				return strings.TrimSpace(out), err
			}
			got, err := runAwk(validHdr, baseRefURL)
			if err != nil || got != wantURL {
				t.Fatalf("%s failed valid Link header with :/ query chars and quoted semicolon: got=%q err=%v", r.name, got, err)
			}
			gotRel, err := runAwk(relQueryHdr, baseRefURL+"?page=1")
			if err != nil || gotRel != wantRelURL {
				t.Fatalf("%s failed query-relative Link resolution: got=%q err=%v", r.name, gotRel, err)
			}
			// Exact 1-based byte-offset boundary strings sized against each scanner's actual input.
			teEscFval := " ex;q=\"" + strings.Repeat("a", 248) + "\\\"z" + strings.Repeat("b", 3837) + "\\\"w\", chunked"
			if firstBS, lastBS := strings.IndexByte(teEscFval, '\\')+1, strings.LastIndexByte(teEscFval, '\\')+1; firstBS != 256 || lastBS != 4096 {
				t.Fatalf("internal fixture bug: TE escape offsets = (%d, %d), want (256, 4096)", firstBS, lastBS)
			}
			teSplitChunkedFval := " ex;q=\"" + strings.Repeat("a", 4083) + "\", chunked"
			if chunkIdx := strings.Index(teSplitChunkedFval, "chunked") + 1; chunkIdx != 4094 {
				t.Fatalf("internal fixture bug: TE split chunked offset = %d, want 4094", chunkIdx)
			}
			teSplitGzipParamFval := " ex;q=\"" + strings.Repeat("a", 4084) + "\", gzip;q=0, chunked"
			if gzIdx := strings.Index(teSplitGzipParamFval, "gzip") + 1; gzIdx != 4095 {
				t.Fatalf("internal fixture bug: TE split gzip offset = %d, want 4095", gzIdx)
			}
			teEscBad256 := " ex;q=\"" + strings.Repeat("a", 248) + "\\\", chunked"
			teEscBad4096 := " ex;q=\"" + strings.Repeat("a", 4088) + "\\\", chunked"
			teEscEOF4096 := " ex;q=\"" + strings.Repeat("a", 4088) + "\\"
			if strings.IndexByte(teEscBad256, '\\')+1 != 256 || strings.IndexByte(teEscBad4096, '\\')+1 != 4096 || strings.IndexByte(teEscEOF4096, '\\')+1 != 4096 {
				t.Fatalf("internal fixture bug: bad TE backslash offsets mismatch")
			}

			pathPrefix := "/v2/googlecloudplatform/bq-otel-collector/referrers/"
			rawPath255And4096 := pathPrefix + strings.Repeat("p", 254-len(pathPrefix)) + "%2F" + strings.Repeat("q", 3838) + "%2F/../" + wantDigest
			if p1, p2 := strings.Index(rawPath255And4096, "%2F")+1, strings.LastIndex(rawPath255And4096, "%2F")+1; p1 != 255 || p2 != 4096 {
				t.Fatalf("internal fixture bug: rawPath255And4096 %% offsets = (%d, %d), want (255, 4096)", p1, p2)
			}
			rawPath256And4095 := pathPrefix + strings.Repeat("p", 255-len(pathPrefix)) + "%2F" + strings.Repeat("q", 3836) + "%2F/../" + wantDigest
			if p1, p2 := strings.Index(rawPath256And4095, "%2F")+1, strings.LastIndex(rawPath256And4095, "%2F")+1; p1 != 256 || p2 != 4095 {
				t.Fatalf("internal fixture bug: rawPath256And4095 %% offsets = (%d, %d), want (256, 4095)", p1, p2)
			}
			cursor255And4096 := strings.Repeat("c", 254) + "%2F" + strings.Repeat("d", 3838) + "%2Fend"
			atEnc255And4096 := strings.Repeat("a", 254) + "%2F" + strings.Repeat("b", 3838) + "%2Fend"
			atDec255And4096 := strings.Repeat("a", 254) + "/" + strings.Repeat("b", 3838) + "/end"
			cursor256And4095 := strings.Repeat("c", 255) + "%2F" + strings.Repeat("d", 3836) + "%2Fend"
			atEnc256And4095 := strings.Repeat("a", 255) + "%2F" + strings.Repeat("b", 3836) + "%2Fend"
			atDec256And4095 := strings.Repeat("a", 255) + "/" + strings.Repeat("b", 3836) + "/end"
			for _, v := range []struct {
				s     string
				w1    int
				w2    int
				label string
			}{
				{cursor255And4096, 255, 4096, "cursor255And4096"},
				{atEnc255And4096, 255, 4096, "atEnc255And4096"},
				{cursor256And4095, 256, 4095, "cursor256And4095"},
				{atEnc256And4095, 256, 4095, "atEnc256And4095"},
			} {
				if i1, i2 := strings.Index(v.s, "%2F")+1, strings.LastIndex(v.s, "%2F")+1; i1 != v.w1 || i2 != v.w2 {
					t.Fatalf("internal fixture bug: %s %% offsets = (%d, %d), want (%d, %d)", v.label, i1, i2, v.w1, v.w2)
				}
			}
			linkLineValidPrefix := "<?page=2>; foo=\""
			linkLineEscOk := linkLineValidPrefix + strings.Repeat("x", 255-len(linkLineValidPrefix)) + "\\\"z" + strings.Repeat("y", 4095-258) + "\\\"w\"; rel=\"next\""
			linkLineRelPrefix := "<?page=2>; rel=\"next "
			linkLineRelEscOk := linkLineRelPrefix + strings.Repeat("x", 255-len(linkLineRelPrefix)) + "\\az" + strings.Repeat("y", 4095-258) + "\\aw\""
			linkLineRelNextPrefix := "<?page=2>; rel=\"prev "
			linkLineRelNextEsc256 := linkLineRelNextPrefix + strings.Repeat("x", 255-len(linkLineRelNextPrefix)-len(" nex")) + " nex\\t\""
			linkLineRelNextEsc4096 := linkLineRelNextPrefix + strings.Repeat("x", 4095-len(linkLineRelNextPrefix)-len(" nex")) + " nex\\t\""
			if l1, l2 := strings.IndexByte(linkLineEscOk, '\\')+1, strings.LastIndexByte(linkLineEscOk, '\\')+1; l1 != 256 || l2 != 4096 {
				t.Fatalf("internal fixture bug: Link foo escape offsets = (%d, %d), want (256, 4096)", l1, l2)
			}
			if l1, l2 := strings.IndexByte(linkLineRelEscOk, '\\')+1, strings.LastIndexByte(linkLineRelEscOk, '\\')+1; l1 != 256 || l2 != 4096 {
				t.Fatalf("internal fixture bug: Link rel escape offsets = (%d, %d), want (256, 4096)", l1, l2)
			}
			if off := strings.IndexByte(linkLineRelNextEsc256, '\\') + 1; off != 256 || strings.Contains(linkLineRelNextEsc256, "next") {
				t.Fatalf("internal fixture bug: linkLineRelNextEsc256 backslash offset = %d, contains next=%t", off, strings.Contains(linkLineRelNextEsc256, "next"))
			}
			if off := strings.IndexByte(linkLineRelNextEsc4096, '\\') + 1; off != 4096 || strings.Contains(linkLineRelNextEsc4096, "next") {
				t.Fatalf("internal fixture bug: linkLineRelNextEsc4096 backslash offset = %d, contains next=%t", off, strings.Contains(linkLineRelNextEsc4096, "next"))
			}
			linkLineTabEsc256 := linkLineValidPrefix + strings.Repeat("x", 255-len(linkLineValidPrefix)) + "\\\tz\"; rel=\"next\""
			linkLineTabEsc4096 := linkLineValidPrefix + strings.Repeat("x", 4095-len(linkLineValidPrefix)) + "\\\tz\"; rel=\"next\""
			linkLineRelTabEsc4096 := linkLineRelPrefix + strings.Repeat("x", 4095-len(linkLineRelPrefix)) + "\\\tz\""
			if strings.IndexByte(linkLineTabEsc256, '\\')+1 != 256 || strings.IndexByte(linkLineTabEsc4096, '\\')+1 != 4096 || strings.IndexByte(linkLineRelTabEsc4096, '\\')+1 != 4096 {
				t.Fatalf("internal fixture bug: Link tab-escape offsets mismatch")
			}

			for _, goodCase := range []struct {
				name   string
				hdr    string
				curURL string
				want   string
			}{
				{
					name:   "dot_relative_query",
					hdr:    "HTTP/2 200\nLink: <./" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "dot_relative_comma_cursor",
					hdr:    "HTTP/2 200\nLink: <./" + wantDigest + "?cursor=a,b>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?cursor=a,b",
				},
				{
					name:   "parent_referrers_comma_cursor",
					hdr:    "HTTP/2 200\nLink: <../referrers/" + wantDigest + "?cursor=a,b>; rel=\"next\"\n\n",
					curURL: baseRefURL + "?cursor=init,0",
					want:   baseRefURL + "?cursor=a,b",
				},
				{
					name:   "same_authority_network_path",
					hdr:    "HTTP/2 200\nLink: <//ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "dot_segments_in_https_url_with_comma",
					hdr:    "HTTP/2 200\nLink: <https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/../referrers/" + wantDigest + "?cursor=a,b>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?cursor=a,b",
				},
				{
					name:   "valid_pct20_before_dot_dot",
					hdr:    "HTTP/2 200\nLink: <./part%20ok/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "early_hints_103_bad_link_ignored_before_200",
					hdr:    "HTTP/1.1 103 Early Hints\r\nOCI-Filters-Applied: artifactType\r\nLink: </bad>; rel=\"next\"\r\n\r\nHTTP/1.1 200 OK\r\ncontent-type: application/vnd.oci.image.index.v1+json\r\n\r\n",
					curURL: baseRefURL,
					want:   "",
				},
				{
					name:   "continue_100_before_200_valid_link",
					hdr:    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nLink: <?page=2>; rel=\"next\"\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "obs_fold_and_status_text_inside_continuation_preserved",
					hdr:    "HTTP/1.1 200 OK\r\nX-Note: alpha\r\n   HTTP/2 200\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>;\r\n\t rel=\"next\"\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "whitespace_only_continuation_keeps_block_active",
					hdr:    "HTTP/1.1 200 OK\r\nX-Note: alpha\r\n   \r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "single_space_fold_before_link",
					hdr:    "HTTP/1.1 200 OK\r\nX-Fold: alpha\r\n \r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "bare_statusless_headers_with_obs_fold_and_trailing_blanks",
					hdr:    "X-Note: alpha\r\n\t beta\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>;\r\n   rel=\"next\"\r\n\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "dot_prefixed_colon_first_segment_relative",
					hdr:    "HTTP/2 200\nLink: <./1:part/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "second_segment_colon_relative",
					hdr:    "HTTP/2 200\nLink: <part/sub:ok/../../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "harmless_chunked_server_timing_trailer_ignored",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Server-Timing\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;\r\n dur=7\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "redirect_with_harmless_trailer_before_200_with_trailer",
					hdr:    "HTTP/1.1 302 Found\r\nLocation: /other\r\nTransfer-Encoding: chunked\r\nLink: </bad>; rel=\"next\"\r\n\r\nServer-Timing: edge;dur=1\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_gzip_chunked_with_tab_and_obstext_trailer",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, Chunked\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: caf\xe9;\tdur=7\r\n \textra=\xe9\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_folded_multi_te_with_trailer",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding:\r\n chunked\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_chunked_empty_trailer_blanks_at_eof",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_chunked_302_empty_trailer_then_200",
					hdr:    "HTTP/1.1 302 Found\r\nLocation: /next\r\nTransfer-Encoding: chunked\r\n\r\n\r\nHTTP/1.1 200 OK\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http2_and_http3_trailers_without_te",
					hdr:    "HTTP/2.0 302 Found\r\nLocation: /next\r\n\r\nServer-Timing: edge\r\n\r\nHTTP/3 200\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "obs_text_0xe9_in_unrelated_header",
					hdr:    "HTTP/1.1 200 OK\r\nX-Note: caf\xe9\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_te_chunked_trailing_comma_eof_trailer",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_te_chunked_trailing_comma_spaces",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,   \r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_te_chunked_then_empty_te_header",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding:\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_te_sparse_list_gzip_chunked",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: , gzip , , chunked , \r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_te_extension_q0_param_then_chunked",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: example;q=0, chunked\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_te_quoted_comma_param_then_chunked",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: example;mode=\"a,b\", chunked\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_te_quoted_escape_and_bws_param_then_chunked",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: example ; mode = \"a\\\"b,c\\\\d\" ; v=1 , chunked\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_te_obs_fold_quoted_param_then_chunked",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: example;a=\"foo\r\n bar\", chunked\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "http11_te_empty_quoted_param_then_chunked",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: example;mode=\"\", chunked\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "te_exact_256_4096_escaped_quote",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding:" + teEscFval + "\r\nLink: <?page=2>; rel=\"next\"\r\n\r\nServer-Timing: x\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "te_chunked_coding_split_across_4096",
					hdr:    "HTTP/1.1 200 OK\r\nTransfer-Encoding:" + teSplitChunkedFval + "\r\nLink: <?page=2>; rel=\"next\"\r\n\r\nServer-Timing: x\r\n\r\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "link_exact_256_4096_escaped_quote_non_rel",
					hdr:    "HTTP/2 200\nLink: " + linkLineEscOk + "\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "link_exact_256_4096_escaped_quote_rel",
					hdr:    "HTTP/2 200\nLink: " + linkLineRelEscOk + "\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "link_exact_256_escaped_rel_next_final_t",
					hdr:    "HTTP/2 200\nLink: " + linkLineRelNextEsc256 + "\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "link_exact_4096_escaped_rel_next_final_t",
					hdr:    "HTTP/2 200\nLink: " + linkLineRelNextEsc4096 + "\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "link_pct_2f_exact_255_and_4096",
					hdr:    "HTTP/2 200\nLink: <" + rawPath255And4096 + "?cursor=" + cursor255And4096 + "&artifactType=" + atEnc255And4096 + ">; rel=\"next\"\n\n",
					curURL: baseRefURL + "?artifactType=" + atDec255And4096,
					want:   baseRefURL + "?cursor=" + cursor255And4096 + "&artifactType=" + atEnc255And4096,
				},
				{
					name:   "link_pct_2f_exact_256_and_4095",
					hdr:    "HTTP/2 200\nLink: <" + rawPath256And4095 + "?cursor=" + cursor256And4095 + "&artifactType=" + atEnc256And4095 + ">; rel=\"next\"\n\n",
					curURL: baseRefURL + "?artifactType=" + atDec256And4095,
					want:   baseRefURL + "?cursor=" + cursor256And4095 + "&artifactType=" + atEnc256And4095,
				},
				{
					name:   "link_many_clauses_1000",
					hdr:    "HTTP/2 200\nLink: " + strings.Repeat("</v2/other>; rel=\"prev\", ", 999) + "</v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "rfc3986_remove_dot_segments_vectors",
					hdr:    "HTTP/2 200\nLink: </a/b/c/./../../g/../../v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "rfc3986_empty_segment_before_dotdot_resolves",
					hdr:    "HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers//../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "rfc3986_ellipsis_segment_then_dotdot_resolves",
					hdr:    "HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/.../../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "rfc3986_dotted_name_segment_then_dotdot_resolves",
					hdr:    "HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/..a.b/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "rfc3986_pct_encoded_dot_segment_before_dotdot_resolves",
					hdr:    "HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/%2e/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
				{
					name:   "rfc3986_pct_encoded_dotdot_segment_before_dotdot_resolves",
					hdr:    "HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/%2E%2E/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
					curURL: baseRefURL,
					want:   baseRefURL + "?page=2",
				},
			} {
				gotGood, err := runAwk(goodCase.hdr, goodCase.curURL)
				if err != nil || gotGood != goodCase.want {
					t.Errorf("%s failed RFC 3986 case %s: got=%q want=%q err=%v", r.name, goodCase.name, gotGood, goodCase.want, err)
				}
			}
			for _, badHdr := range []string{
				emptyRelHdr,
				"HTTP/2 200\nLink: <?page=2>; rel=\"next\"junk\n\n",
				"HTTP/2 200\nLink: <?page=2>; rel=\"next\" garbage\n\n",
				"HTTP/2 200\nLink: <?page=2>; rel==next\n\n",
				"HTTP/2 200\nLink: <?page=2>; =foo; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <?page=2>; title=\"x\"\n\n",
				"HTTP/2 200\nLink: <?page=2>; rel=\"next;foo\"\n\n",
				"HTTP/2 200\nLink: <?page=2>; rel=\"prev\"; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <?page=2&artifactType=application/spdx+json>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <//evil.example/v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <" + wantDigest + "?cursor=a,b>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <1:part/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <1:foo>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <../other/" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <./" + wantDigest + "?page=2#frag>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <./" + wantDigest + "?page=2&artifactType=application/spdx+json>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <./part%ZZ/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/part%ZZ/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <https://ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/part%ZZ/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <//ghcr.io/v2/googlecloudplatform/bq-otel-collector/referrers/part%2/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <./part%00/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <./part[bad]/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/1.1 200 OK\r\nOCI-Filters-Applied: artifactType\r\nHTTP/2-Custom: foo\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n",
				"HTTP/1.1 200 OK\r\nX-Before: 1\r\nHTTP/2: x\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/vnd.oci.image.index.v1+json\r\n\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n",
				// Resolver trailing-dot, double-slash, ellipsis/dotted name, and percent-encoded dot-segment edges.
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "/.>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "/.?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "/..>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "/extra/..>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "/extra/..?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <./" + wantDigest + "/.?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <./" + wantDigest + "/extra/..?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers//" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/.../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "/...?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/..a/" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/%2e/" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/extra/%2E%2E/" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "/%2e?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "/extra/%2E%2E?page=2>; rel=\"next\"\n\n",
				// Exact window-boundary invalid twins (bytes 255/256/4095/4096).
				"HTTP/1.1 200 OK\r\nTransfer-Encoding:" + teEscBad256 + "\r\nLink: <?page=2>; rel=\"next\"\r\n\r\nServer-Timing: x\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding:" + teEscBad4096 + "\r\nLink: <?page=2>; rel=\"next\"\r\n\r\nServer-Timing: x\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding:" + teEscEOF4096 + "\r\nLink: <?page=2>; rel=\"next\"\r\n\r\nServer-Timing: x\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding:" + teSplitGzipParamFval + "\r\nLink: <?page=2>; rel=\"next\"\r\n\r\nServer-Timing: x\r\n\r\n",
				"HTTP/2 200\nLink: " + linkLineTabEsc256 + "\n\n",
				"HTTP/2 200\nLink: " + linkLineTabEsc4096 + "\n\n",
				"HTTP/2 200\nLink: " + linkLineRelTabEsc4096 + "\n\n",
				"HTTP/2 200\nLink: <" + pathPrefix + strings.Repeat("p", 254-len(pathPrefix)) + "%2Z/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <" + pathPrefix + strings.Repeat("p", 255-len(pathPrefix)) + "%00/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <" + pathPrefix + strings.Repeat("p", 4094-len(pathPrefix)) + "%ZZ/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <" + pathPrefix + strings.Repeat("p", 4095-len(pathPrefix)) + "%00/../" + wantDigest + "?page=2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <?cursor=" + strings.Repeat("c", 254) + "%2Z>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <?cursor=" + strings.Repeat("c", 255) + "%ZZ>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <?cursor=" + strings.Repeat("c", 4094) + "%ZZ>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <?cursor=" + strings.Repeat("c", 4095) + "%00>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <?cursor=" + strings.Repeat("c", 4094) + "%2>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <?cursor=" + strings.Repeat("c", 4095) + "%>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <?artifactType=" + strings.Repeat("a", 4094) + "%2Fend>; rel=\"next\"\n\n",
				"HTTP/2 200\nLink: <?page=2>; rel\n\n",
				"HTTP/2 200\nLink: <?page=2>; rel=\"next " + strings.Repeat("a", 4094) + "\t\"; foo=\"bar\"\n\n",
			} {
				if badOut, err := runAwk(badHdr, baseRefURL); err == nil {
					t.Errorf("%s failed open on invalid/disallowed Link header %q: out=%q", r.name, badHdr, badOut)
				}
			}

			for _, badDump := range []string{
				"",
				"\r\n\r\n",
				"HTTP/1.1 200 OK\r\nOCI-Filters-Applied: artifactType\r\nHTTP/2-Custom: foo\r\n\r\n",
				"HTTP/1.1 200 OK\r\nOCI-Filters-Applied: artifactType\r\nHTTP/2: x\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/vnd.oci.image.index.v1+json\r\n\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/vnd.oci.image.index.v1+json\r\n\r\nOCI-Filters-Applied: artifactType\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nServer-Timing: x\r\nlInK:\r\n </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nOcI-FiLtErS-aPpLiEd:\r\n artifactType\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nServer-Timing: x\r\nHTTP/1.1 200 OK\r\nX-B: 2\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nServer-Timing: x\r\n\r\nServer-Timing: y\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\n orphan\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\nHTTP/2: x\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\nHTTP/2-Custom: foo\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\nNotATrailer\r\n",
				"HTTP/1.1 200 OK\r\nX-Met\rric: v\r\n\r\n",
				"HTTP/1.1 200 OK\r\nX-Note: a\rb\r\n\r\n",
				"HTTP/1.1 200 OK\r\nX-Note: v\r\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\nServer-Timing: a\rb\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\nServer-Timing: a\x7fb\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\nServer-Timing: ok\r\nX-Tr: \x01bad\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\nServer-Timing: ok\r\n \x0bcont\r\n\r\n",
				"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/2 200\r\nX-A: 1\r\n\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/2 204\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/2 304\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 103 Early Hints\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n",
				"HTTP/1.1 100 Continue\r\n\r\n",
				"HTTP/1.1 103 Early Hints\r\nX: 1\r\n\r\nServer-Timing: x\r\n\r\nHTTP/1.1 200 OK\r\nX-Ok: 1\r\n\r\n",
				"HTTP/2 200\r\n  leading-fold: bad\r\nX-Ok: 1\r\n\r\n",
				"HTTP/2 200\r\n   \r\nX-Ok: 1\r\n\r\n",
				"HTTP/2 200\r\nNotAHeaderLine\r\n\r\n",
				"HTTP/2 200\r\nX-Ok: 1\r\n\r\nNotAStatusLine\r\n",
				"X-First: 1\r\n\r\nLink: </v2/ok>; rel=\"next\"\r\n",
				"X-First: 1\r\n\r\nServer-Timing: origin;dur=7\r\n",
				"X-First: 1\r\n\r\nHTTP/2 200\r\nX-Second: 2\r\n",
				"HTTP/1.1 100 Continue\r\nHTTP/1.1 200 OK\r\n\r\n",
				"HTTP/2 200\r\n",
				"HTTP/1.1 200 OK\r\nX-Foo: bar\r\n",
				"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip,\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: , ,\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: Chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: bad coding, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked;q=1\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: example;mode=\"unclosed, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: example;badparam, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: example;, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: example;mode=\"a\"trailing, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, example;mode=\"a,b\"\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: ;q=1, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: example;mode=, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: example;a=\"foo\r\nTransfer-Encoding: bar\", chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip;q=0, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: deflate;level=1, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: compress;v=1, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: x-gzip;q=0, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: x-compress;v=1, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: GZip;q=0, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: X-Gzip;level=1, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: DeFlAtE;q=1, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: CoMpReSs;q=1, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: X-CoMpReSs;q=1, chunked\r\nX-A: 1\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
			} {
				if out, err := runFinalHdr(badDump); err == nil {
					t.Fatalf("%s extract_final_http_headers failed open on corrupt dump %q: out=%q", r.name, badDump, out)
				}
			}
			// Decreasing-length 64-chunk carry-stack regressions (4159 down to 4096 bytes)
			// with distinct markers per chunk and exact full-output assertions.
			var decObsRaw, decObsWant strings.Builder
			decObsRaw.WriteString("HTTP/2 200\r\nX-Dec: head")
			decObsWant.WriteString("X-Dec: head")
			var decLinkRel, decLinkCurEnc, decLinkAtEnc, decLinkAtDec strings.Builder
			decLinkRel.WriteString("next")
			for idx := range 64 {
				chunkLen := 4159 - idx
				prefix := fmt.Sprintf(" D%02d", idx)
				suffix := fmt.Sprintf("E%02d", idx)
				body := strings.Repeat(string(rune('a'+(idx%26))), chunkLen-len(prefix)-len(suffix))
				foldedPiece := prefix + body + suffix
				decObsRaw.WriteString("\r\n" + foldedPiece)
				decObsWant.WriteString(foldedPiece)

				tokPrefix := fmt.Sprintf("r%02d", idx)
				tokSuffix := fmt.Sprintf("z%02d", idx)
				tokBody := strings.Repeat(string(rune('a'+(idx%26))), chunkLen-len(tokPrefix)-len(tokSuffix)-len(" \\"))
				decLinkRel.WriteString(" \\" + " " + tokPrefix + tokBody + tokSuffix)

				curBody := strings.Repeat(string(rune('a'+(idx%26))), chunkLen-len(tokPrefix)-len(tokSuffix)-3)
				decLinkCurEnc.WriteString("%20" + tokPrefix + curBody + tokSuffix)
				if idx < 16 {
					// Keep curURL under Linux MAX_ARG_STRLEN (128 KiB) for -v current_url=... while still exercising >4096 decreasing chunks in pct_decode.
					decLinkAtEnc.WriteString("%2F" + tokPrefix + curBody + tokSuffix)
					decLinkAtDec.WriteString("/" + tokPrefix + curBody + tokSuffix)
				}
			}
			decObsRaw.WriteString("\r\n\r\n")
			decObsWant.WriteString("\n")
			if gotDecObs, err := runFinalHdr(decObsRaw.String()); err != nil || gotDecObs != decObsWant.String() {
				t.Errorf("%s 64_decreasing_chunks_obs_fold mismatch: err=%v len=(%d vs %d)", r.name, err, len(gotDecObs), decObsWant.Len())
			}
			decLinkCur := baseRefURL + "?artifactType=start" + decLinkAtDec.String()
			decLinkQuery := "?cursor=" + decLinkCurEnc.String() + "&artifactType=start" + decLinkAtEnc.String()
			decLinkWant := baseRefURL + decLinkQuery
			decLinkHdr := "HTTP/2 200\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + decLinkQuery + ">; rel=\"" + decLinkRel.String() + "\"\r\n\r\n"
			if gotDecLink, err := runAwk(decLinkHdr, decLinkCur); err != nil || gotDecLink != decLinkWant {
				t.Errorf("%s 64_decreasing_chunks_link_buffer mismatch: err=%v len=(%d vs %d)", r.name, err, len(gotDecLink), len(decLinkWant))
			}

			// Verify linear scaling (4N vs N) and exact output with distinct boundary markers
			// across TE/obs-fold/Link/pct_decode using per-case t.Errorf so one slow or failing
			// case never masks remaining cases or checks in the subtest.
			checkLinearCase := func(name string, build func(n int) (hdr, curURL, wantOut string), smallN, largeN int, wantErr bool) {
				runOnce := func(n int) (time.Duration, bool) {
					hdr, curURL, wantOut := build(n)
					start := time.Now()
					gotOut, err := runAwk(hdr, curURL)
					elapsed := time.Since(start)
					if wantErr {
						if err == nil {
							t.Errorf("%s %s (n=%d) failed open on invalid input: out=%q", r.name, name, n, gotOut)
							return elapsed, false
						}
					} else if err != nil || gotOut != wantOut {
						t.Errorf("%s %s (n=%d) = (len=%d, %v), want exact match len=%d", r.name, name, n, len(gotOut), err, len(wantOut))
						return elapsed, false
					}
					return elapsed, true
				}
				const maxLargeWall = 15 * time.Second
				// Floor denominator at 50ms to absorb awk process-spawn jitter; with a 9.0x
				// ratio threshold, scaling failures trigger above ~450ms on the 4N run.
				// Hosted GitHub macos-latest arm64 (BWK awk 20200816) measured
				// obs_fold_te_then_chunked 3.33x (150ms -> 500ms),
				// link_remove_dot_segments_60k 5.42x (61ms -> 331ms), and
				// link_rel_quoted_tokens 6.08x (90ms -> 549ms) prior to combining
				// duplicate rel splitting in record_rel_param (leaving >= ~2.9x-5.7x
				// headroom under the 9.0x gate, and ~3.4x-4.9x on local original-awk).
				const minScaleFloor = 50 * time.Millisecond
				const maxScalingRatio = 9.0
				evalPair := func(dSmall, dLarge time.Duration) (ceilingHit, scalingHit bool, floor time.Duration, ratio float64) {
					floor = max(dSmall, minScaleFloor)
					ratio = float64(dLarge) / float64(floor)
					ceilingHit = dLarge > maxLargeWall
					scalingHit = ratio > maxScalingRatio
					return ceilingHit, scalingHit, floor, ratio
				}
				dSmall1, okSmall := runOnce(smallN)
				dLarge1, okLarge := runOnce(largeN)
				if !okSmall || !okLarge {
					return
				}
				ceil1, scale1, fl1, rat1 := evalPair(dSmall1, dLarge1)
				t.Logf("%s %s: run1=(N=%d:%v -> 4N=%d:%v, %.2fx vs floor %v)",
					r.name, name, smallN, dSmall1, largeN, dLarge1, rat1, fl1)
				if !ceil1 && !scale1 {
					return
				}
				// Re-run a separate (N, 4N) pair so transient load only triggers a retry and ratios never mix runs.
				dSmall2, okSmall2 := runOnce(smallN)
				dLarge2, okLarge2 := runOnce(largeN)
				if !okSmall2 || !okLarge2 {
					return
				}
				ceil2, scale2, fl2, rat2 := evalPair(dSmall2, dLarge2)
				t.Logf("%s %s retry: run2=(N=%d:%v -> 4N=%d:%v, %.2fx vs floor %v)",
					r.name, name, smallN, dSmall2, largeN, dLarge2, rat2, fl2)
				switch {
				case ceil1 && ceil2:
					t.Errorf("%s %s exceeded %v wall-clock ceiling on consecutive runs: run1=(N=%d:%v, 4N=%d:%v) run2=(N=%d:%v, 4N=%d:%v)",
						r.name, name, maxLargeWall, smallN, dSmall1, largeN, dLarge1, smallN, dSmall2, largeN, dLarge2)
				case scale1 && scale2:
					t.Errorf("%s %s exceeded %.1fx paired 4N/N scaling threshold on consecutive runs: run1=(%v -> %v, %.2fx vs floor %v) run2=(%v -> %v, %.2fx vs floor %v)",
						r.name, name, maxScalingRatio, dSmall1, dLarge1, rat1, fl1, dSmall2, dLarge2, rat2, fl2)
				case (ceil1 || scale1) && (ceil2 || scale2):
					t.Errorf("%s %s failed runtime bounds across consecutive pairs: run1=(N:%v, 4N:%v, ceil=%t scale=%.2fx) run2=(N:%v, 4N:%v, ceil=%t scale=%.2fx)",
						r.name, name, dSmall1, dLarge1, ceil1, rat1, dSmall2, dLarge2, ceil2, rat2)
				}
			}

			distinctObsFold := func(n int) string {
				var sb strings.Builder
				sb.Grow(n*6 + 64)
				sb.WriteString("example;q=\"start")
				for i := range n {
					if i%1000 == 0 || i == n-1 {
						fmt.Fprintf(&sb, "\r\n F%06d", i)
					} else {
						sb.WriteString("\r\n b")
					}
				}
				sb.WriteString("\r\n fend\", chunked")
				return sb.String()
			}
			markedSeq := func(prefix, mid, suffix, fill string, n int) string {
				half := n / 2
				return prefix + strings.Repeat(fill, half) + mid + strings.Repeat(fill, n-half) + suffix
			}
			teHdr := func(te, tag string) string {
				return "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + te + "\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=" + tag + ">; rel=\"next\"\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n"
			}

			checkLinearCase("coding_token_then_chunked", func(n int) (string, string, string) {
				te := markedSeq("cstart", "CMID", "cend", "a", n) + ", chunked"
				return teHdr(te, "coding"), baseRefURL, baseRefURL + "?page=coding"
			}, 50000, 200000, false)
			checkLinearCase("unquoted_param_value_then_chunked", func(n int) (string, string, string) {
				te := "example;p=" + markedSeq("ustart", "UMID", "uend", "b", n) + ", chunked"
				return teHdr(te, "uval"), baseRefURL, baseRefURL + "?page=uval"
			}, 20000, 80000, false)
			checkLinearCase("param_name_then_chunked", func(n int) (string, string, string) {
				te := "example;" + markedSeq("pstart", "PMID", "pend", "n", n) + "=1, chunked"
				return teHdr(te, "pname"), baseRefURL, baseRefURL + "?page=pname"
			}, 20000, 80000, false)
			checkLinearCase("quoted_param_value_then_chunked", func(n int) (string, string, string) {
				te := "example;q=\"" + markedSeq("qstart", `Q\"MID`, "qend", "q", n) + "\", chunked"
				return teHdr(te, "qval"), baseRefURL, baseRefURL + "?page=qval"
			}, 20000, 80000, false)
			checkLinearCase("obs_fold_te_then_chunked", func(n int) (string, string, string) {
				return teHdr(distinctObsFold(n), "obs"), baseRefURL, baseRefURL + "?page=obs"
			}, 50000, 200000, false)
			checkLinearCase("invalid_200k_coding_empty_param_rejected", func(n int) (string, string, string) {
				te := markedSeq("badstart", "BMID", "badend", "a", n) + ";, chunked"
				return teHdr(te, "bad"), baseRefURL, ""
			}, 50000, 200000, true)

			checkLinearCase("link_non_rel_quoted_param", func(n int) (string, string, string) {
				hdr := "HTTP/2 200\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2&tag=nonrel>; foo=\"" + markedSeq("fstart", `F\"MID`, "fend", "x", n) + "\"; rel=\"next\"\r\n\r\n"
				return hdr, baseRefURL, baseRefURL + "?page=2&tag=nonrel"
			}, 50000, 200000, false)
			checkLinearCase("link_rel_quoted_tokens", func(n int) (string, string, string) {
				reps := n / 4
				half := reps / 2
				rel := "next tstart " + strings.Repeat("ext ", half) + "tmid " + strings.Repeat("ext ", reps-half) + "tend"
				hdr := "HTTP/2 200\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2&tag=reltok>; rel=\"" + rel + "\"\r\n\r\n"
				return hdr, baseRefURL, baseRefURL + "?page=2&tag=reltok"
			}, 50000, 200000, false)
			checkLinearCase("link_rel_quoted_escapes", func(n int) (string, string, string) {
				pairs := n / 2
				half := pairs / 2
				rel := `next \E\0 ` + strings.Repeat(`\e`, half) + ` \M\1 ` + strings.Repeat(`\e`, pairs-half) + ` \Z\9`
				hdr := "HTTP/2 200\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2&tag=relesc>; rel=\"" + rel + "\"\r\n\r\n"
				return hdr, baseRefURL, baseRefURL + "?page=2&tag=relesc"
			}, 25000, 100000, false)
			checkLinearCase("link_pct_decode_query", func(n int) (string, string, string) {
				pairs := n / 4
				half := pairs / 2
				cursor := "c0" + strings.Repeat("%20x", half) + "%2Fmid%2F" + strings.Repeat("%20y", pairs-half) + "cend"
				atEnc := "t0" + strings.Repeat("%41x", half) + "%2Fmid%2F" + strings.Repeat("%41y", pairs-half) + "tend"
				atDec := "t0" + strings.Repeat("Ax", half) + "/mid/" + strings.Repeat("Ay", pairs-half) + "tend"
				q := "?cursor=" + cursor + "&artifactType=" + atEnc
				hdr := "HTTP/2 200\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + q + ">; rel=\"next\"\r\n\r\n"
				return hdr, baseRefURL + "?artifactType=" + atDec, baseRefURL + q
			}, 50000, 200000, false)
			checkLinearCase("link_non_rel_closed_quote_after_rel", func(n int) (string, string, string) {
				hdr := "HTTP/2 200\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2&tag=closed>; rel=\"next\"; foo=\"" + markedSeq("ustart", `U\"MID`, "uend", "x", n) + "\"\r\n\r\n"
				return hdr, baseRefURL, baseRefURL + "?page=2&tag=closed"
			}, 50000, 200000, false)
			checkLinearCase("invalid_200k_link_non_rel_unclosed_quote", func(n int) (string, string, string) {
				hdr := "HTTP/2 200\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers/" + wantDigest + "?page=2&tag=open>; rel=\"next\"; foo=\"" + markedSeq("ustart", "UMID", "uend", "x", n) + "\r\n\r\n"
				return hdr, baseRefURL, ""
			}, 50000, 200000, true)
			checkLinearCase("link_remove_dot_segments_60k", func(n int) (string, string, string) {
				hdr := "HTTP/2 200\r\nLink: </v2/googlecloudplatform/bq-otel-collector/referrers" + strings.Repeat("/x/..", n) + "/" + wantDigest + "?page=2>; rel=\"next\"\r\n\r\n"
				return hdr, baseRefURL, baseRefURL + "?page=2"
			}, 15000, 60000, false)

			// Exact coalesced output verification across >4096-byte obs-fold boundary markers.
			var markFoldRaw, markFoldWant strings.Builder
			markFoldRaw.WriteString("HTTP/2 200\r\nX-Marked: M00")
			markFoldWant.WriteString("X-Marked: M00")
			for i := range 20000 {
				if i%4096 == 0 || i == 19999 {
					seg := fmt.Sprintf(" [B%05d]", i)
					markFoldRaw.WriteString("\r\n" + seg)
					markFoldWant.WriteString(seg)
				} else {
					markFoldRaw.WriteString("\r\n k")
					markFoldWant.WriteString(" k")
				}
			}
			markFoldRaw.WriteString("\r\n\r\n")
			markFoldWant.WriteString("\n")
			if gotMarked, err := runFinalHdr(markFoldRaw.String()); err != nil || gotMarked != markFoldWant.String() {
				t.Errorf("%s marked obs-fold exact coalesced output mismatch: err=%v len=(%d vs %d)", r.name, err, len(gotMarked), markFoldWant.Len())
			}
			if gotEOF, err := runFinalHdr("X-Fold: a\r\n\t\r\n \r\n\tb\r\n"); err != nil || gotEOF != "X-Fold: a   b\n" {
				t.Fatalf("%s statusless EOF obs-fold = (%q, %v), want %q", r.name, gotEOF, err, "X-Fold: a   b\n")
			}
			if gotEmptyHdrs, err := runFinalHdr("HTTP/2 200\r\n\r\n"); err != nil || strings.TrimSpace(gotEmptyHdrs) != "" {
				t.Fatalf("%s extract_final_http_headers on headerless 200 = (%q, %v), want empty nil", r.name, gotEmptyHdrs, err)
			}
			if gotTrHdrs, err := runFinalHdr("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Server-Timing\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;\r\n dur=7\r\n\r\n"); err != nil || !strings.Contains(gotTrHdrs, "Docker-Content-Digest: "+wantDigest) || strings.Contains(gotTrHdrs, "Server-Timing: origin") {
				t.Fatalf("%s harmless trailer test = (%q, %v), want digest without trailer leak", r.name, gotTrHdrs, err)
			}
			if gotTrEOF, err := runFinalHdr("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n"); err != nil || !strings.Contains(gotTrEOF, "Docker-Content-Digest: "+wantDigest) || strings.Contains(gotTrEOF, "Server-Timing: origin") {
				t.Fatalf("%s LF-terminated trailer EOF test = (%q, %v), want digest without trailer leak", r.name, gotTrEOF, err)
			}

			runDigestAwk := func(input string) (string, error) {
				finalHdrs, err := runFinalHdr(input)
				if err != nil {
					return strings.TrimSpace(finalHdrs), err
				}
				out, err := runAwkProg("Docker-Content-Digest", finalHdrs, digestAwkProg)
				return strings.TrimSpace(out), err
			}
			for _, goodDig := range []string{
				"HTTP/2 200\nDocker-Content-Digest: " + wantDigest + "\n\n",
				"HTTP/1.1 103 Early Hints\r\nDocker-Content-Digest: sha256:" + strings.Repeat("9", 64) + "\r\n\r\nHTTP/1.1 200 OK\r\ndocker-content-digest: " + wantDigest + "\r\n\r\n",
				"HTTP/1.1 200 OK\r\nDocker-Content-Digest:\r\n  " + wantDigest + "\r\n\r\n",
				"HTTP/1.1 200 OK\r\nX-Note: caf\xe9\r\nTransfer-Encoding: chunked\r\nTrailer: Server-Timing\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nServer-Timing: origin;dur=7\r\n\r\n",
			} {
				if gotD, err := runDigestAwk(goodDig); err != nil || gotD != wantDigest {
					t.Fatalf("%s failed Docker-Content-Digest parse for %q: got=%q want=%q err=%v", r.name, goodDig, gotD, wantDigest, err)
				}
			}
			for _, badDig := range []string{
				"HTTP/1.1 103 Early Hints\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\nHTTP/1.1 200 OK\r\ncontent-type: application/vnd.oci.image.index.v1+json\r\n\r\n",
				"HTTP/2 200\nDocker-Content-Digest: " + wantDigest + "\nDocker-Content-Digest: sha256:" + strings.Repeat("9", 64) + "\n\n",
				"HTTP/2 200\nDocker-Content-Digest:\n\n",
				"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\ncontent-type: application/vnd.oci.image.index.v1+json\r\n\r\nDocker-Content-Digest: " + wantDigest + "\r\n\r\n",
			} {
				if gotD, err := runDigestAwk(badDig); err == nil {
					t.Fatalf("%s Docker-Content-Digest failed open on %q: got=%q", r.name, badDig, gotD)
				}
			}

			runFilterAwk := func(input string) (string, error) {
				finalHdrs, err := runFinalHdr(input)
				if err != nil {
					return strings.TrimSpace(finalHdrs), err
				}
				out, err := runAwkProg("OCI-Filters-Applied", finalHdrs, filtersAwkProg)
				return strings.TrimSpace(out), err
			}
			for _, cleanHdr := range []string{
				"HTTP/2 200\ncontent-type: application/vnd.oci.image.index.v1+json\n\n",
				"HTTP/1.1 103 Early Hints\r\nOCI-Filters-Applied: artifactType\r\nLink: </bad>; rel=\"next\"\r\n\r\nHTTP/1.1 200 OK\r\ncontent-type: application/vnd.oci.image.index.v1+json\r\n\r\n",
				"HTTP/1.1 200 OK\r\nX-Note: caf\xe9\r\nTransfer-Encoding: chunked\r\nTrailer: Server-Timing\r\n\r\nServer-Timing: origin;\r\n dur=7\r\n\r\n",
			} {
				if gotF, err := runFilterAwk(cleanHdr); err != nil || gotF != "" {
					t.Fatalf("%s filters check on clean final block %q = (%q, %v), want empty nil", r.name, cleanHdr, gotF, err)
				}
			}
			for _, fltHdr := range []string{
				"HTTP/2 200\nOCI-Filters-Applied: artifactType\n\n",
				"HTTP/2 200\noci-filters-applied: artifactType\n\n",
				"HTTP/2 200\nOCI-Filters-Applied:\n\n",
				"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nOCI-Filters-Applied: artifactType\r\n\r\n",
				"HTTP/1.1 200 OK\r\nX-Note: alpha\r\n   \r\nOCI-Filters-Applied:\r\n   artifactType\r\n\r\n",
				"HTTP/1.1 200 OK\r\nX-Fold: alpha\r\n \r\nOCI-Filters-Applied: artifactType\r\n\r\n",
			} {
				if gotF, err := runFilterAwk(fltHdr); err != nil || gotF == "" {
					t.Fatalf("%s failed to detect %q: got=%q err=%v", r.name, fltHdr, gotF, err)
				}
			}
		})
	}
}

func TestAwkParityInterpreterSelection(t *testing.T) {
	for _, tc := range []struct {
		out  string
		want awkFlavor
	}{
		{out: "GNU Awk 5.3.0, API 4.0, PMA-867", want: awkFlavorGNU},
		{out: "mawk 1.3.4 20240123", want: awkFlavorMawk},
		{out: "awk version 20200816", want: awkFlavorBWK},
		{out: "busybox awk", want: awkFlavorUnknown},
	} {
		if got := classifyAwkVersionOutput(tc.out); got != tc.want {
			t.Fatalf("classifyAwkVersionOutput(%q) = %v, want %v", tc.out, got, tc.want)
		}
	}

	gawkPath := "/usr/bin/gawk"
	bwkPath := "/usr/bin/original-awk"
	awkPath := "/usr/bin/awk"

	for _, tc := range []struct {
		name     string
		interps  awkParityInterpreters
		scope    awkParityScope
		wantBins []string
		wantSkip bool
		wantErr  bool
	}{
		{
			name:     "gawk only succeeds when present",
			interps:  awkParityInterpreters{awkBin: awkPath, gawkBin: gawkPath, requireGNU: true},
			scope:    awkScopeGawkOnly,
			wantBins: []string{gawkPath},
		},
		{
			name:     "gawk only skips without env requirement",
			interps:  awkParityInterpreters{awkBin: awkPath, gawkErr: errors.New("missing"), requireGNU: false},
			scope:    awkScopeGawkOnly,
			wantSkip: true,
		},
		{
			name:    "gawk only fails closed when REPOCHECK_REQUIRE_GAWK=1",
			interps: awkParityInterpreters{awkBin: awkPath, gawkErr: errors.New("missing"), requireGNU: true},
			scope:   awkScopeGawkOnly,
			wantErr: true,
		},
		{
			name:     "bwk_or_gawk runs both when both present",
			interps:  awkParityInterpreters{awkBin: awkPath, gawkBin: gawkPath, bwkBin: bwkPath, requireGNU: true},
			scope:    awkScopeBWKOrGawk,
			wantBins: []string{gawkPath, bwkPath},
		},
		{
			name:     "bwk_or_gawk falls back to bwk when gawk absent without env",
			interps:  awkParityInterpreters{awkBin: awkPath, gawkErr: errors.New("missing"), bwkBin: bwkPath, requireGNU: false},
			scope:    awkScopeBWKOrGawk,
			wantBins: []string{bwkPath},
		},
		{
			name:    "bwk_or_gawk fails closed when REPOCHECK_REQUIRE_GAWK=1 even if bwk present",
			interps: awkParityInterpreters{awkBin: awkPath, gawkErr: errors.New("missing"), bwkBin: bwkPath, requireGNU: true},
			scope:   awkScopeBWKOrGawk,
			wantErr: true,
		},
		{
			name:     "bwk_or_gawk skips when neither gawk nor bwk present",
			interps:  awkParityInterpreters{awkBin: awkPath, gawkErr: errors.New("missing"), requireGNU: false},
			scope:    awkScopeBWKOrGawk,
			wantSkip: true,
		},
		{
			name:     "portable runs default awk",
			interps:  awkParityInterpreters{awkBin: awkPath},
			scope:    awkScopePortable,
			wantBins: []string{awkPath},
		},
		{
			name:     "portable skips when default awk missing",
			interps:  awkParityInterpreters{awkLookErr: errors.New("missing")},
			scope:    awkScopePortable,
			wantSkip: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bins, skip, err := selectAwkParityBins(tc.interps, tc.scope)
			if (err != nil) != tc.wantErr {
				t.Fatalf("selectAwkParityBins err = %v, wantErr=%v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if (skip != "") != tc.wantSkip {
				t.Fatalf("selectAwkParityBins skip = %q, wantSkip=%v", skip, tc.wantSkip)
			}
			if !slices.Equal(bins, tc.wantBins) {
				t.Fatalf("selectAwkParityBins bins = %v, want %v", bins, tc.wantBins)
			}
		})
	}

	if runtime.GOOS != "windows" {
		writeShim := func(t *testing.T, dir, name, versionText string) string {
			t.Helper()
			p := filepath.Join(dir, name)
			body := "#!/bin/sh\nprintf '%s\\n' '" + versionText + "'\n"
			if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
				t.Fatal(err)
			}
			return p
		}

		t.Run("PATH missing gawk fails closed under REPOCHECK_REQUIRE_GAWK=1", func(t *testing.T) {
			shimDir := t.TempDir()
			awkShim := writeShim(t, shimDir, "awk", "awk version 20200816")
			t.Setenv("PATH", shimDir)
			t.Setenv(requireGawkEnv, "1")
			interps := resolveAwkParityInterpreters(t)
			if interps.awkFlavor != awkFlavorBWK || interps.gawkErr == nil {
				t.Fatalf("unexpected resolved interpreters: %+v", interps)
			}
			if _, _, err := selectAwkParityBins(interps, awkScopeGawkOnly); err == nil {
				t.Fatal("expected fail-closed error for awkScopeGawkOnly when gawk is missing")
			}
			if _, _, err := selectAwkParityBins(interps, awkScopeBWKOrGawk); err == nil {
				t.Fatal("expected fail-closed error for awkScopeBWKOrGawk when gawk is missing")
			}
			t.Setenv(requireGawkEnv, "")
			interpsNoReq := resolveAwkParityInterpreters(t)
			bins, skip, err := selectAwkParityBins(interpsNoReq, awkScopeBWKOrGawk)
			if err != nil || skip != "" || !slices.Equal(bins, []string{awkShim}) {
				t.Fatalf("expected BWK fallback without REPOCHECK_REQUIRE_GAWK, got bins=%v skip=%q err=%v", bins, skip, err)
			}
		})

		t.Run("PATH with gawk and original-awk selects both under REPOCHECK_REQUIRE_GAWK=1", func(t *testing.T) {
			shimDir := t.TempDir()
			writeShim(t, shimDir, "awk", "mawk 1.3.4 20240123")
			gawkShim := writeShim(t, shimDir, "gawk", "GNU Awk 5.3.0")
			origShim := writeShim(t, shimDir, "original-awk", "awk version 20200816")
			t.Setenv("PATH", shimDir)
			t.Setenv(requireGawkEnv, "1")
			interps := resolveAwkParityInterpreters(t)
			bins, skip, err := selectAwkParityBins(interps, awkScopeBWKOrGawk)
			if err != nil || skip != "" || !slices.Equal(bins, []string{gawkShim, origShim}) {
				t.Fatalf("got bins=%v skip=%q err=%v, want [%s %s]", bins, skip, err, gawkShim, origShim)
			}
		})

		t.Run("PATH where default awk is GNU Awk satisfies REPOCHECK_REQUIRE_GAWK=1", func(t *testing.T) {
			shimDir := t.TempDir()
			awkShim := writeShim(t, shimDir, "awk", "GNU Awk 5.3.0")
			t.Setenv("PATH", shimDir)
			t.Setenv(requireGawkEnv, "1")
			interps := resolveAwkParityInterpreters(t)
			bins, skip, err := selectAwkParityBins(interps, awkScopeGawkOnly)
			if err != nil || skip != "" || !slices.Equal(bins, []string{awkShim}) {
				t.Fatalf("got bins=%v skip=%q err=%v, want [%s]", bins, skip, err, awkShim)
			}
		})

		t.Run("awk --version non-zero exit does not fail test and keeps portable awk", func(t *testing.T) {
			shimDir := t.TempDir()
			awkShim := filepath.Join(shimDir, "awk")
			if err := os.WriteFile(awkShim, []byte("#!/bin/sh\necho 'awk: unknown option --version' >&2\nexit 1\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", shimDir)
			t.Setenv(requireGawkEnv, "")
			interps := resolveAwkParityInterpreters(t)
			if interps.awkFlavor != awkFlavorUnknown {
				t.Fatalf("awkFlavor = %v, want %v on exit-1 --version", interps.awkFlavor, awkFlavorUnknown)
			}
			bins, skip, err := selectAwkParityBins(interps, awkScopePortable)
			if err != nil || skip != "" || !slices.Equal(bins, []string{awkShim}) {
				t.Fatalf("portable scope got bins=%v skip=%q err=%v, want [%s]", bins, skip, err, awkShim)
			}
		})

		assertAwkVersionProbeTimesOutAfterPID := func(t *testing.T, pidFile string) {
			t.Helper()
			const (
				startupTimeout = 10 * time.Second
				probeTimeout   = 15 * time.Second
				drainTimeout   = 5 * time.Second
				waitDelay      = 100 * time.Millisecond
				pollInterval   = 5 * time.Millisecond
			)
			probeCtx, cancel := context.WithTimeout(t.Context(), probeTimeout)
			done := startFatalCapture(t, func(tb testing.TB) {
				_ = resolveAwkParityInterpretersWithContext(probeCtx, tb, probeTimeout, waitDelay)
			})
			awaitDone := func(wait time.Duration) (fatalCaptureResult, bool) {
				timer := time.NewTimer(wait)
				defer timer.Stop()
				select {
				case res := <-done:
					return res, true
				case <-timer.C:
					return fatalCaptureResult{}, false
				}
			}
			drained := false
			defer func() {
				cancel()
				if !drained {
					if _, ok := awaitDone(drainTimeout); !ok {
						t.Errorf("awk --version probe goroutine did not exit within %v after cancel", drainTimeout)
					}
				}
			}()

			startupDeadline := time.NewTimer(startupTimeout)
			defer startupDeadline.Stop()
			ticker := time.NewTicker(pollInterval)
			defer ticker.Stop()

			pid := 0
			for pid <= 0 {
				select {
				case res := <-done:
					drained = true
					t.Fatalf("awk --version probe exited before recording positive PID at %s: fatalled=%v msg=%q",
						pidFile, res.fatalled, res.msg)
				case <-startupDeadline.C:
					cancel()
					res, ok := awaitDone(drainTimeout)
					drained = true
					if !ok {
						t.Fatalf("timed out after %v waiting for positive PID at %s (probe did not exit within %v after cancel)",
							startupTimeout, pidFile, drainTimeout)
					}
					t.Fatalf("timed out after %v waiting for positive PID at %s: fatalled=%v msg=%q",
						startupTimeout, pidFile, res.fatalled, res.msg)
				case <-ticker.C:
					raw, err := os.ReadFile(pidFile)
					if err != nil {
						continue
					}
					parsed, perr := strconv.Atoi(strings.TrimSpace(string(raw)))
					if perr == nil && parsed > 0 {
						pid = parsed
					}
				}
			}

			cancelAt := time.Now()
			cancel()
			res, ok := awaitDone(drainTimeout)
			drained = true
			if !ok {
				t.Fatalf("awk --version probe did not exit within %v after cancel for PID %d", drainTimeout, pid)
			}
			teardownElapsed := time.Since(cancelAt)
			if teardownElapsed >= 3*time.Second {
				t.Fatalf("got teardownElapsed=%v after cancel for PID %d, want < 3s", teardownElapsed, pid)
			}
			if !errors.Is(probeCtx.Err(), context.Canceled) {
				t.Fatalf("got probeCtx.Err()=%v after PID %d, want %v", probeCtx.Err(), pid, context.Canceled)
			}
			if !res.fatalled || !strings.Contains(res.msg, "awk --version probe timed out or was canceled") {
				t.Fatalf("got fatalled=%v msg=%q after PID %d, want loud Fatalf on awk --version timeout",
					res.fatalled, res.msg, pid)
			}
		}

		t.Run("awk --version timeout fails loudly instead of silently skipping parity", func(t *testing.T) {
			exe, err := os.Executable()
			if err != nil {
				t.Fatalf("os.Executable: %v", err)
			}
			shimDir := t.TempDir()
			pidFile := filepath.Join(shimDir, "awk_timeout.pid")
			cleanupRecordedPID(t, pidFile)
			awkShim := filepath.Join(shimDir, "awk")
			shimBody := buildBoundedHelperShimBody("pipe_sleeper", pidFile, exe, false)
			if err := os.WriteFile(awkShim, []byte(shimBody), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", shimDir)
			t.Setenv(requireGawkEnv, "")
			assertAwkVersionProbeTimesOutAfterPID(t, pidFile)
		})

		t.Run("awk --version ErrWaitDelay fails loudly instead of silently skipping parity", func(t *testing.T) {
			exe, err := os.Executable()
			if err != nil {
				t.Fatalf("os.Executable: %v", err)
			}
			shimDir := t.TempDir()
			pidFile := filepath.Join(shimDir, "awk_waitdelay.pid")
			cleanupRecordedPID(t, pidFile)
			awkShim := filepath.Join(shimDir, "awk")
			shimBody := buildBoundedHelperShimBody("spawner_holding_pipe", pidFile, exe, true)
			if err := os.WriteFile(awkShim, []byte(shimBody), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", shimDir)
			t.Setenv(requireGawkEnv, "")
			fatalled, msg := runWithFatalCaptureTimeout(t, 15*time.Second, func(tb testing.TB) {
				_ = resolveAwkParityInterpretersWithTimeouts(tb, 10*time.Second, 100*time.Millisecond)
			})
			if !fatalled || !strings.Contains(msg, "exec.ErrWaitDelay") || !strings.Contains(msg, "held stdout/stderr pipes open") {
				t.Fatalf("fatalled=%v msg=%q, want loud Fatalf naming exec.ErrWaitDelay", fatalled, msg)
			}
		})

		t.Run("awk_version_shims_handle_special_chars_in_tmpdir", func(t *testing.T) {
			exe, err := os.Executable()
			if err != nil {
				t.Fatalf("os.Executable: %v", err)
			}
			advTmp := filepath.Join(t.TempDir(), "tmp$dollar `echo pwned` 'q' space")
			if err := os.MkdirAll(advTmp, 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("TMPDIR", advTmp)
			advExe := filepath.Join(advTmp, "repocheck$bin `echo pwned` 'q' space.exe")
			if err := os.Symlink(exe, advExe); err != nil {
				t.Fatal(err)
			}
			mkAdvFixtureDir := func(tb testing.TB, prefix string) string {
				tb.Helper()
				dir, err := os.MkdirTemp(advTmp, prefix)
				if err != nil {
					tb.Fatal(err)
				}
				tb.Cleanup(func() {
					_ = os.RemoveAll(dir)
				})
				return dir
			}

			t.Run("timeout", func(t *testing.T) {
				shimDir := mkAdvFixtureDir(t, "fixture-")
				if !strings.HasPrefix(shimDir, advTmp) {
					t.Fatalf("shimDir=%q must live under advTmp=%q", shimDir, advTmp)
				}
				pidFile := filepath.Join(shimDir, "awk_timeout.pid")
				cleanupRecordedPID(t, pidFile)
				awkShim := filepath.Join(shimDir, "awk")
				shimBody := buildBoundedHelperShimBody("pipe_sleeper", pidFile, advExe, false)
				if err := os.WriteFile(awkShim, []byte(shimBody), 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", shimDir)
				t.Setenv(requireGawkEnv, "")
				assertAwkVersionProbeTimesOutAfterPID(t, pidFile)
			})

			t.Run("ErrWaitDelay", func(t *testing.T) {
				shimDir := mkAdvFixtureDir(t, "fixture-")
				if !strings.HasPrefix(shimDir, advTmp) {
					t.Fatalf("shimDir=%q must live under advTmp=%q", shimDir, advTmp)
				}
				pidFile := filepath.Join(shimDir, "awk_waitdelay.pid")
				cleanupRecordedPID(t, pidFile)
				awkShim := filepath.Join(shimDir, "awk")
				shimBody := buildBoundedHelperShimBody("spawner_holding_pipe", pidFile, advExe, true)
				if err := os.WriteFile(awkShim, []byte(shimBody), 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", shimDir)
				t.Setenv(requireGawkEnv, "")
				fatalled, msg := runWithFatalCaptureTimeout(t, 15*time.Second, func(tb testing.TB) {
					_ = resolveAwkParityInterpretersWithTimeouts(tb, 10*time.Second, 100*time.Millisecond)
				})
				if !fatalled || !strings.Contains(msg, "exec.ErrWaitDelay") || !strings.Contains(msg, "held stdout/stderr pipes open") {
					t.Fatalf("fatalled=%v msg=%q, want loud Fatalf naming exec.ErrWaitDelay", fatalled, msg)
				}
			})
		})

		const (
			parentTimeout        = 5 * time.Second
			probeWaitDelay       = 100 * time.Millisecond
			wantChildDeadlineMsg = "awk --version probe timed out or was canceled: context deadline exceeded"
		)

		t.Run("expired_child_deadline", func(t *testing.T) {
			shimDir := t.TempDir()
			writeShim(t, shimDir, "awk", "awk version 20200816")
			t.Setenv("PATH", shimDir)
			t.Setenv(requireGawkEnv, "")

			parentCtx, parentCancel := context.WithTimeout(t.Context(), parentTimeout)
			defer parentCancel()

			fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
				_ = resolveAwkParityInterpretersWithContext(parentCtx, tb, 0, probeWaitDelay)
			})
			if parentCtx.Err() != nil {
				t.Fatalf("got parentCtx.Err()=%v, want nil", parentCtx.Err())
			}
			if !fatalled || !strings.Contains(msg, wantChildDeadlineMsg) {
				t.Fatalf("resolveAwkParityInterpretersWithContext(timeout=0) fatalled=%v msg=%q, want %q", fatalled, msg, wantChildDeadlineMsg)
			}
		})

		t.Run("live_subprocess_child_deadline", func(t *testing.T) {
			mvBin, err := exec.LookPath("mv")
			if err != nil {
				t.Skipf("mv not available: %v", err)
			}
			sleepBin, err := exec.LookPath("sleep")
			if err != nil {
				t.Skipf("sleep not available: %v", err)
			}
			shimDir := t.TempDir()
			pidFile := filepath.Join(shimDir, "awk_deadline.pid")
			cleanupRecordedPID(t, pidFile)
			awkShim := filepath.Join(shimDir, "awk")
			// Use a lightweight sh + exec sleep shim instead
			// of re-execing the test binary so pidFile is
			// recorded well before the 1s deadline fires.
			shimBody := fmt.Sprintf("#!/bin/sh\nset -eu\nprintf '%%s\\n' \"$$\" > %s\n%s %s %s\nexec %s 30\n",
				posixSingleQuote(pidFile+".tmp"),
				posixSingleQuote(mvBin),
				posixSingleQuote(pidFile+".tmp"),
				posixSingleQuote(pidFile),
				posixSingleQuote(sleepBin))
			if err := os.WriteFile(awkShim, []byte(shimBody), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", shimDir)
			t.Setenv(requireGawkEnv, "")

			parentCtx, parentCancel := context.WithTimeout(t.Context(), parentTimeout)
			defer parentCancel()

			start := time.Now()
			fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
				_ = resolveAwkParityInterpretersWithContext(parentCtx, tb, time.Second, probeWaitDelay)
			})
			elapsed := time.Since(start)
			if parentCtx.Err() != nil {
				t.Fatalf("got parentCtx.Err()=%v, want nil (elapsed=%v)", parentCtx.Err(), elapsed)
			}
			if elapsed >= 3*time.Second {
				t.Fatalf("got elapsed=%v for 1s child deadline, want < 3s", elapsed)
			}
			if !fatalled || !strings.Contains(msg, wantChildDeadlineMsg) {
				t.Fatalf("resolveAwkParityInterpretersWithContext(timeout=1s) fatalled=%v msg=%q, want %q", fatalled, msg, wantChildDeadlineMsg)
			}
			rawPID, err := os.ReadFile(pidFile)
			if err != nil {
				t.Fatalf("os.ReadFile(%q) = %v, want shim PID recorded before child deadline", pidFile, err)
			}
			pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
			if err != nil || pid <= 0 {
				t.Fatalf("got recorded PID %q (%v), want positive integer", strings.TrimSpace(string(rawPID)), err)
			}
		})
	}
}

func TestBoundedAwkWindowsMasksLiteralsAndRegexes(t *testing.T) {
	commonScript := testsupport.ReadRepoText(t, releaseCommonScriptPath)
	target := "        owin = substr(fval, obase, 4096)"
	if !strings.Contains(commonScript, target) {
		t.Fatalf("%s missing target line %q", releaseCommonScriptPath, target)
	}

	// Direct parser check: topLevelStatements masks literal contents in .masked
	// while keeping exact raw slice in .raw.
	sample := `label = "owin = "; owin = substr(fval, obase, 4096)`
	stmts := newAwkProgIndex(sample).topLevelStatements(0, len(sample))
	if len(stmts) != 2 {
		t.Fatalf("topLevelStatements returned %+v, want 2 statements", stmts)
	}
	if !strings.Contains(stmts[0].raw, "owin =") || strings.Contains(stmts[0].masked, "owin") {
		t.Fatalf("expected stmts[0] raw to keep literal and masked to scrub it, got raw=%q masked=%q", stmts[0].raw, stmts[0].masked)
	}

	for _, tc := range []struct {
		name        string
		replacement string
	}{
		{
			name:        "string literal containing owin assignment",
			replacement: "        label = \"owin = \"\n        owin = substr(fval, obase, 4096)",
		},
		{
			name:        "escaped quote string containing owin assignment",
			replacement: "        label = \"\\\"owin = \\\"\"\n        owin = substr(fval, obase, 4096)",
		},
		{
			name:        "regex literal containing owin assignment",
			replacement: "        ok = (fval ~ /owin = /)\n        owin = substr(fval, obase, 4096)",
		},
		{
			name:        "string break and regex exit before owin",
			replacement: "        label = \"break\"\n        ok = (fval ~ /exit/)\n        owin = substr(fval, obase, 4096)",
		},
	} {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			mutated := strings.Replace(commonScript, target, tc.replacement, 1)
			if mutated == commonScript {
				t.Fatalf("test setup error: %q did not change common.sh", tc.name)
			}
			if err := checkBoundedAwkWindows(mutated); err != nil {
				t.Fatalf("checkBoundedAwkWindows(%s) unexpectedly rejected benign literal/regex: %v", tc.name, err)
			}
		})
	}

	for _, tc := range []struct {
		name        string
		replacement string
	}{
		{
			name:        "string decoy without real owin",
			replacement: "        label = \"owin = \"",
		},
		{
			name:        "escaped quote decoy before unbounded owin",
			replacement: "        label = \"\\\"owin = \\\"\"\n        owin = substr(fval, obase, 8192)",
		},
		{
			name:        "regex decoy before conditional owin",
			replacement: "        ok = (fval ~ /owin = /)\n        if (0) owin = substr(fval, obase, 4096)",
		},
		{
			name:        "string break decoy cannot mask real early exit",
			replacement: "        label = \"safe\"\n        break\n        owin = substr(fval, obase, 4096)",
		},
	} {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			mutated := strings.Replace(commonScript, target, tc.replacement, 1)
			if mutated == commonScript {
				t.Fatalf("test setup error: %q did not change common.sh", tc.name)
			}
			if err := checkBoundedAwkWindows(mutated); err == nil {
				t.Fatalf("checkBoundedAwkWindows(%s) unexpectedly accepted broken script", tc.name)
			}
		})
	}
}
