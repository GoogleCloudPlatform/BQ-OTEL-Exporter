// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

type bashFrameKind uint8

const (
	bashFrameNone bashFrameKind = iota
	bashFrameSingle
	bashFrameAnsiC
	bashFrameDouble
	bashFrameCmdSubst
	bashFrameBacktick
	bashFrameSubshell
	bashFrameArith
	bashFrameCase
	bashFrameParamExpand
	bashFrameArraySubscript
	bashFrameArrayLiteral
	bashFrameCondExpr
)

type bashCaseStage uint8

const (
	bashCaseNone bashCaseStage = iota
	bashCaseSawKeyword
	bashCaseSawWord
)

type bashHeaderStage uint8

const (
	bashHeaderNone bashHeaderStage = iota
	bashHeaderTime
	bashHeaderTimeDashP
	bashHeaderFor
	bashHeaderFuncNameWord
	bashHeaderFuncNameSpace
	bashHeaderFuncKeyword
	bashHeaderFuncKeywordWord
	bashHeaderFuncDefReady
	bashHeaderCoproc
	bashHeaderCoprocNameWord
	bashHeaderCoprocNamed
)

type bashPrefixRedirStage uint8

const (
	bashPrefixRedirNone bashPrefixRedirStage = iota
	bashPrefixRedirWaitTarget
	bashPrefixRedirInTarget
)

type bashContSeg struct {
	chunkStart int
	lineIdx    int
	lineStart  int
	length     int
}

type bashLexFrame struct {
	kind                    bashFrameKind
	parenDepth              int
	inPattern               bool
	canCloseEsac            bool
	extglobDepth            int
	funcParenPending        bool
	fromNamedFD             bool
	namedFDHasContent       bool
	caseStage               bashCaseStage
	headerStage             bashHeaderStage
	arrPrevHeader           bashHeaderStage
	arrPrevCmdStart         bool
	prefixRedirStage        bashPrefixRedirStage
	cmdStarted              bool
	assignDisallowed        bool
	fromCmdDoubleParen      bool
	fromCmdSubstDoubleParen bool
	fromArithDowngrade      bool
	fromForArith            bool
	arithConfirmed          bool
	inAssignRHS             bool
	inOuterDouble           bool
	inInnerSingle           bool
	earlyHeredocQueue       []bashHeredocSpec
	heredocQueue            []bashHeredocSpec
}

type bashUnclosedDParen struct {
	frameIdx  int
	lineIdx   int
	col0      int
	arithLike bool
}

type bashUnclosedForDParen struct {
	lineIdx       int
	col0          int
	minEntryDepth int
}

type bashHeredocSpec struct {
	delim     string
	stripTabs bool
	quoted    bool
}

type bashScanState struct {
	rootCmdStarted            bool
	rootAssignDisallowed      bool
	rootInAssignRHS           bool
	rootPrefixRedirStage      bashPrefixRedirStage
	rootHeaderStage           bashHeaderStage
	rootCaseStage             bashCaseStage
	frames                    []bashLexFrame
	trackUnclosedDParen       bool
	unclosedDParens           []bashUnclosedDParen
	unclosedForDParens        []bashUnclosedForDParen
	earlyHeredocQueue         []bashHeredocSpec
	heredocQueue              []bashHeredocSpec
	heredocLogicalLine        string
	heredocBody               strings.Builder
	arithClosed               bool
	lastLineHadComment        bool
	heredocOpenError          bool
	ignoreHeredocs            bool
	preserveRawBackticks      bool
	allowSingleInDouble       bool
	sawSingleInDoubleParam    bool
	closedSingleInDoubleParam bool
	scanPoppedToTopLevel      bool
	reachedTopLevelInCall     bool
	backtickBuf               strings.Builder
	backtickHead              string
	backtickInDouble          bool
	backtickGen               int
	lines                     []string
	lineIdx                   int
	contSegs                  []bashContSeg
	arithMemo                 map[uint64]int8
}

func (s *bashScanState) inHereDocBody() bool {
	if s.nextEarlyHeredocQueue() != nil {
		return true
	}
	_, queue, scopeIdx := s.activeHeredocScope()
	return len(*queue) > 0 && !s.hasWordFrameAbove(scopeIdx)
}

func (s *bashScanState) copyInto(dst *bashScanState) {
	dst.rootCmdStarted = s.rootCmdStarted
	dst.rootAssignDisallowed = s.rootAssignDisallowed
	dst.rootInAssignRHS = s.rootInAssignRHS
	dst.rootPrefixRedirStage = s.rootPrefixRedirStage
	dst.rootHeaderStage = s.rootHeaderStage
	dst.rootCaseStage = s.rootCaseStage
	if len(s.frames) > 0 {
		dst.frames = append(dst.frames[:0], s.frames...)
		for i := range dst.frames {
			if len(s.frames[i].earlyHeredocQueue) > 0 {
				dst.frames[i].earlyHeredocQueue = slices.Clone(s.frames[i].earlyHeredocQueue)
			} else {
				dst.frames[i].earlyHeredocQueue = nil
			}
			if len(s.frames[i].heredocQueue) > 0 {
				dst.frames[i].heredocQueue = slices.Clone(s.frames[i].heredocQueue)
			} else {
				dst.frames[i].heredocQueue = nil
			}
		}
	} else {
		dst.frames = dst.frames[:0]
	}
	if len(s.earlyHeredocQueue) > 0 {
		dst.earlyHeredocQueue = append(dst.earlyHeredocQueue[:0], s.earlyHeredocQueue...)
	} else {
		dst.earlyHeredocQueue = dst.earlyHeredocQueue[:0]
	}
	if len(s.heredocQueue) > 0 {
		dst.heredocQueue = append(dst.heredocQueue[:0], s.heredocQueue...)
	} else {
		dst.heredocQueue = dst.heredocQueue[:0]
	}
	dst.heredocLogicalLine = s.heredocLogicalLine
	dst.heredocBody.Reset()
	if s.heredocBody.Len() > 0 {
		dst.heredocBody.WriteString(s.heredocBody.String())
	}
	dst.arithClosed = s.arithClosed
	dst.lastLineHadComment = s.lastLineHadComment
	dst.heredocOpenError = s.heredocOpenError
	dst.ignoreHeredocs = s.ignoreHeredocs
	dst.preserveRawBackticks = s.preserveRawBackticks
	dst.allowSingleInDouble = s.allowSingleInDouble
	dst.sawSingleInDoubleParam = s.sawSingleInDoubleParam
	dst.closedSingleInDoubleParam = s.closedSingleInDoubleParam
	dst.scanPoppedToTopLevel = s.scanPoppedToTopLevel
	dst.reachedTopLevelInCall = s.reachedTopLevelInCall
	dst.backtickBuf.Reset()
	if s.backtickBuf.Len() > 0 {
		dst.backtickBuf.WriteString(s.backtickBuf.String())
	}
	dst.backtickHead = s.backtickHead
	dst.backtickInDouble = s.backtickInDouble
	dst.backtickGen = s.backtickGen
	dst.lines = s.lines
	dst.lineIdx = s.lineIdx
	dst.contSegs = nil
	dst.arithMemo = s.arithMemo
	dst.trackUnclosedDParen = s.trackUnclosedDParen
	if s.trackUnclosedDParen && len(s.unclosedDParens) > 0 {
		dst.unclosedDParens = append(dst.unclosedDParens[:0], s.unclosedDParens...)
	} else {
		dst.unclosedDParens = dst.unclosedDParens[:0]
	}
	if s.trackUnclosedDParen && len(s.unclosedForDParens) > 0 {
		dst.unclosedForDParens = append(dst.unclosedForDParens[:0], s.unclosedForDParens...)
	} else {
		dst.unclosedForDParens = dst.unclosedForDParens[:0]
	}
}

func (s *bashScanState) cloneForLineProbe() *bashScanState {
	clone := &bashScanState{}
	s.copyInto(clone)
	clone.scanPoppedToTopLevel = false
	clone.reachedTopLevelInCall = false
	clone.arithMemo = nil
	clone.trackUnclosedDParen = false
	clone.unclosedDParens = nil
	clone.unclosedForDParens = nil
	return clone
}

func isBashInertArgByte(ch byte) bool {
	return isBashWordIdentChar(ch) || ch == '-' || ch == '.' || ch == '/' || ch == ',' || ch == ':'
}

type bashContInput struct {
	active              bool
	hasTrailingCont     bool
	atWordStart         bool
	startedInNonExec    bool
	poppedToTopLevel    bool
	sawTopLevelCode     bool
	reachedTopLevel     bool
	justClosedBacktick  bool
	condCloseAtZero     bool
	arithBoundaryAtZero bool
}

type bashScanCheckpoint struct {
	pos                 int
	atWordStart         bool
	startedInNonExec    bool
	poppedToTopLevel    bool
	sawTopLevelCode     bool
	reachedTopLevel     bool
	justClosedBacktick  bool
	condCloseAtZero     bool
	arithBoundaryAtZero bool
	hasStripped         bool
	strippedLen         int
	copiedUpTo          int
	strippedPrefix      string
	valid               bool
	suppressed          bool
	backtickCloseOnly   bool
	state               *bashScanState
}

func (s *bashScanState) hasSpeculativeCheckpointBlocker() bool {
	for _, f := range s.frames {
		if f.kind == bashFrameArraySubscript {
			return true
		}
		if f.kind == bashFrameArith && !f.fromForArith && !f.arithConfirmed {
			return true
		}
		if f.kind == bashFrameSubshell && f.funcParenPending {
			return true
		}
	}
	return false
}

func (cp *bashScanCheckpoint) saveSnapshot(s *bashScanState, pos int, atWordStart, startedInNonExec, sawTopLevelCode, justClosedBacktick, hasStripped bool, strippedLen, copiedUpTo int, prevByte byte) {
	s.copyInto(cp.state)
	cp.pos = pos
	cp.atWordStart = atWordStart
	cp.startedInNonExec = startedInNonExec
	cp.poppedToTopLevel = s.scanPoppedToTopLevel
	cp.sawTopLevelCode = sawTopLevelCode
	cp.reachedTopLevel = s.reachedTopLevelInCall
	cp.justClosedBacktick = justClosedBacktick
	cp.condCloseAtZero = prevByte == ' ' || prevByte == '\t' || prevByte == ')'
	cp.arithBoundaryAtZero = isBashKeywordBoundary(prevByte)
	cp.hasStripped = hasStripped
	cp.strippedLen = strippedLen
	cp.copiedUpTo = copiedUpTo
	cp.valid = true
}

func (cp *bashScanCheckpoint) record(s *bashScanState, pos int, atWordStart, startedInNonExec, sawTopLevelCode, justClosedBacktick, hasStripped bool, strippedLen, copiedUpTo int, prevByte byte) {
	if cp == nil || cp.state == nil || cp.suppressed || cp.backtickCloseOnly || s.hasSpeculativeCheckpointBlocker() {
		return
	}
	cp.saveSnapshot(s, pos, atWordStart, startedInNonExec, sawTopLevelCode, justClosedBacktick, hasStripped, strippedLen, copiedUpTo, prevByte)
}

func (cp *bashScanCheckpoint) recordBacktickClose(s *bashScanState, pos int, atWordStart, startedInNonExec, sawTopLevelCode, justClosedBacktick, hasStripped bool, strippedLen, copiedUpTo int, prevByte byte) {
	if cp == nil || cp.state == nil || cp.suppressed || s.heredocOpenError {
		return
	}
	cp.saveSnapshot(s, pos, atWordStart, startedInNonExec, sawTopLevelCode, justClosedBacktick, hasStripped, strippedLen, copiedUpTo, prevByte)
}

type bashIncrementalCont struct {
	continuing          bool
	startedQuoted       bool
	pendingTail         string
	tailSegs            []bashContSeg
	tailAtWordStart     bool
	tailStartedNonEx    bool
	tailPoppedToTopLvl  bool
	tailSawTopLevelCode bool
	tailReachedTopLvl   bool
	tailJustClosedBT    bool
	tailCondCloseZero   bool
	tailArithBoundZero  bool
	probeBuf            bashScanState
	nextCPState         bashScanState
	hasProbe            bool
	disableCP           bool
	codeBuf             strings.Builder
}

func sliceBashContSegs(segs []bashContSeg, startOff, endOff int) []bashContSeg {
	if endOff <= startOff {
		return nil
	}
	var out []bashContSeg
	for _, seg := range segs {
		segEnd := seg.chunkStart + seg.length
		lo := max(seg.chunkStart, startOff)
		hi := min(segEnd, endOff)
		if hi <= lo {
			continue
		}
		out = append(out, bashContSeg{
			chunkStart: lo - startOff,
			lineIdx:    seg.lineIdx,
			lineStart:  seg.lineStart + (lo - seg.chunkStart),
			length:     hi - lo,
		})
	}
	return out
}

func (c *bashIncrementalCont) activeState(cur *bashScanState) *bashScanState {
	if c.continuing && c.hasProbe {
		return &c.probeBuf
	}
	return cur
}

func (c *bashIncrementalCont) contSeed() bashContInput {
	return bashContInput{
		active:              true,
		hasTrailingCont:     true,
		atWordStart:         c.tailAtWordStart,
		startedInNonExec:    c.tailStartedNonEx,
		poppedToTopLevel:    c.tailPoppedToTopLvl,
		sawTopLevelCode:     c.tailSawTopLevelCode,
		reachedTopLevel:     c.tailReachedTopLvl,
		justClosedBacktick:  c.tailJustClosedBT,
		condCloseAtZero:     c.tailCondCloseZero,
		arithBoundaryAtZero: c.tailArithBoundZero,
	}
}

func (c *bashIncrementalCont) probeLine(cur *bashScanState, idx int, phys string) *bashScanState {
	tmp := cur.cloneForLineProbe()
	tmp.lineIdx = idx
	tmp.lastLineHadComment = false
	tmp.scanPoppedToTopLevel = false
	tmp.reachedTopLevelInCall = false
	if c.continuing {
		tmp.arithMemo = nil
		chunk := phys
		tailLen := len(c.pendingTail)
		if tailLen > 0 {
			chunk = c.pendingTail + phys
		}
		chunkSegs := slices.Clone(c.tailSegs)
		if len(phys) > 0 {
			chunkSegs = append(chunkSegs, bashContSeg{
				chunkStart: tailLen,
				lineIdx:    idx,
				lineStart:  0,
				length:     len(phys),
			})
		}
		tmp.contSegs = chunkSegs
		_, _, _ = tmp.scanLineForCont(chunk, 0, false, c.contSeed(), nil)
		tmp.contSegs = nil
		return tmp
	}
	_, _, _ = tmp.scanLineForCont(phys, 0, false, bashContInput{hasTrailingCont: endsWithOddBackslashes(phys)}, nil)
	return tmp
}

func (c *bashIncrementalCont) reset() {
	c.continuing = false
	c.startedQuoted = false
	c.pendingTail = ""
	c.tailSegs = nil
	c.tailAtWordStart = false
	c.tailStartedNonEx = false
	c.tailPoppedToTopLvl = false
	c.tailSawTopLevelCode = false
	c.tailReachedTopLvl = false
	c.tailJustClosedBT = false
	c.tailCondCloseZero = false
	c.tailArithBoundZero = false
	c.hasProbe = false
	c.codeBuf.Reset()
}

func (c *bashIncrementalCont) stepState(state **bashScanState, idx int, phys string, scanStart int, stopOnEmpty, buildCode bool) (code string, active bool, closeIdx int) {
	cur := *state
	cur.lineIdx = idx
	if !c.continuing {
		if cur.inHereDocBody() {
			return cur.scanLine(phys, scanStart, stopOnEmpty)
		}
		if cur.topKind() == bashFrameBacktick {
			if _, closes := findClosingRawBacktick(phys, scanStart); !closes {
				return cur.scanLine(phys, scanStart, stopOnEmpty)
			}
		} else if !endsWithOddBackslashes(phys[scanStart:]) {
			return cur.scanLine(phys, scanStart, stopOnEmpty)
		}
		cur.copyInto(&c.probeBuf)
		c.probeBuf.lastLineHadComment = false
		c.probeBuf.scanPoppedToTopLevel = false
		c.probeBuf.reachedTopLevelInCall = false
		wasQuoted := cur.isQuoted()
		cp := bashScanCheckpoint{
			state:             &c.nextCPState,
			backtickCloseOnly: c.disableCP,
		}
		code, active, closeIdx = c.probeBuf.scanLineForCont(
			phys, scanStart, stopOnEmpty,
			bashContInput{hasTrailingCont: endsWithOddBackslashes(phys)},
			&cp,
		)
		if stopOnEmpty && closeIdx >= 0 {
			c.probeBuf.copyInto(cur)
			return "", false, closeIdx
		}
		continues := !c.probeBuf.lastLineHadComment &&
			c.probeBuf.topKind() != bashFrameSingle &&
			c.probeBuf.topKind() != bashFrameAnsiC &&
			c.probeBuf.topKind() != bashFrameBacktick &&
			endsWithOddBackslashes(phys[scanStart:])
		if !continues {
			c.probeBuf.copyInto(cur)
			return code, active, -1
		}
		contLimit := len(phys) - 1
		c.continuing = true
		c.startedQuoted = wasQuoted
		c.hasProbe = true
		c.codeBuf.Reset()
		tailOrigStart := scanStart
		if cp.valid {
			savedMemo := cur.arithMemo
			cp.state.copyInto(cur)
			cur.arithMemo = savedMemo
			if buildCode {
				if cp.hasStripped {
					c.codeBuf.WriteString(cp.strippedPrefix)
				} else {
					c.codeBuf.WriteString(phys[scanStart:cp.pos])
				}
			}
			tailOrigStart = cp.pos
			c.pendingTail = phys[cp.pos:contLimit]
			c.tailAtWordStart = cp.atWordStart
			c.tailStartedNonEx = cp.startedInNonExec
			c.tailPoppedToTopLvl = cp.poppedToTopLevel
			c.tailSawTopLevelCode = cp.sawTopLevelCode
			c.tailReachedTopLvl = cp.reachedTopLevel
			c.tailJustClosedBT = cp.justClosedBacktick
			c.tailCondCloseZero = cp.condCloseAtZero
			c.tailArithBoundZero = cp.arithBoundaryAtZero
		} else {
			c.pendingTail = phys[scanStart:contLimit]
			c.tailAtWordStart = !cur.isQuoted()
			c.tailStartedNonEx = !cur.inExecCodeContext() && !cur.inHereDocBody()
			c.tailPoppedToTopLvl = false
			c.tailSawTopLevelCode = false
			c.tailReachedTopLvl = false
			c.tailJustClosedBT = false
			c.tailCondCloseZero = scanStart == 0 || phys[scanStart-1] == ' ' || phys[scanStart-1] == '\t' || phys[scanStart-1] == ')'
			c.tailArithBoundZero = scanStart == 0 || isBashKeywordBoundary(phys[scanStart-1])
		}
		if contLimit > tailOrigStart {
			c.tailSegs = []bashContSeg{{
				chunkStart: 0,
				lineIdx:    idx,
				lineStart:  tailOrigStart,
				length:     contLimit - tailOrigStart,
			}}
		} else {
			c.tailSegs = nil
		}
		cur.reachedTopLevelInCall = c.probeBuf.reachedTopLevelInCall
		return "", false, -1
	}

	chunk := phys
	tailLen := len(c.pendingTail)
	if tailLen > 0 {
		chunk = c.pendingTail + phys
	}
	savedMemo := cur.arithMemo
	cur.copyInto(&c.probeBuf)
	// Continuation chunks prepend pendingTail, shifting byte offsets away from
	// s.lines[idx]; map chunk offsets via contSegs rather than reading cur.arithMemo.
	c.probeBuf.arithMemo = nil
	c.probeBuf.lastLineHadComment = false
	c.probeBuf.scanPoppedToTopLevel = false
	c.probeBuf.reachedTopLevelInCall = false
	chunkSegs := slices.Clone(c.tailSegs)
	if len(phys) > 0 {
		chunkSegs = append(chunkSegs, bashContSeg{
			chunkStart: tailLen,
			lineIdx:    idx,
			lineStart:  0,
			length:     len(phys),
		})
	}
	c.probeBuf.contSegs = chunkSegs
	var cp bashScanCheckpoint
	var cpPtr *bashScanCheckpoint
	if !c.disableCP {
		cp.state = &c.nextCPState
		cpPtr = &cp
	}
	code, _, closeIdx = c.probeBuf.scanLineForCont(chunk, 0, stopOnEmpty, c.contSeed(), cpPtr)
	c.probeBuf.contSegs = nil
	if stopOnEmpty && closeIdx >= 0 {
		c.probeBuf.copyInto(cur)
		cur.arithMemo = savedMemo
		c.reset()
		return "", false, closeIdx - tailLen
	}
	continues := !c.probeBuf.lastLineHadComment &&
		c.probeBuf.topKind() != bashFrameSingle &&
		c.probeBuf.topKind() != bashFrameAnsiC &&
		c.probeBuf.topKind() != bashFrameBacktick &&
		endsWithOddBackslashes(chunk)
	if continues {
		contLimit := len(chunk) - 1
		if cp.valid {
			cp.state.copyInto(cur)
			cur.arithMemo = savedMemo
			if buildCode {
				if cp.hasStripped {
					c.codeBuf.WriteString(cp.strippedPrefix)
				} else {
					c.codeBuf.WriteString(chunk[:cp.pos])
				}
			}
			c.pendingTail = chunk[cp.pos:contLimit]
			c.tailSegs = sliceBashContSegs(chunkSegs, cp.pos, contLimit)
			c.tailAtWordStart = cp.atWordStart
			c.tailStartedNonEx = cp.startedInNonExec
			c.tailPoppedToTopLvl = cp.poppedToTopLevel
			c.tailSawTopLevelCode = cp.sawTopLevelCode
			c.tailReachedTopLvl = cp.reachedTopLevel
			c.tailJustClosedBT = cp.justClosedBacktick
			c.tailCondCloseZero = cp.condCloseAtZero
			c.tailArithBoundZero = cp.arithBoundaryAtZero
		} else {
			c.pendingTail = chunk[:contLimit]
			c.tailSegs = sliceBashContSegs(chunkSegs, 0, contLimit)
		}
		cur.reachedTopLevelInCall = c.probeBuf.reachedTopLevelInCall
		return "", false, -1
	}

	c.probeBuf.copyInto(cur)
	cur.arithMemo = savedMemo
	var totalCode string
	var totalActive bool
	if buildCode {
		c.codeBuf.WriteString(code)
		totalCode = c.codeBuf.String()
		totalActive = c.startedQuoted || strings.TrimSpace(totalCode) != ""
		if !totalActive {
			totalCode = ""
		}
	}
	c.reset()
	return totalCode, totalActive, -1
}

func (c *bashIncrementalCont) finishContinuation(state *bashScanState) (string, bool) {
	if !c.continuing {
		return "", false
	}
	savedMemo := state.arithMemo
	state.arithMemo = nil
	state.lastLineHadComment = false
	state.scanPoppedToTopLevel = false
	state.reachedTopLevelInCall = false
	state.contSegs = c.tailSegs
	seed := c.contSeed()
	seed.hasTrailingCont = false
	rem := c.pendingTail + "\\"
	code, _, _ := state.scanLineForCont(rem, 0, false, seed, nil)
	state.contSegs = nil
	state.arithMemo = savedMemo
	c.codeBuf.WriteString(code)
	code = c.codeBuf.String()
	active := c.startedQuoted || strings.TrimSpace(code) != ""
	if !active {
		code = ""
	}
	c.reset()
	return code, active
}

func isBashWordFrame(kind bashFrameKind) bool {
	switch kind {
	case bashFrameSingle, bashFrameAnsiC, bashFrameDouble, bashFrameBacktick,
		bashFrameParamExpand, bashFrameArith, bashFrameArraySubscript:
		return true
	default:
		return false
	}
}

func (s *bashScanState) activeHeredocScope() (early, normal *[]bashHeredocSpec, scopeIdx int) {
	for i := len(s.frames) - 1; i >= 0; i-- {
		if s.frames[i].kind == bashFrameCmdSubst {
			return &s.frames[i].earlyHeredocQueue, &s.frames[i].heredocQueue, i
		}
	}
	return &s.earlyHeredocQueue, &s.heredocQueue, -1
}

func (s *bashScanState) nextEarlyHeredocQueue() *[]bashHeredocSpec {
	if len(s.earlyHeredocQueue) > 0 {
		return &s.earlyHeredocQueue
	}
	for i := range s.frames {
		if s.frames[i].kind == bashFrameCmdSubst && len(s.frames[i].earlyHeredocQueue) > 0 {
			return &s.frames[i].earlyHeredocQueue
		}
	}
	return nil
}

func endsWithOddBackslashes(s string) bool {
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

func scanHereDocDollarParen(
	lines []string,
	lineStarts []int,
	body string,
	dollarPos int,
	hasErr *bool,
) (cmds []string, nextPos int) {
	startLine := len(lineStarts) - 1
	lo, hi := 0, len(lineStarts)-1
	for lo <= hi {
		mid := lo + (hi-lo)/2
		if lineStarts[mid] <= dollarPos {
			startLine = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	startCol := dollarPos - lineStarts[startLine]
	isArith := startCol+2 < len(lines[startLine]) && lines[startLine][startCol+2] == '('

	sub := &bashScanState{lines: lines, lineIdx: startLine}
	var endLine, endCol int
	sub, endLine, endCol = scanCmdSubstSubLines(sub, lines, startLine, startCol)
	if endLine >= 0 {
		endPos := lineStarts[endLine] + endCol
		if isArith && sub.arithClosed && endPos > dollarPos+3 && endPos <= len(body) {
			inner, err := extractExpandingHereDocLinesChecked(body[dollarPos+3 : endPos-1])
			if err != nil {
				*hasErr = true
			}
			return inner, endPos + 1
		}
		inner, err := activeBashCodeLinesChecked(body[dollarPos+2 : endPos])
		if err != nil {
			*hasErr = true
		}
		return inner, endPos + 1
	}
	if isArith {
		inner, err := extractExpandingHereDocLinesChecked(body[dollarPos+3:])
		if err != nil {
			*hasErr = true
		}
		return inner, len(body)
	}
	inner, err := activeBashCodeLinesChecked(body[dollarPos+2:])
	if err != nil {
		*hasErr = true
	}
	return inner, len(body)
}

func scanCmdSubstSubLines(sub *bashScanState, lines []string, startLine, startCol0 int) (*bashScanState, int, int) {
	var cont bashIncrementalCont
	for li := startLine; li < len(lines); li++ {
		scanStart := 0
		if li == startLine && !cont.continuing {
			scanStart = startCol0
		}
		_, _, closeIdx := cont.stepState(&sub, li, lines[li], scanStart, true, false)
		if closeIdx >= 0 {
			return sub, li, closeIdx
		}
	}
	if cont.continuing {
		res := &bashScanState{}
		cont.activeState(sub).copyInto(res)
		return res, -1, -1
	}
	return sub, -1, -1
}

func extractHereDocSpan(
	body string,
	lines []string,
	lineStarts []int,
	startPos int,
	inParam bool,
	hasErr *bool,
) ([]string, int) {
	var cmds []string
	var inSingle, inDouble bool
	for pos := startPos; pos < len(body); pos++ {
		ch := body[pos]
		if inParam && inSingle {
			switch ch {
			case '\\':
				if pos+1 < len(body) && body[pos+1] != '\'' {
					pos++
				}
			case '\'':
				inSingle = false
			case '`':
				closePos, ok := findClosingRawBacktick(body, pos+1)
				var raw string
				if !ok {
					raw = body[pos+1:]
					pos = len(body)
				} else {
					raw = body[pos+1 : closePos]
					pos = closePos
				}
				inner, err := activeBashCodeLinesChecked(unescapeBashBacktick(raw, false))
				if err != nil {
					*hasErr = true
				}
				cmds = append(cmds, inner...)
			case '$':
				if pos+1 < len(body) {
					switch body[pos+1] {
					case '{':
						inner, closePos := extractHereDocSpan(body, lines, lineStarts, pos+2, true, hasErr)
						cmds = append(cmds, inner...)
						if closePos < 0 {
							pos = len(body)
						} else {
							pos = closePos
						}
					case '(':
						inner, nextPos := scanHereDocDollarParen(lines, lineStarts, body, pos, hasErr)
						cmds = append(cmds, inner...)
						pos = nextPos - 1
					}
				}
			}
			continue
		}
		switch ch {
		case '\\':
			if pos+1 < len(body) {
				pos++
			}
		case '\'':
			if inParam && !inDouble {
				inSingle = true
			}
		case '"':
			if inParam {
				inDouble = !inDouble
			}
		case '}':
			if inParam && !inDouble {
				return cmds, pos
			}
		case '`':
			closePos, ok := findClosingRawBacktick(body, pos+1)
			var raw string
			if !ok {
				raw = body[pos+1:]
				pos = len(body)
			} else {
				raw = body[pos+1 : closePos]
				pos = closePos
			}
			inner, err := activeBashCodeLinesChecked(unescapeBashBacktick(raw, false))
			if err != nil {
				*hasErr = true
			}
			cmds = append(cmds, inner...)
		case '$':
			if pos+1 < len(body) {
				switch body[pos+1] {
				case '{':
					inner, closePos := extractHereDocSpan(body, lines, lineStarts, pos+2, true, hasErr)
					cmds = append(cmds, inner...)
					if closePos < 0 {
						pos = len(body)
					} else {
						pos = closePos
					}
				case '(':
					inner, nextPos := scanHereDocDollarParen(lines, lineStarts, body, pos, hasErr)
					cmds = append(cmds, inner...)
					pos = nextPos - 1
				}
			}
		}
	}
	return cmds, -1
}

// extractExpandingHereDocLinesChecked extracts active command lines produced by
// unquoted command substitutions (`...`, $(...), $((...)), and nested ${...})
// inside an already line-joined, tab-stripped unquoted heredoc body.
func extractExpandingHereDocLinesChecked(body string) ([]string, error) {
	if !strings.ContainsAny(body, "$`") {
		return nil, nil
	}
	lines := strings.Split(body, "\n")
	lineStarts := make([]int, len(lines))
	offset := 0
	for i, l := range lines {
		lineStarts[i] = offset
		offset += len(l) + 1
	}
	var hasErr bool
	cmds, _ := extractHereDocSpan(body, lines, lineStarts, 0, false, &hasErr)
	if hasErr {
		return cmds, errors.New("unresolvable bash heredoc declaration inside heredoc substitution")
	}
	return cmds, nil
}

func (s *bashScanState) consumeHereDocLine(queue *[]bashHeredocSpec, line string) ([]string, bool) {
	front := (*queue)[0]
	if front.quoted {
		cmp := line
		if front.stripTabs {
			cmp = strings.TrimLeft(cmp, "\t")
		}
		if cmp == front.delim {
			*queue = (*queue)[1:]
		}
		return nil, false
	}
	if endsWithOddBackslashes(line) {
		s.heredocLogicalLine += line[:len(line)-1]
		return nil, false
	}
	logicalLine := s.heredocLogicalLine + line
	s.heredocLogicalLine = ""
	if front.stripTabs {
		logicalLine = strings.TrimLeft(logicalLine, "\t")
	}
	if logicalLine == front.delim {
		body := s.heredocBody.String()
		s.heredocBody.Reset()
		*queue = (*queue)[1:]
		expanded, err := extractExpandingHereDocLinesChecked(body)
		if err != nil {
			s.heredocOpenError = true
		}
		return expanded, true
	}
	s.heredocBody.WriteString(logicalLine)
	s.heredocBody.WriteByte('\n')
	return nil, false
}

func (s *bashScanState) flushPendingHereDoc() []string {
	if s.heredocLogicalLine != "" {
		s.heredocBody.WriteString(s.heredocLogicalLine)
		s.heredocBody.WriteByte('\n')
		s.heredocLogicalLine = ""
	}
	if s.heredocBody.Len() == 0 {
		return nil
	}
	body := s.heredocBody.String()
	s.heredocBody.Reset()
	expanded, err := extractExpandingHereDocLinesChecked(body)
	if err != nil {
		s.heredocOpenError = true
	}
	return expanded
}

func (s *bashScanState) hasWordFrameAbove(scopeIdx int) bool {
	for i := scopeIdx + 1; i < len(s.frames); i++ {
		if isBashWordFrame(s.frames[i].kind) {
			return true
		}
	}
	return false
}

func (s *bashScanState) topKind() bashFrameKind {
	if len(s.frames) == 0 {
		return bashFrameNone
	}
	return s.frames[len(s.frames)-1].kind
}

func (s *bashScanState) isQuoted() bool {
	k := s.topKind()
	return k == bashFrameSingle || k == bashFrameAnsiC || k == bashFrameDouble
}

func (s *bashScanState) inExecCodeContext() bool {
	switch s.topKind() {
	case bashFrameNone, bashFrameSubshell, bashFrameCmdSubst:
		return true
	case bashFrameCase:
		return !s.frames[len(s.frames)-1].inPattern
	default:
		return false
	}
}

func (s *bashScanState) pushFrame(kind bashFrameKind) {
	s.frames = append(s.frames, bashLexFrame{kind: kind})
}

func (s *bashScanState) pushArraySubscriptFrame(prevHeader bashHeaderStage, prevCmdStart bool) {
	s.frames = append(s.frames, bashLexFrame{
		kind:            bashFrameArraySubscript,
		arrPrevHeader:   prevHeader,
		arrPrevCmdStart: prevCmdStart,
	})
}

func (s *bashScanState) popFrame() {
	if len(s.frames) == 0 {
		return
	}
	popped := s.frames[len(s.frames)-1]
	s.frames[len(s.frames)-1] = bashLexFrame{}
	s.frames = s.frames[:len(s.frames)-1]
	for len(s.unclosedDParens) > 0 && s.unclosedDParens[len(s.unclosedDParens)-1].frameIdx >= len(s.frames) {
		s.unclosedDParens = s.unclosedDParens[:len(s.unclosedDParens)-1]
	}
	if len(s.frames) == 0 {
		s.unclosedForDParens = s.unclosedForDParens[:0]
	}
	if (popped.kind == bashFrameSingle || popped.kind == bashFrameAnsiC ||
		popped.kind == bashFrameDouble || popped.kind == bashFrameParamExpand) &&
		s.inExecCodeContext() {
		s.scanPoppedToTopLevel = true
	}
	if s.sawSingleInDoubleParam && ((popped.kind == bashFrameParamExpand && popped.inOuterDouble) ||
		(popped.kind == bashFrameDouble && s.topKind() != bashFrameParamExpand)) {
		s.closedSingleInDoubleParam = true
	}
	if popped.kind == bashFrameCmdSubst && (len(popped.earlyHeredocQueue) > 0 || len(popped.heredocQueue) > 0) {
		early, _, _ := s.activeHeredocScope()
		*early = append(*early, popped.earlyHeredocQueue...)
		*early = append(*early, popped.heredocQueue...)
	}
}

func (s *bashScanState) removeFrameAt(idx int) {
	if idx < 0 || idx >= len(s.frames) {
		return
	}
	copy(s.frames[idx:], s.frames[idx+1:])
	s.frames[len(s.frames)-1] = bashLexFrame{}
	s.frames = s.frames[:len(s.frames)-1]
	if len(s.unclosedDParens) > 0 {
		out := s.unclosedDParens[:0]
		for _, e := range s.unclosedDParens {
			if e.frameIdx == idx {
				continue
			}
			if e.frameIdx > idx {
				e.frameIdx--
			}
			out = append(out, e)
		}
		s.unclosedDParens = out
	}
}

func (s *bashScanState) pruneUnclosedForDParens() {
	if len(s.frames) == 0 || s.frames[0].kind != bashFrameArith || !s.frames[0].fromForArith {
		return
	}
	depth := s.frames[0].parenDepth
	for len(s.unclosedForDParens) > 0 && depth <= s.unclosedForDParens[len(s.unclosedForDParens)-1].minEntryDepth {
		s.unclosedForDParens = s.unclosedForDParens[:len(s.unclosedForDParens)-1]
	}
}

func hasForKeywordBeforeOpenParen(line string, openCol int) bool {
	j := openCol
	for j > 0 && (line[j-1] == ' ' || line[j-1] == '\t') {
		j--
	}
	if j < 3 || line[j-3:j] != "for" {
		return false
	}
	return j == 3 || isBashKeywordBoundary(line[j-4])
}

func (s *bashScanState) atCmdStart() bool {
	if len(s.frames) == 0 {
		return !s.rootCmdStarted
	}
	return !s.frames[len(s.frames)-1].cmdStarted
}

func (s *bashScanState) setCmdStart(v bool) {
	if len(s.frames) == 0 {
		s.rootCmdStarted = !v
		if v {
			s.rootAssignDisallowed = false
			s.rootInAssignRHS = false
			s.rootPrefixRedirStage = bashPrefixRedirNone
		}
		return
	}
	last := len(s.frames) - 1
	s.frames[last].cmdStarted = !v
	if v {
		s.frames[last].assignDisallowed = false
		s.frames[last].inAssignRHS = false
		s.frames[last].prefixRedirStage = bashPrefixRedirNone
	}
}

func (s *bashScanState) inAssignRHS() bool {
	if len(s.frames) == 0 {
		return s.rootInAssignRHS
	}
	return s.frames[len(s.frames)-1].inAssignRHS
}

func (s *bashScanState) setInAssignRHS(v bool) {
	if len(s.frames) == 0 {
		s.rootInAssignRHS = v
		return
	}
	s.frames[len(s.frames)-1].inAssignRHS = v
}

func (s *bashScanState) prefixRedirStage() bashPrefixRedirStage {
	if len(s.frames) == 0 {
		return s.rootPrefixRedirStage
	}
	return s.frames[len(s.frames)-1].prefixRedirStage
}

func (s *bashScanState) setPrefixRedirStage(stage bashPrefixRedirStage) {
	if len(s.frames) == 0 {
		s.rootPrefixRedirStage = stage
		return
	}
	s.frames[len(s.frames)-1].prefixRedirStage = stage
}

func (s *bashScanState) markPrefixRedirTargetActive() {
	if s.prefixRedirStage() == bashPrefixRedirWaitTarget {
		s.setPrefixRedirStage(bashPrefixRedirInTarget)
	}
}

func (s *bashScanState) enterRedirOp() {
	s.setInAssignRHS(false)
	s.setHeaderStage(bashHeaderNone)
	if s.canAssign() {
		s.setCmdStart(false)
		s.setPrefixRedirStage(bashPrefixRedirWaitTarget)
	} else {
		s.setPrefixRedirStage(bashPrefixRedirNone)
		s.noteWordCompleted()
	}
}

func isBashAllDigits(word string) bool {
	if word == "" {
		return false
	}
	for i := 0; i < len(word); i++ {
		if word[i] < '0' || word[i] > '9' {
			return false
		}
	}
	return true
}

func (s *bashScanState) canAssign() bool {
	if len(s.frames) == 0 {
		return !s.rootAssignDisallowed
	}
	return !s.frames[len(s.frames)-1].assignDisallowed
}

func (s *bashScanState) setAssignDisallowed(v bool) {
	if len(s.frames) == 0 {
		s.rootAssignDisallowed = v
		return
	}
	s.frames[len(s.frames)-1].assignDisallowed = v
}

func (s *bashScanState) headerStage() bashHeaderStage {
	if len(s.frames) == 0 {
		return s.rootHeaderStage
	}
	return s.frames[len(s.frames)-1].headerStage
}

func (s *bashScanState) setHeaderStage(stage bashHeaderStage) {
	if len(s.frames) == 0 {
		s.rootHeaderStage = stage
		return
	}
	s.frames[len(s.frames)-1].headerStage = stage
}

func (s *bashScanState) caseStage() bashCaseStage {
	if len(s.frames) == 0 {
		return s.rootCaseStage
	}
	return s.frames[len(s.frames)-1].caseStage
}

func (s *bashScanState) setCaseStage(stage bashCaseStage) {
	if len(s.frames) == 0 {
		s.rootCaseStage = stage
		return
	}
	s.frames[len(s.frames)-1].caseStage = stage
}

func (s *bashScanState) noteWordCompleted() {
	s.setCmdStart(false)
	if !s.inAssignRHS() && s.prefixRedirStage() != bashPrefixRedirInTarget {
		s.setAssignDisallowed(true)
	}
	s.setHeaderStage(bashHeaderNone)
	if s.caseStage() == bashCaseSawKeyword {
		s.setCaseStage(bashCaseSawWord)
	}
}

func (s *bashScanState) noteAssignCompleted() {
	s.setCmdStart(false)
	s.setHeaderStage(bashHeaderNone)
	if s.caseStage() == bashCaseSawKeyword {
		s.setCaseStage(bashCaseSawWord)
	}
}

func (s *bashScanState) consumeProcSubstStart(i int) (int, bool) {
	if s.prefixRedirStage() != bashPrefixRedirNone {
		s.setInAssignRHS(false)
		s.setPrefixRedirStage(bashPrefixRedirInTarget)
	} else if !s.inAssignRHS() {
		s.noteWordCompleted()
	}
	s.setHeaderStage(bashHeaderNone)
	s.pushFrame(bashFrameCmdSubst)
	return i + 1, true
}

func isBashWordIdentStart(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_'
}

func isBashWordIdentChar(b byte) bool {
	return isBashWordIdentStart(b) || (b >= '0' && b <= '9')
}

func isBashUnquotedWordByte(b byte) bool {
	switch b {
	case ' ', '\t', '\n', ';', '&', '|', '(', ')', '<', '>', '\'', '"', '`', '$', '\\':
		return false
	default:
		return true
	}
}

func isBashKeywordBoundary(b byte) bool {
	return b == ' ' || b == '\t' || b == ';' || b == '&' || b == '|' || b == '(' || b == ')' || b == '<' || b == '>'
}

func isBashWordContinuationByte(b byte) bool {
	return !isBashKeywordBoundary(b) && b != '\n'
}

func isBashHeaderWordStage(hs bashHeaderStage) bool {
	return hs == bashHeaderFuncNameWord || hs == bashHeaderFuncKeywordWord || hs == bashHeaderCoprocNameWord
}

func (s *bashScanState) enterHeaderWordQuoteOrDollar(atWordStart bool) {
	if s.prefixRedirStage() != bashPrefixRedirNone {
		s.setHeaderStage(bashHeaderNone)
		return
	}
	switch s.headerStage() {
	case bashHeaderFuncKeyword, bashHeaderFuncKeywordWord:
		s.setHeaderStage(bashHeaderFuncKeywordWord)
		s.setCmdStart(false)
		s.setAssignDisallowed(true)
	case bashHeaderCoproc, bashHeaderCoprocNameWord:
		s.setHeaderStage(bashHeaderCoprocNameWord)
		s.setCmdStart(false)
		s.setAssignDisallowed(true)
	case bashHeaderFuncNameWord:
		s.setCmdStart(false)
		s.setAssignDisallowed(true)
	default:
		if atWordStart && s.atCmdStart() && s.canAssign() && s.caseStage() == bashCaseNone &&
			(s.headerStage() == bashHeaderNone || s.headerStage() == bashHeaderTime || s.headerStage() == bashHeaderTimeDashP) {
			s.setHeaderStage(bashHeaderFuncNameWord)
			s.setCmdStart(false)
			s.setAssignDisallowed(true)
		} else {
			s.setHeaderStage(bashHeaderNone)
		}
	}
}

func (s *bashScanState) completeHeaderWordPart() {
	switch s.headerStage() {
	case bashHeaderFuncKeywordWord, bashHeaderCoprocNameWord, bashHeaderFuncNameWord:
		s.setCmdStart(false)
		s.setAssignDisallowed(true)
	default:
		s.noteWordCompleted()
	}
}

func (s *bashScanState) advanceUnquotedWordStart(hs bashHeaderStage) bool {
	switch {
	case hs == bashHeaderFuncKeyword:
		s.setHeaderStage(bashHeaderFuncKeywordWord)
		s.setCmdStart(false)
		s.setAssignDisallowed(true)
		return true
	case hs == bashHeaderCoproc:
		s.setHeaderStage(bashHeaderCoprocNameWord)
		s.setCmdStart(false)
		s.setAssignDisallowed(true)
		return true
	case s.atCmdStart() && s.canAssign() && s.caseStage() == bashCaseNone &&
		(hs == bashHeaderNone || hs == bashHeaderTime || hs == bashHeaderTimeDashP):
		s.setHeaderStage(bashHeaderFuncNameWord)
		s.setCmdStart(false)
		s.setAssignDisallowed(true)
		return true
	default:
		return false
	}
}

func isBashCmdIntroducer(word string) bool {
	switch word {
	case "if", "then", "else", "elif", "while", "until", "do":
		return true
	default:
		return false
	}
}

func isBashCompoundOpenerWord(word string) bool {
	switch word {
	case "if", "case", "for", "while", "until":
		return true
	default:
		return false
	}
}

func isBashReservedKeyword(word string) bool {
	switch word {
	case "case", "esac", "in", "if", "then", "else", "elif", "fi",
		"for", "select", "while", "until", "do", "done",
		"time", "function", "coproc":
		return true
	default:
		return false
	}
}

func consumeEmptyFuncParens(line string, openIdx int) (int, bool) {
	j := openIdx + 1
	for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	if j < len(line) && line[j] == ')' {
		return j, true
	}
	return 0, false
}

type arithLookKind uint8

const (
	arithLookParen arithLookKind = iota
	arithLookSingle
	arithLookAnsiC
	arithLookBacktick
	arithLookDouble
	arithLookParam
)

type arithLookFrame struct {
	kind                 arithLookKind
	key                  uint64
	hasKey               bool
	isCmdSubst           bool
	isCmdSubstWrapper    bool
	isDowngradedCmdSubst bool
	isWordParen          bool
	sawSpeculative       bool
	inOuterDouble        bool
	parenDepth           int
}

func arithContCloseParenPos(scanLines []string, curLine string, li, closeIdx int, allowSplit bool) (nextLi, nextCol int, ok bool) {
	if closeIdx+1 < len(curLine) {
		if curLine[closeIdx+1] == ')' {
			return li, closeIdx + 1, true
		}
		if allowSplit && curLine[closeIdx+1] == '\\' && closeIdx+2 == len(curLine) {
			for nextIdx := li + 1; nextIdx < len(scanLines); nextIdx++ {
				nextLine := scanLines[nextIdx]
				if nextLine == `\` {
					continue
				}
				if len(nextLine) > 0 && nextLine[0] == ')' {
					return nextIdx, 0, true
				}
				return 0, 0, false
			}
		}
	}
	return 0, 0, false
}

func arithHasContCloseParen(scanLines []string, curLine string, li, closeIdx int, allowSplit bool) bool {
	_, _, ok := arithContCloseParenPos(scanLines, curLine, li, closeIdx, allowSplit)
	return ok
}

func arithParamInWordParen(stack []arithLookFrame) bool {
	k := len(stack) - 1
	for k >= 0 && stack[k].kind == arithLookParam && !stack[k].inOuterDouble {
		k--
	}
	return k >= 0 && stack[k].kind == arithLookParen && stack[k].isWordParen
}

// arithMatchesDoubleParen disambiguates (( arith )) / $(( arith )) vs nested
// subshells across s.lines when populated. Like GNU Bash's parse_comsub and
// parse_dparen, this lookahead is lexical and does not skip heredoc bodies or
// unquoted parameter-expansion parens (empirically with bash -euo pipefail:
// "))" inside unquoted ${...} closes the arithmetic block immediately while
// an unmatched single ")" downgrades to nested subshells).
func (s *bashScanState) arithMatchesDoubleParen(line string, innerOpenIdx int) (matched, isDoubleClose bool) {
	matched, isDoubleClose, _ = s.arithMatchesDoubleParenDetailed(line, innerOpenIdx)
	return matched, isDoubleClose
}

func (s *bashScanState) arithMatchesDoubleParenDetailed(line string, innerOpenIdx int) (matched, isDoubleClose, confirmed bool) {
	return s.arithMatchesDoubleParenResolved(line, innerOpenIdx, false, false)
}

func (s *bashScanState) arithMatchesDoubleParenMode(line string, innerOpenIdx int, isCmdSubst bool) (matched, isDoubleClose, confirmed bool) {
	return s.arithMatchesDoubleParenResolved(line, innerOpenIdx, isCmdSubst, true)
}

func (s *bashScanState) arithMatchesDoubleParenResolved(line string, innerOpenIdx int, isCmdSubst, hasExplicitKind bool) (matched, isDoubleClose, confirmed bool) {
	scanLines := s.lines
	startLineIdx := s.lineIdx
	if len(s.contSegs) > 0 && len(scanLines) > 0 {
		idx := sort.Search(len(s.contSegs), func(k int) bool {
			return s.contSegs[k].chunkStart+s.contSegs[k].length > innerOpenIdx
		})
		if idx < len(s.contSegs) {
			seg := s.contSegs[idx]
			if innerOpenIdx >= seg.chunkStart {
				origCol := seg.lineStart + (innerOpenIdx - seg.chunkStart)
				if seg.lineIdx >= 0 && seg.lineIdx < len(scanLines) && origCol >= 0 && origCol < len(scanLines[seg.lineIdx]) {
					line = scanLines[seg.lineIdx]
					startLineIdx = seg.lineIdx
					innerOpenIdx = origCol
				}
			}
		}
	}
	if !hasExplicitKind {
		isCmdSubst = innerOpenIdx >= 2 && line[innerOpenIdx-1] == '(' && line[innerOpenIdx-2] == '$' && !endsWithOddBackslashes(line[:innerOpenIdx-2])
	}
	hasMultiLines := len(scanLines) > 0 && startLineIdx >= 0 && startLineIdx < len(scanLines) &&
		(scanLines[startLineIdx] == line || strings.HasSuffix(line, scanLines[startLineIdx]))
	useMemo := hasMultiLines && scanLines[startLineIdx] == line
	if !hasMultiLines {
		scanLines = []string{line}
		startLineIdx = 0
	}
	var startKey uint64
	if useMemo {
		startKey = uint64(startLineIdx)<<32 | uint64(innerOpenIdx)
		if cached := s.arithMemo[startKey]; cached != 0 {
			return cached != 2, cached == 1 || cached == 3, cached == 1
		}
		if s.arithMemo == nil {
			s.arithMemo = make(map[uint64]int8)
		}
	}
	stack := []arithLookFrame{{kind: arithLookParen, key: startKey, hasKey: useMemo, isCmdSubst: isCmdSubst}}
	popFrame := func() arithLookFrame {
		popped := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if len(stack) > 0 && popped.sawSpeculative {
			stack[len(stack)-1].sawSpeculative = true
		}
		return popped
	}
	prevEndedWithCont := false
	prevContBoundary := false
	skipOnceLine, skipOnceCol := -1, -1
	for li := startLineIdx; li < len(scanLines); li++ {
		curLine := line
		startJ := 0
		if li > startLineIdx {
			curLine = scanLines[li]
		} else {
			startJ = innerOpenIdx + 1
		}
		brokeOnComment := false
		pushDollarParen := func(j int) {
			stack[len(stack)-1].sawSpeculative = true
			isArithComsub := j+2 < len(curLine) && curLine[j+2] == '('
			stack = append(stack, arithLookFrame{
				kind:              arithLookParen,
				isCmdSubstWrapper: isArithComsub,
				isWordParen:       !isArithComsub,
			})
		}
		recordAndRemoveParenAt := func(k, j int, forceSpeculative bool) {
			removed := stack[k]
			if removed.hasKey {
				dblK := arithHasContCloseParen(scanLines, curLine, li, j, removed.isCmdSubst)
				val := int8(-1)
				if dblK {
					if forceSpeculative || removed.sawSpeculative {
						val = 3
					} else {
						val = 1
					}
				}
				s.arithMemo[removed.key] = val
			}
			copy(stack[k:], stack[k+1:])
			stack[len(stack)-1] = arithLookFrame{}
			stack = stack[:len(stack)-1]
			if k-1 >= 0 && (forceSpeculative || removed.sawSpeculative) {
				stack[k-1].sawSpeculative = true
			}
		}
		for j := startJ; j < len(curLine); j++ {
			if li == skipOnceLine && j == skipOnceCol {
				skipOnceLine = -1
				continue
			}
			c := curLine[j]
			top := stack[len(stack)-1].kind
			switch top {
			case arithLookSingle:
				if c == '\'' {
					_ = popFrame()
				}
				continue
			case arithLookAnsiC:
				if c == '\\' && j+1 < len(curLine) {
					j++
					continue
				}
				if c == '\'' {
					_ = popFrame()
				}
				continue
			case arithLookBacktick:
				if c == '\\' && j+1 < len(curLine) {
					j++
					continue
				}
				if c == '`' {
					_ = popFrame()
				}
				continue
			case arithLookDouble:
				if c == '\\' && j+1 < len(curLine) {
					j++
					continue
				}
				switch c {
				case '`':
					stack[len(stack)-1].sawSpeculative = true
					stack = append(stack, arithLookFrame{kind: arithLookBacktick})
				case '"':
					_ = popFrame()
				case '$':
					if j+1 < len(curLine) {
						switch curLine[j+1] {
						case '{':
							j++
							stack = append(stack, arithLookFrame{kind: arithLookParam, inOuterDouble: true})
						case '(':
							pushDollarParen(j)
							j++
						}
					}
				}
				continue
			}
			// In GNU Bash, '#' is never a comment inside ${...}; only check for
			// keyword-boundary comments at outer arithmetic parenthesis level.
			if top == arithLookParen && c == '#' {
				hasBoundary := false
				if j > 0 {
					hasBoundary = isBashKeywordBoundary(curLine[j-1])
				} else if li > startLineIdx {
					hasBoundary = !prevEndedWithCont || prevContBoundary
				}
				if hasBoundary {
					stack[len(stack)-1].sawSpeculative = true
					brokeOnComment = true
					break
				}
			}
			switch c {
			case '\\':
				if j+1 < len(curLine) {
					j++
				}
			case '\'':
				if top == arithLookParam && stack[len(stack)-1].inOuterDouble {
					// Keep '}' active for outer double-quoted ${...} while
					// preserving speculative rollback for Bash 3.2/4.2 quirks.
					stack[len(stack)-1].sawSpeculative = true
				} else {
					stack = append(stack, arithLookFrame{kind: arithLookSingle})
				}
			case '"':
				stack = append(stack, arithLookFrame{kind: arithLookDouble})
			case '`':
				stack[len(stack)-1].sawSpeculative = true
				stack = append(stack, arithLookFrame{kind: arithLookBacktick})
			case '$':
				if j+1 < len(curLine) {
					switch curLine[j+1] {
					case '\'':
						if top != arithLookParam || !stack[len(stack)-1].inOuterDouble {
							j++
							stack = append(stack, arithLookFrame{kind: arithLookAnsiC})
						}
					case '{':
						inDoubleParam := top == arithLookParam && stack[len(stack)-1].inOuterDouble
						j++
						stack = append(stack, arithLookFrame{kind: arithLookParam, inOuterDouble: inDoubleParam})
					case '(':
						pushDollarParen(j)
						j++
					}
				}
			case '}':
				if top == arithLookParam {
					popped := popFrame()
					if !popped.inOuterDouble && popped.parenDepth > 0 && len(stack) > 0 {
						if stack[len(stack)-1].kind == arithLookParam {
							stack[len(stack)-1].parenDepth += popped.parenDepth
						} else {
							stack[len(stack)-1].sawSpeculative = true
							for range popped.parenDepth {
								stack = append(stack, arithLookFrame{
									kind:           arithLookParen,
									sawSpeculative: true,
								})
							}
						}
					}
				}
			case '(':
				if top == arithLookParen {
					innerWordParen := stack[len(stack)-1].isWordParen
					innerCmdSubst := !innerWordParen && j >= 2 && curLine[j-1] == '(' && curLine[j-2] == '$' && !endsWithOddBackslashes(curLine[:j-2])
					stack = append(stack, arithLookFrame{
						kind:        arithLookParen,
						key:         uint64(li)<<32 | uint64(j),
						hasKey:      useMemo && !innerWordParen && (j > 0 || !prevEndedWithCont),
						isCmdSubst:  innerCmdSubst,
						isWordParen: innerWordParen,
					})
				} else if top == arithLookParam && !stack[len(stack)-1].inOuterDouble && !arithParamInWordParen(stack) {
					stack[len(stack)-1].parenDepth++
				}
			case ')':
				if top == arithLookParen {
					popped := popFrame()
					dbl := arithHasContCloseParen(scanLines, curLine, li, j, popped.isCmdSubst)
					if popped.hasKey {
						val := int8(-1)
						if dbl {
							if popped.sawSpeculative {
								val = 3
							} else {
								val = 1
							}
						}
						s.arithMemo[popped.key] = val
					}
					if popped.isCmdSubst && !dbl && len(stack) > 0 && stack[len(stack)-1].isCmdSubstWrapper {
						stack[len(stack)-1].isCmdSubstWrapper = false
						stack[len(stack)-1].isDowngradedCmdSubst = true
					}
					if len(stack) == 0 {
						return true, dbl, dbl && !popped.sawSpeculative
					}
				} else if top == arithLookParam && !stack[len(stack)-1].inOuterDouble {
					matchedParamParen := false
					k := len(stack) - 1
					for ; k >= 0 && stack[k].kind == arithLookParam && !stack[k].inOuterDouble; k-- {
						if stack[k].parenDepth > 0 {
							stack[k].parenDepth--
							matchedParamParen = true
							break
						}
					}
					if !matchedParamParen && k >= 0 && stack[k].kind == arithLookParen && !stack[k].isWordParen {
						if k == 0 {
							dbl := arithHasContCloseParen(scanLines, curLine, li, j, stack[0].isCmdSubst)
							for len(stack) > 1 {
								_ = popFrame()
							}
							popped := popFrame()
							if popped.hasKey {
								val := int8(-1)
								if dbl {
									val = 3
								}
								s.arithMemo[popped.key] = val
							}
							return true, dbl, false
						}
						if stack[k].isCmdSubst && k >= 2 && stack[k-1].kind == arithLookParen && stack[k-1].isCmdSubstWrapper {
							nextLi, nextCol, dbl := arithContCloseParenPos(scanLines, curLine, li, j, true)
							if dbl {
								for len(stack)-1 > k {
									_ = popFrame()
								}
								popped := popFrame()
								if popped.hasKey {
									s.arithMemo[popped.key] = 3
								}
								_ = popFrame()
								if nextLi == li {
									j = nextCol
								} else {
									skipOnceLine, skipOnceCol = nextLi, nextCol
								}
								continue
							}
							recordAndRemoveParenAt(k, j, true)
							stack[k-1].isCmdSubstWrapper = false
							stack[k-1].isDowngradedCmdSubst = true
							continue
						}
						if stack[k].isDowngradedCmdSubst {
							for len(stack)-1 > k {
								_ = popFrame()
							}
							_ = popFrame()
							continue
						}
						recordAndRemoveParenAt(k, j, true)
					}
				}
			}
		}
		if !brokeOnComment && endsWithOddBackslashes(curLine) {
			if len(curLine) >= 2 {
				prevContBoundary = isBashKeywordBoundary(curLine[len(curLine)-2])
			} else if !prevEndedWithCont {
				prevContBoundary = true
			}
			prevEndedWithCont = true
		} else {
			prevEndedWithCont = false
			prevContBoundary = false
		}
	}
	if useMemo {
		for _, frame := range stack {
			if frame.kind == arithLookParen && frame.hasKey {
				s.arithMemo[frame.key] = 2
			}
		}
	}
	return false, false, false
}

func parseBashHexDigits(s string, maxDigits int) (val uint32, consumed int) {
	for consumed < maxDigits && consumed < len(s) {
		c := s[consumed]
		var d uint32
		switch {
		case c >= '0' && c <= '9':
			d = uint32(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint32(c-'A') + 10
		default:
			return val, consumed
		}
		val = val*16 + d
		consumed++
	}
	return val, consumed
}

// parseBashAnsiCDelim unescapes a Bash ANSI-C $'...' heredoc delimiter word
// segment starting immediately after "$'", returning the unescaped delimiter
// fragment and the index immediately after the closing single quote.
func parseBashAnsiCDelim(line string, startIdx int) (string, int, bool) {
	var out strings.Builder
	nulTruncated := false
	writeByte := func(b byte) {
		if b == 0 {
			nulTruncated = true
			return
		}
		if !nulTruncated {
			out.WriteByte(b)
		}
	}
	writeRune := func(r rune) {
		if r == 0 {
			nulTruncated = true
			return
		}
		if !nulTruncated {
			out.WriteRune(r)
		}
	}
	for j := startIdx; j < len(line); {
		c := line[j]
		if c == '\'' {
			return out.String(), j + 1, true
		}
		if c != '\\' {
			writeByte(c)
			j++
			continue
		}
		if j+1 >= len(line) {
			return "", 0, false
		}
		esc := line[j+1]
		j += 2
		switch esc {
		case '\\', '\'', '"', '?':
			writeByte(esc)
		case 'a':
			writeByte('\a')
		case 'b':
			writeByte('\b')
		case 'e', 'E':
			writeByte(0x1b)
		case 'f':
			writeByte('\f')
		case 'n':
			writeByte('\n')
		case 'r':
			writeByte('\r')
		case 't':
			writeByte('\t')
		case 'v':
			writeByte('\v')
		case 'c':
			if j >= len(line) {
				return "", 0, false
			}
			ctrl := line[j]
			if ctrl == '\'' {
				writeByte('\\')
				writeByte('c')
				return out.String(), j + 1, true
			}
			j++
			if ctrl == '\\' && j < len(line) {
				switch line[j] {
				case '\\':
					j++
					writeByte(ctrl & 0x1f)
				case '\'':
					j++
					writeByte(ctrl & 0x1f)
					writeByte('\'')
				default:
					writeByte(ctrl & 0x1f)
				}
				continue
			}
			if ctrl == '?' {
				writeByte(0x7f)
			} else {
				writeByte(ctrl & 0x1f)
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			val := int(esc - '0')
			for k := 0; k < 2 && j < len(line) && line[j] >= '0' && line[j] <= '7'; k++ {
				val = val*8 + int(line[j]-'0')
				j++
			}
			writeByte(byte(val))
		case 'x':
			val, consumed := parseBashHexDigits(line[j:], 2)
			if consumed == 0 {
				writeByte('\\')
				writeByte('x')
			} else {
				j += consumed
				writeByte(byte(val))
			}
		case 'u', 'U':
			maxDigits := 4
			if esc == 'U' {
				maxDigits = 8
			}
			val, consumed := parseBashHexDigits(line[j:], maxDigits)
			if consumed == 0 {
				writeByte('\\')
				writeByte(esc)
			} else {
				digitStart := j
				j += consumed
				if val <= 0x10ffff && utf8.ValidRune(rune(val)) {
					writeRune(rune(val))
				} else if !nulTruncated {
					out.WriteByte('\\')
					out.WriteByte(esc)
					out.WriteString(line[digitStart:j])
				}
			}
		default:
			writeByte('\\')
			writeByte(esc)
		}
	}
	return "", 0, false
}

func findClosingRawBacktick(line string, startIdx int) (int, bool) {
	for j := startIdx; j < len(line); j++ {
		if line[j] == '\\' && j+1 < len(line) {
			j++
			continue
		}
		if line[j] == '`' {
			return j, true
		}
	}
	return 0, false
}

func unescapeBashBacktick(raw string, inDoubleQuote bool) string {
	if !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var out strings.Builder
	out.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			next := raw[i+1]
			if next == '$' || next == '`' || next == '\\' || (inDoubleQuote && next == '"') {
				out.WriteByte(next)
				i++
				continue
			}
		}
		out.WriteByte(raw[i])
	}
	return out.String()
}

func parseBashDoubleHereDocDelim(line string, startIdx int) (string, int, bool) {
	var out strings.Builder
	j := startIdx
	for j < len(line) {
		dc := line[j]
		if dc == '\\' && j+1 < len(line) {
			esc := line[j+1]
			if esc == '"' || esc == '\\' || esc == '$' || esc == '`' {
				out.WriteByte(esc)
			} else {
				out.WriteByte('\\')
				out.WriteByte(esc)
			}
			j += 2
			continue
		}
		if dc == '"' {
			return out.String(), j + 1, true
		}
		out.WriteByte(dc)
		j++
	}
	return "", 0, false
}

// parseBashHereDocSpec parses a POSIX heredoc redirection starting at '<<'
// (index ltIdx), returning the unquoted delimiter, tab-strip flag, and the
// byte index immediately after the delimiter token.
func parseBashHereDocSpec(line string, ltIdx int) (spec bashHeredocSpec, nextIdx int, ok bool) {
	j := ltIdx + 2
	if j < len(line) && line[j] == '-' {
		spec.stripTabs = true
		j++
	}
	for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	if j >= len(line) || line[j] == '#' || strings.ContainsRune(";&|()<>", rune(line[j])) {
		return bashHeredocSpec{}, 0, false
	}
	var delim strings.Builder
	hasToken := false
	for j < len(line) {
		c := line[j]
		if strings.ContainsRune(" \t;&|()<>", rune(c)) {
			break
		}
		switch c {
		case '\'':
			j++
			end := strings.IndexByte(line[j:], '\'')
			if end < 0 {
				return bashHeredocSpec{}, 0, false
			}
			delim.WriteString(line[j : j+end])
			j += end + 1
			hasToken = true
			spec.quoted = true
		case '$':
			switch {
			case j+1 < len(line) && line[j+1] == '\'':
				val, endIdx, parsed := parseBashAnsiCDelim(line, j+2)
				if !parsed {
					return bashHeredocSpec{}, 0, false
				}
				delim.WriteString(val)
				j = endIdx
				spec.quoted = true
			case j+1 < len(line) && line[j+1] == '"':
				val, endIdx, parsed := parseBashDoubleHereDocDelim(line, j+2)
				if !parsed {
					return bashHeredocSpec{}, 0, false
				}
				delim.WriteString(val)
				j = endIdx
				spec.quoted = true
			default:
				delim.WriteByte(c)
				j++
			}
			hasToken = true
		case '"':
			val, endIdx, parsed := parseBashDoubleHereDocDelim(line, j+1)
			if !parsed {
				return bashHeredocSpec{}, 0, false
			}
			delim.WriteString(val)
			j = endIdx
			hasToken = true
			spec.quoted = true
		case '\\':
			if j+1 < len(line) {
				delim.WriteByte(line[j+1])
				j += 2
				hasToken = true
				spec.quoted = true
			} else {
				return bashHeredocSpec{}, 0, false
			}
		default:
			delim.WriteByte(c)
			j++
			hasToken = true
		}
	}
	if !hasToken {
		return bashHeredocSpec{}, 0, false
	}
	delimStr := delim.String()
	if strings.ContainsRune(delimStr, '\n') {
		return bashHeredocSpec{}, 0, false
	}
	spec.delim = delimStr
	return spec, j, true
}

func (s *bashScanState) consumeDollarParen(line string, i int) (int, bool) {
	fromArithDowngrade := false
	if i+2 < len(line) && line[i+2] == '(' {
		matched, doubleClose, confirmed := s.arithMatchesDoubleParenMode(line, i+2, true)
		if !matched || doubleClose {
			s.frames = append(s.frames, bashLexFrame{
				kind:                    bashFrameArith,
				fromCmdSubstDoubleParen: true,
				arithConfirmed:          matched && doubleClose && confirmed,
			})
			return i + 2, true
		}
		fromArithDowngrade = true
	}
	s.frames = append(s.frames, bashLexFrame{
		kind:               bashFrameCmdSubst,
		fromArithDowngrade: fromArithDowngrade,
	})
	return i + 1, true
}

func (s *bashScanState) consumeUnquotedDollar(line string, i int) (int, bool) {
	inOuterDoubleParam := len(s.frames) > 0 &&
		s.frames[len(s.frames)-1].kind == bashFrameParamExpand &&
		s.frames[len(s.frames)-1].inOuterDouble
	if i+1 < len(line) {
		switch line[i+1] {
		case '\'':
			if !inOuterDoubleParam {
				s.pushFrame(bashFrameAnsiC)
				return i + 1, false
			}
		case '{':
			s.frames = append(s.frames, bashLexFrame{kind: bashFrameParamExpand, inOuterDouble: inOuterDoubleParam})
			return i + 1, false
		case '(':
			return s.consumeDollarParen(line, i)
		}
	}
	top := s.topKind()
	if top == bashFrameNone || top == bashFrameCmdSubst || top == bashFrameBacktick || top == bashFrameSubshell ||
		(top == bashFrameCase && !s.frames[len(s.frames)-1].inPattern) {
		s.completeHeaderWordPart()
	}
	return i, false
}

// enclosingUnquotedParamParenIdx returns the index of the bashFrameArith,
// downgraded arithmetic bashFrameCmdSubst, or subshell/array-literal directly inside a
// downgraded arithmetic bashFrameCmdSubst beneath the contiguous unquoted
// bashFrameParamExpand chain at the top of s.frames, or -1 if none.
func (s *bashScanState) enclosingUnquotedParamParenIdx() int {
	k := len(s.frames) - 1
	for k >= 0 && s.frames[k].kind == bashFrameParamExpand && !s.frames[k].inOuterDouble {
		k--
	}
	if k >= 0 && (s.frames[k].kind == bashFrameArith || (s.frames[k].kind == bashFrameCmdSubst && s.frames[k].fromArithDowngrade)) {
		return k
	}
	if k >= 0 && (s.frames[k].kind == bashFrameSubshell || s.frames[k].kind == bashFrameArrayLiteral) {
		for p := k - 1; p >= 0; p-- {
			if s.frames[p].kind == bashFrameSubshell || s.frames[p].kind == bashFrameArrayLiteral {
				continue
			}
			if s.frames[p].kind == bashFrameCmdSubst && s.frames[p].fromArithDowngrade {
				return k
			}
			break
		}
	}
	return -1
}

// closeArithAtDoubleParen unwinds any unclosed unquoted parameter-expansion
// frames above arithIdx and closes the bashFrameArith at arithIdx.
func (s *bashScanState) closeArithAtDoubleParen(arithIdx int, stopOnEmpty bool, atWordStart *bool) bool {
	for len(s.frames)-1 > arithIdx {
		s.popFrame()
	}
	fromForArith := s.frames[arithIdx].fromForArith
	s.popFrame()
	if stopOnEmpty && len(s.frames) == 0 {
		s.arithClosed = true
		return true
	}
	if fromForArith {
		s.setCmdStart(true)
		s.setAssignDisallowed(true)
		s.setHeaderStage(bashHeaderNone)
		*atWordStart = true
	} else {
		if !s.isQuoted() && s.topKind() != bashFrameParamExpand {
			s.completeHeaderWordPart()
		}
		*atWordStart = false
	}
	return false
}

// downgradeArithAtSingleClose converts a speculative bashFrameArith at
// arithIdx to a subshell or downgraded command-substitution frame when closed by a single ')'.
func (s *bashScanState) downgradeArithAtSingleClose(arithIdx int, atWordStart *bool) {
	if s.frames[arithIdx].fromForArith || s.frames[arithIdx].arithConfirmed {
		return
	}
	switch {
	case s.frames[arithIdx].fromCmdDoubleParen:
		s.frames[arithIdx].kind = bashFrameSubshell
		s.frames[arithIdx].fromCmdDoubleParen = false
		s.frames[arithIdx].cmdStarted = false
		*atWordStart = true
	case s.frames[arithIdx].fromCmdSubstDoubleParen:
		s.frames[arithIdx].kind = bashFrameCmdSubst
		s.frames[arithIdx].fromCmdSubstDoubleParen = false
		s.frames[arithIdx].fromArithDowngrade = true
		s.frames[arithIdx].cmdStarted = true
		s.frames[arithIdx].assignDisallowed = true
		*atWordStart = true
	}
}

// convertSpeculativeArithToSubshell rewrites a speculative bashFrameArith
// frame (from '((' or '$((') into subshell/command-substitution frames when an
// unquoted '#' comment appears before any matching '))'.
func (s *bashScanState) convertSpeculativeArithToSubshell() bool {
	if len(s.frames) == 0 {
		return false
	}
	last := len(s.frames) - 1
	frame := s.frames[last]
	if frame.kind != bashFrameArith || frame.fromForArith || frame.arithConfirmed || (!frame.fromCmdDoubleParen && !frame.fromCmdSubstDoubleParen) {
		return false
	}
	nestedParens := frame.parenDepth
	s.frames = s.frames[:last]
	if frame.fromCmdSubstDoubleParen {
		s.frames = append(s.frames, bashLexFrame{
			kind:               bashFrameCmdSubst,
			fromArithDowngrade: true,
			cmdStarted:         true,
			assignDisallowed:   true,
		})
	} else {
		s.pushFrame(bashFrameSubshell)
	}
	s.pushFrame(bashFrameSubshell)
	for range nestedParens {
		s.pushFrame(bashFrameSubshell)
	}
	return true
}

func (s *bashScanState) consumeDoubleQuoteDollar(line string, i int) (int, bool) {
	if i+1 < len(line) {
		switch line[i+1] {
		case '{':
			s.frames = append(s.frames, bashLexFrame{kind: bashFrameParamExpand, inOuterDouble: true})
			return i + 1, false
		case '(':
			return s.consumeDollarParen(line, i)
		}
	}
	return i, false
}

func (s *bashScanState) noteCommandBacktickCompleted() {
	top := s.topKind()
	if top == bashFrameNone || top == bashFrameCmdSubst || top == bashFrameSubshell ||
		(top == bashFrameCase && !s.frames[len(s.frames)-1].inPattern) {
		s.completeHeaderWordPart()
	}
}

func (s *bashScanState) emitExpandedBacktick(raw string, inDoubleQuote bool, strippedCode *strings.Builder) {
	inner, err := activeBashCodeLinesChecked(unescapeBashBacktick(raw, inDoubleQuote))
	if err != nil {
		s.heredocOpenError = true
	}
	if len(inner) > 0 {
		strippedCode.WriteString(strings.Join(inner, "\n"))
	}
	s.noteCommandBacktickCompleted()
}

func (s *bashScanState) consumeBacktickStart(
	line string,
	btIdx int,
	inDoubleQuote, stopOnEmpty bool,
	copiedUpTo *int,
	hasStripped *bool,
	strippedCode *strings.Builder,
) int {
	closeIdx, ok := findClosingRawBacktick(line, btIdx+1)
	if !ok {
		if !stopOnEmpty && !s.preserveRawBackticks {
			strippedCode.WriteString(line[*copiedUpTo : btIdx+1])
			*copiedUpTo = len(line)
			*hasStripped = true
			s.backtickBuf.Reset()
			s.backtickBuf.WriteString(line[btIdx+1:])
			s.backtickBuf.WriteByte('\n')
			s.backtickHead = line[btIdx+1:]
			s.backtickInDouble = inDoubleQuote
		}
		s.backtickGen++
		s.pushFrame(bashFrameBacktick)
		return len(line)
	}
	if !stopOnEmpty && !s.preserveRawBackticks {
		strippedCode.WriteString(line[*copiedUpTo : btIdx+1])
		s.emitExpandedBacktick(line[btIdx+1:closeIdx], inDoubleQuote, strippedCode)
		*copiedUpTo = closeIdx
		*hasStripped = true
	} else {
		s.noteCommandBacktickCompleted()
	}
	return closeIdx
}

// activeLine updates nested quote/subshell/arithmetic/parameter/array/cond/
// case/heredoc state for one line of bash source and returns the non-comment
// active slice of that line along with whether the line contributes executable
// bash code (excluding heredoc bodies, blank lines, and comment-only lines
// outside quotes).
func (s *bashScanState) activeLine(line string) (string, bool) {
	code, active, _ := s.scanLine(line, 0, false)
	return code, active
}

func (s *bashScanState) scanLine(line string, startIdx int, stopOnEmpty bool) (string, bool, int) {
	return s.scanLineForCont(line, startIdx, stopOnEmpty, bashContInput{}, nil)
}

func (s *bashScanState) scanLineForCont(
	line string,
	startIdx int,
	stopOnEmpty bool,
	cont bashContInput,
	cp *bashScanCheckpoint,
) (string, bool, int) {
	var strippedCode strings.Builder
	copiedUpTo := startIdx
	hasStripped := false
	justClosedBacktick := cont.active && cont.justClosedBacktick
	closedBacktickHere := false
	startedInNonExecFrame := !s.inExecCodeContext() && !s.inHereDocBody()
	if cont.active {
		startedInNonExecFrame = cont.startedInNonExec
	}
	sawTopLevelCodeByte := cont.active && cont.sawTopLevelCode
	if !stopOnEmpty {
		s.lastLineHadComment = false
		s.scanPoppedToTopLevel = cont.active && cont.poppedToTopLevel
		s.reachedTopLevelInCall = cont.active && cont.reachedTopLevel
	}
	contLimit := len(line)
	if cont.hasTrailingCont && endsWithOddBackslashes(line) {
		contLimit = len(line) - 1
	}
	atLineStart := !cont.active && startIdx == 0 && (!stopOnEmpty || len(s.lines) > 0)
	if atLineStart {
		if earlyQ := s.nextEarlyHeredocQueue(); earlyQ != nil {
			prevErr := s.heredocOpenError
			if expanded, closed := s.consumeHereDocLine(earlyQ, line); closed && !stopOnEmpty {
				if len(expanded) > 0 || (!prevErr && s.heredocOpenError) {
					s.reachedTopLevelInCall = true
				}
				if len(expanded) > 0 {
					return strings.Join(expanded, "\n"), true, -1
				}
			}
			return "", false, -1
		}
	}
	if atLineStart && s.topKind() == bashFrameBacktick {
		closeIdx, ok := findClosingRawBacktick(line, 0)
		if !ok {
			if !stopOnEmpty {
				if s.preserveRawBackticks {
					return line, true, -1
				}
				s.backtickBuf.WriteString(line)
				s.backtickBuf.WriteByte('\n')
			}
			return "", false, -1
		}
		raw := s.backtickBuf.String() + line[:closeIdx]
		inDQ := s.backtickInDouble
		s.backtickBuf.Reset()
		s.backtickHead = ""
		s.backtickInDouble = false
		s.popFrame()
		if !stopOnEmpty && s.inExecCodeContext() {
			s.scanPoppedToTopLevel = true
		}
		if !stopOnEmpty && !s.preserveRawBackticks {
			s.emitExpandedBacktick(raw, inDQ, &strippedCode)
			copiedUpTo = closeIdx
			hasStripped = true
		} else {
			s.noteCommandBacktickCompleted()
		}
		startIdx = closeIdx + 1
		justClosedBacktick = true
		closedBacktickHere = true
		if !stopOnEmpty && s.inExecCodeContext() {
			sawTopLevelCodeByte = true
		}
		if cp != nil && startIdx <= contLimit {
			cp.recordBacktickClose(s, startIdx, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, line[startIdx-1])
		}
	} else if atLineStart {
		if _, queue, scopeIdx := s.activeHeredocScope(); len(*queue) > 0 && !s.hasWordFrameAbove(scopeIdx) {
			prevErr := s.heredocOpenError
			if expanded, closed := s.consumeHereDocLine(queue, line); closed && !stopOnEmpty {
				if (len(expanded) > 0 || (!prevErr && s.heredocOpenError)) && s.inExecCodeContext() {
					s.reachedTopLevelInCall = true
				}
				if len(expanded) > 0 {
					return strings.Join(expanded, "\n"), true, -1
				}
			}
			return "", false, -1
		}
	}
	wasQuoted := s.isQuoted()
	atWordStart := !wasQuoted && !justClosedBacktick
	if cont.active && !closedBacktickHere {
		atWordStart = cont.atWordStart
	}
	commentIdx := -1
	for i := startIdx; i < len(line); i++ {
		ch := line[i]
		top := s.topKind()
		if top == bashFrameSingle {
			next := strings.IndexByte(line[i:], '\'')
			if next < 0 {
				break
			}
			i += next
			s.popFrame()
			if s.topKind() != bashFrameParamExpand {
				s.completeHeaderWordPart()
			}
			atWordStart = false
			continue
		}
		if top == bashFrameAnsiC {
			next := strings.IndexAny(line[i:], `\'`)
			if next < 0 {
				break
			}
			i += next
			if line[i] == '\\' {
				if i+1 < len(line) {
					i++
				}
				continue
			}
			s.popFrame()
			if !s.isQuoted() && s.topKind() != bashFrameParamExpand {
				s.completeHeaderWordPart()
			}
			atWordStart = false
			continue
		}
		if top == bashFrameDouble {
			next := strings.IndexAny(line[i:], "\\\"$`")
			if next < 0 {
				if cp != nil && !s.heredocOpenError && contLimit > i {
					pos := contLimit
					if line[pos-1] == '$' {
						pos--
					}
					if pos > i {
						cp.record(s, pos, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, line[pos-1])
					}
				}
				break
			}
			if cp != nil && !s.heredocOpenError && next > 0 && i+next <= contLimit && line[i+next-1] != '$' {
				cp.record(s, i+next, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, line[i+next-1])
			}
			i += next
			switch line[i] {
			case '\\':
				if i+1 < len(line) {
					i++
					if cp != nil && !s.heredocOpenError && i+1 <= contLimit {
						cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, line[i])
					}
				}
			case '"':
				s.popFrame()
				if !s.isQuoted() && s.topKind() != bashFrameParamExpand {
					s.completeHeaderWordPart()
				}
				atWordStart = false
				newTop := s.topKind()
				isAllowedOuter := newTop == bashFrameNone || newTop == bashFrameCmdSubst || newTop == bashFrameSubshell || newTop == bashFrameArrayLiteral || (newTop == bashFrameCase && !s.frames[len(s.frames)-1].inPattern)
				if isAllowedOuter && s.headerStage() == bashHeaderNone && s.caseStage() == bashCaseNone && cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, line[i])
				}
			case '`':
				i = s.consumeBacktickStart(line, i, true, stopOnEmpty, &copiedUpTo, &hasStripped, &strippedCode)
				atWordStart = false
				if cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, line[i])
				}
			case '$':
				i, atWordStart = s.consumeDoubleQuoteDollar(line, i)
			}
			continue
		}
		if top == bashFrameParamExpand {
			last := len(s.frames) - 1
			inOuterDouble := s.frames[last].inOuterDouble
			inInnerSingle := s.frames[last].inInnerSingle
			switch ch {
			case '\\':
				if i+1 < len(line) && (!inOuterDouble || !inInnerSingle || line[i+1] != '\'') {
					i++
				}
			case '\'':
				if inOuterDouble {
					if s.allowSingleInDouble {
						s.frames[last].inInnerSingle = !inInnerSingle
						s.sawSingleInDoubleParam = true
					}
				} else {
					s.pushFrame(bashFrameSingle)
				}
			case '"':
				if !inOuterDouble || !inInnerSingle {
					s.pushFrame(bashFrameDouble)
				}
			case '`':
				if !inOuterDouble || !inInnerSingle {
					// Backticks inside "${...}" do not unescape \" into double quotes in Bash.
					i = s.consumeBacktickStart(line, i, false, stopOnEmpty, &copiedUpTo, &hasStripped, &strippedCode)
					atWordStart = false
				}
			case '$':
				if !inOuterDouble || !inInnerSingle {
					i, atWordStart = s.consumeUnquotedDollar(line, i)
				}
			case '(':
				if !inOuterDouble && s.enclosingUnquotedParamParenIdx() >= 0 {
					s.frames[last].parenDepth++
				}
			case ')':
				if !inOuterDouble {
					if parenIdx := s.enclosingUnquotedParamParenIdx(); parenIdx >= 0 {
						matchedParamParen := false
						for p := last; p > parenIdx; p-- {
							if s.frames[p].parenDepth > 0 {
								s.frames[p].parenDepth--
								matchedParamParen = true
								break
							}
						}
						if !matchedParamParen {
							switch {
							case s.frames[parenIdx].kind == bashFrameSubshell || s.frames[parenIdx].kind == bashFrameArrayLiteral:
								if s.frames[parenIdx].parenDepth > 0 {
									s.frames[parenIdx].parenDepth--
								} else {
									s.removeFrameAt(parenIdx)
								}
							case s.frames[parenIdx].kind != bashFrameArith:
								if s.frames[parenIdx].parenDepth > 0 {
									s.frames[parenIdx].parenDepth--
								} else {
									for len(s.frames)-1 > parenIdx {
										s.popFrame()
									}
									fromWordParen := s.frames[parenIdx].kind == bashFrameCmdSubst
									s.popFrame()
									if stopOnEmpty && len(s.frames) == 0 {
										return "", false, i
									}
									if !s.isQuoted() && s.topKind() != bashFrameParamExpand {
										if fromWordParen {
											s.completeHeaderWordPart()
										} else {
											s.noteWordCompleted()
										}
									}
									atWordStart = !fromWordParen
								}
							case s.frames[parenIdx].parenDepth > 0:
								s.frames[parenIdx].parenDepth--
								if parenIdx == 0 {
									s.pruneUnclosedForDParens()
								}
							case i+1 < len(line) && line[i+1] == ')':
								i++
								if s.closeArithAtDoubleParen(parenIdx, stopOnEmpty, &atWordStart) {
									return "", false, i
								}
							case i+1 == contLimit && contLimit < len(line) && s.frames[parenIdx].fromCmdSubstDoubleParen:
								// Defer split ')\' + '\n)' decision until the next line joins.
							default:
								s.downgradeArithAtSingleClose(parenIdx, &atWordStart)
							}
						}
					}
				}
			case '}':
				if !inOuterDouble || !inInnerSingle {
					popped := s.frames[last]
					s.popFrame()
					if !popped.inOuterDouble && popped.parenDepth > 0 && len(s.frames) > 0 {
						parentIdx := len(s.frames) - 1
						switch {
						case (s.frames[parentIdx].kind == bashFrameParamExpand && !s.frames[parentIdx].inOuterDouble) ||
							s.frames[parentIdx].kind == bashFrameArith ||
							(s.frames[parentIdx].kind == bashFrameCmdSubst && s.frames[parentIdx].fromArithDowngrade):
							s.frames[parentIdx].parenDepth += popped.parenDepth
						case s.frames[parentIdx].kind == bashFrameSubshell || s.frames[parentIdx].kind == bashFrameArrayLiteral:
							for p := parentIdx - 1; p >= 0; p-- {
								if s.frames[p].kind == bashFrameSubshell || s.frames[p].kind == bashFrameArrayLiteral {
									continue
								}
								if s.frames[p].kind == bashFrameCmdSubst && s.frames[p].fromArithDowngrade {
									s.frames[parentIdx].parenDepth += popped.parenDepth
								}
								break
							}
						}
					}
					if !s.isQuoted() && s.topKind() != bashFrameParamExpand {
						s.completeHeaderWordPart()
					}
					atWordStart = false
				}
			}
			continue
		}
		if top == bashFrameArraySubscript {
			last := len(s.frames) - 1
			fromNamedFD := s.frames[last].fromNamedFD
			switch ch {
			case '\\':
				if fromNamedFD && i < contLimit {
					s.frames[last].namedFDHasContent = true
				}
				if i+1 < len(line) {
					i++
				}
			case '\'':
				if fromNamedFD {
					s.frames[last].namedFDHasContent = true
				}
				s.pushFrame(bashFrameSingle)
			case '"':
				if fromNamedFD {
					s.frames[last].namedFDHasContent = true
				}
				s.pushFrame(bashFrameDouble)
			case '`':
				if fromNamedFD {
					s.frames[last].namedFDHasContent = true
				}
				// Backticks inside "${a[...]}" do not unescape \" into double quotes in Bash.
				i = s.consumeBacktickStart(line, i, false, stopOnEmpty, &copiedUpTo, &hasStripped, &strippedCode)
				atWordStart = false
			case '$':
				if fromNamedFD {
					s.frames[last].namedFDHasContent = true
				}
				i, atWordStart = s.consumeUnquotedDollar(line, i)
			case '[':
				if fromNamedFD {
					s.frames[last].namedFDHasContent = true
				}
				s.frames[last].parenDepth++
			case ']':
				if s.frames[last].parenDepth > 0 {
					s.frames[last].parenDepth--
					if fromNamedFD {
						s.frames[last].namedFDHasContent = true
					}
				} else {
					prevHeader := s.frames[last].arrPrevHeader
					prevCmdStart := s.frames[last].arrPrevCmdStart
					hasContent := s.frames[last].namedFDHasContent
					s.popFrame()
					if stopOnEmpty && len(s.frames) == 0 {
						return "", false, i
					}
					if fromNamedFD {
						atIncompleteEdge := contLimit < len(line) &&
							(i+1 >= contLimit || (line[i+1] == '}' && (i+2 >= contLimit ||
								((line[i+2] == '<' || line[i+2] == '>') && i+3 == contLimit))))
						validRedir := hasContent && !atIncompleteEdge &&
							i+2 < contLimit && line[i+1] == '}' && (line[i+2] == '<' || line[i+2] == '>') &&
							(i+3 >= contLimit || line[i+3] != '(')
						if validRedir {
							i++
							s.setInAssignRHS(false)
							s.setHeaderStage(bashHeaderNone)
							s.setCmdStart(false)
						} else {
							if hasContent && atIncompleteEdge && cp != nil {
								cp.suppressed = true
							}
							s.setInAssignRHS(false)
							s.noteWordCompleted()
						}
						atWordStart = false
						continue
					}
					if i+1 < len(line) && (line[i+1] == '=' || (i+2 < len(line) && line[i+1] == '+' && line[i+2] == '=')) {
						if line[i+1] == '+' {
							i++
						}
						s.noteAssignCompleted()
					} else {
						s.setInAssignRHS(false)
						switch {
						case prevHeader == bashHeaderCoproc:
							s.setHeaderStage(bashHeaderCoprocNameWord)
							s.setCmdStart(false)
							s.setAssignDisallowed(true)
						case prevCmdStart && (prevHeader == bashHeaderNone || prevHeader == bashHeaderTime || prevHeader == bashHeaderTimeDashP):
							s.setHeaderStage(bashHeaderFuncNameWord)
							s.setCmdStart(false)
							s.setAssignDisallowed(true)
						default:
							s.noteWordCompleted()
						}
					}
					atWordStart = false
				}
			case '<', '>':
				if fromNamedFD {
					if i+1 < len(line) && line[i+1] == '(' {
						s.frames[last].namedFDHasContent = true
						i++
						s.pushFrame(bashFrameSubshell)
						atWordStart = true
						continue
					}
					if i+1 == contLimit && contLimit < len(line) {
						s.frames[last].namedFDHasContent = true
						if cp != nil {
							cp.suppressed = true
						}
						continue
					}
					s.popFrame()
					if stopOnEmpty && len(s.frames) == 0 {
						return "", false, i
					}
					s.noteWordCompleted()
					atWordStart = false
					i--
					continue
				}
			case ' ', '\t', ';', '&', '|', '(', ')':
				if fromNamedFD {
					s.popFrame()
					if stopOnEmpty && len(s.frames) == 0 {
						return "", false, i
					}
					s.noteWordCompleted()
					atWordStart = false
					i--
					continue
				}
			default:
				if fromNamedFD {
					s.frames[last].namedFDHasContent = true
				}
			}
			continue
		}
		if top == bashFrameCondExpr {
			switch ch {
			case '\\':
				if i+1 < len(line) {
					i++
				}
			case '\'':
				s.pushFrame(bashFrameSingle)
			case '"':
				s.pushFrame(bashFrameDouble)
			case '`':
				i = s.consumeBacktickStart(line, i, false, stopOnEmpty, &copiedUpTo, &hasStripped, &strippedCode)
				atWordStart = false
			case '$':
				i, atWordStart = s.consumeUnquotedDollar(line, i)
			case '(':
				s.frames[len(s.frames)-1].parenDepth++
				if cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
				}
			case ')':
				last := len(s.frames) - 1
				if s.frames[last].parenDepth > 0 {
					s.frames[last].parenDepth--
				}
				if cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
				}
			case ']':
				last := len(s.frames) - 1
				condZeroOK := i == 0 && (!cont.active || cont.condCloseAtZero)
				if s.frames[last].parenDepth == 0 && i+1 < len(line) && line[i+1] == ']' &&
					(condZeroOK || (i > 0 && (line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == ')'))) &&
					(i+2 == len(line) || isBashKeywordBoundary(line[i+2])) {
					i++
					s.popFrame()
					s.noteWordCompleted()
					atWordStart = false
				}
			case ' ', '\t':
				if cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, true, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
				}
			default:
				if isBashInertArgByte(ch) && cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
				}
			}
			continue
		}
		if top == bashFrameArith {
			arithZeroBoundary := i == 0 && (!cont.active || cont.arithBoundaryAtZero)
			if ch == '#' && (arithZeroBoundary || (i > 0 && isBashKeywordBoundary(line[i-1]))) {
				if s.convertSpeculativeArithToSubshell() {
					commentIdx = i
					break
				}
			}
			switch ch {
			case '\\':
				if i+1 < len(line) {
					i++
				}
			case '\'':
				s.pushFrame(bashFrameSingle)
			case '"':
				s.pushFrame(bashFrameDouble)
			case '`':
				// Backticks inside arithmetic "$((...))" / $((...)) do not unescape \" in Bash.
				i = s.consumeBacktickStart(line, i, false, stopOnEmpty, &copiedUpTo, &hasStripped, &strippedCode)
				atWordStart = false
			case '$':
				i, atWordStart = s.consumeUnquotedDollar(line, i)
			case '(':
				if len(s.frames) == 1 && s.frames[0].fromForArith && s.trackUnclosedDParen &&
					len(s.contSegs) == 0 && i+1 < len(line) && line[i+1] == '(' &&
					hasForKeywordBeforeOpenParen(line, i) {
					s.unclosedForDParens = append(s.unclosedForDParens, bashUnclosedForDParen{
						lineIdx:       s.lineIdx,
						col0:          i,
						minEntryDepth: s.frames[0].parenDepth,
					})
				}
				s.frames[len(s.frames)-1].parenDepth++
				if cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
				}
			case ')':
				last := len(s.frames) - 1
				switch {
				case s.frames[last].parenDepth > 0:
					s.frames[last].parenDepth--
					if last == 0 {
						s.pruneUnclosedForDParens()
					}
					if cp != nil && !s.heredocOpenError && i+1 <= contLimit {
						cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
					}
				case i+1 < len(line) && line[i+1] == ')':
					i++
					if s.closeArithAtDoubleParen(last, stopOnEmpty, &atWordStart) {
						return "", false, i
					}
				case i+1 == contLimit && contLimit < len(line) && s.frames[last].fromCmdSubstDoubleParen:
					// Split ')\' + '\n)' continuation edge for $(( ... )); preserve frame until joined.
				default:
					s.downgradeArithAtSingleClose(last, &atWordStart)
				}
			case ' ', '\t':
				if cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, true, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
				}
			default:
				if isBashInertArgByte(ch) && cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
				}
			}
			continue
		}
		if ch == '#' && atWordStart {
			commentIdx = i
			break
		}
		if top == bashFrameArrayLiteral {
			switch ch {
			case '\\':
				if i+1 < len(line) {
					i++
				}
				atWordStart = false
			case '\'':
				s.pushFrame(bashFrameSingle)
				atWordStart = false
			case '"':
				s.pushFrame(bashFrameDouble)
				atWordStart = false
			case '`':
				i = s.consumeBacktickStart(line, i, false, stopOnEmpty, &copiedUpTo, &hasStripped, &strippedCode)
				atWordStart = false
				if cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, line[i])
				}
			case '$':
				i, atWordStart = s.consumeUnquotedDollar(line, i)
			case '[':
				if atWordStart {
					s.pushArraySubscriptFrame(bashHeaderNone, false)
				}
				atWordStart = false
			case '(':
				s.frames[len(s.frames)-1].parenDepth++
				atWordStart = false
			case ')':
				last := len(s.frames) - 1
				if s.frames[last].parenDepth > 0 {
					s.frames[last].parenDepth--
				} else {
					s.popFrame()
					s.noteAssignCompleted()
				}
				atWordStart = false
			case ' ', '\t':
				atWordStart = true
				if cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, true, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
				}
			default:
				atWordStart = false
				if isBashInertArgByte(ch) && cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
				}
			}
			continue
		}
		if top == bashFrameCase && s.frames[len(s.frames)-1].inPattern {
			last := len(s.frames) - 1
			switch ch {
			case '\\':
				if i+1 < len(line) {
					s.frames[last].canCloseEsac = false
					i++
					atWordStart = false
				}
			case '\'':
				s.frames[last].canCloseEsac = false
				s.pushFrame(bashFrameSingle)
				atWordStart = false
			case '"':
				s.frames[last].canCloseEsac = false
				s.pushFrame(bashFrameDouble)
				atWordStart = false
			case '`':
				s.frames[last].canCloseEsac = false
				i = s.consumeBacktickStart(line, i, false, stopOnEmpty, &copiedUpTo, &hasStripped, &strippedCode)
				atWordStart = false
			case '$':
				s.frames[last].canCloseEsac = false
				i, atWordStart = s.consumeUnquotedDollar(line, i)
			case '(':
				s.frames[last].canCloseEsac = false
				if i > 0 && strings.ContainsRune("@?*+!", rune(line[i-1])) {
					s.frames[last].extglobDepth++
				}
				atWordStart = true
			case ')':
				s.frames[last].canCloseEsac = false
				if s.frames[last].extglobDepth > 0 {
					s.frames[last].extglobDepth--
					atWordStart = false
				} else {
					s.frames[last].inPattern = false
					s.frames[last].cmdStarted = false
					s.frames[last].assignDisallowed = false
					if !stopOnEmpty {
						s.scanPoppedToTopLevel = true
					}
					atWordStart = true
				}
			default:
				if atWordStart && isBashWordIdentChar(ch) {
					canClose := s.frames[last].canCloseEsac
					s.frames[last].canCloseEsac = false
					start := i
					for i+1 < len(line) && isBashWordIdentChar(line[i+1]) {
						i++
					}
					word := line[start : i+1]
					atBoundary := i+1 == len(line) || isBashKeywordBoundary(line[i+1])
					if canClose && atBoundary && word == "esac" {
						s.popFrame()
						s.noteWordCompleted()
					}
					atWordStart = false
					continue
				}
				if ch != ' ' && ch != '\t' {
					s.frames[last].canCloseEsac = false
				}
				atWordStart = ch == ' ' || ch == '\t' || ch == '|'
			}
			continue
		}
		if top == bashFrameSubshell && s.frames[len(s.frames)-1].funcParenPending &&
			ch != ' ' && ch != '\t' && (ch != '\\' || i+1 != len(line)) {
			s.frames[len(s.frames)-1].funcParenPending = false
		}
		if !stopOnEmpty && s.inExecCodeContext() && ch != ' ' && ch != '\t' {
			sawTopLevelCodeByte = true
			if startedInNonExecFrame || s.scanPoppedToTopLevel {
				s.reachedTopLevelInCall = true
			}
		}
		switch ch {
		case '\\':
			if i+1 < len(line) {
				s.markPrefixRedirTargetActive()
				s.enterHeaderWordQuoteOrDollar(atWordStart)
				i++
				s.completeHeaderWordPart()
				atWordStart = false
			}
		case '\'':
			s.markPrefixRedirTargetActive()
			s.enterHeaderWordQuoteOrDollar(atWordStart)
			s.pushFrame(bashFrameSingle)
			atWordStart = false
		case '"':
			s.markPrefixRedirTargetActive()
			s.enterHeaderWordQuoteOrDollar(atWordStart)
			s.pushFrame(bashFrameDouble)
			atWordStart = false
		case '`':
			s.markPrefixRedirTargetActive()
			s.enterHeaderWordQuoteOrDollar(atWordStart)
			i = s.consumeBacktickStart(line, i, false, stopOnEmpty, &copiedUpTo, &hasStripped, &strippedCode)
			atWordStart = false
			isAllowedOuter := top == bashFrameNone || top == bashFrameCmdSubst || top == bashFrameSubshell ||
				(top == bashFrameCase && !s.frames[len(s.frames)-1].inPattern)
			if isAllowedOuter && s.caseStage() == bashCaseNone && cp != nil && !s.heredocOpenError && i+1 <= contLimit {
				cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, line[i])
			}
		case '$':
			s.markPrefixRedirTargetActive()
			s.enterHeaderWordQuoteOrDollar(atWordStart)
			i, atWordStart = s.consumeUnquotedDollar(line, i)
		case '[':
			if s.prefixRedirStage() != bashPrefixRedirNone {
				s.setPrefixRedirStage(bashPrefixRedirInTarget)
				s.noteWordCompleted()
				atWordStart = false
				continue
			}
			hs := s.headerStage()
			if atWordStart && s.atCmdStart() && hs != bashHeaderFuncKeyword &&
				i+1 < len(line) && line[i+1] == '[' &&
				(i+2 == len(line) || isBashKeywordBoundary(line[i+2])) {
				i++
				s.setHeaderStage(bashHeaderNone)
				s.pushFrame(bashFrameCondExpr)
				atWordStart = true
				continue
			}
			if (!atWordStart && isBashHeaderWordStage(hs)) || (atWordStart && s.advanceUnquotedWordStart(hs)) {
				atWordStart = false
				continue
			}
			s.noteWordCompleted()
			atWordStart = false
		case '{':
			if s.prefixRedirStage() != bashPrefixRedirNone {
				s.setPrefixRedirStage(bashPrefixRedirInTarget)
				s.noteWordCompleted()
				atWordStart = false
				continue
			}
			hs := s.headerStage()
			if atWordStart && s.canAssign() && !s.inAssignRHS() &&
				(hs == bashHeaderNone || hs == bashHeaderTime || hs == bashHeaderTimeDashP || hs == bashHeaderCoproc) {
				j := i + 1
				if j == contLimit {
					if contLimit < len(line) && cp != nil {
						cp.suppressed = true
					}
				} else if isBashWordIdentStart(line[j]) {
					for j < contLimit && isBashWordIdentChar(line[j]) {
						j++
					}
					switch {
					case j == contLimit:
						if contLimit < len(line) && cp != nil {
							cp.suppressed = true
						}
					case line[j] == '}':
						if j+1 >= contLimit {
							if contLimit < len(line) && cp != nil {
								cp.suppressed = true
							}
						} else if line[j+1] == '<' || line[j+1] == '>' {
							if j+2 == contLimit && contLimit < len(line) {
								if cp != nil {
									cp.suppressed = true
								}
							} else if j+2 >= contLimit || line[j+2] != '(' {
								i = j
								s.setHeaderStage(bashHeaderNone)
								s.setCmdStart(false)
								atWordStart = false
								continue
							}
						}
					case line[j] == '[':
						i = j
						s.setHeaderStage(bashHeaderNone)
						s.setCmdStart(false)
						s.frames = append(s.frames, bashLexFrame{
							kind:        bashFrameArraySubscript,
							fromNamedFD: true,
						})
						atWordStart = false
						continue
					}
				}
			}
			if atWordStart && s.atCmdStart() && hs != bashHeaderFuncKeyword &&
				(i+1 == len(line) || line[i+1] == ' ' || line[i+1] == '\t' || line[i+1] == '(') {
				s.setCmdStart(true)
				s.setHeaderStage(bashHeaderNone)
				atWordStart = true
				continue
			}
			if (!atWordStart && isBashHeaderWordStage(hs)) || (atWordStart && s.advanceUnquotedWordStart(hs)) {
				atWordStart = false
				continue
			}
			s.noteWordCompleted()
			atWordStart = false
		case '(':
			hs := s.headerStage()
			wasFuncHeader := hs == bashHeaderFuncNameWord || hs == bashHeaderFuncNameSpace ||
				hs == bashHeaderFuncKeywordWord || hs == bashHeaderFuncDefReady
			if wasFuncHeader {
				if closeIdx, ok := consumeEmptyFuncParens(line, i); ok {
					i = closeIdx
					s.setHeaderStage(bashHeaderNone)
					s.setCmdStart(true)
					s.setAssignDisallowed(true)
					atWordStart = true
					continue
				}
				s.setHeaderStage(bashHeaderNone)
			}
			inArithStart := s.atCmdStart() || hs == bashHeaderFor || hs == bashHeaderCoprocNameWord || hs == bashHeaderFuncKeywordWord
			forArith := hs == bashHeaderFor
			s.setHeaderStage(bashHeaderNone)
			hasAdjacentSecondParen := len(s.contSegs) == 0 && i+1 < len(line) && line[i+1] == '('
			if inArithStart && i+1 < len(line) && line[i+1] == '(' {
				if forArith {
					i++
					s.frames = append(s.frames, bashLexFrame{
						kind:               bashFrameArith,
						fromCmdDoubleParen: true,
						fromForArith:       true,
					})
					atWordStart = true
					continue
				}
				matched, doubleClose, confirmed := s.arithMatchesDoubleParenMode(line, i+1, false)
				if !matched || doubleClose {
					i++
					s.frames = append(s.frames, bashLexFrame{
						kind:               bashFrameArith,
						fromCmdDoubleParen: true,
						arithConfirmed:     matched && doubleClose && confirmed,
					})
					if s.trackUnclosedDParen && len(s.contSegs) == 0 {
						s.unclosedDParens = append(s.unclosedDParens, bashUnclosedDParen{
							frameIdx:  len(s.frames) - 1,
							lineIdx:   s.lineIdx,
							col0:      i - 1,
							arithLike: true,
						})
					}
					atWordStart = true
					continue
				}
			}
			s.setPrefixRedirStage(bashPrefixRedirNone)
			s.frames = append(s.frames, bashLexFrame{
				kind:             bashFrameSubshell,
				funcParenPending: wasFuncHeader,
			})
			if s.trackUnclosedDParen && hasAdjacentSecondParen {
				s.unclosedDParens = append(s.unclosedDParens, bashUnclosedDParen{
					frameIdx:  len(s.frames) - 1,
					lineIdx:   s.lineIdx,
					col0:      i,
					arithLike: inArithStart,
				})
			}
			atWordStart = true
		case ')':
			if top == bashFrameSubshell || top == bashFrameCmdSubst {
				if s.frames[len(s.frames)-1].parenDepth > 0 {
					s.frames[len(s.frames)-1].parenDepth--
					continue
				}
				fromWordParen := top == bashFrameCmdSubst
				s.popFrame()
				if stopOnEmpty && len(s.frames) == 0 {
					return "", false, i
				}
				if fromWordParen {
					s.completeHeaderWordPart()
				} else {
					s.noteWordCompleted()
				}
				atWordStart = !fromWordParen
				continue
			}
			atWordStart = true
		case '=':
			if s.prefixRedirStage() != bashPrefixRedirNone {
				s.setPrefixRedirStage(bashPrefixRedirInTarget)
				s.noteWordCompleted()
				atWordStart = false
				continue
			}
			hs := s.headerStage()
			if !atWordStart && hs == bashHeaderNone && i+1 < len(line) && line[i+1] == '(' {
				i++
				s.setInAssignRHS(false)
				s.pushFrame(bashFrameArrayLiteral)
				atWordStart = true
				continue
			}
			if (!atWordStart && isBashHeaderWordStage(hs)) || (atWordStart && s.advanceUnquotedWordStart(hs)) {
				atWordStart = false
				continue
			}
			if !atWordStart && s.canAssign() {
				s.setInAssignRHS(true)
			}
			s.noteAssignCompleted()
			atWordStart = false
		case '>':
			if i+1 < len(line) && line[i+1] == '(' {
				i, atWordStart = s.consumeProcSubstStart(i)
				continue
			}
			if i+1 < len(line) && (line[i+1] == '>' || line[i+1] == '|' || line[i+1] == '&') {
				i++
			}
			s.enterRedirOp()
			atWordStart = false
		case '<':
			if i+1 < len(line) && line[i+1] == '(' {
				i, atWordStart = s.consumeProcSubstStart(i)
				continue
			}
			if i+1 < len(line) && line[i+1] == '<' {
				if i+2 < len(line) && line[i+2] == '<' {
					for i+1 < len(line) && line[i+1] == '<' {
						i++
					}
					s.enterRedirOp()
					atWordStart = false
					continue
				}
				if !s.ignoreHeredocs {
					if spec, nextIdx, ok := parseBashHereDocSpec(line, i); ok {
						_, queue, _ := s.activeHeredocScope()
						*queue = append(*queue, spec)
						i = nextIdx - 1
						s.setCmdStart(false)
						s.setInAssignRHS(false)
						s.setPrefixRedirStage(bashPrefixRedirNone)
						s.setHeaderStage(bashHeaderNone)
						if !s.canAssign() {
							s.setAssignDisallowed(true)
						}
						atWordStart = false
						continue
					}
					if !stopOnEmpty {
						s.heredocOpenError = true
					}
				}
				i++
				s.setInAssignRHS(false)
				s.setPrefixRedirStage(bashPrefixRedirNone)
				s.noteWordCompleted()
				atWordStart = false
				continue
			}
			if i+1 < len(line) && (line[i+1] == '>' || line[i+1] == '&') {
				i++
			}
			s.enterRedirOp()
			atWordStart = false
		case ';':
			if top == bashFrameCase && !s.frames[len(s.frames)-1].inPattern && i+1 < len(line) && (line[i+1] == ';' || line[i+1] == '&') {
				if line[i+1] == ';' && i+2 < len(line) && line[i+2] == '&' {
					i += 2
				} else {
					i++
				}
				last := len(s.frames) - 1
				s.frames[last].inPattern = true
				s.frames[last].canCloseEsac = true
				s.frames[last].cmdStarted = false
				s.frames[last].assignDisallowed = false
				s.frames[last].inAssignRHS = false
				s.frames[last].prefixRedirStage = bashPrefixRedirNone
				s.frames[last].headerStage = bashHeaderNone
				atWordStart = true
				continue
			}
			s.setCmdStart(true)
			s.setHeaderStage(bashHeaderNone)
			s.setCaseStage(bashCaseNone)
			atWordStart = true
		case '&':
			s.setInAssignRHS(false)
			if i+1 < len(line) && line[i+1] == '>' {
				i++
				if i+1 < len(line) && line[i+1] == '>' {
					i++
				}
				if cp != nil && i+1 == contLimit && contLimit < len(line) {
					cp.suppressed = true
				}
				s.enterRedirOp()
				atWordStart = false
				continue
			}
			if cp != nil && i+1 == contLimit && contLimit < len(line) {
				cp.suppressed = true
			}
			if i+1 < len(line) && line[i+1] == '&' {
				i++
			}
			s.setCmdStart(true)
			s.setHeaderStage(bashHeaderNone)
			s.setCaseStage(bashCaseNone)
			atWordStart = true
		case '|':
			if cp != nil && i+1 == contLimit && contLimit < len(line) {
				cp.suppressed = true
			}
			if i+1 < len(line) && (line[i+1] == '|' || line[i+1] == '&') {
				i++
			}
			s.setCmdStart(true)
			s.setHeaderStage(bashHeaderNone)
			s.setCaseStage(bashCaseNone)
			atWordStart = true
		case ' ', '\t':
			s.setInAssignRHS(false)
			if s.prefixRedirStage() == bashPrefixRedirInTarget {
				s.setPrefixRedirStage(bashPrefixRedirNone)
			}
			switch s.headerStage() {
			case bashHeaderFuncNameWord:
				s.setHeaderStage(bashHeaderFuncNameSpace)
			case bashHeaderFuncKeywordWord:
				s.setHeaderStage(bashHeaderFuncDefReady)
				s.setCmdStart(true)
				s.setAssignDisallowed(true)
			case bashHeaderCoprocNameWord:
				s.setHeaderStage(bashHeaderCoprocNamed)
				s.setCmdStart(true)
				s.setAssignDisallowed(true)
			}
			atWordStart = true
			isAllowedOuter := top == bashFrameNone || top == bashFrameCmdSubst || top == bashFrameSubshell ||
				(top == bashFrameCase && !s.frames[len(s.frames)-1].inPattern)
			if isAllowedOuter && cp != nil && !s.heredocOpenError && i+1 <= contLimit {
				cp.record(s, i+1, true, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
			}
		default:
			hs := s.headerStage()
			if atWordStart && ch == '-' && s.prefixRedirStage() == bashPrefixRedirNone && (hs == bashHeaderTime || hs == bashHeaderTimeDashP) {
				if hs == bashHeaderTime && i+1 < len(line) && line[i+1] == 'p' &&
					(i+2 == len(line) || isBashKeywordBoundary(line[i+2])) {
					i++
					s.setHeaderStage(bashHeaderTimeDashP)
					s.setCmdStart(true)
					atWordStart = false
					continue
				}
				if i+1 < len(line) && line[i+1] == '-' &&
					(i+2 == len(line) || isBashKeywordBoundary(line[i+2])) {
					i++
					s.setHeaderStage(bashHeaderNone)
					s.setCmdStart(true)
					atWordStart = false
					continue
				}
			}
			if atWordStart && isBashWordIdentChar(ch) {
				isAllowedOuter := top == bashFrameNone || top == bashFrameCmdSubst || top == bashFrameSubshell ||
					(top == bashFrameCase && !s.frames[len(s.frames)-1].inPattern)
				cleanArgWord := isAllowedOuter && !s.atCmdStart() && !s.canAssign() &&
					(hs == bashHeaderNone || hs == bashHeaderFuncNameSpace) && s.caseStage() == bashCaseNone
				start := i
				for i+1 < len(line) && isBashWordIdentChar(line[i+1]) {
					i++
				}
				word := line[start : i+1]
				if s.prefixRedirStage() != bashPrefixRedirNone {
					s.setPrefixRedirStage(bashPrefixRedirInTarget)
					s.noteWordCompleted()
					atWordStart = false
					if cleanArgWord && cp != nil && !s.heredocOpenError && i+1 <= contLimit {
						cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, line[i])
					}
					continue
				}
				if s.canAssign() && isBashAllDigits(word) && i+1 < len(line) && (line[i+1] == '<' || line[i+1] == '>') && (i+2 >= len(line) || line[i+2] != '(') {
					s.setHeaderStage(bashHeaderNone)
					s.setCmdStart(false)
					atWordStart = false
					continue
				}
				if s.canAssign() && isBashWordIdentStart(ch) && i+1 < len(line) && line[i+1] == '[' {
					prevCmdStart := s.atCmdStart()
					i++
					s.setHeaderStage(bashHeaderNone)
					s.pushArraySubscriptFrame(hs, prevCmdStart)
					atWordStart = false
					continue
				}
				atBoundary := i+1 == len(line) || isBashKeywordBoundary(line[i+1])
				handled := false
				switch {
				case atBoundary:
					switch {
					case s.caseStage() == bashCaseSawWord && word == "in":
						s.setCaseStage(bashCaseNone)
						s.setCmdStart(false)
						s.setAssignDisallowed(true)
						s.setHeaderStage(bashHeaderNone)
						s.frames = append(s.frames, bashLexFrame{kind: bashFrameCase, inPattern: true, canCloseEsac: true})
						handled = true
					case top == bashFrameCase && s.atCmdStart() && hs == bashHeaderNone && word == "esac":
						s.popFrame()
						s.noteWordCompleted()
						handled = true
					case hs == bashHeaderFuncKeyword:
						s.setHeaderStage(bashHeaderFuncDefReady)
						s.setCmdStart(true)
						s.setAssignDisallowed(true)
						handled = true
					case hs == bashHeaderCoproc && !isBashReservedKeyword(word):
						s.setHeaderStage(bashHeaderCoprocNamed)
						s.setCmdStart(true)
						s.setAssignDisallowed(true)
						handled = true
					case s.atCmdStart() && word == "case":
						s.setCaseStage(bashCaseSawKeyword)
						s.setCmdStart(false)
						s.setAssignDisallowed(true)
						s.setHeaderStage(bashHeaderNone)
						handled = true
					case s.atCmdStart() && word == "for":
						s.setHeaderStage(bashHeaderFor)
						s.setCmdStart(false)
						s.setAssignDisallowed(true)
						handled = true
					case s.atCmdStart() && word == "function" && hs != bashHeaderFuncDefReady && hs != bashHeaderCoproc && hs != bashHeaderCoprocNamed:
						s.setHeaderStage(bashHeaderFuncKeyword)
						s.setCmdStart(false)
						s.setAssignDisallowed(true)
						handled = true
					case s.atCmdStart() && word == "coproc" && hs != bashHeaderFuncDefReady && hs != bashHeaderCoproc && hs != bashHeaderCoprocNamed:
						s.setHeaderStage(bashHeaderCoproc)
						s.setCmdStart(true)
						s.setAssignDisallowed(false)
						handled = true
					case s.atCmdStart() && word == "time" && hs != bashHeaderFuncDefReady && hs != bashHeaderCoprocNamed:
						s.setHeaderStage(bashHeaderTime)
						s.setCmdStart(true)
						s.setAssignDisallowed(false)
						handled = true
					case s.atCmdStart() && hs != bashHeaderCoprocNamed && isBashCmdIntroducer(word):
						s.setCmdStart(true)
						s.setHeaderStage(bashHeaderNone)
						handled = true
					case s.atCmdStart() && hs == bashHeaderCoprocNamed && isBashCompoundOpenerWord(word):
						s.setCmdStart(true)
						s.setHeaderStage(bashHeaderNone)
						handled = true
					case s.atCmdStart() && s.canAssign() && s.caseStage() == bashCaseNone &&
						(hs == bashHeaderNone || hs == bashHeaderTime || hs == bashHeaderTimeDashP) &&
						!isBashReservedKeyword(word):
						s.setHeaderStage(bashHeaderFuncNameWord)
						s.setCmdStart(false)
						s.setAssignDisallowed(true)
						handled = true
					}
				case ((i+1 < len(line) && line[i+1] == '=') || (i+2 < len(line) && line[i+1] == '+' && line[i+2] == '=')) &&
					isBashWordIdentStart(line[start]) && s.canAssign() &&
					(hs == bashHeaderNone || hs == bashHeaderTime || hs == bashHeaderTimeDashP || hs == bashHeaderCoproc):
					if line[i+1] == '+' {
						i++
					}
					s.noteAssignCompleted()
					handled = true
				case i+1 < len(line) && isBashWordContinuationByte(line[i+1]):
					handled = s.advanceUnquotedWordStart(hs)
				}
				if !handled {
					s.noteWordCompleted()
				}
				atWordStart = false
				if cleanArgWord && !handled && cp != nil && !s.heredocOpenError && i+1 <= contLimit {
					cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, line[i])
				}
				continue
			}
			if atWordStart && ch == '!' && s.atCmdStart() && s.prefixRedirStage() == bashPrefixRedirNone && hs != bashHeaderFuncKeyword && hs != bashHeaderCoproc && hs != bashHeaderCoprocNamed &&
				(i+1 == len(line) || isBashKeywordBoundary(line[i+1])) {
				s.setHeaderStage(bashHeaderNone)
				atWordStart = false
				continue
			}
			if atWordStart && s.prefixRedirStage() == bashPrefixRedirNone && isBashUnquotedWordByte(ch) && s.advanceUnquotedWordStart(hs) {
				atWordStart = false
				continue
			}
			if !atWordStart && s.prefixRedirStage() == bashPrefixRedirNone && isBashUnquotedWordByte(ch) && isBashHeaderWordStage(hs) {
				atWordStart = false
				continue
			}
			s.markPrefixRedirTargetActive()
			s.noteWordCompleted()
			atWordStart = false
			isAllowedOuter := top == bashFrameNone || top == bashFrameCmdSubst || top == bashFrameSubshell ||
				(top == bashFrameCase && !s.frames[len(s.frames)-1].inPattern)
			if isAllowedOuter && isBashInertArgByte(ch) && s.headerStage() == bashHeaderNone && s.caseStage() == bashCaseNone &&
				cp != nil && !s.heredocOpenError && i+1 <= contLimit {
				cp.record(s, i+1, false, startedInNonExecFrame, sawTopLevelCodeByte, justClosedBacktick, hasStripped, strippedCode.Len(), copiedUpTo, ch)
			}
		}
	}
	code := line
	if commentIdx >= 0 {
		s.lastLineHadComment = true
		code = line[:commentIdx]
	}
	if hasStripped {
		if copiedUpTo < len(code) {
			strippedCode.WriteString(code[copiedUpTo:])
		}
		code = strippedCode.String()
		if cp != nil && cp.valid && cp.hasStripped {
			cp.strippedPrefix = code[:cp.strippedLen] + line[cp.copiedUpTo:cp.pos]
		}
	}
	if len(s.frames) > 0 && s.frames[len(s.frames)-1].kind == bashFrameArraySubscript &&
		s.frames[len(s.frames)-1].fromNamedFD && !endsWithOddBackslashes(code) {
		s.popFrame()
		s.noteWordCompleted()
	}
	top := s.topKind()
	if (top == bashFrameNone || top == bashFrameCmdSubst || top == bashFrameBacktick || top == bashFrameSubshell ||
		(top == bashFrameCase && !s.frames[len(s.frames)-1].inPattern)) && !endsWithOddBackslashes(code) {
		if s.headerStage() == bashHeaderFor {
			s.setCmdStart(false)
			s.setInAssignRHS(false)
			s.setPrefixRedirStage(bashPrefixRedirNone)
		} else {
			s.setCmdStart(true)
			s.setHeaderStage(bashHeaderNone)
		}
	}
	if top == bashFrameSubshell && (commentIdx >= 0 || !endsWithOddBackslashes(code)) {
		s.frames[len(s.frames)-1].funcParenPending = false
	}
	if !stopOnEmpty && (sawTopLevelCodeByte || justClosedBacktick || s.scanPoppedToTopLevel) && s.inExecCodeContext() {
		s.reachedTopLevelInCall = true
	}
	if stopOnEmpty {
		return "", false, -1
	}
	trimmed := strings.TrimSpace(code)
	if !wasQuoted && trimmed == "" {
		if cont.active && code != "" {
			return code, false, -1
		}
		return "", false, -1
	}
	return code, true, -1
}

func isBashFuncClosingBrace(line string) bool {
	if !strings.HasPrefix(line, "}") {
		return false
	}
	rest := strings.TrimSpace(line[1:])
	return rest == "" || strings.HasPrefix(rest, "#")
}

func extractActiveBashAwkPrograms(bashText string) []string {
	return extractAwkPrograms(strings.Join(activeBashCodeLines(bashText), "\n"))
}

type bashPhysicalStepper struct {
	state *bashScanState
	cont  bashIncrementalCont
}

func newBashPhysicalStepper(lines []string) *bashPhysicalStepper {
	return &bashPhysicalStepper{state: &bashScanState{lines: lines, allowSingleInDouble: true}}
}

func (p *bashPhysicalStepper) isUnclosed() bool {
	active := p.cont.activeState(p.state)
	return p.cont.continuing ||
		len(active.earlyHeredocQueue) > 0 ||
		len(active.heredocQueue) > 0 ||
		len(active.frames) > 0 ||
		active.heredocLogicalLine != ""
}

func (p *bashPhysicalStepper) atFuncBodyEnd(line string) bool {
	return !p.isUnclosed() && isBashFuncClosingBrace(line)
}

func (p *bashPhysicalStepper) step(idx int, phys string) (string, bool) {
	code, active, _ := p.cont.stepState(&p.state, idx, phys, 0, false, true)
	return code, active
}

func (p *bashPhysicalStepper) finish() ([]string, error) {
	var trailing []string
	if code, ok := p.cont.finishContinuation(p.state); ok {
		trailing = append(trailing, strings.Split(code, "\n")...)
	}
	if p.state.topKind() == bashFrameBacktick {
		if !p.state.preserveRawBackticks {
			var expanded strings.Builder
			p.state.emitExpandedBacktick(strings.TrimSuffix(p.state.backtickBuf.String(), "\n"), p.state.backtickInDouble, &expanded)
			if expanded.Len() > 0 {
				trailing = append(trailing, strings.Split(expanded.String(), "\n")...)
			}
		}
		p.state.backtickBuf.Reset()
		p.state.backtickHead = ""
		p.state.backtickInDouble = false
		p.state.popFrame()
	}
	trailing = append(trailing, p.state.flushPendingHereDoc()...)
	if p.state.heredocOpenError {
		return trailing, errors.New("unresolvable bash heredoc declaration")
	}
	return trailing, nil
}

type bashActiveLineItem struct {
	lineIdx int
	lines   []string
}

type bashScanPassResult struct {
	items                     []bashActiveLineItem
	tail                      []string
	lastCleanLine             int
	firstSingleInDoubleLine   int
	heredocErrorLine          int
	reachedTopLevelByLine     []bool
	sawSingleInDoubleParam    bool
	closedSingleInDoubleParam bool
	unclosed                  bool
	err                       error
}

func runBashScanPass(lines []string, preserveRawBackticks, allowSingleInDouble bool) bashScanPassResult {
	return runBashScanPassWithOptions(lines, preserveRawBackticks, allowSingleInDouble, false)
}

func runBashScanPassWithOptions(lines []string, preserveRawBackticks, allowSingleInDouble, disableCheckpoints bool) bashScanPassResult {
	stepper := newBashPhysicalStepper(lines)
	stepper.state.preserveRawBackticks = preserveRawBackticks
	stepper.state.allowSingleInDouble = allowSingleInDouble
	stepper.cont.disableCP = disableCheckpoints
	res := bashScanPassResult{
		lastCleanLine:           -1,
		firstSingleInDoubleLine: -1,
		heredocErrorLine:        -1,
		reachedTopLevelByLine:   make([]bool, len(lines)),
	}
	for idx, line := range lines {
		if code, ok := stepper.step(idx, line); ok {
			res.items = append(res.items, bashActiveLineItem{
				lineIdx: idx,
				lines:   strings.Split(code, "\n"),
			})
		}
		if stepper.state.reachedTopLevelInCall {
			res.reachedTopLevelByLine[idx] = true
		}
		active := stepper.cont.activeState(stepper.state)
		if res.firstSingleInDoubleLine < 0 && active.sawSingleInDoubleParam {
			res.firstSingleInDoubleLine = idx
		}
		if res.heredocErrorLine < 0 && stepper.state.heredocOpenError {
			res.heredocErrorLine = idx
		}
		if !stepper.isUnclosed() && !stepper.state.heredocOpenError {
			res.lastCleanLine = idx
		}
	}
	preFinishUnclosed := stepper.isUnclosed()
	tail, err := stepper.finish()
	res.tail = tail
	res.err = err
	res.sawSingleInDoubleParam = stepper.state.sawSingleInDoubleParam
	res.closedSingleInDoubleParam = stepper.state.closedSingleInDoubleParam
	if res.sawSingleInDoubleParam && res.firstSingleInDoubleLine < 0 && len(lines) > 0 {
		res.firstSingleInDoubleLine = len(lines) - 1
	}
	if stepper.state.reachedTopLevelInCall && len(lines) > 0 {
		res.reachedTopLevelByLine[len(lines)-1] = true
	}
	if stepper.state.heredocOpenError && res.heredocErrorLine < 0 && len(lines) > 0 {
		res.heredocErrorLine = len(lines) - 1
	}
	res.unclosed = preFinishUnclosed || stepper.isUnclosed()
	return res
}

func flattenBashScanPass(res bashScanPassResult) ([]string, error) {
	var out []string
	for _, item := range res.items {
		out = append(out, item.lines...)
	}
	out = append(out, res.tail...)
	return out, res.err
}

func groupBashActiveLineItems(items []bashActiveLineItem, n int) [][]string {
	byIdx := make([][]string, n)
	for _, item := range items {
		byIdx[item.lineIdx] = append(byIdx[item.lineIdx], item.lines...)
	}
	return byIdx
}

func pass2LineEligible(pass2 bashScanPassResult, idx int) bool {
	return idx <= pass2.lastCleanLine || (idx >= 0 && idx < len(pass2.reachedTopLevelByLine) && pass2.reachedTopLevelByLine[idx])
}

func passDivergedOnEligibleLines(pass1ByIdx, pass2ByIdx [][]string, pass2 bashScanPassResult) bool {
	for idx := range pass2ByIdx {
		if pass2LineEligible(pass2, idx) && !slices.Equal(pass1ByIdx[idx], pass2ByIdx[idx]) {
			return true
		}
	}
	return false
}

func pass2TailEligibleDiverged(pass1, pass2 bashScanPassResult, numLines int) bool {
	return numLines > 0 && pass2LineEligible(pass2, numLines-1) && !slices.Equal(pass1.tail, pass2.tail)
}

func pass2FailedOnExposedCode(pass1, pass2 bashScanPassResult, pass1ByIdx, pass2ByIdx [][]string, numLines int) bool {
	if pass2.err == nil {
		return false
	}
	if pass1.unclosed || passDivergedOnEligibleLines(pass1ByIdx, pass2ByIdx, pass2) || pass2TailEligibleDiverged(pass1, pass2, numLines) {
		return true
	}
	return pass2.heredocErrorLine >= 0 && pass2LineEligible(pass2, pass2.heredocErrorLine)
}

func activeBashCodeLinesWithOptions(bashText string, preserveRawBackticks bool) ([]string, error) {
	lines := strings.Split(bashText, "\n")
	pass1 := runBashScanPass(lines, preserveRawBackticks, true)
	if !pass1.sawSingleInDoubleParam {
		return flattenBashScanPass(pass1)
	}
	pass2 := runBashScanPass(lines, preserveRawBackticks, false)
	if pass2.err == nil && !pass2.unclosed && pass1.err != nil &&
		!pass1.closedSingleInDoubleParam &&
		pass1.firstSingleInDoubleLine >= 0 && pass1.lastCleanLine < pass1.firstSingleInDoubleLine {
		return flattenBashScanPass(pass2)
	}
	pass1ByIdx := groupBashActiveLineItems(pass1.items, len(lines))
	pass2ByIdx := groupBashActiveLineItems(pass2.items, len(lines))
	diverged := passDivergedOnEligibleLines(pass1ByIdx, pass2ByIdx, pass2) || pass2TailEligibleDiverged(pass1, pass2, len(lines))
	if !diverged {
		if pass2FailedOnExposedCode(pass1, pass2, pass1ByIdx, pass2ByIdx, len(lines)) {
			out, _ := flattenBashScanPass(pass1)
			return out, pass2.err
		}
		return flattenBashScanPass(pass1)
	}
	var merged []string
	for idx := range lines {
		if pass2LineEligible(pass2, idx) {
			merged = append(merged, pass2ByIdx[idx]...)
			if !slices.Equal(pass1ByIdx[idx], pass2ByIdx[idx]) {
				merged = append(merged, pass1ByIdx[idx]...)
			}
			continue
		}
		merged = append(merged, pass1ByIdx[idx]...)
	}
	merged = append(merged, pass1.tail...)
	if pass2TailEligibleDiverged(pass1, pass2, len(lines)) {
		merged = append(merged, pass2.tail...)
	}
	err := pass1.err
	if err == nil && pass2FailedOnExposedCode(pass1, pass2, pass1ByIdx, pass2ByIdx, len(lines)) {
		err = pass2.err
	}
	return merged, err
}

func activeBashCodeLinesChecked(bashText string) ([]string, error) {
	return activeBashCodeLinesWithOptions(bashText, false)
}

func activeBashCodeLines(bashText string) []string {
	lines, _ := activeBashCodeLinesChecked(bashText)
	return lines
}

func extractBashFunctionBody(commonScript, funcName string, funcStartRE *regexp.Regexp) (string, error) {
	locs := funcStartRE.FindAllStringIndex(commonScript, -1)
	if len(locs) != 1 {
		return "", fmt.Errorf("expected 1 %s function definition, found %d", funcName, len(locs))
	}
	var body []string
	lines := strings.Split(commonScript[locs[0][1]:], "\n")
	stepper := newBashPhysicalStepper(lines)
	for idx, line := range lines {
		if stepper.atFuncBodyEnd(line) {
			return strings.Join(body, "\n"), nil
		}
		body = append(body, line)
		_, _ = stepper.step(idx, line)
	}
	return "", fmt.Errorf("unterminated %s function body", funcName)
}
