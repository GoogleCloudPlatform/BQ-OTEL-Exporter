// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"bytes"
	"slices"
	"strings"
)

const (
	maxDroppedPEMTailBytes     = 1024
	overlongCarryReserveBytes  = 64
	overlongFreshPrefixBytes   = 4096
	overlongQuoteRollCapBytes  = 512
	overlongQuoteRollKeepBytes = 160
)

type diagOpenQuoteKind uint8

const (
	diagOpenQuoteNone diagOpenQuoteKind = iota
	diagOpenQuotePlain
	diagOpenQuoteEscaped
	diagOpenQuoteEscapedLogfmt
)

func (k diagOpenQuoteKind) isEscaped() bool {
	return k == diagOpenQuoteEscaped || k == diagOpenQuoteEscapedLogfmt
}

func (k diagOpenQuoteKind) active() bool {
	return k != diagOpenQuoteNone
}

type diagQuoteBarrier struct {
	pos               int
	enterLogfmtKnown  bool
	enterLogfmtQuoted bool
	untypedInherit    bool
}

type diagJSONArrayFrameKind uint8

const (
	diagJSONFrameSecretArr diagJSONArrayFrameKind = iota + 1
	diagJSONFrameObj
	diagJSONFrameBenignArr
	diagJSONFrameSecretObj
)

const maxDiagJSONTrackedDepth = 256

type diagSecretArrayNode struct {
	parent *diagSecretArrayNode
	frame  diagJSONArrayFrameKind
}

const (
	diagSecretArrPendingNone      uint8 = 0
	diagSecretArrPendingKey       uint8 = 1
	diagSecretArrPendingColon     uint8 = 2
	diagSecretArrPendingAuthKey   uint8 = 3
	diagSecretArrPendingAuthColon uint8 = 4
)

type diagSecretArrayState struct {
	inlineFrames    uint64
	deepTop         *diagSecretArrayNode
	depth           int
	secretObjCount  uint16
	kind            diagOpenQuoteKind
	objInQuote      bool
	depthPinned     bool
	pendingKeyState uint8
}

func (s diagSecretArrayState) active() bool {
	return s.kind != diagOpenQuoteNone && (s.depth > 0 || s.depthPinned)
}

func (s diagSecretArrayState) hasTopPendingColon() bool {
	return !s.depthPinned && s.depth == 0 && s.kind != diagOpenQuoteNone &&
		(s.pendingKeyState == diagSecretArrPendingKey ||
			s.pendingKeyState == diagSecretArrPendingColon ||
			s.pendingKeyState == diagSecretArrPendingAuthKey ||
			s.pendingKeyState == diagSecretArrPendingAuthColon)
}

func (s diagSecretArrayState) inSecretObjAncestor() bool {
	return s.active() && !s.depthPinned && s.secretObjCount > 0
}

func (s diagSecretArrayState) isEscaped() bool {
	return s.active() && s.kind.isEscaped()
}

func (s diagSecretArrayState) isEscapedLogfmt() bool {
	return s.active() && s.kind == diagOpenQuoteEscapedLogfmt
}

func (s diagSecretArrayState) topFrame() diagJSONArrayFrameKind {
	if !s.active() {
		return 0
	}
	if s.depthPinned {
		return diagJSONFrameSecretArr
	}
	if s.depth <= 32 {
		return diagJSONArrayFrameKind(((s.inlineFrames >> uint((s.depth-1)*2)) & 3) + 1)
	}
	if s.deepTop == nil {
		return diagJSONFrameSecretArr
	}
	return s.deepTop.frame
}

func (s diagSecretArrayState) topIsObjectOrBenign() bool {
	if !s.active() || s.depthPinned {
		return false
	}
	return s.topFrame() != diagJSONFrameSecretArr
}

func (s *diagSecretArrayState) reset() {
	*s = diagSecretArrayState{}
}

func (s *diagSecretArrayState) pushFrame(frame diagJSONArrayFrameKind) {
	if frame < diagJSONFrameSecretArr || frame > diagJSONFrameSecretObj {
		return
	}
	if s.depthPinned {
		return
	}
	if s.depth >= maxDiagJSONTrackedDepth {
		s.depthPinned = true
		s.deepTop = nil
		s.secretObjCount = 0
		s.objInQuote = false
		s.pendingKeyState = diagSecretArrPendingNone
		return
	}
	if s.depth < 32 {
		shift := uint(s.depth * 2)
		s.inlineFrames = (s.inlineFrames &^ (uint64(3) << shift)) | (uint64(frame-1) << shift)
	} else {
		s.deepTop = &diagSecretArrayNode{
			parent: s.deepTop,
			frame:  frame,
		}
	}
	if frame == diagJSONFrameSecretObj {
		s.secretObjCount++
	}
	s.depth++
}

func (s *diagSecretArrayState) popFrame() diagJSONArrayFrameKind {
	if s.depthPinned {
		return diagJSONFrameSecretArr
	}
	if s.depth <= 0 {
		return 0
	}
	s.depth--
	if s.depth >= 32 {
		var top diagJSONArrayFrameKind
		if s.deepTop != nil {
			top = s.deepTop.frame
			s.deepTop = s.deepTop.parent
		} else {
			top = diagJSONFrameSecretArr
		}
		if top == diagJSONFrameSecretObj && s.secretObjCount > 0 {
			s.secretObjCount--
		}
		return top
	}
	shift := uint(s.depth * 2)
	top := diagJSONArrayFrameKind(((s.inlineFrames >> shift) & 3) + 1)
	s.inlineFrames &^= uint64(3) << shift
	if top == diagJSONFrameSecretObj && s.secretObjCount > 0 {
		s.secretObjCount--
	}
	if s.depth == 0 {
		s.reset()
	}
	return top
}

type diagCredContainerState struct {
	active  bool
	inQuote bool
	esc     bool
	depth   int
}

type diagNonCredJSONPhase uint8

const (
	diagNonCredPhaseExpectKeyOrClose diagNonCredJSONPhase = iota
	diagNonCredPhaseExpectKey
	diagNonCredPhaseExpectColon
	diagNonCredPhaseExpectVal
	diagNonCredPhaseExpectValOrClose
	diagNonCredPhaseExpectCommaOrClose
)

type diagNonCredScalarKind uint8

const (
	diagNonCredScalarNone diagNonCredScalarKind = iota
	diagNonCredScalarTrue
	diagNonCredScalarFalse
	diagNonCredScalarNull
	diagNonCredScalarNumStart
	diagNonCredScalarNumInt
	diagNonCredScalarNumDotStart
	diagNonCredScalarNumFrac
	diagNonCredScalarNumExpSign
	diagNonCredScalarNumExpStart
	diagNonCredScalarNumExp
)

type diagNonCredDeepNode struct {
	parent       *diagNonCredDeepNode
	isArray      bool
	ownCred      bool
	objChainCred bool
}

type diagNonCredJSONState struct {
	depth      int
	arrMask    uint64
	credMask   uint64
	chainMask  uint64
	deepTop    *diagNonCredDeepNode
	active     bool
	inString   bool
	esc        bool
	phase      diagNonCredJSONPhase
	scalarKind diagNonCredScalarKind
	scalarLen  uint8
}

func (s *diagNonCredJSONState) reset() {
	*s = diagNonCredJSONState{}
}

func diagNonCredJSONEqual(a, b diagNonCredJSONState) bool {
	if a.active != b.active {
		return false
	}
	if !a.active {
		return true
	}
	if a.depth != b.depth ||
		a.arrMask != b.arrMask ||
		a.credMask != b.credMask ||
		a.chainMask != b.chainMask ||
		a.inString != b.inString ||
		a.esc != b.esc ||
		a.phase != b.phase ||
		a.scalarKind != b.scalarKind ||
		a.scalarLen != b.scalarLen {
		return false
	}
	na, nb := a.deepTop, b.deepTop
	for na != nil || nb != nil {
		if na == nb {
			return true
		}
		if na == nil || nb == nil ||
			na.isArray != nb.isArray ||
			na.ownCred != nb.ownCred ||
			na.objChainCred != nb.objChainCred {
			return false
		}
		na = na.parent
		nb = nb.parent
	}
	return true
}

func (s *diagNonCredJSONState) topEffCred() bool {
	if !s.active || s.depth == 0 {
		return false
	}
	if s.depth <= 64 {
		bit := uint64(1) << (s.depth - 1)
		return ((s.credMask | s.chainMask) & bit) != 0
	}
	return s.deepTop != nil && (s.deepTop.ownCred || s.deepTop.objChainCred)
}

func (s *diagNonCredJSONState) topKeyParentCred() bool {
	if !s.active || s.depth == 0 {
		return false
	}
	if s.depth <= 64 {
		return (s.chainMask & (uint64(1) << (s.depth - 1))) != 0
	}
	return s.deepTop != nil && s.deepTop.objChainCred
}

func (s *diagNonCredJSONState) setCurrentObjKeyCred(isCred bool) {
	if !s.active || s.depth == 0 {
		return
	}
	if s.depth <= 64 {
		bit := uint64(1) << (s.depth - 1)
		if isCred {
			s.credMask |= bit
		} else {
			s.credMask &^= bit
		}
		return
	}
	// Persistent/immutable nodes are required because diagNonCredJSONState is stored by value
	// in diagRawLineEntry and diagOmittedRange (matching diagSecretArrayNode).
	if s.deepTop != nil && s.deepTop.ownCred != isCred {
		s.deepTop = &diagNonCredDeepNode{
			parent:       s.deepTop.parent,
			isArray:      s.deepTop.isArray,
			ownCred:      isCred,
			objChainCred: s.deepTop.objChainCred,
		}
	}
}

func (s *diagNonCredJSONState) pushFrame(isArray bool) bool {
	if s.depth >= maxDiagJSONTrackedDepth {
		s.reset()
		return false
	}
	childChainCred := false
	if s.depth > 0 {
		parentEff := s.topEffCred()
		parentArr := s.topIsArray()
		childChainCred = (isArray || !parentArr) && parentEff
	}
	if s.depth < 64 {
		bit := uint64(1) << s.depth
		s.credMask &^= bit
		if isArray {
			s.arrMask |= bit
		} else {
			s.arrMask &^= bit
		}
		if childChainCred {
			s.chainMask |= bit
		} else {
			s.chainMask &^= bit
		}
	} else {
		s.deepTop = &diagNonCredDeepNode{
			parent:       s.deepTop,
			isArray:      isArray,
			ownCred:      false,
			objChainCred: childChainCred,
		}
	}
	if isArray {
		s.phase = diagNonCredPhaseExpectValOrClose
	} else {
		s.phase = diagNonCredPhaseExpectKeyOrClose
	}
	s.depth++
	s.active = true
	return true
}

func (s *diagNonCredJSONState) topIsArray() bool {
	if !s.active || s.depth == 0 {
		return false
	}
	if s.depth <= 64 {
		return (s.arrMask & (uint64(1) << (s.depth - 1))) != 0
	}
	return s.deepTop != nil && s.deepTop.isArray
}

func (s *diagNonCredJSONState) popFrame(isArray bool) (ok, closedRoot bool) {
	if !s.active || s.depth == 0 || s.topIsArray() != isArray {
		s.reset()
		return false, false
	}
	if s.depth > 64 {
		if s.deepTop == nil {
			s.reset()
			return false, false
		}
		s.deepTop = s.deepTop.parent
		s.depth--
		s.phase = diagNonCredPhaseExpectCommaOrClose
		return true, false
	}
	s.depth--
	bit := uint64(1) << s.depth
	s.arrMask &^= bit
	s.credMask &^= bit
	s.chainMask &^= bit
	if s.depth == 0 {
		s.reset()
		return true, true
	}
	s.phase = diagNonCredPhaseExpectCommaOrClose
	return true, false
}

func (s *diagNonCredJSONState) finishScalar() bool {
	ok := false
	switch s.scalarKind {
	case diagNonCredScalarNone:
		return true
	case diagNonCredScalarTrue:
		ok = s.scalarLen == 4
	case diagNonCredScalarFalse:
		ok = s.scalarLen == 5
	case diagNonCredScalarNull:
		ok = s.scalarLen == 4
	case diagNonCredScalarNumInt, diagNonCredScalarNumFrac, diagNonCredScalarNumExp:
		ok = true
	}
	s.scalarKind = diagNonCredScalarNone
	s.scalarLen = 0
	if !ok {
		s.reset()
		return false
	}
	s.phase = diagNonCredPhaseExpectCommaOrClose
	return true
}

func (s *diagNonCredJSONState) finishLine() bool {
	if !s.active {
		return true
	}
	s.esc = false
	if s.scalarKind != diagNonCredScalarNone {
		return s.finishScalar()
	}
	return true
}

func (s *diagNonCredJSONState) stepScalarByte(b byte) (stillScalar, valid bool) {
	switch s.scalarKind {
	case diagNonCredScalarTrue:
		const word = "true"
		if int(s.scalarLen) < len(word) && b == word[s.scalarLen] {
			s.scalarLen++
			return true, true
		}
		s.reset()
		return false, false
	case diagNonCredScalarFalse:
		const word = "false"
		if int(s.scalarLen) < len(word) && b == word[s.scalarLen] {
			s.scalarLen++
			return true, true
		}
		s.reset()
		return false, false
	case diagNonCredScalarNull:
		const word = "null"
		if int(s.scalarLen) < len(word) && b == word[s.scalarLen] {
			s.scalarLen++
			return true, true
		}
		s.reset()
		return false, false
	case diagNonCredScalarNumStart:
		if b >= '0' && b <= '9' {
			s.scalarKind = diagNonCredScalarNumInt
			return true, true
		}
		s.reset()
		return false, false
	case diagNonCredScalarNumInt:
		switch {
		case b >= '0' && b <= '9':
			return true, true
		case b == '.':
			s.scalarKind = diagNonCredScalarNumDotStart
			return true, true
		case b == 'e' || b == 'E':
			s.scalarKind = diagNonCredScalarNumExpSign
			return true, true
		default:
			s.reset()
			return false, false
		}
	case diagNonCredScalarNumDotStart:
		if b >= '0' && b <= '9' {
			s.scalarKind = diagNonCredScalarNumFrac
			return true, true
		}
		s.reset()
		return false, false
	case diagNonCredScalarNumFrac:
		switch {
		case b >= '0' && b <= '9':
			return true, true
		case b == 'e' || b == 'E':
			s.scalarKind = diagNonCredScalarNumExpSign
			return true, true
		default:
			s.reset()
			return false, false
		}
	case diagNonCredScalarNumExpSign:
		switch {
		case b == '+' || b == '-':
			s.scalarKind = diagNonCredScalarNumExpStart
			return true, true
		case b >= '0' && b <= '9':
			s.scalarKind = diagNonCredScalarNumExp
			return true, true
		default:
			s.reset()
			return false, false
		}
	case diagNonCredScalarNumExpStart, diagNonCredScalarNumExp:
		if b >= '0' && b <= '9' {
			s.scalarKind = diagNonCredScalarNumExp
			return true, true
		}
		s.reset()
		return false, false
	}
	s.reset()
	return false, false
}

func (s *diagNonCredJSONState) stepByte(b byte) (validActive, closedRoot bool) {
	if !s.active {
		return false, false
	}
	if s.inString {
		if s.esc {
			s.esc = false
			return true, false
		}
		if b == '\\' {
			s.esc = true
			return true, false
		}
		if b == '"' {
			s.inString = false
			if s.phase == diagNonCredPhaseExpectKeyOrClose || s.phase == diagNonCredPhaseExpectKey {
				s.phase = diagNonCredPhaseExpectColon
			} else {
				s.phase = diagNonCredPhaseExpectCommaOrClose
			}
		}
		return true, false
	}
	if s.scalarKind != diagNonCredScalarNone {
		if b == ' ' || b == '\t' || b == '\r' {
			return s.finishScalar(), false
		}
		if b == ',' || b == '}' || b == ']' {
			if !s.finishScalar() {
				return false, false
			}
		} else {
			_, valid := s.stepScalarByte(b)
			return valid, false
		}
	}
	if b == ' ' || b == '\t' || b == '\r' {
		return true, false
	}
	switch s.phase {
	case diagNonCredPhaseExpectKeyOrClose:
		if b == '"' {
			s.inString = true
			s.esc = false
			return true, false
		}
		if b == '}' {
			ok, closed := s.popFrame(false)
			return ok && !closed, closed
		}
		s.reset()
		return false, false
	case diagNonCredPhaseExpectKey:
		if b == '"' {
			s.inString = true
			s.esc = false
			return true, false
		}
		s.reset()
		return false, false
	case diagNonCredPhaseExpectColon:
		if b == ':' {
			s.phase = diagNonCredPhaseExpectVal
			return true, false
		}
		s.reset()
		return false, false
	case diagNonCredPhaseExpectVal, diagNonCredPhaseExpectValOrClose:
		if b == ']' && s.phase == diagNonCredPhaseExpectValOrClose {
			ok, closed := s.popFrame(true)
			return ok && !closed, closed
		}
		switch {
		case b == '"':
			s.inString = true
			s.esc = false
			return true, false
		case b == '{':
			return s.pushFrame(false), false
		case b == '[':
			return s.pushFrame(true), false
		case b == 't':
			s.scalarKind = diagNonCredScalarTrue
			s.scalarLen = 1
			return true, false
		case b == 'f':
			s.scalarKind = diagNonCredScalarFalse
			s.scalarLen = 1
			return true, false
		case b == 'n':
			s.scalarKind = diagNonCredScalarNull
			s.scalarLen = 1
			return true, false
		case b == '-':
			s.scalarKind = diagNonCredScalarNumStart
			s.scalarLen = 0
			return true, false
		case b >= '0' && b <= '9':
			s.scalarKind = diagNonCredScalarNumInt
			s.scalarLen = 0
			return true, false
		default:
			s.reset()
			return false, false
		}
	case diagNonCredPhaseExpectCommaOrClose:
		switch b {
		case ',':
			if s.topIsArray() {
				s.phase = diagNonCredPhaseExpectVal
			} else {
				s.setCurrentObjKeyCred(false)
				s.phase = diagNonCredPhaseExpectKey
			}
			return true, false
		case '}':
			ok, closed := s.popFrame(false)
			return ok && !closed, closed
		case ']':
			ok, closed := s.popFrame(true)
			return ok && !closed, closed
		default:
			s.reset()
			return false, false
		}
	}
	s.reset()
	return false, false
}

func canStartNonCredJSONContainerAt(line string, idx int) bool {
	if idx == 0 {
		return true
	}
	switch line[idx-1] {
	case ' ', '\t', ':':
		return true
	case '=':
		return hasNonCredLogfmtKeyBeforeEq(line, idx-1)
	default:
		return false
	}
}

func findClosingDoubleQuoteOnLineWithBlocked(line string, start, eol int, blockedMasks []diagSpan) int {
	if len(blockedMasks) == 0 {
		if closeRel := findClosingDoubleQuoteOnLine(line[start:eol]); closeRel >= 0 {
			return start + closeRel
		}
		return -1
	}
	mIdx, _ := slices.BinarySearchFunc(blockedMasks, start, func(sp diagSpan, target int) int {
		if sp.end <= target {
			return -1
		}
		if sp.start > target {
			return 1
		}
		return 0
	})
	esc := false
	for j := start; j < eol; j++ {
		if esc {
			esc = false
			continue
		}
		for mIdx < len(blockedMasks) && blockedMasks[mIdx].end <= j {
			mIdx++
		}
		switch line[j] {
		case '\\':
			// A backslash at the final byte of a redacted span is replaced by [REDACTED]
			// and cannot escape a following quote outside the redacted span.
			if mIdx < len(blockedMasks) && blockedMasks[mIdx].start <= j && j+1 == blockedMasks[mIdx].end {
				continue
			}
			esc = true
		case '"':
			// Stop fail-closed even when '"' falls inside blockedMasks: a literal secret such as
			// `LIT_Q"` or `secret"val` may consume the real closing quote of a non-credential JSON
			// string, so skipping it would leave nonCredJSON.inString open and leak trailing creds.
			return j
		}
	}
	return -1
}

func isCompleteBlockedJSONValue(seg string) bool {
	seg = strings.Trim(seg, " \t\r")
	if seg == "" {
		return false
	}
	if seg == "[REDACTED]" || seg == interpolatedExporterPlaceholder {
		return true
	}
	var st diagNonCredJSONState
	st.pushFrame(false)
	st.phase = diagNonCredPhaseExpectVal
	for j := 0; j < len(seg); j++ {
		if st.depth == 1 && !st.inString && st.scalarKind == diagNonCredScalarNone && st.phase == diagNonCredPhaseExpectCommaOrClose {
			return false
		}
		validActive, closedRoot := st.stepByte(seg[j])
		if !validActive || closedRoot {
			return false
		}
	}
	return st.active && st.depth == 1 && !st.inString && st.finishLine() && st.phase == diagNonCredPhaseExpectCommaOrClose
}

func stepNonCredJSONLine(line string, entry diagNonCredJSONState, allowFreshRecord bool, blockedMasks []diagSpan) (skipSpans []diagSpan, exit diagNonCredJSONState) {
	eol := stripSingleTrailingCR(line, len(line))
	if eol == 0 {
		if entry.active {
			cur := entry
			if cur.finishLine() {
				return nil, cur
			}
		}
		return nil, diagNonCredJSONState{}
	}
	cur := entry
	if cur.active && allowFreshRecord && isFreshDiagStructuredRecordLine(line[:eol]) {
		cur.reset()
	}
	if !cur.active && strings.IndexByte(line[:eol], '{') < 0 && strings.IndexByte(line[:eol], '[') < 0 {
		return nil, diagNonCredJSONState{}
	}
	strStart := -1
	if cur.active && cur.inString {
		strStart = 0
	}
	var logfmtSc logfmtPrefixScanner
	nextBrace := -2
	nextBracket := -2
	for i := 0; i < eol; {
		if !cur.active {
			if nextBrace != -1 && (nextBrace == -2 || nextBrace < i) {
				if rel := strings.IndexByte(line[i:eol], '{'); rel >= 0 {
					nextBrace = i + rel
				} else {
					nextBrace = -1
				}
			}
			if nextBracket != -1 && (nextBracket == -2 || nextBracket < i) {
				if rel := strings.IndexByte(line[i:eol], '['); rel >= 0 {
					nextBracket = i + rel
				} else {
					nextBracket = -1
				}
			}
			switch {
			case nextBrace < 0 && nextBracket < 0:
				i = eol
				continue
			case nextBrace < 0:
				i = nextBracket
			case nextBracket < 0 || nextBrace < nextBracket:
				i = nextBrace
			default:
				i = nextBracket
			}
			if cov, covered := coveringSortedSpanBinary(blockedMasks, i); covered {
				i = min(eol, max(i+1, cov.end))
				continue
			}
			b := line[i]
			if (i > 0 || allowFreshRecord) && canStartNonCredJSONContainerAt(line, i) &&
				(isLikelyJSONContainerPrefix(line[i:eol]) ||
					(hasOnlyHorizontalSpaceToEOL(line[:eol], i+1) && (b == '{' || i == 0 || line[i-1] == ':' || line[i-1] == '='))) &&
				(i == 0 || !logfmtSc.advanceTo(line[:eol], i)) {
				cur.pushFrame(b == '[')
				i++
				continue
			}
			i++
			continue
		}
		if cur.inString {
			isKeyClose := cur.phase == diagNonCredPhaseExpectKeyOrClose || cur.phase == diagNonCredPhaseExpectKey
			if closeIdx := findClosingDoubleQuoteOnLineWithBlocked(line, i, eol, blockedMasks); closeIdx >= 0 {
				if isKeyClose && cur.depth > 0 {
					entryContKey := i == 0 && entry.active && entry.inString
					isCred := entryContKey || strStart < 0 || isDiagJSONCredentialKey(line[strStart+1:closeIdx])
					cur.setCurrentObjKeyCred(isCred)
				}
				allowEmit := (isKeyClose && !cur.topKeyParentCred()) || (!isKeyClose && !cur.topEffCred())
				if allowEmit && strStart >= 0 && closeIdx+1 > strStart {
					skipSpans = append(skipSpans, diagSpan{start: strStart, end: closeIdx + 1})
				}
				strStart = -1
				cur.inString = false
				cur.esc = false
				if isKeyClose {
					cur.phase = diagNonCredPhaseExpectColon
				} else {
					cur.phase = diagNonCredPhaseExpectCommaOrClose
				}
				i = closeIdx + 1
				continue
			}
			if isKeyClose {
				cur.setCurrentObjKeyCred(true)
			} else if !cur.topEffCred() && strStart >= 0 && eol > strStart {
				skipSpans = append(skipSpans, diagSpan{start: strStart, end: eol})
			}
			return skipSpans, cur
		}
		if len(blockedMasks) > 0 {
			if cov, covered := coveringSortedSpanBinary(blockedMasks, i); covered {
				nextI := min(eol, max(i+1, cov.end))
				seg := line[i:nextI]
				if cov.start == i && cur.scalarKind == diagNonCredScalarNone &&
					(cur.phase == diagNonCredPhaseExpectVal || cur.phase == diagNonCredPhaseExpectValOrClose) &&
					(isCompleteBlockedJSONValue(seg) || (cur.topEffCred() && !strings.ContainsAny(seg, "{[}]\",:\\"))) {
					cur.phase = diagNonCredPhaseExpectCommaOrClose
				} else {
					wasCredBlocked := cur.topEffCred()
					cur.reset()
					strStart = -1
					if wasCredBlocked {
						return skipSpans, diagNonCredJSONState{}
					}
				}
				i = nextI
				continue
			}
		}
		b := line[i]
		if cur.scalarKind == diagNonCredScalarNone && (cur.phase == diagNonCredPhaseExpectVal || cur.phase == diagNonCredPhaseExpectValOrClose) {
			if b == '[' {
				if mLen, ok := matchRedactedTokenLenWithDelimAt(line, i, true); ok && i+mLen <= eol {
					i += mLen
					cur.phase = diagNonCredPhaseExpectCommaOrClose
					continue
				}
			} else if b == '<' && strings.HasPrefix(line[i:eol], interpolatedExporterPlaceholder) {
				tokEnd := i + len(interpolatedExporterPlaceholder)
				if tokEnd == eol || line[tokEnd] == ' ' || line[tokEnd] == '\t' || line[tokEnd] == ',' || line[tokEnd] == '}' || line[tokEnd] == ']' {
					i = tokEnd
					cur.phase = diagNonCredPhaseExpectCommaOrClose
					continue
				}
			}
		}
		wasCred := cur.topEffCred()
		atDepthCap := cur.depth >= maxDiagJSONTrackedDepth && !cur.inString && (b == '{' || b == '[')
		validActive, closedRoot := cur.stepByte(b)
		if cur.inString {
			strStart = i
		}
		if closedRoot {
			strStart = -1
			i++
			continue
		}
		if !validActive {
			strStart = -1
			if atDepthCap {
				return skipSpans, diagNonCredJSONState{}
			}
			// Do not consume b if it begins a fresh container on abort, unless aborting inside a
			// credential-bearing frame (where a blocked literal may have consumed a delimiter before
			// an inner object/array that must remain redacted fail-closed).
			if !wasCred && (b == '{' || b == '[') {
				continue
			}
			i++
			continue
		}
		i++
	}
	if !cur.finishLine() {
		return skipSpans, diagNonCredJSONState{}
	}
	return skipSpans, cur
}

type diagPreMatchedEntry struct {
	matched         bool
	firstMetaID     int32
	hasSafePrefix   bool
	safeCleanPrefix string
}

type diagOmittedRange struct {
	start                 int
	end                   int
	entryInPEM            bool
	exitQuote             diagOpenQuoteKind
	exitLogfmt            bool
	exitNonCredJSON       diagNonCredJSONState
	nonSpace              bool
	sawPEM                bool
	sawPEMEnd             bool
	bearerSepOnly         bool
	closedEntryAuthQuotes uint8
	exitCross             diagCrossStreamState
	omittedCross          []overlongLineMatchResult
	preMatched            [][]diagPreMatchedEntry
}

type logfmtQuoteTrackerPhase uint8

const (
	logfmtOuterExpectSpaceOrKey logfmtQuoteTrackerPhase = iota
	logfmtOuterReadingKey
	logfmtOuterKeyBracketStart
	logfmtOuterKeyBracketDigits
	logfmtOuterKeyExpectEq
	logfmtOuterExpectVal
	logfmtOuterQuoted
	logfmtOuterInUnquoted
	logfmtOuterNeedSpace
	logfmtOuterPendingCloseQuote
	logfmtOuterContainer
	logfmtOuterPendContCheck
	logfmtOuterSkipMalformed
	logfmtOuterInvalid
)

type overlongHTTPAuthPhase uint8

const (
	overlongHTTPAuthNone overlongHTTPAuthPhase = iota
	overlongHTTPAuthColonExpectScheme
	overlongHTTPAuthEqExpectScheme
	overlongHTTPAuthActive
)

func isDiagSecretKeySegByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

type overlongKeyMatchKind uint8

const (
	overlongKeyMatchNone overlongKeyMatchKind = iota
	overlongKeyMatchSecret
	overlongKeyMatchAuth
)

func singularizeDiagKeyToken(low string) string {
	switch low {
	case "passwords", "passwds", "passphrases", "pwds",
		"secrets", "cookies", "jwts", "bearers",
		"tokens", "keys", "credentials", "assertions",
		"authorizations",
		"apikeys", "accesstokens", "refreshtokens", "idtokens",
		"subjecttokens", "actortokens", "sessiontokens", "authtokens",
		"bearertokens", "apitokens", "oauthtokens", "oauth2tokens",
		"oauthkeys", "oauth2keys", "csrftokens",
		"xsrftokens", "securitytokens", "privatekeys", "secretkeys",
		"clientsecrets", "apisecrets", "signingsecrets", "hmacsecrets",
		"webhooksecrets", "jwtsecrets", "sessionsecrets", "sharedsecrets":
		return low[:len(low)-1]
	default:
		return low
	}
}

type diagKeyTokenSlice struct {
	toks      [4]string
	count     int
	totalToks int
}

func tokenizeNormalizedDiagKeyLeaf(leaf string, splitCamel bool) diagKeyTokenSlice {
	if len(leaf) > 0 && len(leaf) <= 48 {
		simpleLower := true
		for i := 0; i < len(leaf); i++ {
			b := leaf[i]
			if b == '_' || b == '-' || b == '/' || (b >= 'A' && b <= 'Z') {
				simpleLower = false
				break
			}
		}
		if simpleLower {
			return diagKeyTokenSlice{toks: [4]string{leaf}, count: 1, totalToks: 1}
		}
	}
	var rawBuf [4][48]byte
	var rawLen [4]int
	var out diagKeyTokenSlice
	pushTok := func(start, end int) {
		if end <= start {
			return
		}
		var tmp [48]byte
		n := end - start
		if n > len(tmp) {
			n = len(tmp)
			start = end - n
		}
		for i := 0; i < n; i++ {
			tmp[i] = foldASCIILowerByte(leaf[start+i])
		}
		// Merge camelCase split of "OAuth" / "OAuth2" ("o" + "auth"/"auth2") into a single token.
		if splitCamel && out.count > 0 {
			prevIdx := out.count - 1
			if rawLen[prevIdx] == 1 && rawBuf[prevIdx][0] == 'o' {
				switch {
				case n == 4 && string(tmp[:4]) == "auth":
					copy(rawBuf[prevIdx][:], "oauth")
					rawLen[prevIdx] = 5
					return
				case n == 5 && string(tmp[:5]) == "auth2":
					copy(rawBuf[prevIdx][:], "oauth2")
					rawLen[prevIdx] = 6
					return
				}
			}
		}
		out.totalToks++
		if out.count < 4 {
			copy(rawBuf[out.count][:], tmp[:n])
			rawLen[out.count] = n
			out.count++
		} else {
			for k := 0; k < 3; k++ {
				rawBuf[k] = rawBuf[k+1]
				rawLen[k] = rawLen[k+1]
			}
			copy(rawBuf[3][:], tmp[:n])
			rawLen[3] = n
		}
	}
	tokStart := -1
	for i := 0; i < len(leaf); i++ {
		b := leaf[i]
		if b == '_' || b == '-' || b == '/' {
			if tokStart >= 0 {
				pushTok(tokStart, i)
				tokStart = -1
			}
			continue
		}
		if tokStart < 0 {
			tokStart = i
			continue
		}
		if splitCamel && b >= 'A' && b <= 'Z' {
			prev := leaf[i-1]
			prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
			nextLower := i+1 < len(leaf) && leaf[i+1] >= 'a' && leaf[i+1] <= 'z'
			if prevLowerOrDigit || nextLower {
				pushTok(tokStart, i)
				tokStart = i
			}
		}
	}
	if tokStart >= 0 {
		pushTok(tokStart, len(leaf))
	}
	for i := 0; i < out.count; i++ {
		out.toks[i] = string(rawBuf[i][:rawLen[i]])
	}
	return out
}

func isSafeNonSecretTelemetryTokens(t diagKeyTokenSlice) bool {
	if t.count < 2 || t.toks[0] == "x" {
		return false
	}
	for i := 0; i < t.count-2; i++ {
		if t.toks[i] == "header" || t.toks[i] == "headers" {
			return false
		}
	}
	last := t.toks[t.count-1]
	prev := t.toks[t.count-2]
	if last == "tokens" {
		switch prev {
		case "prompt", "completion", "input", "output", "total", "cached", "cache",
			"audio", "image", "video", "text", "tool", "system",
			"candidate", "candidates", "thought", "thoughts", "thinking", "reasoning",
			"prediction", "predictions",
			"billable", "billed", "max", "min", "avg", "context", "window",
			"used", "remaining", "consumed", "generated", "processed", "num", "n",
			"chunk", "word", "subword", "char", "byte":
			return true
		}
		if t.count >= 3 {
			prev2 := t.toks[t.count-3]
			if prev2 == "cache" && (prev == "read" || prev == "creation" || prev == "write") {
				return true
			}
			if (prev2 == "accepted" || prev2 == "rejected") && prev == "prediction" {
				return true
			}
		}
	}
	if prev == "token" || prev == "tokens" {
		switch last {
		case "count", "counts", "usage", "limit", "limits", "budget", "rate",
			"size", "len", "length", "num", "total", "metric", "metrics",
			"stats", "latency", "ms", "sec", "seconds":
			return true
		}
	}
	return false
}

func isSafeNonSecretTelemetryKey(key string) bool {
	if !containsASCIIFold(key, "token") {
		return false
	}
	low := strings.ToLower(key)
	if strings.HasPrefix(low, "x-") || strings.HasPrefix(low, "x_") {
		return false
	}
	if _, isHdr := stripHTTPHeaderKeyPrefix(low); isHdr {
		return false
	}
	base := stripHTTPHeaderLeafIndexSuffix(key)
	if dot := strings.LastIndexByte(base, '.'); dot >= 0 && dot+1 < len(base) {
		base = base[dot+1:]
	}
	if base == "" {
		return false
	}
	return isSafeNonSecretTelemetryTokens(tokenizeNormalizedDiagKeyLeaf(base, true)) ||
		isSafeNonSecretTelemetryTokens(tokenizeNormalizedDiagKeyLeaf(base, false))
}

func classifySingleSecretToken(sing string, allowJSONOnly bool, totalToks int) overlongKeyMatchKind {
	if sing == "authorization" {
		return overlongKeyMatchAuth
	}
	switch sing {
	case "password", "passwd", "passphrase", "pwd",
		"secret", "cookie", "cookie2", "bearer", "jwt",
		"apikey", "accesstoken", "refreshtoken", "idtoken",
		"subjecttoken", "actortoken", "sessiontoken", "authtoken",
		"bearertoken", "apitoken", "oauthtoken", "oauth2token",
		"oauthkey", "oauth2key", "csrftoken",
		"xsrftoken", "securitytoken", "tokenjson",
		"privatekey", "privatekeyid", "secretkey",
		"clientsecret", "clientemail",
		"signingsecret", "hmacsecret", "webhooksecret",
		"jwtsecret", "sessionsecret", "sharedsecret", "apisecret",
		"credentialsjson", "credentialsfile", "credentialfile", "credential",
		"impersonate", "impersonateserviceaccount", "jwtassertion",
		"samlresponse", "samlassertion", "wresult":
		return overlongKeyMatchSecret
	case "clientid":
		if allowJSONOnly || totalToks >= 2 {
			return overlongKeyMatchSecret
		}
	}
	return overlongKeyMatchNone
}

func classifyDiagKeyTokenSlice(t diagKeyTokenSlice, allowJSONOnly bool) overlongKeyMatchKind {
	if t.count == 0 {
		return overlongKeyMatchNone
	}
	last := t.toks[t.count-1]
	singLast := singularizeDiagKeyToken(last)
	if kind := classifySingleSecretToken(singLast, allowJSONOnly, t.totalToks); kind != overlongKeyMatchNone {
		return kind
	}
	// Bare plural "tokens" (after excluding safe telemetry keys like prompt_tokens) is secret.
	if last == "tokens" {
		return overlongKeyMatchSecret
	}
	if allowJSONOnly {
		if last == "audience" {
			return overlongKeyMatchSecret
		}
	}
	if t.count >= 2 {
		prev := t.toks[t.count-2]
		switch singLast {
		case "key":
			switch prev {
			case "api", "secret", "private", "signing", "hmac", "encryption",
				"decrypt", "decryption", "master", "access", "auth", "client",
				"service", "session", "ssh", "tls", "ssl", "kms", "pem",
				"rsa", "ecdsa", "ed25519", "gcp", "goog", "aws", "bearer",
				"oauth", "oauth2", "webhook", "shared":
				return overlongKeyMatchSecret
			}
		case "token":
			switch prev {
			case "access", "refresh", "id", "subject", "actor", "session",
				"auth", "bearer", "api", "oauth", "oauth2", "csrf", "xsrf",
				"security", "jwt", "secret", "private", "client", "service",
				"identity", "impersonation", "delegation", "federation",
				"bootstrap", "enrollment", "invite", "reset", "recovery",
				"verify", "verification", "pat", "personal", "bot", "user",
				"app", "webhook", "signing", "hmac":
				return overlongKeyMatchSecret
			}
		case "assertion":
			if prev == "jwt" || prev == "saml" {
				return overlongKeyMatchSecret
			}
		case "verifier":
			if prev == "oauth" || prev == "oauth1" || prev == "oauth2" || prev == "code" || prev == "pkce" {
				return overlongKeyMatchSecret
			}
		case "signature":
			if prev == "oauth" || prev == "oauth1" || prev == "oauth2" {
				return overlongKeyMatchSecret
			}
		case "code":
			switch prev {
			case "confirmation", "confirm", "verification", "verify",
				"recovery", "reset", "backup", "security", "pass",
				"auth", "authorization", "oauth", "oauth2",
				"activation", "challenge", "otp", "totp", "hotp",
				"mfa", "2fa", "pin", "invite", "device", "user",
				"login", "signin", "signup", "onetime", "email", "sms":
				return overlongKeyMatchSecret
			case "time":
				if t.count >= 3 && t.toks[t.count-3] == "one" {
					return overlongKeyMatchSecret
				}
			}
		case "response":
			if prev == "saml" {
				return overlongKeyMatchSecret
			}
		case "email":
			if prev == "client" {
				return overlongKeyMatchSecret
			}
		case "id":
			if prev == "client" && (allowJSONOnly || t.totalToks >= 3) {
				return overlongKeyMatchSecret
			}
			if t.count >= 3 && t.toks[t.count-3] == "private" && prev == "key" {
				return overlongKeyMatchSecret
			}
		case "json":
			if prev == "token" || prev == "credential" || prev == "credentials" {
				return overlongKeyMatchSecret
			}
		case "file":
			if prev == "credential" || prev == "credentials" {
				return overlongKeyMatchSecret
			}
		case "account":
			if t.count >= 3 && t.toks[t.count-3] == "impersonate" && prev == "service" {
				return overlongKeyMatchSecret
			}
		}
	}
	return overlongKeyMatchNone
}

func classifyNormalizedDiagKeyLeaf(leaf string, allowJSONOnly bool) overlongKeyMatchKind {
	if leaf == "" {
		return overlongKeyMatchNone
	}
	tCamel := tokenizeNormalizedDiagKeyLeaf(leaf, true)
	if tCamel.count == 0 {
		return overlongKeyMatchNone
	}
	if isSafeNonSecretTelemetryTokens(tCamel) {
		return overlongKeyMatchNone
	}
	if kind := classifyDiagKeyTokenSlice(tCamel, allowJSONOnly); kind != overlongKeyMatchNone {
		return kind
	}
	// Catch camelCase splits of compound secret words (e.g. passWord, passPhrase, passWd, userPassWord).
	if tCamel.count >= 2 {
		prev := tCamel.toks[tCamel.count-2]
		last := tCamel.toks[tCamel.count-1]
		if len(prev)+len(last) <= 64 {
			var joinBuf [64]byte
			n := copy(joinBuf[:], prev)
			n += copy(joinBuf[n:], last)
			joined := singularizeDiagKeyToken(string(joinBuf[:n]))
			if kind := classifySingleSecretToken(joined, allowJSONOnly, tCamel.totalToks-1); kind != overlongKeyMatchNone {
				return kind
			}
		}
	}
	// Fallback to separator-only tokenization so arbitrary mixed-case legacy keys (e.g. PASSword, access_ToKen) always match.
	tSep := tokenizeNormalizedDiagKeyLeaf(leaf, false)
	if isSafeNonSecretTelemetryTokens(tSep) {
		return overlongKeyMatchNone
	}
	return classifyDiagKeyTokenSlice(tSep, allowJSONOnly)
}

func isValidDiagJSONKeyShape(key string) bool {
	if key == "" {
		return false
	}
	base := stripHTTPHeaderLeafIndexSuffix(key)
	if base == "" {
		return false
	}
	segLen := 0
	for i := 0; i < len(base); i++ {
		b := base[i]
		if b == '.' {
			if segLen == 0 {
				return false
			}
			segLen = 0
			continue
		}
		if !isDiagSecretKeySegByte(b) {
			return false
		}
		segLen++
	}
	return segLen > 0
}

func classifyDiagJSONKey(key string) overlongKeyMatchKind {
	if !isValidDiagJSONKeyShape(key) {
		return overlongKeyMatchNone
	}
	base := stripHTTPHeaderLeafIndexSuffix(key)
	if hdrLeaf, ok := stripHTTPHeaderKeyPrefix(strings.ToLower(base)); ok {
		hdrBase := stripHTTPHeaderLeafIndexSuffix(hdrLeaf)
		if hdrBase == "auth" || hdrBase == "token" {
			return overlongKeyMatchSecret
		}
		if kind := classifyNormalizedDiagKeyLeaf(hdrBase, true); kind != overlongKeyMatchNone {
			return kind
		}
		if hasCredentialLeafSuffix(hdrBase) {
			return overlongKeyMatchSecret
		}
	}
	leaf := base
	if dot := strings.LastIndexByte(base, '.'); dot >= 0 && dot+1 < len(base) {
		leaf = base[dot+1:]
	}
	return classifyNormalizedDiagKeyLeaf(leaf, true)
}

func classifyDiagJSONKeyBytes(key []byte) overlongKeyMatchKind {
	if len(key) == 0 {
		return overlongKeyMatchNone
	}
	return classifyDiagJSONKey(string(key))
}

type overlongSecretKeyTracker struct {
	active           bool
	invalid          bool
	hasPrevSeg       bool
	prevSegMatch     overlongKeyMatchKind
	baseMatch        overlongKeyMatchKind
	hasSeg           bool
	inBracket        bool
	bracketDigs      bool
	afterBracket     bool
	hasIndexSuffix   bool
	requireDotDigits bool
	dotDigits        bool
	segBufLen        uint8
	segBuf           [64]byte
	fullKeyOverflow  bool
	fullKeyLen       uint8
	fullKeyBuf       [48]byte
}

func (k *overlongSecretKeyTracker) reset() {
	*k = overlongSecretKeyTracker{}
}

func (k *overlongSecretKeyTracker) start() {
	*k = overlongSecretKeyTracker{active: true}
}

func (k *overlongSecretKeyTracker) invalidate() {
	k.invalid = true
}

func (k *overlongSecretKeyTracker) appendFullKeyByte(b byte) {
	if k.fullKeyOverflow {
		return
	}
	if int(k.fullKeyLen) < len(k.fullKeyBuf) {
		k.fullKeyBuf[k.fullKeyLen] = b
		k.fullKeyLen++
	} else {
		k.fullKeyOverflow = true
	}
}

func (k *overlongSecretKeyTracker) currentSegMatches() overlongKeyMatchKind {
	if !k.hasSeg || k.segBufLen == 0 {
		return overlongKeyMatchNone
	}
	if !k.fullKeyOverflow && k.fullKeyLen > 0 {
		if kind := classifyDiagJSONKeyBytes(k.fullKeyBuf[:k.fullKeyLen]); kind != overlongKeyMatchNone {
			return kind
		}
	}
	return classifyDiagJSONKeyBytes(k.segBuf[:k.segBufLen])
}

func (k *overlongSecretKeyTracker) evalMatchBeforeIndex() overlongKeyMatchKind {
	if k.hasIndexSuffix {
		return k.baseMatch
	}
	if k.hasPrevSeg && k.dotDigits && k.prevSegMatch != overlongKeyMatchNone {
		return k.prevSegMatch
	}
	return k.currentSegMatches()
}

func (k *overlongSecretKeyTracker) stepByte(b byte) {
	if !k.active || k.invalid {
		return
	}
	if k.inBracket {
		if b >= '0' && b <= '9' {
			k.bracketDigs = true
			return
		}
		if b == ']' && k.bracketDigs {
			k.inBracket = false
			k.afterBracket = true
			return
		}
		k.invalid = true
		return
	}
	if k.afterBracket {
		switch b {
		case '[':
			k.inBracket = true
			k.bracketDigs = false
			k.afterBracket = false
		case '.':
			k.afterBracket = false
			k.requireDotDigits = true
			k.hasSeg = false
		default:
			k.invalid = true
		}
		return
	}
	if k.requireDotDigits {
		switch {
		case b >= '0' && b <= '9':
			k.hasSeg = true
		case b == '[' && k.hasSeg:
			k.requireDotDigits = false
			k.inBracket = true
			k.bracketDigs = false
		case b == '.' && k.hasSeg:
			k.hasSeg = false
		default:
			k.invalid = true
		}
		return
	}
	switch {
	case b == '[':
		if !k.hasSeg {
			k.invalid = true
			return
		}
		k.baseMatch = k.evalMatchBeforeIndex()
		k.hasIndexSuffix = true
		k.inBracket = true
		k.bracketDigs = false
	case b == '.':
		if !k.hasSeg {
			k.invalid = true
			return
		}
		if !k.hasPrevSeg || !k.dotDigits {
			k.prevSegMatch = k.currentSegMatches()
		}
		k.hasPrevSeg = true
		k.hasSeg = false
		k.segBufLen = 0
		k.dotDigits = true
		k.appendFullKeyByte('.')
	case isDiagSecretKeySegByte(b):
		if b < '0' || b > '9' {
			k.dotDigits = false
		}
		k.hasSeg = true
		if int(k.segBufLen) < len(k.segBuf) {
			k.segBuf[k.segBufLen] = b
			k.segBufLen++
		} else {
			copy(k.segBuf[:], k.segBuf[1:])
			k.segBuf[len(k.segBuf)-1] = b
		}
		k.appendFullKeyByte(b)
	default:
		k.invalid = true
	}
}

func (k *overlongSecretKeyTracker) matchKind() overlongKeyMatchKind {
	if !k.active || k.invalid || k.inBracket {
		return overlongKeyMatchNone
	}
	if k.hasIndexSuffix {
		if k.afterBracket || (k.requireDotDigits && k.hasSeg) {
			return k.baseMatch
		}
		return overlongKeyMatchNone
	}
	if !k.hasSeg {
		return overlongKeyMatchNone
	}
	if k.hasPrevSeg && k.dotDigits && k.prevSegMatch != overlongKeyMatchNone {
		return k.prevSegMatch
	}
	return k.currentSegMatches()
}

func (k *overlongSecretKeyTracker) matches() bool {
	return k.matchKind() == overlongKeyMatchSecret
}

type overlongQuotedSecretTracker struct {
	plainOpen                   bool
	escapedOpen                 bool
	escapedLogfmt               bool
	plainEsc                    bool
	escBSMod4                   uint8
	escSawBS                    bool
	pendingBareCloseCheck       uint8
	bareCloseTailActive         bool
	bareCloseTailFailed         bool
	bareCloseTailHasKV          bool
	bareCloseTailHasEmptyVal    bool
	closedByLogfmtTail          bool
	exitLogfmtQuoted            bool
	logfmtPhase                 logfmtQuoteTrackerPhase
	logfmtQuoteInvalid          bool
	logfmtEsc                   bool
	logfmtTrailingCR            bool
	logfmtContClosed            bool
	logfmtSawCred               bool
	logfmtSawPathOp             bool
	logfmtKeyLen                uint8
	logfmtKeyTruncated          bool
	logfmtKeyInvalid            bool
	logfmtKeySawUnsafeSub       bool
	logfmtKeyTrailDotState      uint8
	logfmtContKeyBrk            uint8
	logfmtKeyBuf                [128]byte
	logfmtContDepth             int
	logfmtContInQuote           bool
	logfmtContEsc               bool
	logfmtPendContBrk           byte
	logfmtPendFromExpectVal     bool
	logfmtPendSawSpace          bool
	logfmtPendFromPathOp        bool
	logfmtPendDisallowNonCred   bool
	httpAuthPhase               overlongHTTPAuthPhase
	httpAuthSchemeLen           uint8
	httpAuthSchemeBuf           [32]byte
	credContainer               diagCredContainerState
	secretArr                   diagSecretArrayState
	secretArrayElemQuote        bool
	secretArrayElemEsc          bool
	secretArrayElemBSMod4       uint8
	secretArrayKeyBSRun         uint8
	secretArrayBareCloseCheck   uint8
	secretArrayKey              overlongSecretKeyTracker
	topPlainKeyPhase            uint8
	topPlainKeyKind             overlongKeyMatchKind
	topPlainKeyEsc              bool
	topPlainKey                 overlongSecretKeyTracker
	topEscKeyPhase              uint8
	topEscKeyKind               overlongKeyMatchKind
	topEscKeyBS                 uint8
	topEscKeySawMultiBS         bool
	topEscKeyWSBS               bool
	topEscKey                   overlongSecretKeyTracker
	topPendingColonKind         diagOpenQuoteKind
	topPendingColonState        uint8
	nonCredJSON                 diagNonCredJSONState
	nonCredKeySawEsc            bool
	nonCredJSONDisabled         bool
	nonCredOpenedAfterPathOp    bool
	nonCredStrOpenPos           int64
	lineBytePos                 int64
	hasPrevByte                 bool
	prevByte                    byte
	authOpenQuote               diagOpenQuoteKind
	authQuoteClosed             bool
	authPlainEsc                bool
	authEscBSMod4               uint8
	authBareCloseCheck          uint8
	passivePlainAuthOpen        bool
	passivePlainAuthEsc         bool
	passiveEscAuthOpen          bool
	passiveEscAuthBSMod4        uint8
	passiveEscAuthBareCheck     uint8
	passiveEscAuthLogfmtKV      uint8
	passiveEscAuthBareSawWS     bool
	passiveEscAuthTrailingCR    bool
	passiveEscAuthBareLogfmtBad bool
	passiveEscAuthQuoteEsc      bool
	closedEntryAuthQuotes       uint8
	plainAuthPending            bool
	plainAuthLen                uint8
	plainAuthWSMode             uint8
	plainAuthUniIdx             uint8
	escapedAuthPending          bool
	escapedAuthLen              uint8
	escapedAuthBS               uint8
	escapedAuthUniIdx           uint8
	plainRoll                   [overlongQuoteRollCapBytes]byte
	plainRollLen                int
	escapedRoll                 [overlongQuoteRollCapBytes]byte
	escapedRollLen              int
}

func (t *overlongQuotedSecretTracker) resetPlainAuth(pending bool) {
	t.plainAuthPending = pending
	t.plainAuthLen = 0
	t.plainAuthWSMode = 0
	t.plainAuthUniIdx = 0
}

func (t *overlongQuotedSecretTracker) resetEscapedAuth(pending bool) {
	t.escapedAuthPending = pending
	t.escapedAuthLen = 0
	t.escapedAuthBS = 0
	t.escapedAuthUniIdx = 0
}

func (t *overlongQuotedSecretTracker) inTrustedLogfmtQuote() bool {
	return !t.logfmtQuoteInvalid && (t.logfmtPhase == logfmtOuterQuoted || t.logfmtPhase == logfmtOuterPendingCloseQuote)
}

func (t *overlongQuotedSecretTracker) inNonLogfmtQuotedOrArray() bool {
	return t.plainOpen ||
		(t.escapedOpen && !t.escapedLogfmt) ||
		(t.authOpenQuote.active() && t.authOpenQuote != diagOpenQuoteEscapedLogfmt) ||
		(t.secretArr.active() && !t.secretArr.isEscapedLogfmt())
}

func (t *overlongQuotedSecretTracker) recoverLogfmtAfterNonLogfmtClose(b byte) {
	if t.inNonLogfmtQuotedOrArray() || t.credContainer.active {
		return
	}
	if t.logfmtPhase == logfmtOuterInvalid || t.logfmtPhase == logfmtOuterQuoted || t.logfmtPhase == logfmtOuterPendingCloseQuote {
		t.logfmtQuoteInvalid = true
	}
	t.resetLogfmtKey()
	t.logfmtEsc = false
	t.logfmtTrailingCR = false
	t.logfmtContClosed = false
	t.logfmtPendContBrk = 0
	t.logfmtPendFromExpectVal = false
	t.logfmtPendSawSpace = false
	t.logfmtPendFromPathOp = false
	t.logfmtPendDisallowNonCred = false
	if b == ' ' || b == '\t' || b == ',' {
		t.logfmtPhase = logfmtOuterExpectSpaceOrKey
	} else {
		t.logfmtPhase = logfmtOuterSkipMalformed
	}
}

func (t *overlongQuotedSecretTracker) invalidateLogfmt() {
	t.logfmtQuoteInvalid = true
	if t.nonCredJSON.active && !t.nonCredJSON.inString {
		t.nonCredJSON.reset()
		t.nonCredKeySawEsc = false
		t.nonCredStrOpenPos = -1
		t.nonCredOpenedAfterPathOp = false
	}
	t.logfmtPendContBrk = 0
	t.logfmtPendFromExpectVal = false
	t.logfmtPendSawSpace = false
	t.logfmtPendFromPathOp = false
	t.logfmtPendDisallowNonCred = false
	if t.credContainer.active && t.credContainer.depth > 0 {
		t.logfmtPhase = logfmtOuterContainer
		t.logfmtEsc = false
		t.logfmtTrailingCR = false
		t.logfmtContClosed = false
		t.logfmtContDepth = t.credContainer.depth
		t.logfmtContInQuote = t.credContainer.inQuote
		t.logfmtContEsc = t.credContainer.esc
		return
	}
	t.logfmtPhase = logfmtOuterExpectSpaceOrKey
	t.logfmtEsc = false
	t.logfmtTrailingCR = false
	t.logfmtContClosed = false
	t.logfmtContDepth = 0
	t.logfmtContInQuote = false
	t.logfmtContEsc = false
	t.resetLogfmtKey()
	t.credContainer = diagCredContainerState{}
	t.bareCloseTailActive = false
	t.bareCloseTailFailed = false
	t.bareCloseTailHasKV = false
	t.bareCloseTailHasEmptyVal = false
	t.hasPrevByte = false
	t.prevByte = 0
}

func (t *overlongQuotedSecretTracker) clearSecretArray() {
	t.secretArr.reset()
	t.secretArrayElemQuote = false
	t.secretArrayElemEsc = false
	t.secretArrayElemBSMod4 = 0
	t.secretArrayKeyBSRun = 0
	t.secretArrayBareCloseCheck = 0
	t.secretArrayKey.reset()
}

func (t *overlongQuotedSecretTracker) resetLogfmtKey() {
	t.logfmtKeyLen = 0
	t.logfmtKeyTruncated = false
	t.logfmtKeyInvalid = false
	t.logfmtKeySawUnsafeSub = false
	t.logfmtKeyTrailDotState = 0
	t.logfmtContKeyBrk = 0
}

func (t *overlongQuotedSecretTracker) scanSkippedPEMBytesForNonCredQuote(data []byte) {
	if !t.nonCredJSON.active || !t.nonCredJSON.inString || len(data) == 0 {
		return
	}
	if !t.nonCredJSON.esc && bytes.IndexByte(data, '"') < 0 && bytes.IndexByte(data, '\\') < 0 {
		return
	}
	for _, ch := range data {
		if t.nonCredJSON.esc {
			t.nonCredJSON.esc = false
			continue
		}
		switch ch {
		case '\\':
			t.nonCredJSON.esc = true
		case '"':
			t.nonCredJSON.reset()
			t.nonCredKeySawEsc = false
			t.nonCredStrOpenPos = -1
			t.nonCredOpenedAfterPathOp = false
			return
		}
	}
}

func (t *overlongQuotedSecretTracker) appendRawLogfmtKeyByte(b byte) {
	if int(t.logfmtKeyLen) >= len(t.logfmtKeyBuf) {
		t.logfmtKeyTruncated = true
		if !t.logfmtKeySawUnsafeSub && !isSafeLogfmtKeyName(string(t.logfmtKeyBuf[:t.logfmtKeyLen])) {
			t.logfmtKeySawUnsafeSub = true
		}
		const keep = len(t.logfmtKeyBuf) / 2
		copy(t.logfmtKeyBuf[:keep], t.logfmtKeyBuf[len(t.logfmtKeyBuf)-keep:])
		t.logfmtKeyLen = uint8(keep)
	}
	t.logfmtKeyBuf[t.logfmtKeyLen] = b
	t.logfmtKeyLen++
}

func (t *overlongQuotedSecretTracker) flushPendingLogfmtKeyTrailDot() {
	switch t.logfmtKeyTrailDotState {
	case 1:
		t.appendRawLogfmtKeyByte('.')
	case 2:
		t.appendRawLogfmtKeyByte('.')
		t.appendRawLogfmtKeyByte('0')
	case 3:
		t.appendRawLogfmtKeyByte('.')
		t.appendRawLogfmtKeyByte('0')
		t.appendRawLogfmtKeyByte('.')
	case 4:
		t.appendRawLogfmtKeyByte('.')
		t.appendRawLogfmtKeyByte('0')
		t.appendRawLogfmtKeyByte('.')
		t.appendRawLogfmtKeyByte('0')
	}
	t.logfmtKeyTrailDotState = 0
}

func (t *overlongQuotedSecretTracker) appendLogfmtKeyByte(b byte) {
	if t.logfmtKeyInvalid {
		return
	}
	if b == '.' {
		if t.logfmtKeyLen == 0 {
			t.appendRawLogfmtKeyByte('.')
			return
		}
		switch t.logfmtKeyTrailDotState {
		case 0:
			t.logfmtKeyTrailDotState = 1
		case 1:
			t.appendRawLogfmtKeyByte('.')
		case 2, 4:
			t.logfmtKeyTrailDotState = 3
		case 3:
			t.appendRawLogfmtKeyByte('.')
			t.appendRawLogfmtKeyByte('0')
			t.appendRawLogfmtKeyByte('.')
			t.logfmtKeyTrailDotState = 1
		}
		return
	}
	if t.logfmtKeyTrailDotState != 0 {
		if b >= '0' && b <= '9' {
			switch t.logfmtKeyTrailDotState {
			case 1:
				t.logfmtKeyTrailDotState = 2
			case 3:
				t.logfmtKeyTrailDotState = 4
			}
			return
		}
		t.flushPendingLogfmtKeyTrailDot()
	}
	t.appendRawLogfmtKeyByte(b)
}

func (t *overlongQuotedSecretTracker) currentLogfmtKeyFlags() (key string, isExplicitCred, isCredBearing, isHTTPAuth bool) {
	if t.logfmtKeyInvalid || t.logfmtKeyLen == 0 {
		return "", false, false, false
	}
	key = string(t.logfmtKeyBuf[:t.logfmtKeyLen])
	switch t.logfmtKeyTrailDotState {
	case 1:
		key += "."
	case 3:
		key += ".0."
	}
	isExplicitCred = isExplicitStandaloneCredentialLogfmtKey(key)
	isCredBearing = isExplicitCred || t.logfmtKeySawUnsafeSub || isCredentialBearingLogfmtKey(key)
	isHTTPAuth = isHTTPAuthSchemeLogfmtKey(key, t.logfmtSawCred)
	return key, isExplicitCred, isCredBearing, isHTTPAuth
}

func (t *overlongQuotedSecretTracker) isStrictlyInsideNonCredString(matchStartPos int64) bool {
	return t.nonCredJSON.active && t.nonCredJSON.inString &&
		t.nonCredStrOpenPos != -1 && t.nonCredStrOpenPos < matchStartPos
}

func (t *overlongQuotedSecretTracker) resetActiveNonCredJSONAndRestoreLogfmt(resetOuterContainer bool) {
	t.nonCredKeySawEsc = false
	t.nonCredStrOpenPos = -1
	t.nonCredOpenedAfterPathOp = false
	wasActive := t.nonCredJSON.active
	t.nonCredJSON.reset()
	canUpdateOuterLogfmt := t.logfmtPhase != logfmtOuterInvalid &&
		t.logfmtPhase != logfmtOuterPendingCloseQuote &&
		!t.credContainer.active &&
		t.quote() == diagOpenQuoteNone &&
		!t.authOpenQuote.active()
	if canUpdateOuterLogfmt && (wasActive || (resetOuterContainer && t.logfmtPhase == logfmtOuterContainer)) {
		t.logfmtContDepth = 0
		t.logfmtContInQuote = false
		t.logfmtContEsc = false
		t.logfmtContClosed = false
		t.logfmtPhase = logfmtOuterExpectSpaceOrKey
	}
}

func (t *overlongQuotedSecretTracker) disableNonCredJSONMidLine() {
	t.nonCredJSONDisabled = true
	t.resetActiveNonCredJSONAndRestoreLogfmt(true)
}

func (t *overlongQuotedSecretTracker) onLogfmtCredCtxDetected() {
	t.logfmtSawCred = true
	if t.nonCredJSON.active && t.nonCredOpenedAfterPathOp {
		t.resetActiveNonCredJSONAndRestoreLogfmt(false)
	}
}

func (t *overlongQuotedSecretTracker) maybeDetectCredCtxFromPlainRoll() {
	if t.logfmtSawCred || t.escapedRollLen < 6 {
		return
	}
	roll := t.escapedRoll[:t.escapedRollLen]
	last := roll[len(roll)-1]
	switch last {
	case 's', 'S':
		if len(roll) >= len("credentials") && strings.EqualFold(string(roll[len(roll)-len("credentials"):]), "credentials") {
			t.onLogfmtCredCtxDetected()
		}
	case '{':
		n := len(roll)
		if n >= len("open {") && string(roll[n-len("open {"):]) == "open {" {
			t.onLogfmtCredCtxDetected()
		} else if n >= len("CreateFile {") && string(roll[n-len("CreateFile {"):]) == "CreateFile {" {
			t.onLogfmtCredCtxDetected()
		}
	case '"':
		n := len(roll)
		if n >= len(`open {\"`) && string(roll[n-len(`open {\"`):]) == `open {\"` {
			t.onLogfmtCredCtxDetected()
		} else if n >= len(`CreateFile {\"`) && string(roll[n-len(`CreateFile {\"`):]) == `CreateFile {\"` {
			t.onLogfmtCredCtxDetected()
		}
	}
}

func (t *overlongQuotedSecretTracker) failOrSkipLogfmtByte(b byte) {
	if t.bareCloseTailActive {
		t.bareCloseTailFailed = true
		t.logfmtQuoteInvalid = true
	}
	if b == ' ' || b == '\t' || b == ',' {
		t.logfmtPhase = logfmtOuterExpectSpaceOrKey
		return
	}
	if b == '\r' {
		t.logfmtTrailingCR = true
		return
	}
	t.logfmtPhase = logfmtOuterSkipMalformed
}

func isJSONInteriorStartForDelim(delim, b byte) bool {
	if delim == '{' {
		return b == '"' || b == '}'
	}
	if delim == '[' {
		return b == '"' || b == '{' || b == '[' || b == ']' || b == '-' ||
			(b >= '0' && b <= '9') || b == 't' || b == 'f' || b == 'n'
	}
	return false
}

func isLikelyJSONContainerPrefix(s string) bool {
	if len(s) == 0 || (s[0] != '{' && s[0] != '[') {
		return false
	}
	delim := s[0]
	for i := 1; i < len(s); i++ {
		b := s[i]
		if b == ' ' || b == '\t' {
			continue
		}
		return isJSONInteriorStartForDelim(delim, b)
	}
	return false
}

func isTrailingPlainRollPathOpPrefix(roll []byte) bool {
	end := len(roll)
	for end > 0 && (roll[end-1] == ' ' || roll[end-1] == '\t') {
		end--
	}
	if end == len(roll) || end == 0 {
		return false
	}
	trimmed := roll[:end]
	switch trimmed[len(trimmed)-1] {
	case 'n':
		return bytes.HasSuffix(trimmed, []byte("open"))
	case 't':
		return bytes.HasSuffix(trimmed, []byte("stat"))
	case 'e':
		if bytes.HasSuffix(trimmed, []byte("CreateFile")) || bytes.HasSuffix(trimmed, []byte("credentials.file")) {
			return true
		}
		if bytes.HasSuffix(trimmed, []byte("file")) {
			beforeFile := trimmed[:len(trimmed)-len("file")]
			i := len(beforeFile)
			for i > 0 && (beforeFile[i-1] == ' ' || beforeFile[i-1] == '\t') {
				i--
			}
			return i < len(beforeFile) && bytes.HasSuffix(beforeFile[:i], []byte("credentials"))
		}
		return false
	case ':':
		trimmed = trimmed[:len(trimmed)-1]
		if len(trimmed) < len("credentials.file") || trimmed[len(trimmed)-1] != 'e' {
			return false
		}
		if bytes.HasSuffix(trimmed, []byte("credentials.file")) {
			return true
		}
		if bytes.HasSuffix(trimmed, []byte("file")) {
			beforeFile := trimmed[:len(trimmed)-len("file")]
			i := len(beforeFile)
			for i > 0 && (beforeFile[i-1] == ' ' || beforeFile[i-1] == '\t') {
				i--
			}
			return i < len(beforeFile) && bytes.HasSuffix(beforeFile[:i], []byte("credentials"))
		}
		return false
	default:
		return false
	}
}

func bytesHasSuffixEqualFoldASCII(buf []byte, suffix string) bool {
	n := len(suffix)
	if len(buf) < n {
		return false
	}
	if n == 0 {
		return true
	}
	off := len(buf) - n
	if foldASCIILowerByte(buf[len(buf)-1]) != suffix[n-1] {
		return false
	}
	for i := 0; i < n-1; i++ {
		if foldASCIILowerByte(buf[off+i]) != suffix[i] {
			return false
		}
	}
	return true
}

func isTrailingPlainRollColonAuthHeader(roll []byte) (matched, directToken bool) {
	if len(roll) < len("x-api-key") {
		return false, false
	}
	var keyLen int
	switch foldASCIILowerByte(roll[len(roll)-1]) {
	case 'n':
		switch {
		case bytesHasSuffixEqualFoldASCII(roll, "x-goog-iap-jwt-assertion"):
			keyLen = len("x-goog-iap-jwt-assertion")
			directToken = true
		case bytesHasSuffixEqualFoldASCII(roll, "x_goog_iap_jwt_assertion"):
			keyLen = len("x_goog_iap_jwt_assertion")
			directToken = true
		case bytesHasSuffixEqualFoldASCII(roll, "iap-jwt-assertion"):
			keyLen = len("iap-jwt-assertion")
			directToken = true
		case bytesHasSuffixEqualFoldASCII(roll, "iap_jwt_assertion"):
			keyLen = len("iap_jwt_assertion")
			directToken = true
		case bytesHasSuffixEqualFoldASCII(roll, "proxy-authorization"):
			keyLen = len("proxy-authorization")
		case bytesHasSuffixEqualFoldASCII(roll, "authorization"):
			keyLen = len("authorization")
		default:
			return false, false
		}
	case 'y':
		switch {
		case bytesHasSuffixEqualFoldASCII(roll, "x-api-key"):
			keyLen = len("x-api-key")
			directToken = true
		case bytesHasSuffixEqualFoldASCII(roll, "x_api_key"):
			keyLen = len("x_api_key")
			directToken = true
		case bytesHasSuffixEqualFoldASCII(roll, "x-goog-api-key"):
			keyLen = len("x-goog-api-key")
			directToken = true
		case bytesHasSuffixEqualFoldASCII(roll, "x_goog_api_key"):
			keyLen = len("x_goog_api_key")
			directToken = true
		default:
			return false, false
		}
	default:
		return false, false
	}
	keyStart := len(roll) - keyLen
	if keyStart > 0 {
		prev := roll[keyStart-1]
		if isASCIIWordByte(prev) || prev == '-' || prev == '_' {
			return false, false
		}
	}
	return true, directToken
}

func (t *overlongQuotedSecretTracker) stepHTTPAuthByte(b byte) {
	if t.httpAuthPhase == overlongHTTPAuthActive {
		return
	}
	if t.nonCredJSON.active || t.plainOpen {
		t.httpAuthPhase = overlongHTTPAuthNone
		t.httpAuthSchemeLen = 0
		return
	}
	switch t.httpAuthPhase {
	case overlongHTTPAuthNone:
		if b == ':' {
			if ok, directToken := isTrailingPlainRollColonAuthHeader(t.plainRoll[:t.plainRollLen]); ok {
				if directToken {
					t.httpAuthPhase = overlongHTTPAuthActive
					t.httpAuthSchemeLen = 0
				} else {
					t.httpAuthPhase = overlongHTTPAuthColonExpectScheme
					t.httpAuthSchemeLen = 0
				}
			}
		}
	case overlongHTTPAuthColonExpectScheme, overlongHTTPAuthEqExpectScheme:
		if t.httpAuthSchemeLen == 0 {
			if t.httpAuthPhase == overlongHTTPAuthColonExpectScheme && (b == ' ' || b == '\t') {
				return
			}
			if b == ' ' || b == '\t' || b == ',' || b == '"' || b == '\'' || b == '\\' || b == ';' || b == '\r' {
				t.httpAuthPhase = overlongHTTPAuthNone
				return
			}
			t.httpAuthSchemeBuf[0] = b
			t.httpAuthSchemeLen = 1
			return
		}
		if b == ' ' || b == '\t' || b == ',' || b == '"' || b == '\'' || b == '\\' || b == ';' || b == '\r' {
			scheme := string(t.httpAuthSchemeBuf[:t.httpAuthSchemeLen])
			t.httpAuthSchemeLen = 0
			allowScheme := !strings.EqualFold(scheme, "bearer") &&
				(isHTTPAuthSchemeToken(scheme) || looksLikeHTTPAuthSchemeWord(scheme))
			if (b == ' ' || b == '\t' || b == ',') && allowScheme {
				t.httpAuthPhase = overlongHTTPAuthActive
			} else {
				t.httpAuthPhase = overlongHTTPAuthNone
			}
			return
		}
		if int(t.httpAuthSchemeLen) < len(t.httpAuthSchemeBuf) {
			t.httpAuthSchemeBuf[t.httpAuthSchemeLen] = b
			t.httpAuthSchemeLen++
		} else {
			t.httpAuthPhase = overlongHTTPAuthNone
			t.httpAuthSchemeLen = 0
		}
	}
}

func (t *overlongQuotedSecretTracker) stepLogfmtByte(b byte) {
	if t.logfmtTrailingCR {
		t.logfmtTrailingCR = false
		t.logfmtPendContBrk = 0
		t.logfmtPendFromExpectVal = false
		t.logfmtPendSawSpace = false
		t.logfmtPendFromPathOp = false
		t.logfmtPendDisallowNonCred = false
		if t.bareCloseTailActive {
			t.bareCloseTailFailed = true
		}
		t.logfmtQuoteInvalid = true
		t.resetLogfmtKey()
		t.logfmtPhase = logfmtOuterSkipMalformed
	}
	for range 2 {
		switch t.logfmtPhase {
		case logfmtOuterInvalid:
			return
		case logfmtOuterSkipMalformed:
			if b == ' ' || b == '\t' || b == ',' {
				t.logfmtPhase = logfmtOuterExpectSpaceOrKey
				return
			}
			if b == '\r' {
				t.logfmtTrailingCR = true
			}
			return
		case logfmtOuterPendContCheck:
			if b == ' ' || b == '\t' {
				t.logfmtPendSawSpace = true
				return
			}
			if b == '\r' {
				t.logfmtTrailingCR = true
				return
			}
			delim := t.logfmtPendContBrk
			sawSpace := t.logfmtPendSawSpace
			fromVal := t.logfmtPendFromExpectVal
			fromPathOp := t.logfmtPendFromPathOp
			disallowNonCred := t.logfmtPendDisallowNonCred
			t.logfmtPendContBrk = 0
			t.logfmtPendFromExpectVal = false
			t.logfmtPendSawSpace = false
			t.logfmtPendFromPathOp = false
			t.logfmtPendDisallowNonCred = false
			switch {
			case isJSONInteriorStartForDelim(delim, b):
				t.logfmtPhase = logfmtOuterContainer
				t.logfmtContDepth = 1
				t.logfmtContInQuote = false
				t.logfmtContEsc = false
				t.resetLogfmtKey()
				if !t.nonCredJSONDisabled && !t.nonCredJSON.active && !fromPathOp && !disallowNonCred && !t.credContainer.active && !t.plainOpen && !t.escapedOpen && !t.secretArr.active() && !t.authOpenQuote.active() {
					t.nonCredJSON.reset()
					t.nonCredKeySawEsc = false
					t.nonCredStrOpenPos = -1
					t.nonCredOpenedAfterPathOp = t.logfmtSawPathOp
					if t.nonCredJSON.pushFrame(delim == '[') {
						if validActive, closedRoot := t.nonCredJSON.stepByte(b); closedRoot {
							t.nonCredOpenedAfterPathOp = false
							t.logfmtContDepth = 0
							t.logfmtContClosed = true
							t.logfmtPhase = logfmtOuterNeedSpace
							return
						} else if !validActive {
							t.nonCredJSON.reset()
							t.nonCredOpenedAfterPathOp = false
							t.logfmtContDepth = 0
							t.logfmtPhase = logfmtOuterExpectSpaceOrKey
							continue
						} else if t.nonCredJSON.inString {
							t.nonCredStrOpenPos = t.lineBytePos
						}
					}
				}
			case sawSpace:
				t.logfmtPhase = logfmtOuterExpectSpaceOrKey
			case fromVal:
				if t.bareCloseTailActive {
					t.bareCloseTailHasKV = true
				}
				t.logfmtPhase = logfmtOuterInUnquoted
			default:
				t.logfmtPhase = logfmtOuterSkipMalformed
			}
			continue
		case logfmtOuterExpectSpaceOrKey:
			t.logfmtContClosed = false
			if b == ' ' || b == '\t' {
				return
			}
			if b == '\r' {
				t.logfmtTrailingCR = true
				return
			}
			if !t.bareCloseTailActive && (b == '{' || b == '[') {
				t.logfmtPhase = logfmtOuterPendContCheck
				t.logfmtPendContBrk = b
				t.logfmtPendFromExpectVal = false
				t.logfmtPendSawSpace = false
				t.logfmtPendFromPathOp = isTrailingPlainRollPathOpPrefix(t.plainRoll[:t.plainRollLen])
				prevDisallowsNonCred := t.hasPrevByte && t.prevByte != ' ' && t.prevByte != '\t' && t.prevByte != ':'
				t.logfmtPendDisallowNonCred = t.httpAuthPhase == overlongHTTPAuthActive ||
					prevDisallowsNonCred ||
					t.logfmtQuoteInvalid ||
					(t.logfmtSawPathOp && t.logfmtSawCred)
				return
			}
			if isLogfmtKeyByte(b) {
				t.resetLogfmtKey()
				t.appendLogfmtKeyByte(b)
				t.logfmtPhase = logfmtOuterReadingKey
				return
			}
			t.failOrSkipLogfmtByte(b)
			return
		case logfmtOuterReadingKey:
			if b == '=' {
				if key, isExplicitCred, _, _ := t.currentLogfmtKeyFlags(); key != "" {
					if isExplicitCred {
						t.onLogfmtCredCtxDetected()
					}
					if t.httpAuthPhase != overlongHTTPAuthActive && isHTTPAuthSchemeLogfmtKey(key, t.logfmtSawCred) {
						t.httpAuthPhase = overlongHTTPAuthEqExpectScheme
						t.httpAuthSchemeLen = 0
					}
				}
				t.logfmtPhase = logfmtOuterExpectVal
				return
			}
			if b == '[' {
				switch t.logfmtKeyTrailDotState {
				case 1:
					t.appendRawLogfmtKeyByte('.')
				case 3:
					t.appendRawLogfmtKeyByte('.')
					t.appendRawLogfmtKeyByte('0')
					t.appendRawLogfmtKeyByte('.')
				}
				t.logfmtKeyTrailDotState = 0
				t.logfmtPhase = logfmtOuterKeyBracketStart
				return
			}
			if !isLogfmtKeyByte(b) {
				t.failOrSkipLogfmtByte(b)
				return
			}
			t.appendLogfmtKeyByte(b)
			return
		case logfmtOuterKeyBracketStart:
			if b >= '0' && b <= '9' {
				t.logfmtPhase = logfmtOuterKeyBracketDigits
				return
			}
			t.failOrSkipLogfmtByte(b)
			return
		case logfmtOuterKeyBracketDigits:
			if b >= '0' && b <= '9' {
				return
			}
			if b == ']' {
				t.logfmtPhase = logfmtOuterKeyExpectEq
				return
			}
			t.failOrSkipLogfmtByte(b)
			return
		case logfmtOuterKeyExpectEq:
			if b == '=' {
				if key, isExplicitCred, _, _ := t.currentLogfmtKeyFlags(); key != "" {
					if isExplicitCred {
						t.onLogfmtCredCtxDetected()
					}
					if t.httpAuthPhase != overlongHTTPAuthActive && isHTTPAuthSchemeLogfmtKey(key, t.logfmtSawCred) {
						t.httpAuthPhase = overlongHTTPAuthEqExpectScheme
						t.httpAuthSchemeLen = 0
					}
				}
				t.logfmtPhase = logfmtOuterExpectVal
				return
			}
			t.failOrSkipLogfmtByte(b)
			return
		case logfmtOuterExpectVal:
			if b == '"' {
				t.logfmtPhase = logfmtOuterQuoted
				t.logfmtEsc = false
				return
			}
			if b == ' ' || b == '\t' {
				if t.bareCloseTailActive {
					t.bareCloseTailHasEmptyVal = true
				}
				t.logfmtPhase = logfmtOuterExpectSpaceOrKey
				return
			}
			if b == '{' || b == '[' {
				key, isExplicitCred, isCredBearing, isHTTPAuth := t.currentLogfmtKeyFlags()
				isCredKey := key != "" && (isExplicitCred || (t.logfmtSawCred && isCredBearing))
				isAuthArr := b == '[' && isHTTPAuth
				inSecretObjCredStr := t.secretArr.active() && !t.secretArr.isEscaped() &&
					t.secretArr.topFrame() == diagJSONFrameSecretObj &&
					t.nonCredJSON.active && t.nonCredJSON.topEffCred() && t.nonCredJSON.inString
				inActiveQuotedOrArray := (!inSecretObjCredStr && (t.plainOpen || t.secretArr.active())) ||
					(t.escapedOpen && !t.escapedLogfmt) ||
					t.authOpenQuote.active()
				if isCredKey && !isAuthArr && !t.credContainer.active && !inActiveQuotedOrArray {
					t.credContainer = diagCredContainerState{active: true, depth: 1}
					t.nonCredJSON.reset()
					t.nonCredKeySawEsc = false
					t.nonCredStrOpenPos = -1
					t.nonCredOpenedAfterPathOp = false
					t.logfmtPhase = logfmtOuterContainer
					t.logfmtContDepth = 1
					t.logfmtContInQuote = false
					t.logfmtContEsc = false
					return
				}
				if !t.credContainer.active && !t.bareCloseTailActive {
					t.logfmtPhase = logfmtOuterPendContCheck
					t.logfmtPendContBrk = b
					t.logfmtPendFromExpectVal = true
					t.logfmtPendSawSpace = false
					t.logfmtPendFromPathOp = false
					t.logfmtPendDisallowNonCred = t.httpAuthPhase == overlongHTTPAuthActive ||
						t.logfmtQuoteInvalid ||
						(t.logfmtSawPathOp && t.logfmtSawCred) ||
						t.logfmtKeyTruncated ||
						t.logfmtKeyInvalid ||
						isCredBearing ||
						isHTTPAuth
					return
				}
				t.logfmtPhase = logfmtOuterContainer
				t.logfmtContDepth = 1
				t.logfmtContInQuote = false
				t.logfmtContEsc = false
				return
			}
			if b == '\r' || b == '}' || b == '\\' {
				t.failOrSkipLogfmtByte(b)
				return
			}
			if t.bareCloseTailActive {
				t.bareCloseTailHasKV = true
			}
			t.logfmtPhase = logfmtOuterInUnquoted
			return
		case logfmtOuterQuoted:
			if t.logfmtEsc {
				t.logfmtEsc = false
				return
			}
			if b == '\\' {
				t.logfmtEsc = true
				return
			}
			if b == '"' {
				if t.bareCloseTailActive {
					t.bareCloseTailHasKV = true
				}
				t.logfmtPhase = logfmtOuterNeedSpace
			}
			return
		case logfmtOuterInUnquoted:
			if b == ' ' || b == '\t' {
				t.logfmtPhase = logfmtOuterExpectSpaceOrKey
				return
			}
			if b == '\r' {
				t.logfmtTrailingCR = true
				return
			}
			if b == '"' || b == '{' || b == '}' || b == '\\' {
				t.failOrSkipLogfmtByte(b)
			}
			return
		case logfmtOuterNeedSpace:
			if b == ' ' || b == '\t' {
				t.logfmtContClosed = false
				t.logfmtPhase = logfmtOuterExpectSpaceOrKey
				return
			}
			if b == ',' {
				t.logfmtContClosed = false
				t.logfmtPhase = logfmtOuterExpectSpaceOrKey
				return
			}
			if t.logfmtContClosed && isLogfmtContainerTrailingDelim(b) {
				return
			}
			if b == '\r' {
				t.logfmtTrailingCR = true
				return
			}
			t.failOrSkipLogfmtByte(b)
			return
		case logfmtOuterPendingCloseQuote:
			if t.logfmtEsc {
				t.logfmtEsc = false
				return
			}
			if b == '\\' {
				t.logfmtEsc = true
				return
			}
			if b == '"' {
				t.logfmtPhase = logfmtOuterNeedSpace
			}
			return
		case logfmtOuterContainer:
			if t.logfmtContInQuote {
				switch {
				case t.logfmtContEsc:
					t.logfmtContEsc = false
				case b == '\\':
					t.logfmtContEsc = true
				case b == '"':
					t.logfmtContInQuote = false
				}
			} else {
				if !t.credContainer.active {
					switch t.logfmtContKeyBrk {
					case 1:
						if b >= '0' && b <= '9' {
							t.logfmtContKeyBrk = 2
							return
						}
						t.logfmtContDepth++
						t.resetLogfmtKey()
					case 2:
						if b >= '0' && b <= '9' {
							return
						}
						if b == ']' {
							t.logfmtContKeyBrk = 3
							return
						}
						t.logfmtContDepth++
						t.resetLogfmtKey()
					case 3:
						if b == '=' {
							t.logfmtContKeyBrk = 0
						} else {
							t.resetLogfmtKey()
						}
					}
					switch {
					case b == '=' && !t.logfmtKeyInvalid && t.logfmtKeyLen > 0:
						if key, isExplicitCred, _, _ := t.currentLogfmtKeyFlags(); key != "" {
							if isExplicitCred {
								t.onLogfmtCredCtxDetected()
							}
							if t.httpAuthPhase != overlongHTTPAuthActive && isHTTPAuthSchemeLogfmtKey(key, t.logfmtSawCred) {
								t.httpAuthPhase = overlongHTTPAuthEqExpectScheme
								t.httpAuthSchemeLen = 0
							}
						}
						t.logfmtContDepth = 0
						t.logfmtContClosed = false
						t.logfmtPhase = logfmtOuterExpectVal
						return
					case b == '[' && !t.logfmtKeyInvalid && t.logfmtKeyLen > 0:
						switch t.logfmtKeyTrailDotState {
						case 1:
							t.appendRawLogfmtKeyByte('.')
						case 3:
							t.appendRawLogfmtKeyByte('.')
							t.appendRawLogfmtKeyByte('0')
							t.appendRawLogfmtKeyByte('.')
						}
						t.logfmtKeyTrailDotState = 0
						t.logfmtContKeyBrk = 1
						return
					case b == ' ' || b == '\t' || b == ',' || b == ':' || b == '{' || b == '}' || b == '[' || b == ']' || b == '"':
						t.resetLogfmtKey()
					case isLogfmtKeyByte(b):
						t.appendLogfmtKeyByte(b)
					default:
						t.logfmtKeyInvalid = true
					}
				}
				switch b {
				case '"':
					t.logfmtContInQuote = true
					t.logfmtContEsc = false
				case '{', '[':
					t.logfmtContDepth++
				case '}', ']':
					if t.logfmtContDepth > 0 {
						t.logfmtContDepth--
					}
					if t.logfmtContDepth == 0 {
						t.credContainer = diagCredContainerState{}
						t.logfmtContClosed = true
						t.logfmtPhase = logfmtOuterNeedSpace
						return
					}
				}
			}
			if t.credContainer.active {
				t.credContainer.depth = t.logfmtContDepth
				t.credContainer.inQuote = t.logfmtContInQuote
				t.credContainer.esc = t.logfmtContEsc
			}
			return
		}
	}
}

func (t *overlongQuotedSecretTracker) resetLogfmtForNewLine() {
	t.logfmtQuoteInvalid = false
	t.logfmtEsc = false
	t.logfmtTrailingCR = false
	t.logfmtContClosed = false
	t.logfmtSawCred = false
	t.logfmtSawPathOp = false
	t.resetLogfmtKey()
	t.logfmtContEsc = false
	t.logfmtPendContBrk = 0
	t.logfmtPendFromExpectVal = false
	t.logfmtPendSawSpace = false
	t.logfmtPendFromPathOp = false
	t.logfmtPendDisallowNonCred = false
	t.httpAuthPhase = overlongHTTPAuthNone
	t.httpAuthSchemeLen = 0
	t.credContainer.esc = false
	if t.credContainer.active && t.credContainer.depth > 0 {
		t.logfmtPhase = logfmtOuterContainer
		t.logfmtContDepth = t.credContainer.depth
		t.logfmtContInQuote = t.credContainer.inQuote
		return
	}
	t.logfmtContDepth = 0
	t.logfmtContInQuote = false
	switch t.quote() {
	case diagOpenQuoteNone:
		t.logfmtPhase = logfmtOuterExpectSpaceOrKey
	case diagOpenQuoteEscapedLogfmt:
		t.logfmtPhase = logfmtOuterPendingCloseQuote
	case diagOpenQuotePlain:
		if t.secretArr.active() && !t.secretArr.isEscaped() && t.secretArr.topFrame() == diagJSONFrameSecretObj &&
			t.nonCredJSON.active && t.nonCredJSON.topEffCred() && t.nonCredJSON.inString {
			t.logfmtQuoteInvalid = true
			t.logfmtPhase = logfmtOuterExpectSpaceOrKey
		} else {
			t.logfmtPhase = logfmtOuterInvalid
		}
	default:
		t.logfmtPhase = logfmtOuterInvalid
	}
}

func (t *overlongQuotedSecretTracker) resolveEndOfLine() {
	t.closedByLogfmtTail = false
	t.topPendingColonKind = diagOpenQuoteNone
	t.topPendingColonState = diagSecretArrPendingNone
	tailValid := t.bareCloseTailActive &&
		!t.bareCloseTailFailed &&
		!t.bareCloseTailHasEmptyVal &&
		t.bareCloseTailHasKV &&
		(t.logfmtPhase == logfmtOuterInUnquoted ||
			t.logfmtPhase == logfmtOuterNeedSpace ||
			t.logfmtPhase == logfmtOuterExpectSpaceOrKey)
	closedFromLogfmtTail := t.escapedOpen && t.escapedLogfmt && tailValid
	closedArrayFromLogfmtTail := t.secretArr.kind == diagOpenQuoteEscapedLogfmt && tailValid
	if t.escapedOpen && (t.pendingBareCloseCheck == 1 || closedFromLogfmtTail) {
		t.escapedOpen = false
		t.escapedLogfmt = false
		t.escBSMod4 = 0
		t.escSawBS = false
		t.escapedRollLen = 0
		if closedFromLogfmtTail {
			t.closedByLogfmtTail = true
		}
	}
	if t.secretArr.active() {
		if t.secretArr.isEscaped() &&
			(t.secretArrayBareCloseCheck == 1 || (t.secretArrayBareCloseCheck == 2 && closedArrayFromLogfmtTail)) {
			if closedArrayFromLogfmtTail {
				t.closedByLogfmtTail = true
			}
			t.clearSecretArray()
		}
		t.secretArrayElemEsc = false
		t.secretArrayElemBSMod4 = 0
		t.secretArrayKeyBSRun = 0
		t.secretArrayBareCloseCheck = 0
		t.secretArrayKey.reset()
	}
	if t.authOpenQuote != diagOpenQuoteNone {
		closedAuthFromLogfmtTail := t.authOpenQuote == diagOpenQuoteEscapedLogfmt && tailValid
		if t.authOpenQuote.isEscaped() &&
			(t.authBareCloseCheck == 1 || (t.authBareCloseCheck == 2 && closedAuthFromLogfmtTail)) {
			if closedAuthFromLogfmtTail {
				t.closedByLogfmtTail = true
			}
			t.authOpenQuote = diagOpenQuoteNone
			t.authQuoteClosed = true
		}
		t.authPlainEsc = false
		t.authEscBSMod4 = 0
		t.authBareCloseCheck = 0
	}
	if t.passivePlainAuthOpen {
		t.passivePlainAuthEsc = false
	}
	if t.passiveEscAuthOpen {
		if t.passiveEscAuthBareCheck == 1 && !t.passiveEscAuthBareLogfmtBad {
			t.passiveEscAuthOpen = false
			t.closedEntryAuthQuotes |= (1 << uint(diagOpenQuoteEscaped-1)) | (1 << uint(diagOpenQuoteEscapedLogfmt-1))
		} else if t.passiveEscAuthBareCheck == 2 && (t.passiveEscAuthLogfmtKV == 1 || t.passiveEscAuthLogfmtKV == 4 || t.passiveEscAuthLogfmtKV == 6) {
			t.closedEntryAuthQuotes |= 1 << uint(diagOpenQuoteEscapedLogfmt-1)
		}
		t.passiveEscAuthBSMod4 = 0
		t.passiveEscAuthBareCheck = 0
		t.passiveEscAuthLogfmtKV = 0
		t.passiveEscAuthBareSawWS = false
		t.passiveEscAuthTrailingCR = false
		t.passiveEscAuthBareLogfmtBad = false
		t.passiveEscAuthQuoteEsc = false
	}
	t.finishAuthBearerAtEOL()
	if !t.nonCredJSONDisabled && !t.nonCredJSON.active && !t.credContainer.active && !t.plainOpen && !t.escapedOpen && !t.secretArr.active() && !t.authOpenQuote.active() &&
		!t.logfmtPendFromPathOp && !t.logfmtPendDisallowNonCred &&
		t.logfmtPhase == logfmtOuterPendContCheck && (t.logfmtPendContBrk == '{' || (t.logfmtPendContBrk == '[' && t.logfmtPendFromExpectVal)) {
		t.nonCredJSON.pushFrame(t.logfmtPendContBrk == '[')
	}
	if !t.nonCredJSON.finishLine() || t.closedByLogfmtTail || t.credContainer.active ||
		(t.escapedOpen && t.escapedLogfmt) ||
		t.secretArr.isEscapedLogfmt() ||
		t.authOpenQuote == diagOpenQuoteEscapedLogfmt {
		t.nonCredJSON.reset()
		t.nonCredKeySawEsc = false
		t.nonCredStrOpenPos = -1
		t.nonCredOpenedAfterPathOp = false
	}
	if !t.secretArr.active() && !t.credContainer.active && !t.plainOpen && !t.escapedOpen && !t.authOpenQuote.active() {
		switch {
		case t.topPlainKeyPhase == 3 && (t.topPlainKeyKind == overlongKeyMatchSecret || t.topPlainKeyKind == overlongKeyMatchAuth):
			t.topPendingColonKind = diagOpenQuotePlain
			if t.topPlainKeyKind == overlongKeyMatchAuth {
				t.topPendingColonState = diagSecretArrPendingAuthColon
			} else {
				t.topPendingColonState = diagSecretArrPendingColon
			}
		case t.topPlainKeyPhase == 2 && !t.topPlainKeyEsc && (t.topPlainKeyKind == overlongKeyMatchSecret || t.topPlainKeyKind == overlongKeyMatchAuth):
			t.topPendingColonKind = diagOpenQuotePlain
			if t.topPlainKeyKind == overlongKeyMatchAuth {
				t.topPendingColonState = diagSecretArrPendingAuthKey
			} else {
				t.topPendingColonState = diagSecretArrPendingKey
			}
		case t.topEscKeyPhase == 3 && !t.topEscKeyWSBS && (t.topEscKeyKind == overlongKeyMatchSecret || t.topEscKeyKind == overlongKeyMatchAuth):
			if t.inTrustedLogfmtQuote() {
				t.topPendingColonKind = diagOpenQuoteEscapedLogfmt
			} else {
				t.topPendingColonKind = diagOpenQuoteEscaped
			}
			if t.topEscKeyKind == overlongKeyMatchAuth {
				t.topPendingColonState = diagSecretArrPendingAuthColon
			} else {
				t.topPendingColonState = diagSecretArrPendingColon
			}
		case t.topEscKeyPhase == 2 && !t.topEscKeyWSBS && (t.topEscKeyKind == overlongKeyMatchSecret || t.topEscKeyKind == overlongKeyMatchAuth):
			if t.inTrustedLogfmtQuote() {
				t.topPendingColonKind = diagOpenQuoteEscapedLogfmt
			} else {
				t.topPendingColonKind = diagOpenQuoteEscaped
			}
			if t.topEscKeyKind == overlongKeyMatchAuth {
				t.topPendingColonState = diagSecretArrPendingAuthKey
			} else {
				t.topPendingColonState = diagSecretArrPendingKey
			}
		}
	}
	t.resetPlainAuth(false)
	t.resetEscapedAuth(false)
	t.topPlainKeyPhase = 0
	t.topPlainKeyKind = overlongKeyMatchNone
	t.topPlainKeyEsc = false
	t.topPlainKey.reset()
	t.topEscKeyPhase = 0
	t.topEscKeyKind = overlongKeyMatchNone
	t.topEscKeyBS = 0
	t.topEscKeySawMultiBS = false
	t.topEscKeyWSBS = false
	t.topEscKey.reset()
	t.pendingBareCloseCheck = 0
	t.bareCloseTailActive = false
	t.bareCloseTailFailed = false
	t.bareCloseTailHasKV = false
	t.bareCloseTailHasEmptyVal = false
	t.exitLogfmtQuoted = !t.closedByLogfmtTail && !t.credContainer.active && t.inTrustedLogfmtQuote()
	t.lineBytePos = 0
	t.hasPrevByte = false
	t.prevByte = 0
	t.nonCredJSONDisabled = false
	t.resetLogfmtForNewLine()
}

func (t *overlongQuotedSecretTracker) finishAuthBearerAtEOL() {
	if t.plainAuthPending && t.plainAuthWSMode == 0 && (int(t.plainAuthLen) == len("bearer") || int(t.plainAuthLen) == len("bearer")+1) {
		t.plainOpen = false
		t.authOpenQuote = diagOpenQuotePlain
		t.authQuoteClosed = false
		t.authPlainEsc = false
		t.authEscBSMod4 = 0
		t.authBareCloseCheck = 0
	}
	if t.escapedAuthPending && t.escapedAuthBS == 0 && (int(t.escapedAuthLen) == len("bearer") || int(t.escapedAuthLen) == len("bearer")+1) {
		if t.escapedLogfmt {
			t.authOpenQuote = diagOpenQuoteEscapedLogfmt
		} else {
			t.authOpenQuote = diagOpenQuoteEscaped
		}
		t.authQuoteClosed = false
		t.authPlainEsc = false
		t.authEscBSMod4 = 0
		t.authBareCloseCheck = 0
		t.escapedOpen = false
		t.escapedLogfmt = false
	}
}

func (t *overlongQuotedSecretTracker) stepAuthOpenQuoteByte(b byte) {
	if !t.authOpenQuote.active() {
		return
	}
	if !t.authOpenQuote.isEscaped() {
		if t.authPlainEsc {
			t.authPlainEsc = false
			return
		}
		switch b {
		case '\\':
			t.authPlainEsc = true
		case '"':
			t.authOpenQuote = diagOpenQuoteNone
			t.authQuoteClosed = true
		}
		return
	}
	if t.authBareCloseCheck == 1 {
		switch b {
		case ' ', '\t', '\r':
			return
		case '}', ',', ']':
			t.authOpenQuote = diagOpenQuoteNone
			t.authQuoteClosed = true
			t.authBareCloseCheck = 0
			return
		default:
			t.authBareCloseCheck = 2
		}
	}
	switch b {
	case '\\':
		t.authEscBSMod4 = (t.authEscBSMod4 + 1) & 3
	case '"':
		bs := t.authEscBSMod4
		t.authEscBSMod4 = 0
		switch bs {
		case 3:
		case 1:
			if t.authBareCloseCheck == 0 {
				t.authOpenQuote = diagOpenQuoteNone
				t.authQuoteClosed = true
			}
		default:
			if t.authBareCloseCheck == 0 {
				t.authBareCloseCheck = 1
				if t.authOpenQuote == diagOpenQuoteEscapedLogfmt && t.logfmtPhase == logfmtOuterNeedSpace {
					t.bareCloseTailActive = true
					t.bareCloseTailHasKV = false
					t.bareCloseTailHasEmptyVal = false
				}
			}
		}
	default:
		t.authEscBSMod4 = 0
	}
}

func (t *overlongQuotedSecretTracker) stepPassiveEntryAuthByte(b byte) {
	if t.passivePlainAuthOpen {
		if t.passivePlainAuthEsc {
			t.passivePlainAuthEsc = false
		} else {
			switch b {
			case '\\':
				t.passivePlainAuthEsc = true
			case '"':
				t.passivePlainAuthOpen = false
				t.closedEntryAuthQuotes |= 1 << uint(diagOpenQuotePlain-1)
			}
		}
	}
	if !t.passiveEscAuthOpen || (t.passiveEscAuthBareCheck == 2 && t.passiveEscAuthLogfmtKV == 0) {
		return
	}
	switch t.passiveEscAuthBareCheck {
	case 1:
		switch b {
		case ' ', '\t':
			if t.passiveEscAuthTrailingCR {
				t.passiveEscAuthBareLogfmtBad = true
			}
			t.passiveEscAuthBareSawWS = true
			return
		case '\r':
			if t.passiveEscAuthTrailingCR {
				t.passiveEscAuthBareLogfmtBad = true
			}
			t.passiveEscAuthTrailingCR = true
			return
		case '}', ',', ']':
			t.passiveEscAuthOpen = false
			t.passiveEscAuthBareCheck = 0
			t.passiveEscAuthLogfmtKV = 0
			t.passiveEscAuthBSMod4 = 0
			t.passiveEscAuthBareSawWS = false
			t.passiveEscAuthTrailingCR = false
			t.passiveEscAuthBareLogfmtBad = false
			t.passiveEscAuthQuoteEsc = false
			t.closedEntryAuthQuotes |= (1 << uint(diagOpenQuoteEscaped-1)) | (1 << uint(diagOpenQuoteEscapedLogfmt-1))
			return
		default:
			t.passiveEscAuthBareCheck = 2
			if t.passiveEscAuthBareSawWS && !t.passiveEscAuthTrailingCR && !t.passiveEscAuthBareLogfmtBad && isLogfmtKeyByte(b) && b != '=' {
				t.passiveEscAuthLogfmtKV = 2
			} else {
				t.passiveEscAuthLogfmtKV = 0
			}
			t.passiveEscAuthBSMod4 = 0
			return
		}
	case 2:
		if t.passiveEscAuthTrailingCR {
			t.passiveEscAuthLogfmtKV = 0
			t.passiveEscAuthTrailingCR = false
			t.passiveEscAuthBSMod4 = 0
			return
		}
		switch t.passiveEscAuthLogfmtKV {
		case 1:
			switch b {
			case ' ', '\t':
			case '\r':
				t.passiveEscAuthTrailingCR = true
			default:
				if isLogfmtKeyByte(b) && b != '=' {
					t.passiveEscAuthLogfmtKV = 2
				} else {
					t.passiveEscAuthLogfmtKV = 0
				}
			}
		case 2:
			switch b {
			case '=':
				t.passiveEscAuthLogfmtKV = 3
			case '[':
				t.passiveEscAuthLogfmtKV = 7
			default:
				if !isLogfmtKeyByte(b) {
					t.passiveEscAuthLogfmtKV = 0
				}
			}
		case 3:
			switch b {
			case '"':
				t.passiveEscAuthLogfmtKV = 5
				t.passiveEscAuthQuoteEsc = false
			case ' ', '\t', '\r', '{', '[', '}', '\\':
				t.passiveEscAuthLogfmtKV = 0
			default:
				t.passiveEscAuthLogfmtKV = 4
			}
		case 4:
			switch b {
			case ' ', '\t':
				t.passiveEscAuthLogfmtKV = 1
			case '\r':
				t.passiveEscAuthTrailingCR = true
			case '"', '{', '}', '\\':
				t.passiveEscAuthLogfmtKV = 0
			}
		case 5:
			if t.passiveEscAuthQuoteEsc {
				t.passiveEscAuthQuoteEsc = false
			} else {
				switch b {
				case '\\':
					t.passiveEscAuthQuoteEsc = true
				case '"':
					t.passiveEscAuthLogfmtKV = 6
				}
			}
		case 6:
			switch b {
			case ' ', '\t', ',':
				t.passiveEscAuthLogfmtKV = 1
			case '\r':
				t.passiveEscAuthTrailingCR = true
			default:
				t.passiveEscAuthLogfmtKV = 0
			}
		case 7:
			if b >= '0' && b <= '9' {
				t.passiveEscAuthLogfmtKV = 8
			} else {
				t.passiveEscAuthLogfmtKV = 0
			}
		case 8:
			switch {
			case b >= '0' && b <= '9':
			case b == ']':
				t.passiveEscAuthLogfmtKV = 9
			default:
				t.passiveEscAuthLogfmtKV = 0
			}
		case 9:
			if b == '=' {
				t.passiveEscAuthLogfmtKV = 3
			} else {
				t.passiveEscAuthLogfmtKV = 0
			}
		}
		t.passiveEscAuthBSMod4 = 0
		return
	}
	switch b {
	case '\\':
		t.passiveEscAuthBSMod4 = (t.passiveEscAuthBSMod4 + 1) & 3
	case '"':
		bs := t.passiveEscAuthBSMod4
		t.passiveEscAuthBSMod4 = 0
		switch bs {
		case 3:
		case 1:
			if t.passiveEscAuthBareCheck == 0 {
				t.passiveEscAuthOpen = false
				t.passiveEscAuthLogfmtKV = 0
				t.closedEntryAuthQuotes |= (1 << uint(diagOpenQuoteEscaped-1)) | (1 << uint(diagOpenQuoteEscapedLogfmt-1))
			}
		default:
			if t.passiveEscAuthBareCheck == 0 {
				t.passiveEscAuthBareCheck = 1
				t.passiveEscAuthLogfmtKV = 0
				t.passiveEscAuthBareSawWS = false
				t.passiveEscAuthTrailingCR = false
				t.passiveEscAuthBareLogfmtBad = false
				t.passiveEscAuthQuoteEsc = false
			}
		}
	default:
		t.passiveEscAuthBSMod4 = 0
	}
}

func (t *overlongQuotedSecretTracker) reset(quote diagOpenQuoteKind) {
	t.resetWithState(quote, quote == diagOpenQuoteEscapedLogfmt, diagSecretArrayState{}, diagCredContainerState{})
}

func (t *overlongQuotedSecretTracker) resetWithState(quote diagOpenQuoteKind, logfmtQuoted bool, secretArray diagSecretArrayState, credContainer diagCredContainerState) {
	t.resetWithContainerAndNonCredJSONState(quote, logfmtQuoted, secretArray, credContainer, diagNonCredJSONState{})
}

func (t *overlongQuotedSecretTracker) resetWithContainerAndNonCredJSONState(quote diagOpenQuoteKind, logfmtQuoted bool, secretArray diagSecretArrayState, credContainer diagCredContainerState, nonCredJSON diagNonCredJSONState) {
	t.nonCredJSON = nonCredJSON
	t.nonCredKeySawEsc = nonCredJSON.active && nonCredJSON.inString &&
		(nonCredJSON.phase == diagNonCredPhaseExpectKeyOrClose || nonCredJSON.phase == diagNonCredPhaseExpectKey)
	t.nonCredJSONDisabled = false
	t.nonCredOpenedAfterPathOp = false
	if nonCredJSON.active && nonCredJSON.inString {
		t.nonCredStrOpenPos = -2
	} else {
		t.nonCredStrOpenPos = -1
	}
	t.lineBytePos = 0
	t.hasPrevByte = false
	t.prevByte = 0
	t.plainOpen = quote == diagOpenQuotePlain
	t.escapedOpen = quote.isEscaped()
	t.escapedLogfmt = quote == diagOpenQuoteEscapedLogfmt
	t.plainEsc = false
	t.escBSMod4 = 0
	t.escSawBS = false
	t.pendingBareCloseCheck = 0
	t.bareCloseTailActive = false
	t.bareCloseTailFailed = false
	t.bareCloseTailHasKV = false
	t.bareCloseTailHasEmptyVal = false
	t.closedByLogfmtTail = false
	t.authOpenQuote = diagOpenQuoteNone
	t.authQuoteClosed = false
	t.authPlainEsc = false
	t.authEscBSMod4 = 0
	t.authBareCloseCheck = 0
	t.passivePlainAuthOpen = false
	t.passivePlainAuthEsc = false
	t.passiveEscAuthOpen = false
	t.passiveEscAuthBSMod4 = 0
	t.passiveEscAuthBareCheck = 0
	t.passiveEscAuthLogfmtKV = 0
	t.passiveEscAuthBareSawWS = false
	t.passiveEscAuthTrailingCR = false
	t.passiveEscAuthBareLogfmtBad = false
	t.passiveEscAuthQuoteEsc = false
	t.closedEntryAuthQuotes = 0
	t.resetPlainAuth(false)
	t.resetEscapedAuth(false)
	t.credContainer = credContainer
	if secretArray.active() {
		t.secretArr = secretArray
		if secretArray.topIsObjectOrBenign() {
			t.secretArrayElemQuote = secretArray.objInQuote ||
				(!secretArray.isEscaped() && quote == diagOpenQuotePlain) ||
				(secretArray.isEscaped() && quote.isEscaped())
		} else {
			t.secretArrayElemQuote = quote == secretArray.kind
		}
		t.secretArrayElemEsc = false
		t.secretArrayElemBSMod4 = 0
		t.secretArrayKeyBSRun = 0
		t.secretArrayBareCloseCheck = 0
		t.secretArrayKey.reset()
	} else {
		t.clearSecretArray()
	}
	t.topPlainKeyPhase = 0
	t.topPlainKeyKind = overlongKeyMatchNone
	t.topPlainKeyEsc = false
	t.topPlainKey.reset()
	t.topEscKeyPhase = 0
	t.topEscKeyKind = overlongKeyMatchNone
	t.topEscKeyBS = 0
	t.topEscKeySawMultiBS = false
	t.topEscKeyWSBS = false
	t.topEscKey.reset()
	t.topPendingColonKind = diagOpenQuoteNone
	t.topPendingColonState = diagSecretArrPendingNone
	if secretArray.hasTopPendingColon() && !credContainer.active && quote == diagOpenQuoteNone {
		keyMatch := overlongKeyMatchSecret
		if secretArray.pendingKeyState == diagSecretArrPendingAuthColon || secretArray.pendingKeyState == diagSecretArrPendingAuthKey {
			keyMatch = overlongKeyMatchAuth
		}
		phase := uint8(3)
		if secretArray.pendingKeyState == diagSecretArrPendingKey || secretArray.pendingKeyState == diagSecretArrPendingAuthKey {
			phase = 2
		}
		if secretArray.kind.isEscaped() {
			t.topEscKeyPhase = phase
			t.topEscKeyKind = keyMatch
		} else {
			t.topPlainKeyPhase = phase
			t.topPlainKeyKind = keyMatch
		}
	}
	t.exitLogfmtQuoted = !credContainer.active && ((quote == diagOpenQuoteEscapedLogfmt) || (quote == diagOpenQuoteNone && logfmtQuoted))
	t.resetLogfmtForNewLine()
	if !credContainer.active && quote == diagOpenQuoteNone && logfmtQuoted {
		t.logfmtPhase = logfmtOuterQuoted
	}
	t.plainRollLen = 0
	t.escapedRollLen = 0
}

func (t *overlongQuotedSecretTracker) finishLine() {
	t.resolveEndOfLine()
}

func (t *overlongQuotedSecretTracker) quote() diagOpenQuoteKind {
	if t.plainOpen {
		return diagOpenQuotePlain
	}
	if t.escapedOpen {
		if t.escapedLogfmt {
			return diagOpenQuoteEscapedLogfmt
		}
		return diagOpenQuoteEscaped
	}
	if t.secretArr.active() && t.secretArrayElemQuote && t.secretArr.topFrame() == diagJSONFrameSecretArr {
		return t.secretArr.kind
	}
	return diagOpenQuoteNone
}

func (t *overlongQuotedSecretTracker) secretArray() diagSecretArrayState {
	if !t.secretArr.active() {
		if t.topPendingColonKind != diagOpenQuoteNone {
			pendState := t.topPendingColonState
			if pendState == diagSecretArrPendingNone {
				pendState = diagSecretArrPendingColon
			}
			return diagSecretArrayState{
				kind:            t.topPendingColonKind,
				pendingKeyState: pendState,
			}
		}
		return diagSecretArrayState{}
	}
	out := t.secretArr
	inNestedSecretVal := (!t.secretArr.isEscaped() && t.plainOpen) || (t.secretArr.isEscaped() && t.escapedOpen)
	out.objInQuote = t.secretArr.topIsObjectOrBenign() && t.secretArrayElemQuote && !inNestedSecretVal
	return out
}

func appendOverlongRollByte(roll *[overlongQuoteRollCapBytes]byte, rollLen *int, b byte) {
	if isHorizontalOrVerticalSpace(b) || b == '\r' {
		b = ' '
		if *rollLen > 0 && roll[*rollLen-1] == ' ' {
			return
		}
	}
	if *rollLen >= len(roll) {
		keep := overlongQuoteRollKeepBytes
		copy(roll[:keep], roll[*rollLen-keep:*rollLen])
		*rollLen = keep
	}
	roll[*rollLen] = b
	*rollLen++
}

func isOverlongSecretKeyLastByte(b byte) bool {
	if b >= 'A' && b <= 'Z' {
		b += 'a' - 'A'
	}
	if b >= '0' && b <= '9' {
		return true
	}
	switch b {
	case 'y', 'd', 't', 'l', 'n', 'e', 'r', 's', ']':
		return true
	default:
		return false
	}
}

func skipTrailingJSONWhitespaceBackward(roll []byte, end int, allowEscaped bool) int {
	i := end
	for i > 0 {
		b := roll[i-1]
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			i--
			continue
		}
		if allowEscaped && i >= 2 && roll[i-2] == '\\' && (b == 'n' || b == 'r' || b == 't') {
			bs := 1
			for i-2-bs >= 0 && roll[i-2-bs] == '\\' {
				bs++
			}
			if bs%2 == 1 {
				i -= 2
				continue
			}
		}
		break
	}
	return i
}

func canMatchOverlongOpenAtRollEnd(roll []byte, escaped bool) bool {
	minLen := 2
	if escaped {
		minLen = 3
	}
	if len(roll) < minLen {
		return false
	}
	openStart := len(roll) - minLen + 1
	afterColon := skipTrailingJSONWhitespaceBackward(roll, openStart, escaped)
	if afterColon == 0 {
		return false
	}
	if afterColon < openStart && (roll[afterColon-1] == 'e' || roll[afterColon-1] == 's') {
		return true
	}
	if roll[afterColon-1] != ':' || afterColon <= 1 {
		return false
	}
	beforeColon := skipTrailingJSONWhitespaceBackward(roll, afterColon-1, escaped)
	if beforeColon == 0 {
		return false
	}
	if roll[beforeColon-1] == 'e' || roll[beforeColon-1] == 's' {
		return true
	}
	if escaped {
		return beforeColon >= 3 && roll[beforeColon-1] == '"' && roll[beforeColon-2] == '\\' && isOverlongSecretKeyLastByte(roll[beforeColon-3])
	}
	return beforeColon >= 2 && roll[beforeColon-1] == '"' && isOverlongSecretKeyLastByte(roll[beforeColon-2])
}

func canMatchOverlongArrayOpenAtRollEnd(roll []byte, escaped bool) bool {
	if len(roll) < 2 {
		return false
	}
	afterColon := skipTrailingJSONWhitespaceBackward(roll, len(roll)-1, escaped)
	if afterColon <= 1 || roll[afterColon-1] != ':' {
		return false
	}
	beforeColon := skipTrailingJSONWhitespaceBackward(roll, afterColon-1, escaped)
	if escaped {
		return beforeColon >= 3 && roll[beforeColon-1] == '"' && roll[beforeColon-2] == '\\' && isOverlongSecretKeyLastByte(roll[beforeColon-3])
	}
	return beforeColon >= 2 && roll[beforeColon-1] == '"' && isOverlongSecretKeyLastByte(roll[beforeColon-2])
}

func (t *overlongQuotedSecretTracker) stepTopPlainKeyByte(b byte) {
	switch t.topPlainKeyPhase {
	case 0:
		if b == '"' {
			t.topPlainKeyPhase = 1
			t.topPlainKeyKind = overlongKeyMatchNone
			t.topPlainKeyEsc = false
			t.topPlainKey.start()
		}
	case 1:
		if t.topPlainKeyEsc {
			t.topPlainKeyEsc = false
			t.topPlainKey.invalidate()
			return
		}
		if b == '\\' {
			t.topPlainKeyEsc = true
			t.topPlainKey.invalidate()
			return
		}
		if b == '"' {
			kind := t.topPlainKey.matchKind()
			switch {
			case kind != overlongKeyMatchNone:
				t.topPlainKeyPhase = 2
				t.topPlainKeyKind = kind
				t.topPlainKey.reset()
			case t.topPlainKey.invalid || !t.topPlainKey.hasSeg:
				t.topPlainKey.start()
			default:
				t.topPlainKeyPhase = 0
				t.topPlainKeyKind = overlongKeyMatchNone
				t.topPlainKey.reset()
			}
			return
		}
		t.topPlainKey.stepByte(b)
	case 2:
		switch b {
		case ' ', '\t':
		case '\f', '\r':
			if t.topPlainKeyKind != overlongKeyMatchSecret {
				t.topPlainKeyPhase = 0
				t.topPlainKeyKind = overlongKeyMatchNone
			}
		case ':':
			t.topPlainKeyPhase = 3
		case '"':
			t.topPlainKeyPhase = 1
			t.topPlainKeyKind = overlongKeyMatchNone
			t.topPlainKeyEsc = false
			t.topPlainKey.start()
		default:
			t.topPlainKeyPhase = 0
			t.topPlainKeyKind = overlongKeyMatchNone
		}
	case 3:
		switch b {
		case ' ', '\t':
		case '\f', '\r':
			if t.topPlainKeyKind != overlongKeyMatchSecret {
				t.topPlainKeyPhase = 0
				t.topPlainKeyKind = overlongKeyMatchNone
			}
		default:
			t.topPlainKeyPhase = 0
			t.topPlainKeyKind = overlongKeyMatchNone
		}
	}
}

func (t *overlongQuotedSecretTracker) stepTopEscKeyByte(b byte) {
	switch t.topEscKeyPhase {
	case 0:
		switch b {
		case '\\':
			t.topEscKeyBS = (t.topEscKeyBS + 1) & 3
		case '"':
			bs := t.topEscKeyBS
			t.topEscKeyBS = 0
			if bs == 1 {
				t.topEscKeyPhase = 1
				t.topEscKeyKind = overlongKeyMatchNone
				t.topEscKeySawMultiBS = false
				t.topEscKey.start()
			}
		default:
			t.topEscKeyBS = 0
		}
	case 1:
		switch b {
		case '\\':
			t.topEscKeyBS = (t.topEscKeyBS + 1) & 3
			if t.topEscKeySawMultiBS || t.topEscKeyBS != 1 {
				t.topEscKeySawMultiBS = true
				t.topEscKey.invalidate()
			}
		case '"':
			bs := t.topEscKeyBS
			sawMulti := t.topEscKeySawMultiBS
			t.topEscKeyBS = 0
			t.topEscKeySawMultiBS = false
			switch bs {
			case 1:
				kind := t.topEscKey.matchKind()
				switch {
				case !sawMulti && kind != overlongKeyMatchNone:
					t.topEscKeyPhase = 2
					t.topEscKeyKind = kind
					t.topEscKey.reset()
				case t.topEscKey.invalid || !t.topEscKey.hasSeg:
					t.topEscKey.start()
				default:
					t.topEscKeyPhase = 0
					t.topEscKeyKind = overlongKeyMatchNone
					t.topEscKey.reset()
				}
			case 3:
				t.topEscKey.invalidate()
			default:
				t.topEscKeyPhase = 0
				t.topEscKeyKind = overlongKeyMatchNone
				t.topEscKey.reset()
			}
		default:
			if t.topEscKeyBS != 0 || t.topEscKeySawMultiBS {
				t.topEscKey.invalidate()
				t.topEscKeyBS = 0
				t.topEscKeySawMultiBS = false
			}
			t.topEscKey.stepByte(b)
		}
	case 2:
		if t.topEscKeyWSBS {
			t.topEscKeyWSBS = false
			switch b {
			case 'n', 'r', 't':
			case '"':
				t.topEscKeyPhase = 1
				t.topEscKeyKind = overlongKeyMatchNone
				t.topEscKeyBS = 0
				t.topEscKeySawMultiBS = false
				t.topEscKey.start()
			default:
				t.topEscKeyPhase = 0
				t.topEscKeyKind = overlongKeyMatchNone
			}
			return
		}
		switch b {
		case ' ', '\t':
		case '\r':
			if t.topEscKeyKind != overlongKeyMatchSecret {
				t.topEscKeyPhase = 0
				t.topEscKeyKind = overlongKeyMatchNone
			}
		case '\\':
			t.topEscKeyWSBS = true
		case ':':
			t.topEscKeyPhase = 3
		default:
			t.topEscKeyPhase = 0
			t.topEscKeyKind = overlongKeyMatchNone
		}
	case 3:
		if t.topEscKeyWSBS {
			t.topEscKeyWSBS = false
			if b != 'n' && b != 'r' && b != 't' {
				t.topEscKeyPhase = 0
				t.topEscKeyKind = overlongKeyMatchNone
			}
			return
		}
		switch b {
		case ' ', '\t':
		case '\r':
			if t.topEscKeyKind != overlongKeyMatchSecret {
				t.topEscKeyPhase = 0
				t.topEscKeyKind = overlongKeyMatchNone
			}
		case '\\':
			t.topEscKeyWSBS = true
		default:
			t.topEscKeyPhase = 0
			t.topEscKeyKind = overlongKeyMatchNone
		}
	}
}

func matchTrailingJSONKeyKindInRoll(roll []byte, openStart int, escaped bool, allowVerticalWS bool) overlongKeyMatchKind {
	afterColon := openStart
	for afterColon > 0 {
		b := roll[afterColon-1]
		if b == ' ' || b == '\t' {
			afterColon--
			continue
		}
		if allowVerticalWS && (b == '\r' || b == '\n' || b == '\f') {
			afterColon--
			continue
		}
		if escaped && afterColon >= 2 && roll[afterColon-2] == '\\' && (b == 'n' || b == 'r' || b == 't') {
			bs := 1
			for afterColon-2-bs >= 0 && roll[afterColon-2-bs] == '\\' {
				bs++
			}
			if bs%2 == 1 {
				afterColon -= 2
				continue
			}
		}
		break
	}
	if afterColon <= 1 || roll[afterColon-1] != ':' {
		return overlongKeyMatchNone
	}
	beforeColon := afterColon - 1
	for beforeColon > 0 {
		b := roll[beforeColon-1]
		if b == ' ' || b == '\t' {
			beforeColon--
			continue
		}
		if allowVerticalWS && (b == '\r' || b == '\n' || b == '\f') {
			beforeColon--
			continue
		}
		if escaped && beforeColon >= 2 && roll[beforeColon-2] == '\\' && (b == 'n' || b == 'r' || b == 't') {
			bs := 1
			for beforeColon-2-bs >= 0 && roll[beforeColon-2-bs] == '\\' {
				bs++
			}
			if bs%2 == 1 {
				beforeColon -= 2
				continue
			}
		}
		break
	}
	var keyEnd int
	if escaped {
		if beforeColon < 3 || roll[beforeColon-1] != '"' || roll[beforeColon-2] != '\\' {
			return overlongKeyMatchNone
		}
		keyEnd = beforeColon - 2
	} else {
		if beforeColon < 2 || roll[beforeColon-1] != '"' {
			return overlongKeyMatchNone
		}
		keyEnd = beforeColon - 1
	}
	keyStart := keyEnd
	for keyStart > 0 && isDiagJSONKeyScanByte(roll[keyStart-1]) {
		keyStart--
	}
	if keyStart == keyEnd {
		return overlongKeyMatchNone
	}
	if escaped {
		if keyStart < 2 || roll[keyStart-1] != '"' || roll[keyStart-2] != '\\' {
			return overlongKeyMatchNone
		}
	} else {
		if keyStart < 1 || roll[keyStart-1] != '"' {
			return overlongKeyMatchNone
		}
	}
	return classifyDiagJSONKeyBytes(roll[keyStart:keyEnd])
}

func isDiagJSONKeyScanByte(b byte) bool {
	return isDiagSecretKeySegByte(b) || b == '.' || b == '[' || b == ']'
}

func (t *overlongQuotedSecretTracker) matchOpenPlain() (matched, isAuthHeader bool) {
	if t.topPlainKeyPhase == 3 && t.topPlainKeyKind != overlongKeyMatchNone {
		return true, t.topPlainKeyKind == overlongKeyMatchAuth
	}
	roll := t.plainRoll[:t.plainRollLen]
	if !canMatchOverlongOpenAtRollEnd(roll, false) {
		return false, false
	}
	if kind := matchTrailingJSONKeyKindInRoll(roll, len(roll)-1, false, true); kind == overlongKeyMatchSecret {
		return true, false
	}
	if kind := matchTrailingJSONKeyKindInRoll(roll, len(roll)-1, false, false); kind == overlongKeyMatchAuth {
		return true, true
	}
	if reDiagOverlongOpenPlain.Match(roll) {
		return true, false
	}
	return false, false
}

func (t *overlongQuotedSecretTracker) matchOpenEscaped() (matched, isAuthHeader bool) {
	if t.topEscKeyPhase == 3 && t.topEscKeyWSBS && t.topEscKeyKind != overlongKeyMatchNone {
		return true, t.topEscKeyKind == overlongKeyMatchAuth
	}
	roll := t.escapedRoll[:t.escapedRollLen]
	if len(roll) < 3 || roll[len(roll)-2] != '\\' || !canMatchOverlongOpenAtRollEnd(roll, true) {
		return false, false
	}
	if kind := matchTrailingJSONKeyKindInRoll(roll, len(roll)-2, true, true); kind == overlongKeyMatchSecret {
		return true, false
	}
	if kind := matchTrailingJSONKeyKindInRoll(roll, len(roll)-2, true, false); kind == overlongKeyMatchAuth {
		return true, true
	}
	if reDiagOverlongOpenEscaped.Match(roll) {
		return true, false
	}
	return false, false
}

func (t *overlongQuotedSecretTracker) matchContainerOpenPlain(allowAuth bool) bool {
	if t.topPlainKeyPhase == 3 &&
		(t.topPlainKeyKind == overlongKeyMatchSecret || (allowAuth && t.topPlainKeyKind == overlongKeyMatchAuth)) {
		return true
	}
	roll := t.plainRoll[:t.plainRollLen]
	if !canMatchOverlongArrayOpenAtRollEnd(roll, false) {
		return false
	}
	kind := matchTrailingJSONKeyKindInRoll(roll, len(roll)-1, false, true)
	return kind == overlongKeyMatchSecret || (allowAuth && kind == overlongKeyMatchAuth)
}

func (t *overlongQuotedSecretTracker) matchContainerOpenEscaped(allowAuth bool) bool {
	if t.topEscKeyPhase == 3 && !t.topEscKeyWSBS &&
		(t.topEscKeyKind == overlongKeyMatchSecret || (allowAuth && t.topEscKeyKind == overlongKeyMatchAuth)) {
		return true
	}
	roll := t.escapedRoll[:t.escapedRollLen]
	if !canMatchOverlongArrayOpenAtRollEnd(roll, true) {
		return false
	}
	kind := matchTrailingJSONKeyKindInRoll(roll, len(roll)-1, true, true)
	return kind == overlongKeyMatchSecret || (allowAuth && kind == overlongKeyMatchAuth)
}

func foldASCIILowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func stepJSONAuthBearerPostSep(b byte, wsMode, uniIdx *uint8, allowDoubleBS, allowNewline bool) (stillWS, abort bool) {
	switch *wsMode {
	case 1:
		if allowDoubleBS && b == '\\' {
			return true, false
		}
		*wsMode = 0
		switch foldASCIILowerByte(b) {
		case 't', 'f', 'v':
			return true, false
		case 'n', 'r':
			if allowNewline {
				return true, false
			}
			return false, true
		case 'u':
			*wsMode = 2
			*uniIdx = 0
			return true, false
		default:
			return false, true
		}
	case 2:
		d := foldASCIILowerByte(b)
		switch *uniIdx {
		case 0, 1, 2:
			if d != '0' {
				return false, true
			}
			*uniIdx++
			return true, false
		case 3:
			*wsMode = 0
			*uniIdx = 0
			if d == '9' || d == 'b' || d == 'c' || (allowNewline && (d == 'a' || d == 'd')) {
				return true, false
			}
			return false, true
		}
	}
	if isHorizontalOrVerticalSpace(b) || b == '\r' {
		return true, false
	}
	if b == '\\' {
		*wsMode = 1
		return true, false
	}
	return false, false
}

func (t *overlongQuotedSecretTracker) stepPlainAuthBearerCheck(b byte) {
	if int(t.plainAuthLen) < len("bearer") {
		if t.plainAuthLen == 0 && (isHorizontalOrVerticalSpace(b) || b == '\\' || t.plainAuthWSMode != 0) {
			if stillWS, abort := stepJSONAuthBearerPostSep(b, &t.plainAuthWSMode, &t.plainAuthUniIdx, false, false); stillWS {
				return
			} else if abort {
				t.plainAuthPending = false
				return
			}
		}
		if foldASCIILowerByte(b) == "bearer"[t.plainAuthLen] {
			t.plainAuthLen++
			return
		}
		t.plainAuthPending = false
		return
	}
	if int(t.plainAuthLen) == len("bearer") {
		// Wait for horizontal WS / escaped WS / quote / backslash after "bearer".
		if isHorizontalOrVerticalSpace(b) || b == '\r' {
			t.plainAuthLen = uint8(len("bearer") + 1)
			t.plainAuthWSMode = 0
			t.plainAuthUniIdx = 0
			return
		}
		if b == '\\' {
			t.plainAuthLen = uint8(len("bearer") + 1)
			t.plainAuthWSMode = 1
			t.plainAuthUniIdx = 0
			return
		}
		if b == '"' {
			t.plainAuthPending = false
			return
		}
		t.plainAuthPending = false
		return
	}
	// Completed "bearer" + separator; wait until either a non-WS token byte (keeps plainOpen armed)
	// or EOL while still only WS/escaped-newlines (switches to pendingAuthQuote at EOL).
	if b == '"' {
		t.plainAuthPending = false
		return
	}
	if stillWS, _ := stepJSONAuthBearerPostSep(b, &t.plainAuthWSMode, &t.plainAuthUniIdx, false, true); stillWS {
		return
	}
	t.plainAuthPending = false
}

func (t *overlongQuotedSecretTracker) stepEscapedAuthBearerCheck(b byte) {
	if int(t.escapedAuthLen) < len("bearer") {
		if t.escapedAuthLen == 0 && (isHorizontalOrVerticalSpace(b) || b == '\r' || b == '\\' || t.escapedAuthBS != 0) {
			if stillWS, abort := stepJSONAuthBearerPostSep(b, &t.escapedAuthBS, &t.escapedAuthUniIdx, true, false); stillWS {
				return
			} else if abort {
				t.escapedAuthPending = false
				return
			}
		}
		if foldASCIILowerByte(b) == "bearer"[t.escapedAuthLen] {
			t.escapedAuthLen++
			return
		}
		t.escapedAuthPending = false
		return
	}
	if int(t.escapedAuthLen) == len("bearer") {
		if isHorizontalOrVerticalSpace(b) || b == '\r' {
			t.escapedAuthLen = uint8(len("bearer") + 1)
			t.escapedAuthBS = 0
			t.escapedAuthUniIdx = 0
			return
		}
		if b == '\\' {
			t.escapedAuthLen = uint8(len("bearer") + 1)
			t.escapedAuthBS = 1
			t.escapedAuthUniIdx = 0
			return
		}
		t.escapedAuthPending = false
		return
	}
	if b == '"' {
		t.escapedAuthPending = false
		return
	}
	if stillWS, _ := stepJSONAuthBearerPostSep(b, &t.escapedAuthBS, &t.escapedAuthUniIdx, true, true); stillWS {
		return
	}
	t.escapedAuthPending = false
}

func trailingJSONKeyKindInRoll(roll []byte, escapedJSON bool) overlongKeyMatchKind {
	if escapedJSON {
		if len(roll) < 5 || roll[len(roll)-1] != '"' || roll[len(roll)-2] != '\\' {
			return overlongKeyMatchNone
		}
		for i := len(roll) - 3; i >= 1; i-- {
			if roll[i] == '"' && roll[i-1] == '\\' {
				bs := 0
				for j := i - 1; j >= 0 && roll[j] == '\\'; j-- {
					bs++
				}
				if bs%4 == 1 {
					key := roll[i+1 : len(roll)-2]
					if len(key) > 0 {
						return classifyDiagJSONKeyBytes(key)
					}
					return overlongKeyMatchNone
				}
			}
		}
		return overlongKeyMatchNone
	}
	if len(roll) < 3 || roll[len(roll)-1] != '"' {
		return overlongKeyMatchNone
	}
	for i := len(roll) - 2; i >= 0; i-- {
		if roll[i] == '"' {
			bs := 0
			for j := i - 1; j >= 0 && roll[j] == '\\'; j-- {
				bs++
			}
			if bs%2 == 0 {
				key := roll[i+1 : len(roll)-1]
				if len(key) > 0 {
					return classifyDiagJSONKeyBytes(key)
				}
				return overlongKeyMatchNone
			}
		}
	}
	return overlongKeyMatchNone
}

func (t *overlongQuotedSecretTracker) stepSecretArrayByte(b byte, wasPlainOpen, wasEscapedOpen bool) {
	escMode := t.secretArr.isEscaped()
	if escMode && t.secretArrayBareCloseCheck == 1 {
		switch b {
		case ' ', '\t', '\r':
		case '}', ',', ']':
			t.clearSecretArray()
			if !t.escapedOpen {
				t.bareCloseTailActive = false
			}
			return
		default:
			t.secretArrayBareCloseCheck = 2
		}
	}
	if t.secretArrayElemQuote {
		if !escMode {
			if t.secretArrayElemEsc {
				t.secretArrayElemEsc = false
				t.secretArrayKey.invalidate()
				return
			}
			switch b {
			case '\\':
				t.secretArrayElemEsc = true
				t.secretArrayKey.invalidate()
			case '"':
				t.secretArrayElemQuote = false
				top := t.secretArr.topFrame()
				switch {
				case top == diagJSONFrameSecretObj && !wasPlainOpen:
					t.secretArr.pendingKeyState = diagSecretArrPendingKey
				case top == diagJSONFrameObj && !wasPlainOpen:
					kind := t.secretArrayKey.matchKind()
					if kind == overlongKeyMatchNone {
						kind = trailingJSONKeyKindInRoll(t.plainRoll[:t.plainRollLen], false)
					}
					switch kind {
					case overlongKeyMatchSecret:
						t.secretArr.pendingKeyState = diagSecretArrPendingKey
					case overlongKeyMatchAuth:
						t.secretArr.pendingKeyState = diagSecretArrPendingAuthKey
					default:
						t.secretArr.pendingKeyState = diagSecretArrPendingNone
					}
				default:
					t.secretArr.pendingKeyState = diagSecretArrPendingNone
				}
				t.secretArrayKey.reset()
			default:
				t.secretArrayKey.stepByte(b)
			}
			return
		}
		switch b {
		case '\\':
			t.secretArrayElemBSMod4 = (t.secretArrayElemBSMod4 + 1) & 3
			if t.secretArrayKeyBSRun < 2 {
				t.secretArrayKeyBSRun++
			}
			if t.secretArrayKeyBSRun > 1 {
				t.secretArrayKey.invalidate()
			}
		case '"':
			bs := t.secretArrayElemBSMod4
			bsRun := t.secretArrayKeyBSRun
			t.secretArrayElemBSMod4 = 0
			t.secretArrayKeyBSRun = 0
			switch bs {
			case 3:
				t.secretArrayKey.invalidate()
			case 1:
				if t.secretArrayBareCloseCheck == 0 {
					t.secretArrayElemQuote = false
					top := t.secretArr.topFrame()
					switch {
					case top == diagJSONFrameSecretObj && !wasEscapedOpen:
						t.secretArr.pendingKeyState = diagSecretArrPendingKey
					case top == diagJSONFrameObj && !wasEscapedOpen:
						var kind overlongKeyMatchKind
						if bsRun == 1 {
							kind = t.secretArrayKey.matchKind()
						}
						if kind == overlongKeyMatchNone {
							kind = trailingJSONKeyKindInRoll(t.escapedRoll[:t.escapedRollLen], true)
						}
						switch kind {
						case overlongKeyMatchSecret:
							t.secretArr.pendingKeyState = diagSecretArrPendingKey
						case overlongKeyMatchAuth:
							t.secretArr.pendingKeyState = diagSecretArrPendingAuthKey
						default:
							t.secretArr.pendingKeyState = diagSecretArrPendingNone
						}
					default:
						t.secretArr.pendingKeyState = diagSecretArrPendingNone
					}
					t.secretArrayKey.reset()
				}
			default:
				t.secretArrayKey.invalidate()
				if t.secretArrayBareCloseCheck == 0 {
					t.secretArrayBareCloseCheck = 1
				}
			}
		default:
			if t.secretArrayKeyBSRun > 0 {
				t.secretArrayKey.invalidate()
				t.secretArrayKeyBSRun = 0
			}
			t.secretArrayElemBSMod4 = 0
			t.secretArrayKey.stepByte(b)
		}
		return
	}
	if escMode {
		switch b {
		case '\\':
			t.secretArrayElemBSMod4 = (t.secretArrayElemBSMod4 + 1) & 3
			return
		case '"':
			bs := t.secretArrayElemBSMod4
			t.secretArrayElemBSMod4 = 0
			if bs == 1 {
				top := t.secretArr.topFrame()
				openNestedSecret := (top == diagJSONFrameObj || top == diagJSONFrameSecretObj) && t.secretArr.pendingKeyState == diagSecretArrPendingColon
				t.secretArrayElemQuote = true
				t.secretArrayElemEsc = false
				t.secretArrayKeyBSRun = 0
				t.secretArrayKey.start()
				t.secretArr.pendingKeyState = diagSecretArrPendingNone
				if openNestedSecret && !wasEscapedOpen {
					t.escapedOpen = true
					t.escapedLogfmt = t.secretArr.isEscapedLogfmt() || t.inTrustedLogfmtQuote()
					t.authOpenQuote = diagOpenQuoteNone
					t.resetEscapedAuth(false)
					t.escBSMod4 = 0
					t.escSawBS = false
					t.pendingBareCloseCheck = 0
					t.bareCloseTailActive = false
					t.bareCloseTailFailed = false
					t.bareCloseTailHasKV = false
					t.bareCloseTailHasEmptyVal = false
					t.escapedRollLen = 0
				}
				return
			}
			if bs%2 == 0 {
				t.clearSecretArray()
				return
			}
			t.secretArr.pendingKeyState = diagSecretArrPendingNone
			return
		default:
			prevBS := t.secretArrayElemBSMod4
			t.secretArrayElemBSMod4 = 0
			if prevBS == 1 && (b == 'n' || b == 'r' || b == 't') {
				return
			}
		}
	} else if b == '"' {
		top := t.secretArr.topFrame()
		openNestedSecret := (top == diagJSONFrameObj || top == diagJSONFrameSecretObj) && t.secretArr.pendingKeyState == diagSecretArrPendingColon
		t.secretArrayElemQuote = true
		t.secretArrayElemEsc = false
		t.secretArrayKey.start()
		t.secretArr.pendingKeyState = diagSecretArrPendingNone
		if openNestedSecret && !wasPlainOpen {
			t.plainOpen = true
			t.plainEsc = false
			t.authOpenQuote = diagOpenQuoteNone
			t.resetPlainAuth(false)
			t.plainRollLen = 0
		}
		return
	}
	switch b {
	case ' ', '\t', '\r':
	case ':':
		top := t.secretArr.topFrame()
		switch {
		case (top == diagJSONFrameObj || top == diagJSONFrameSecretObj) && t.secretArr.pendingKeyState == diagSecretArrPendingKey:
			t.secretArr.pendingKeyState = diagSecretArrPendingColon
		case top == diagJSONFrameObj && t.secretArr.pendingKeyState == diagSecretArrPendingAuthKey:
			t.secretArr.pendingKeyState = diagSecretArrPendingAuthColon
		default:
			t.secretArr.pendingKeyState = diagSecretArrPendingNone
		}
	case '{':
		top := t.secretArr.topFrame()
		isSecretObj := top == diagJSONFrameSecretObj || t.secretArr.inSecretObjAncestor() ||
			(top == diagJSONFrameObj &&
				(t.secretArr.pendingKeyState == diagSecretArrPendingColon ||
					t.secretArr.pendingKeyState == diagSecretArrPendingAuthColon ||
					(!escMode && !wasPlainOpen && t.matchContainerOpenPlain(true)) ||
					(escMode && !wasEscapedOpen && t.matchContainerOpenEscaped(true))))
		t.secretArr.pendingKeyState = diagSecretArrPendingNone
		if isSecretObj {
			t.secretArr.pushFrame(diagJSONFrameSecretObj)
		} else {
			t.secretArr.pushFrame(diagJSONFrameObj)
		}
	case '}':
		t.secretArr.pendingKeyState = diagSecretArrPendingNone
		top := t.secretArr.topFrame()
		if top == diagJSONFrameObj || top == diagJSONFrameSecretObj {
			t.secretArr.popFrame()
			if !t.secretArr.active() {
				t.clearSecretArray()
			}
		}
	case '[':
		top := t.secretArr.topFrame()
		if top == diagJSONFrameSecretArr {
			t.secretArr.pendingKeyState = diagSecretArrPendingNone
			t.secretArr.pushFrame(diagJSONFrameSecretArr)
			return
		}
		isNestedSecret := (top == diagJSONFrameObj || top == diagJSONFrameSecretObj) &&
			(t.secretArr.pendingKeyState == diagSecretArrPendingColon ||
				(!escMode && !wasPlainOpen && t.matchContainerOpenPlain(false)) ||
				(escMode && !wasEscapedOpen && t.matchContainerOpenEscaped(false)))
		t.secretArr.pendingKeyState = diagSecretArrPendingNone
		if isNestedSecret {
			t.secretArr.pushFrame(diagJSONFrameSecretArr)
		} else {
			t.secretArr.pushFrame(diagJSONFrameBenignArr)
		}
	case ']':
		t.secretArr.pendingKeyState = diagSecretArrPendingNone
		top := t.secretArr.topFrame()
		if top == diagJSONFrameObj || top == diagJSONFrameSecretObj {
			return
		}
		t.secretArr.popFrame()
		if !t.secretArr.active() {
			t.clearSecretArray()
		}
	default:
		t.secretArr.pendingKeyState = diagSecretArrPendingNone
	}
}

func repeatedByteRunLen(b []byte) int {
	if len(b) < 16 || b[1] != b[0] || b[15] != b[0] {
		return 1
	}
	step := 1
	for step < len(b) {
		next := min(len(b), step*2)
		if !bytes.Equal(b[:next-step], b[step:next]) {
			break
		}
		step = next
	}
	return step
}

func repeatedStringByteRunLen(s string) int {
	if len(s) < 16 || s[1] != s[0] || s[15] != s[0] {
		return 1
	}
	step := 1
	for step < len(s) {
		next := min(len(s), step*2)
		if s[:next-step] != s[step:next] {
			break
		}
		step = next
	}
	return step
}

// repeatedPeriodRunLen returns the length (always a multiple of period) of the
// longest prefix of b consisting of repetitions of b[:period], or 0 if b has
// fewer than 4 consecutive copies. Uses bytes.Equal for O(log n) uninstrumented
// scanning.
func repeatedPeriodRunLen(b []byte, period int) int {
	if period <= 1 || len(b) < period*4 {
		return 0
	}
	if !bytes.Equal(b[:period], b[period:period*2]) || !bytes.Equal(b[:period*2], b[period*2:period*4]) {
		return 0
	}
	matched := period * 4
	for matched+period <= len(b) {
		avail := min(matched-period, len(b)-matched)
		step := (avail / period) * period
		if step < period {
			break
		}
		if !bytes.Equal(b[period:period+step], b[matched:matched+step]) {
			lo, hi := 0, step/period
			for lo < hi {
				mid := lo + (hi-lo+1)/2
				if bytes.Equal(b[period:period+mid*period], b[matched:matched+mid*period]) {
					lo = mid
				} else {
					hi = mid - 1
				}
			}
			matched += lo * period
			break
		}
		matched += step
	}
	return matched
}

// repeatedStringPeriodRunLen is the string counterpart of repeatedPeriodRunLen.
func repeatedStringPeriodRunLen(s string, period int) int {
	if period <= 1 || len(s) < period*4 {
		return 0
	}
	if s[:period] != s[period:period*2] || s[:period*2] != s[period*2:period*4] {
		return 0
	}
	matched := period * 4
	for matched+period <= len(s) {
		avail := min(matched-period, len(s)-matched)
		step := (avail / period) * period
		if step < period {
			break
		}
		if s[period:period+step] != s[matched:matched+step] {
			lo, hi := 0, step/period
			for lo < hi {
				mid := lo + (hi-lo+1)/2
				if s[period:period+mid*period] == s[matched:matched+mid*period] {
					lo = mid
				} else {
					hi = mid - 1
				}
			}
			matched += lo * period
			break
		}
		matched += step
	}
	return matched
}

func detectSmallPeriodBytes(b []byte) (period, run int) {
	if len(b) < 256 || b[0] == b[1] {
		return 0, 0
	}
	for _, p := range [5]int{2, 3, 4, 6, 7} {
		if b[0] == b[p] && b[1] == b[p+1] && b[16] == b[16+p] && bytes.IndexByte(b[:p], '\n') < 0 {
			if r := repeatedPeriodRunLen(b, p); r >= 256 {
				return p, r
			}
		}
	}
	return 0, 0
}

func detectSmallPeriodString(s string) (period, run int) {
	if len(s) < 256 || s[0] == s[1] {
		return 0, 0
	}
	for _, p := range [5]int{2, 3, 4, 6, 7} {
		if s[0] == s[p] && s[1] == s[p+1] && s[16] == s[16+p] && strings.IndexByte(s[:p], '\n') < 0 {
			if r := repeatedStringPeriodRunLen(s, p); r >= 256 {
				return p, r
			}
		}
	}
	return 0, 0
}

func overlongQuoteStatesMatchForCycleSkip(a, b overlongQuotedSecretTracker, cycleLen int) bool {
	if a.lineBytePos+int64(cycleLen) != b.lineBytePos {
		return false
	}
	if a.secretArr.deepTop != nil || b.secretArr.deepTop != nil || a.nonCredJSON.deepTop != nil || b.nonCredJSON.deepTop != nil {
		return false
	}
	a.lineBytePos = b.lineBytePos
	return a == b
}

func pickASCIIFoldPivot(lowerNeedle string, avoidByte byte) int {
	n := len(lowerNeedle)
	pivot := 0
	for i := 0; i < n; i++ {
		c := lowerNeedle[i]
		if (c < 'a' || c > 'z') && c != avoidByte {
			return i
		}
		if c != avoidByte && pivot == 0 && lowerNeedle[0] == avoidByte {
			pivot = i
		}
	}
	return pivot
}

func containsASCIIFoldBytes(haystack []byte, lowerNeedle string) bool {
	n := len(lowerNeedle)
	if n == 0 {
		return true
	}
	if len(haystack) < n {
		return false
	}
	pivot := 0
	if len(haystack) >= 64 && n > 1 {
		pivot = pickASCIIFoldPivot(lowerNeedle, foldASCIILowerByte(haystack[len(haystack)/2]))
	}
	firstLo := lowerNeedle[pivot]
	firstHi := firstLo
	if firstLo >= 'a' && firstLo <= 'z' {
		firstHi = firstLo - ('a' - 'A')
	}
	pLimit := len(haystack) - n + pivot
	if firstLo == firstHi {
		for p := pivot; p <= pLimit; {
			rel := bytes.IndexByte(haystack[p:pLimit+1], firstLo)
			if rel < 0 {
				return false
			}
			p += rel
			i := p - pivot
			matched := true
			for j := 0; j < n; j++ {
				if j != pivot && foldASCIILowerByte(haystack[i+j]) != lowerNeedle[j] {
					matched = false
					break
				}
			}
			if matched {
				return true
			}
			p++
		}
		return false
	}
	nextLo := -2
	nextHi := -2
	for p := pivot; p <= pLimit; {
		if nextLo != -1 && (nextLo == -2 || nextLo < p) {
			if rel := bytes.IndexByte(haystack[p:pLimit+1], firstLo); rel >= 0 {
				nextLo = p + rel
			} else {
				nextLo = -1
			}
		}
		if nextHi != -1 && (nextHi == -2 || nextHi < p) {
			if rel := bytes.IndexByte(haystack[p:pLimit+1], firstHi); rel >= 0 {
				nextHi = p + rel
			} else {
				nextHi = -1
			}
		}
		switch {
		case nextLo < 0 && nextHi < 0:
			return false
		case nextLo < 0:
			p = nextHi
		case nextHi < 0 || nextLo < nextHi:
			p = nextLo
		default:
			p = nextHi
		}
		i := p - pivot
		matched := true
		for j := 0; j < n; j++ {
			if j != pivot && foldASCIILowerByte(haystack[i+j]) != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
		p++
	}
	return false
}

func (t *overlongQuotedSecretTracker) scanFastPathCredCtx(seg []byte) {
	if t.logfmtSawCred || len(seg) == 0 {
		return
	}
	const maxPrefix = 11
	if t.escapedRollLen > 0 {
		tailLen := min(t.escapedRollLen, maxPrefix)
		headLen := min(len(seg), maxPrefix)
		var juncBuf [2 * maxPrefix]byte
		n := copy(juncBuf[:], t.escapedRoll[t.escapedRollLen-tailLen:t.escapedRollLen])
		n += copy(juncBuf[n:], seg[:headLen])
		junc := juncBuf[:n]
		if containsASCIIFoldBytes(junc, "credentials") ||
			(bytes.IndexByte(junc, '{') >= 0 && (bytes.Contains(junc, []byte("open {")) || bytes.Contains(junc, []byte("CreateFile {")))) {
			t.onLogfmtCredCtxDetected()
			return
		}
	}
	if containsASCIIFoldBytes(seg, "credentials") ||
		(bytes.IndexByte(seg, '{') >= 0 && (bytes.Contains(seg, []byte("open {")) || bytes.Contains(seg, []byte("CreateFile {")))) {
		t.onLogfmtCredCtxDetected()
		return
	}
	if len(seg) > 16 {
		t.escapedRollLen = 0
		seg = seg[len(seg)-16:]
	}
	for _, sb := range seg {
		appendOverlongRollByte(&t.escapedRoll, &t.escapedRollLen, sb)
	}
}

func (t *overlongQuotedSecretTracker) feed(data []byte) {
	const (
		rollPeriod = overlongQuoteRollCapBytes - overlongQuoteRollKeepBytes
		rollTail   = overlongQuoteRollCapBytes + 1
	)
	nextQuote := -2
	nextBS := -2
	nonSkipUntil := 0
	nextNL := -2
	cycleSnapAt := -1
	cycleCheckAt := -1
	cycleEnd := 0
	cycleStride := 0
	var cycleSnap overlongQuotedSecretTracker
	for i := 0; i < len(data); {
		if cycleSnapAt >= 0 {
			if i == cycleSnapAt {
				cycleSnap = *t
				cycleSnapAt = -1
			} else if i > cycleSnapAt {
				cycleSnapAt = -1
				cycleCheckAt = -1
			}
		} else if cycleCheckAt >= 0 {
			if i == cycleCheckAt {
				if overlongQuoteStatesMatchForCycleSkip(cycleSnap, *t, cycleStride) {
					if remCycles := (cycleEnd - i) / cycleStride; remCycles > 0 {
						skip := remCycles * cycleStride
						i += skip
						t.lineBytePos += int64(skip)
						cycleCheckAt = -1
						nonSkipUntil = cycleEnd
						continue
					}
				}
				cycleCheckAt = -1
				nonSkipUntil = cycleEnd
			} else if i > cycleCheckAt {
				cycleCheckAt = -1
			}
		}
		if cycleSnapAt < 0 && cycleCheckAt < 0 && i >= nonSkipUntil && len(data)-i >= 4096 && data[i] != data[i+1] {
			if p, run := detectSmallPeriodBytes(data[i:]); p > 0 {
				var stride int
				switch p {
				case 2, 4:
					stride = rollPeriod
				case 3, 6:
					stride = rollPeriod * 3
				case 7:
					stride = rollPeriod * 7
				}
				// Warm in past two roll wraps so plainRoll/escapedRoll tails stabilize identically.
				warmIn := rollTail + rollPeriod
				if stride > 0 && run >= warmIn+2*stride {
					cycleSnapAt = i + warmIn
					cycleCheckAt = cycleSnapAt + stride
					cycleEnd = i + run
					cycleStride = stride
				} else {
					nonSkipUntil = i + run
				}
			}
		}
		if t.plainOpen && t.escapedOpen && !t.plainEsc && !t.escSawBS && t.pendingBareCloseCheck != 1 &&
			!t.secretArr.active() && !t.credContainer.active && !t.plainAuthPending && !t.escapedAuthPending &&
			!t.authOpenQuote.active() &&
			!t.passivePlainAuthEsc && t.passiveEscAuthBSMod4 == 0 && t.passiveEscAuthBareCheck != 1 && t.passiveEscAuthLogfmtKV == 0 &&
			(!t.nonCredOpenedAfterPathOp || t.logfmtSawCred) &&
			(!t.nonCredJSON.active || (t.nonCredJSON.inString && !t.nonCredJSON.esc)) &&
			(t.logfmtPhase == logfmtOuterInvalid || (t.logfmtPhase == logfmtOuterQuoted && !t.logfmtEsc) || (t.logfmtPhase == logfmtOuterPendingCloseQuote && !t.logfmtEsc)) &&
			data[i] != '"' && data[i] != '\\' && data[i] != '\n' {
			if nextQuote != -1 && (nextQuote == -2 || nextQuote < i) {
				if rel := bytes.IndexByte(data[i:], '"'); rel >= 0 {
					nextQuote = i + rel
				} else {
					nextQuote = -1
				}
			}
			if nextBS != -1 && (nextBS == -2 || nextBS < i) {
				if rel := bytes.IndexByte(data[i:], '\\'); rel >= 0 {
					nextBS = i + rel
				} else {
					nextBS = -1
				}
			}
			if nextNL != -1 && (nextNL == -2 || nextNL < i) {
				if rel := bytes.IndexByte(data[i:], '\n'); rel >= 0 {
					nextNL = i + rel
				} else {
					nextNL = -1
				}
			}
			nextStop := -1
			if nextQuote >= 0 {
				nextStop = nextQuote
			}
			if nextBS >= 0 && (nextStop < 0 || nextBS < nextStop) {
				nextStop = nextBS
			}
			if nextNL >= 0 && (nextStop < 0 || nextNL < nextStop) {
				nextStop = nextNL
			}
			skipEnd := len(data)
			if nextStop >= 0 {
				skipEnd = nextStop
			}
			if skipEnd > i {
				t.scanFastPathCredCtx(data[i:skipEnd])
				t.lineBytePos += int64(skipEnd - i)
				t.hasPrevByte = true
				t.prevByte = data[skipEnd-1]
			}
			if nextStop < 0 {
				return
			}
			i = nextStop
			continue
		}
		b := data[i]
		if b == '\n' {
			t.plainEsc = false
			t.escBSMod4 = 0
			t.escSawBS = false
			appendOverlongRollByte(&t.plainRoll, &t.plainRollLen, b)
			appendOverlongRollByte(&t.escapedRoll, &t.escapedRollLen, b)
			t.resolveEndOfLine()
			i++
			continue
		}
		t.closedByLogfmtTail = false
		if i >= nonSkipUntil && t.pendingBareCloseCheck != 1 && t.secretArrayBareCloseCheck != 1 && t.authBareCloseCheck != 1 &&
			t.passiveEscAuthBareCheck != 1 && t.passiveEscAuthLogfmtKV == 0 &&
			t.logfmtPhase != logfmtOuterPendContCheck &&
			!t.plainAuthPending && !t.escapedAuthPending &&
			(!t.nonCredJSON.active || t.nonCredJSON.inString) &&
			len(data)-i >= 16 && data[i+1] == b && data[i+15] == b {
			switch {
			case isHorizontalOrVerticalSpace(b) || b == '\r':
				if run := repeatedByteRunLen(data[i:]); run > 2 {
					i += run - 2
					t.lineBytePos += int64(run - 2)
					t.hasPrevByte = true
					t.prevByte = b
				} else {
					nonSkipUntil = i + run
				}
			case (b == '{' || b == '}') && t.credContainer.active && !t.credContainer.inQuote &&
				!t.nonCredJSON.active && !t.plainOpen && !t.escapedOpen && !t.authOpenQuote.active() && !t.secretArr.active() &&
				t.httpAuthPhase == overlongHTTPAuthNone &&
				t.topPlainKeyPhase == 0 && t.topEscKeyPhase == 0 && t.topEscKeyBS == 0 &&
				!t.logfmtTrailingCR && t.logfmtPhase == logfmtOuterContainer && !t.logfmtContInQuote && t.logfmtContKeyBrk == 0 && t.logfmtKeyLen == 0 &&
				len(data)-i > rollTail+rollPeriod && data[i+rollTail] == b && data[i+rollTail+rollPeriod] == b:
				run := repeatedByteRunLen(data[i:])
				maxSkip := run - rollTail
				if b == '}' && t.logfmtContDepth-1 < maxSkip {
					maxSkip = t.logfmtContDepth - 1
				}
				if maxSkip >= rollPeriod {
					skip := (maxSkip / rollPeriod) * rollPeriod
					if b == '{' {
						t.logfmtContDepth += skip
					} else {
						t.logfmtContDepth -= skip
					}
					t.credContainer.depth = t.logfmtContDepth
					i += skip
					t.lineBytePos += int64(skip)
					t.hasPrevByte = true
					t.prevByte = b
					continue
				}
				nonSkipUntil = i + run
			case b == '[' && !t.nonCredJSON.active && !t.credContainer.active &&
				!t.plainOpen && !t.escapedOpen && !t.authOpenQuote.active() &&
				t.httpAuthPhase == overlongHTTPAuthNone &&
				t.topPlainKeyPhase == 0 && t.topEscKeyPhase == 0 && t.topEscKeyBS == 0 &&
				(!t.secretArr.active() || (t.secretArr.depthPinned && !t.secretArrayElemQuote)) &&
				(t.secretArr.active() || (t.plainRollLen > 0 && t.plainRoll[t.plainRollLen-1] == '[' && t.escapedRollLen > 0 && t.escapedRoll[t.escapedRollLen-1] == '[')) &&
				len(data)-i > rollTail+rollPeriod && data[i+rollTail] == '[' && data[i+rollTail+rollPeriod] == '[':
				inNonLogfmt := t.inNonLogfmtQuotedOrArray()
				logfmtSafe := inNonLogfmt ||
					(!t.logfmtTrailingCR && (t.logfmtPhase == logfmtOuterInvalid ||
						t.logfmtPhase == logfmtOuterSkipMalformed ||
						(t.logfmtPhase == logfmtOuterContainer && !t.logfmtContInQuote && t.logfmtContKeyBrk == 0 && t.logfmtKeyLen == 0)))
				if logfmtSafe {
					run := repeatedByteRunLen(data[i:])
					if run > rollTail+rollPeriod {
						skip := ((run - rollTail) / rollPeriod) * rollPeriod
						if !inNonLogfmt && t.logfmtPhase == logfmtOuterContainer {
							t.logfmtContDepth += skip
						}
						i += skip
						t.lineBytePos += int64(skip)
						t.hasPrevByte = true
						t.prevByte = '['
						continue
					}
					nonSkipUntil = i + run
				}
			case b != '"' && b != '\n' && b != '{' && b != '}' && b != '[' && b != ']' &&
				len(data)-i > rollTail+rollPeriod && data[i+rollTail] == b && data[i+rollTail+rollPeriod] == b:
				run := repeatedByteRunLen(data[i:])
				if run > rollTail+rollPeriod {
					// rollPeriod (352) divides both 2 and 4 while rollTail (513) > overlongQuoteRollCapBytes,
					// so skipping a multiple of rollPeriod preserves roll wrap phase, plainEsc, escBSMod4, and logfmtEsc.
					skip := ((run - rollTail) / rollPeriod) * rollPeriod
					i += skip
					t.lineBytePos += int64(skip)
					t.hasPrevByte = true
					t.prevByte = b
					continue
				}
				nonSkipUntil = i + run
			}
		}

		if t.httpAuthPhase != overlongHTTPAuthActive && (t.httpAuthPhase != overlongHTTPAuthNone || b == ':') {
			t.stepHTTPAuthByte(b)
		}
		wasInNonLogfmt := t.inNonLogfmtQuotedOrArray()
		if t.nonCredJSON.active {
			wasInStr := t.nonCredJSON.inString
			inKeyPhase := t.nonCredJSON.phase == diagNonCredPhaseExpectKeyOrClose || t.nonCredJSON.phase == diagNonCredPhaseExpectKey
			if wasInStr {
				if inKeyPhase && !t.nonCredJSON.esc {
					switch b {
					case '\\':
						t.nonCredKeySawEsc = true
					case '"':
						if t.nonCredKeySawEsc || t.plainOpen {
							t.nonCredJSON.setCurrentObjKeyCred(true)
						} else {
							roll := t.plainRoll[:t.plainRollLen]
							if q := bytes.LastIndexByte(roll, '"'); q >= 0 {
								t.nonCredJSON.setCurrentObjKeyCred(isDiagJSONCredentialKey(string(roll[q+1:])))
							} else {
								t.nonCredJSON.setCurrentObjKeyCred(true)
							}
						}
						t.nonCredKeySawEsc = false
					}
				}
			} else if inKeyPhase && b == '"' {
				t.nonCredKeySawEsc = false
			}
			atDepthCap := t.nonCredJSON.depth >= maxDiagJSONTrackedDepth && !t.nonCredJSON.inString && (b == '{' || b == '[')
			validActive, closedRoot := t.nonCredJSON.stepByte(b)
			switch {
			case !validActive || closedRoot:
				t.nonCredStrOpenPos = -1
				t.nonCredKeySawEsc = false
				t.nonCredOpenedAfterPathOp = false
				if !validActive && atDepthCap {
					t.disableNonCredJSONMidLine()
				}
			case !wasInStr && t.nonCredJSON.inString:
				t.nonCredStrOpenPos = t.lineBytePos
			case wasInStr && !t.nonCredJSON.inString:
				t.nonCredStrOpenPos = -1
			}
			canUpdateOuterLogfmt := t.logfmtPhase != logfmtOuterInvalid &&
				t.logfmtPhase != logfmtOuterPendingCloseQuote &&
				!t.credContainer.active &&
				t.quote() == diagOpenQuoteNone &&
				!t.authOpenQuote.active()
			switch {
			case closedRoot:
				if !t.credContainer.active {
					t.logfmtContDepth = 0
				}
				if canUpdateOuterLogfmt {
					t.logfmtContClosed = true
					t.logfmtPhase = logfmtOuterNeedSpace
				} else if t.credContainer.active {
					t.stepLogfmtByte(b)
				}
			case !validActive:
				if !t.credContainer.active {
					t.logfmtContDepth = 0
				}
				if canUpdateOuterLogfmt {
					t.logfmtContClosed = false
					t.logfmtPhase = logfmtOuterExpectSpaceOrKey
					if !wasInNonLogfmt {
						t.stepLogfmtByte(b)
					}
				} else if t.credContainer.active || t.logfmtPhase == logfmtOuterPendingCloseQuote {
					t.stepLogfmtByte(b)
				}
			case t.credContainer.active:
				t.stepLogfmtByte(b)
			case !wasInNonLogfmt || (t.secretArr.active() && !t.secretArr.isEscaped() && t.secretArr.topFrame() == diagJSONFrameSecretObj && (t.plainOpen || t.secretArrayElemQuote)):
				if t.nonCredJSON.topEffCred() && t.nonCredJSON.inString {
					if !wasInStr {
						if t.logfmtPhase != logfmtOuterInvalid && t.logfmtPhase != logfmtOuterPendingCloseQuote {
							t.logfmtPhase = logfmtOuterExpectSpaceOrKey
							t.logfmtContDepth = 0
							t.logfmtContInQuote = false
							t.logfmtContEsc = false
							t.resetLogfmtKey()
						}
					} else {
						t.stepLogfmtByte(b)
					}
				}
			}
		} else if (t.credContainer.active || !wasInNonLogfmt) && (t.logfmtPhase != logfmtOuterInvalid || t.logfmtTrailingCR) {
			t.stepLogfmtByte(b)
		}

		if t.escapedOpen && t.pendingBareCloseCheck == 1 {
			switch b {
			case ' ', '\t', '\r':
				// Tentatively wait across trailing spaces after the first bare quote on the line.
			case '}', ',', ']':
				t.escapedOpen = false
				t.escapedLogfmt = false
				t.escBSMod4 = 0
				t.escSawBS = false
				t.escapedRollLen = 0
				t.pendingBareCloseCheck = 0
				t.bareCloseTailActive = false
				t.bareCloseTailFailed = false
				t.bareCloseTailHasKV = false
				t.bareCloseTailHasEmptyVal = false
			default:
				// Bare quote was inside an embedded JSON key/string or trailing logfmt pairs rather than JSON close;
				// keep escapedOpen armed for the rest of the line unless closed at EOL via valid logfmt tail.
				t.pendingBareCloseCheck = 2
			}
		}

		wasPlainOpen := t.plainOpen
		wasEscapedOpen := t.escapedOpen

		if !wasPlainOpen {
			appendOverlongRollByte(&t.plainRoll, &t.plainRollLen, b)
		}
		appendOverlongRollByte(&t.escapedRoll, &t.escapedRollLen, b)
		if !t.logfmtSawCred && (b == 's' || b == 'S' || b == '{' || b == '"') {
			t.maybeDetectCredCtxFromPlainRoll()
		}
		if !t.logfmtSawPathOp && !t.nonCredJSON.active && !wasPlainOpen &&
			t.logfmtPhase != logfmtOuterQuoted && t.logfmtPhase != logfmtOuterPendingCloseQuote &&
			(b == ' ' || b == '\t') && isTrailingPlainRollPathOpPrefix(t.plainRoll[:t.plainRollLen]) {
			t.logfmtSawPathOp = true
		}

		if t.secretArr.active() {
			t.stepSecretArrayByte(b, wasPlainOpen, wasEscapedOpen)
			if t.secretArr.kind == diagOpenQuoteEscapedLogfmt && t.secretArrayBareCloseCheck == 1 &&
				!t.bareCloseTailActive && t.logfmtPhase == logfmtOuterNeedSpace {
				t.bareCloseTailActive = true
				t.bareCloseTailFailed = false
				t.bareCloseTailHasKV = false
				t.bareCloseTailHasEmptyVal = false
			}
		} else if (b == '[' || b == '{') && !t.credContainer.active {
			frame := diagJSONFrameSecretArr
			allowAuth := false
			if b == '{' {
				frame = diagJSONFrameSecretObj
				allowAuth = true
			}
			if !wasPlainOpen && t.matchContainerOpenPlain(allowAuth) {
				t.secretArr = diagSecretArrayState{kind: diagOpenQuotePlain}
				t.secretArr.pushFrame(frame)
				t.secretArrayElemQuote = false
				t.secretArrayElemEsc = false
				t.secretArrayElemBSMod4 = 0
				t.secretArrayBareCloseCheck = 0
			} else if !wasEscapedOpen && t.matchContainerOpenEscaped(allowAuth) {
				initKind := diagOpenQuoteEscaped
				if t.inTrustedLogfmtQuote() {
					initKind = diagOpenQuoteEscapedLogfmt
				}
				t.secretArr = diagSecretArrayState{kind: initKind}
				t.secretArr.pushFrame(frame)
				t.secretArrayElemQuote = false
				t.secretArrayElemEsc = false
				t.secretArrayElemBSMod4 = 0
				t.secretArrayBareCloseCheck = 0
			}
		}

		if t.authOpenQuote.active() {
			t.stepAuthOpenQuoteByte(b)
		}
		if t.passivePlainAuthOpen || t.passiveEscAuthOpen {
			t.stepPassiveEntryAuthByte(b)
		}

		if wasPlainOpen {
			if t.plainAuthPending {
				t.stepPlainAuthBearerCheck(b)
			}
			if t.plainEsc {
				t.plainEsc = false
			} else {
				switch b {
				case '\\':
					t.plainEsc = true
				case '"':
					t.plainOpen = false
					t.resetPlainAuth(false)
					t.plainRollLen = 0
					// Preserve closing `"` so a contiguous `"secret_key":"..."` opener starting here still matches.
					appendOverlongRollByte(&t.plainRoll, &t.plainRollLen, '"')
				}
			}
		} else if b == '"' && !t.plainOpen {
			if matched, isAuth := t.matchOpenPlain(); matched {
				t.plainOpen = true
				t.plainEsc = false
				t.authOpenQuote = diagOpenQuoteNone
				t.resetPlainAuth(isAuth)
				t.plainRollLen = 0
			}
		}

		if wasEscapedOpen {
			if t.escapedAuthPending {
				t.stepEscapedAuthBearerCheck(b)
			}
			switch b {
			case '\\':
				t.escBSMod4 = (t.escBSMod4 + 1) & 3
				t.escSawBS = true
			case '"':
				switch t.escBSMod4 {
				case 3:
					// Three (mod 4) backslashes + '"' is an escaped inner quote (\\\").
					t.escBSMod4 = 0
					t.escSawBS = false
				case 1:
					// Odd mod-4 == 1 (`\"`) is an actual JSON-escaped closing quote unless a bare `"` already
					// ended the outer escaped string earlier on this line (avoid false close inside tail k="...\"...").
					t.escBSMod4 = 0
					t.escSawBS = false
					if t.pendingBareCloseCheck != 0 {
						break
					}
					t.escapedOpen = false
					t.escapedLogfmt = false
					t.resetEscapedAuth(false)
					t.pendingBareCloseCheck = 0
					t.bareCloseTailActive = false
					t.bareCloseTailFailed = false
					t.bareCloseTailHasKV = false
					t.bareCloseTailHasEmptyVal = false
					if matched, isAuth := t.matchOpenEscaped(); matched {
						t.escapedOpen = true
						t.escapedLogfmt = t.inTrustedLogfmtQuote()
						t.authOpenQuote = diagOpenQuoteNone
						t.resetEscapedAuth(isAuth)
						t.escapedRollLen = 0
					}
				default:
					// Bare quote (0 or even backslashes): allow outer fallback close on the first bare
					// quote when followed by optional spaces + '}', ',', ']', EOL, or valid logfmt tail.
					t.escBSMod4 = 0
					t.escSawBS = false
					if t.pendingBareCloseCheck == 0 {
						t.pendingBareCloseCheck = 1
						t.resetEscapedAuth(false)
						if t.escapedLogfmt && t.logfmtPhase == logfmtOuterNeedSpace {
							t.bareCloseTailActive = true
							t.bareCloseTailFailed = false
							t.bareCloseTailHasKV = false
							t.bareCloseTailHasEmptyVal = false
						}
					}
				}
			default:
				t.escBSMod4 = 0
				t.escSawBS = false
			}
		} else if b == '"' && !t.escapedOpen {
			if matched, isAuth := t.matchOpenEscaped(); matched {
				t.escapedOpen = true
				t.escapedLogfmt = t.inTrustedLogfmtQuote()
				t.authOpenQuote = diagOpenQuoteNone
				t.resetEscapedAuth(isAuth)
				t.escBSMod4 = 0
				t.escSawBS = false
				t.pendingBareCloseCheck = 0
				t.bareCloseTailActive = false
				t.bareCloseTailFailed = false
				t.bareCloseTailHasKV = false
				t.bareCloseTailHasEmptyVal = false
				t.escapedRollLen = 0
			}
		}
		if wasInNonLogfmt && !t.inNonLogfmtQuotedOrArray() {
			t.recoverLogfmtAfterNonLogfmtClose(b)
		}
		if t.plainOpen || wasPlainOpen {
			t.topPlainKeyPhase = 0
			t.topPlainKeyKind = overlongKeyMatchNone
			t.topPlainKeyEsc = false
			t.topPlainKey.reset()
		} else if t.topPlainKeyPhase != 0 || b == '"' {
			t.stepTopPlainKeyByte(b)
		}
		if t.escapedOpen || wasEscapedOpen {
			t.topEscKeyPhase = 0
			t.topEscKeyKind = overlongKeyMatchNone
			t.topEscKeyBS = 0
			t.topEscKeySawMultiBS = false
			t.topEscKeyWSBS = false
			t.topEscKey.reset()
		} else if t.topEscKeyPhase != 0 || t.topEscKeyBS != 0 || b == '\\' {
			t.stepTopEscKeyByte(b)
		}
		t.hasPrevByte = true
		t.prevByte = b
		t.lineBytePos++
		i++
	}
}

type overlongBearerPhase uint8

const (
	overlongBearerNone overlongBearerPhase = iota
	overlongBearerIntroWord
	overlongBearerSep
	overlongBearerToken
	overlongBearerFoldGap
	overlongBearerExplicitFoldWS
	overlongBearerExplicitEscCloseWS
)

type overlongHeaderOnlyPhase uint8

const (
	overlongHeaderOnlyNone overlongHeaderOnlyPhase = iota
	overlongHeaderOnlyTrailingWS
	overlongHeaderOnlyTrailingCR
)

type overlongBackslashPhase uint8

const (
	overlongBSNone overlongBackslashPhase = iota
	overlongBSLineStart
	overlongBSSep
	overlongBSToken
	overlongBSFoldGap
	overlongBSIntro
	overlongBSExplicitFoldWS
	overlongBSExplicitEscCloseWS
)

type overlongBearerTracker struct {
	phase                      overlongBearerPhase
	tokenBytes                 int
	minFoldBytes               int
	carry                      string
	hist                       string
	atLineStart                bool
	atIndentOnly               bool
	startPendingBearer         bool
	startPendingBearerFold     bool
	startPendingBearerFoldMin  uint8
	startPendingFoldExplicit   bool
	trackingStartFold          bool
	startFoldCompleted         bool
	startPendingExplicit       bool
	startPendingAuthHeaderOnly bool
	canStartBearer             bool
	canStartPendingBearer      bool
	introExplicit              bool
	sepExplicit                bool
	sepFromCurrentLineIntro    bool
	tokenExplicit              bool
	sepAllowsPendingBearer     bool
	foldGapPendingBearer       bool
	foldGapPendingExplicit     bool
	headerOnlyState            overlongHeaderOnlyPhase
	pendingBS                  overlongBackslashPhase
	pendingBSCount             uint8
	pendingBSMod4              uint8
}

func (t *overlongBearerTracker) reset(pendingBearer, pendingBearerFold bool, pendingBearerFoldMin uint8, pendingExplicitBearer, pendingExplicitAuthHeaderOnly bool) {
	t.phase = overlongBearerNone
	t.tokenBytes = 0
	t.minFoldBytes = 8
	t.carry = ""
	t.hist = ""
	t.atLineStart = true
	t.atIndentOnly = true
	t.startPendingBearer = pendingBearer
	t.startPendingBearerFold = pendingBearerFold
	t.startPendingBearerFoldMin = pendingBearerFoldMin
	t.startPendingFoldExplicit = pendingBearerFold && pendingExplicitBearer
	t.trackingStartFold = false
	t.startFoldCompleted = false
	t.startPendingExplicit = pendingBearer && pendingExplicitBearer
	t.startPendingAuthHeaderOnly = !pendingBearer && !pendingBearerFold && pendingExplicitAuthHeaderOnly
	t.canStartBearer = true
	t.canStartPendingBearer = true
	t.introExplicit = false
	t.sepAllowsPendingBearer = false
	t.sepExplicit = false
	t.sepFromCurrentLineIntro = false
	t.tokenExplicit = false
	t.foldGapPendingBearer = false
	t.foldGapPendingExplicit = false
	t.headerOnlyState = overlongHeaderOnlyNone
	t.pendingBS = overlongBSNone
	t.pendingBSCount = 0
	t.pendingBSMod4 = 0
}

func (t *overlongBearerTracker) canTrackExplicitStartFoldQuoteClose() bool {
	return t.trackingStartFold && !t.startFoldCompleted && t.tokenExplicit && t.tokenBytes > 0
}

func (t *overlongBearerTracker) resetBearerMatchKeepCompleted(keepCompleted bool) {
	if keepCompleted {
		t.startFoldCompleted = true
	}
	t.phase = overlongBearerNone
	t.tokenBytes = 0
	t.minFoldBytes = 8
	t.trackingStartFold = false
	t.introExplicit = false
	t.sepExplicit = false
	t.sepFromCurrentLineIntro = false
	t.tokenExplicit = false
	t.foldGapPendingBearer = false
	t.foldGapPendingExplicit = false
	t.headerOnlyState = overlongHeaderOnlyNone
	t.canStartBearer = true
	t.canStartPendingBearer = true
}

func isExplicitEscapedCloseQuoteDelimByte(b byte) bool {
	return b == '}' || b == ']' || b == ',' || b == '"' || b == '\n'
}

func isPartialPEMBeginPrefix(s string) bool {
	if len(s) == 0 || s[0] != '-' {
		return false
	}
	const prefix = "-----BEGIN "
	for i := 0; i < len(s) && i < len(prefix); i++ {
		if s[i] != prefix[i] {
			return false
		}
	}
	return true
}

func (t *overlongBearerTracker) resetAfterMidLinePEM() {
	completed := t.startFoldCompleted
	t.reset(false, false, 0, false, false)
	t.startFoldCompleted = completed
}

func (t *overlongBearerTracker) explicitAuthHeaderOnlyEligible() bool {
	return (t.headerOnlyState == overlongHeaderOnlyTrailingWS || t.headerOnlyState == overlongHeaderOnlyTrailingCR) &&
		!t.pendingBearerEligible() && !t.foldEligible()
}

func (t *overlongBearerTracker) advanceHeaderOnlyByte(buf string, idx int) {
	b := buf[idx]
	switch {
	case b == ':':
		if isHTTPAuthHeaderPrefixBeforeBearer(overlongBearerPrefixTail(t.hist, buf[:idx+1])) {
			t.headerOnlyState = overlongHeaderOnlyTrailingWS
		} else {
			t.headerOnlyState = overlongHeaderOnlyNone
		}
	case t.headerOnlyState == overlongHeaderOnlyTrailingWS && isHorizontalOrVerticalSpace(b):
		// Preserve header-only state across arbitrary trailing horizontal whitespace.
	case t.headerOnlyState == overlongHeaderOnlyTrailingWS && b == '\r':
		t.headerOnlyState = overlongHeaderOnlyTrailingCR
	default:
		t.headerOnlyState = overlongHeaderOnlyNone
	}
}

func (t *overlongBearerTracker) foldEligible() bool {
	return t.phase == overlongBearerToken && t.tokenBytes >= t.minFoldBytes
}

func (t *overlongBearerTracker) startFoldCompletedEligible() bool {
	return t.startFoldCompleted || (t.trackingStartFold && t.foldEligible())
}

func (t *overlongBearerTracker) activeShortStartFoldRemaining() (bool, uint8) {
	if !t.trackingStartFold || t.startFoldCompletedEligible() {
		return false, 0
	}
	switch t.phase {
	case overlongBearerToken:
		if t.tokenBytes > 0 && t.tokenBytes < t.minFoldBytes {
			return true, uint8(max(1, t.minFoldBytes-t.tokenBytes))
		}
	case overlongBearerIntroWord:
		if t.minFoldBytes > 0 {
			return true, uint8(t.minFoldBytes)
		}
	}
	return false, 0
}

func (t *overlongBearerTracker) activeTrailingShortBearerMin() (bool, uint8) {
	if t.trackingStartFold || t.minFoldBytes <= 0 {
		return false, 0
	}
	switch t.phase {
	case overlongBearerToken:
		if t.tokenBytes > 0 && t.tokenBytes < t.minFoldBytes {
			return true, uint8(t.minFoldBytes - t.tokenBytes)
		}
	case overlongBearerIntroWord:
		if t.minFoldBytes < 8 {
			return true, uint8(t.minFoldBytes)
		}
	}
	return false, 0
}

func (t *overlongBearerTracker) activeTrailingShortBearerExplicit() bool {
	if t.trackingStartFold || t.minFoldBytes <= 0 {
		return false
	}
	switch t.phase {
	case overlongBearerToken:
		return t.tokenBytes > 0 && t.tokenBytes < t.minFoldBytes && t.tokenExplicit
	case overlongBearerIntroWord:
		return t.minFoldBytes < 8 && t.introExplicit
	}
	return false
}

func (t *overlongBearerTracker) foldExplicit() bool {
	return t.phase == overlongBearerToken && t.tokenBytes >= t.minFoldBytes && t.tokenExplicit
}

func (t *overlongBearerTracker) pendingBearerEligible() bool {
	if t.foldEligible() {
		return false
	}
	if t.phase == overlongBearerFoldGap {
		return t.foldGapPendingBearer
	}
	if !t.trackingStartFold && t.phase == overlongBearerSep && t.minFoldBytes == 8 {
		return t.sepAllowsPendingBearer
	}
	return t.phase == overlongBearerIntroWord && t.canStartPendingBearer
}

func (t *overlongBearerTracker) explicitPendingBearerEligible() bool {
	if t.foldEligible() {
		return false
	}
	if t.phase == overlongBearerFoldGap {
		return t.foldGapPendingBearer && t.foldGapPendingExplicit
	}
	if !t.trackingStartFold && t.phase == overlongBearerSep && t.minFoldBytes == 8 {
		return t.sepAllowsPendingBearer && t.sepExplicit
	}
	return t.phase == overlongBearerIntroWord && t.canStartPendingBearer && t.introExplicit
}

func overlongBearerPrefixTail(hist, prefix string) string {
	const maxPrefixBytes = 64
	if len(prefix) >= maxPrefixBytes {
		return prefix[len(prefix)-maxPrefixBytes:]
	}
	need := maxPrefixBytes - len(prefix)
	if len(hist) > need {
		hist = hist[len(hist)-need:]
	}
	return hist + prefix
}

func isHorizontalOrVerticalSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\f' || b == '\v'
}

func isASCIIWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func matchBearerEscapedSepLen(s string, allowNewline bool) int {
	if len(s) < 2 || s[0] != '\\' {
		return 0
	}
	bs := 1
	for bs < len(s) && s[bs] == '\\' {
		bs++
	}
	if bs >= len(s) {
		return 0
	}
	esc := s[bs]
	if esc >= 'A' && esc <= 'Z' {
		esc += 'a' - 'A'
	}
	switch esc {
	case 't', 'f', 'v':
		return bs + 1
	case 'n', 'r':
		if allowNewline {
			return bs + 1
		}
		return 0
	case 'u':
		if bs+4 < len(s) && s[bs+1] == '0' && s[bs+2] == '0' && s[bs+3] == '0' {
			d := s[bs+4]
			if d >= 'A' && d <= 'Z' {
				d += 'a' - 'A'
			}
			switch d {
			case '9', 'b', 'c':
				return bs + 5
			case 'a', 'd':
				if allowNewline {
					return bs + 5
				}
			}
		}
	}
	return 0
}

func matchBearerFoldedNewlinePrefix(s string) int {
	switch {
	case strings.HasPrefix(s, "\r\n"):
		return 2
	case strings.HasPrefix(s, "\n"):
		return 1
	case strings.HasPrefix(s, `\\r\\n`):
		return 6
	case strings.HasPrefix(s, `\\n`):
		return 3
	case strings.HasPrefix(s, `\r\n`):
		return 4
	case strings.HasPrefix(s, `\n`):
		return 2
	case strings.HasPrefix(s, `\u000d\u000a`) || strings.HasPrefix(s, `\u000D\u000A`) ||
		strings.HasPrefix(s, `\u000d\u000A`) || strings.HasPrefix(s, `\u000D\u000a`):
		return 12
	case strings.HasPrefix(s, `\u000a`) || strings.HasPrefix(s, `\u000A`):
		return 6
	default:
		return 0
	}
}

func hasBearerFoldedGapPrefix(s string) bool {
	pos := matchBearerFoldedNewlinePrefix(s)
	if pos == 0 || pos >= len(s) {
		return false
	}
	return isHorizontalOrVerticalSpace(s[pos]) || matchBearerEscapedSepLen(s[pos:], false) > 0
}

func matchBearerIntroSepAt(s string) int {
	if len(s) == 0 {
		return 0
	}
	if isHorizontalOrVerticalSpace(s[0]) || s[0] == '\r' || s[0] == '\n' {
		return 1
	}
	if s[0] == '\\' {
		return matchBearerEscapedSepLen(s, true)
	}
	return 0
}

func hasOnlyTrailingBackslashesToEOL(buf string, start int) bool {
	bsEnd := start
	for bsEnd < len(buf) && buf[bsEnd] == '\\' {
		bsEnd++
	}
	return bsEnd > start && (bsEnd == len(buf) || (bsEnd+1 == len(buf) && buf[bsEnd] == '\r'))
}

func (t *overlongBearerTracker) enterSepFromCurrentLineIntro(explicit bool) {
	t.phase = overlongBearerSep
	t.tokenBytes = 0
	t.minFoldBytes = 8
	t.trackingStartFold = false
	t.atIndentOnly = false
	t.headerOnlyState = overlongHeaderOnlyNone
	t.introExplicit = false
	t.foldGapPendingBearer = false
	t.foldGapPendingExplicit = false
	t.sepAllowsPendingBearer = t.canStartPendingBearer
	t.sepExplicit = t.canStartPendingBearer && explicit
	t.sepFromCurrentLineIntro = true
	t.tokenExplicit = false
	t.canStartBearer = true
	t.canStartPendingBearer = true
}

func (t *overlongBearerTracker) tryConsumeBearerIntro(buf string, i int, allowIntroWordAtEOF, allowFoldedGapIntro, atEOF, flushBeforePEM bool) (int, bool, bool) {
	if !t.canStartBearer || len(buf)-i < 6 || !strings.EqualFold(buf[i:i+6], "Bearer") {
		return i, false, false
	}
	prefixTail := overlongBearerPrefixTail(t.hist, buf[:i])
	explicit := (t.atIndentOnly && t.startPendingAuthHeaderOnly) ||
		t.headerOnlyState == overlongHeaderOnlyTrailingWS ||
		isHTTPAuthHeaderPrefixBeforeBearer(prefixTail) ||
		isLogfmtCredKeyPrefixBeforeBearer(prefixTail)
	if i+6 == len(buf) {
		if !atEOF || !allowIntroWordAtEOF {
			return i, false, false
		}
		if t.trackingStartFold || t.phase == overlongBearerSep || t.phase == overlongBearerToken {
			candBytes := min(8, t.tokenBytes+6)
			if candBytes >= t.minFoldBytes {
				return i, false, false
			}
			t.minFoldBytes -= candBytes
			t.tokenBytes = 0
		} else {
			t.minFoldBytes = 8
			t.tokenBytes = 0
			t.trackingStartFold = false
		}
		t.phase = overlongBearerIntroWord
		t.atIndentOnly = false
		t.headerOnlyState = overlongHeaderOnlyNone
		t.introExplicit = explicit
		t.sepExplicit = false
		t.foldGapPendingBearer = false
		t.foldGapPendingExplicit = false
		return i + 6, true, false
	}
	if !allowFoldedGapIntro {
		if nlLen := matchBearerFoldedNewlinePrefix(buf[i+6:]); nlLen > 0 {
			deferFoldedGap := false
			if !hasBearerFoldedGapPrefix(buf[i+6:]) && !atEOF && !flushBeforePEM {
				afterNL := buf[i+6+nlLen:]
				k := 0
				for k < len(afterNL) && afterNL[k] == '\\' {
					k++
				}
				if k > 0 && (k == len(afterNL) || len(afterNL)-k < 12) {
					deferFoldedGap = true
				}
			}
			if hasBearerFoldedGapPrefix(buf[i+6:]) || deferFoldedGap {
				candBytes := min(8, t.tokenBytes+6)
				t.phase = overlongBearerToken
				t.tokenBytes = candBytes
				t.atIndentOnly = false
				t.headerOnlyState = overlongHeaderOnlyNone
				t.sepExplicit = false
				t.tokenExplicit = t.tokenExplicit || explicit
				t.foldGapPendingBearer = candBytes < t.minFoldBytes && t.canStartPendingBearer
				t.foldGapPendingExplicit = t.foldGapPendingBearer && explicit
				t.canStartBearer = false
				t.canStartPendingBearer = false
				return i + 6, true, false
			}
		}
		if t.phase == overlongBearerFoldGap || t.phase == overlongBearerToken {
			candBytes := min(8, t.tokenBytes+6)
			if candBytes >= t.minFoldBytes && isFoldContinuationBoundary(buf, i+6) {
				t.phase = overlongBearerToken
				t.tokenBytes = candBytes
				t.atIndentOnly = false
				t.headerOnlyState = overlongHeaderOnlyNone
				t.sepExplicit = false
				t.foldGapPendingBearer = false
				t.foldGapPendingExplicit = false
				t.canStartBearer = false
				t.canStartPendingBearer = false
				return i + 6, true, false
			}
		}
	}
	if sepLen := matchBearerIntroSepAt(buf[i+6:]); sepLen > 0 {
		if t.trackingStartFold && min(8, t.tokenBytes+6) >= t.minFoldBytes && isFoldContinuationBoundary(buf, i+6) {
			t.startFoldCompleted = true
		}
		t.enterSepFromCurrentLineIntro(explicit)
		return i + 6 + sepLen, true, false
	}
	if buf[i+6] == '\\' {
		if atEOF && !flushBeforePEM && hasOnlyTrailingBackslashesToEOL(buf, i+6) {
			t.enterSepFromCurrentLineIntro(explicit)
			return len(buf), true, false
		}
		if t.tryDeferBackslashRun(buf, i+6, overlongBSIntro, atEOF, flushBeforePEM) {
			t.introExplicit = explicit
			return len(buf), false, true
		}
	}
	return i, false, false
}

func (t *overlongBearerTracker) feed(data []byte, atEOF bool) {
	t.feedWithLimit(data, atEOF, false)
}

func (t *overlongBearerTracker) feedBeforeMidLinePEM(data []byte) {
	t.feedWithLimit(data, false, true)
}

func (t *overlongBearerTracker) resetFromBackslashFail(phase overlongBackslashPhase) {
	t.phase = overlongBearerNone
	t.headerOnlyState = overlongHeaderOnlyNone
	t.atIndentOnly = false
	t.canStartBearer = true
	t.canStartPendingBearer = true
	t.foldGapPendingBearer = false
	t.foldGapPendingExplicit = false
	switch phase {
	case overlongBSSep:
		t.minFoldBytes = 8
		t.trackingStartFold = false
		t.introExplicit = false
		t.sepExplicit = false
		t.tokenExplicit = false
	case overlongBSToken, overlongBSFoldGap, overlongBSIntro, overlongBSExplicitFoldWS, overlongBSExplicitEscCloseWS:
		t.tokenBytes = 0
		t.minFoldBytes = 8
		t.trackingStartFold = false
		t.introExplicit = false
		t.sepExplicit = false
		t.tokenExplicit = false
	}
}

func (t *overlongBearerTracker) promoteFoldGapPendingToSep() {
	explicit := t.foldGapPendingExplicit
	t.phase = overlongBearerSep
	t.tokenBytes = 0
	t.minFoldBytes = 8
	t.trackingStartFold = false
	t.atIndentOnly = false
	t.headerOnlyState = overlongHeaderOnlyNone
	t.introExplicit = false
	t.foldGapPendingBearer = false
	t.foldGapPendingExplicit = false
	t.sepAllowsPendingBearer = true
	t.sepExplicit = explicit
	t.sepFromCurrentLineIntro = false
	t.tokenExplicit = false
	t.canStartBearer = true
	t.canStartPendingBearer = true
}

func (t *overlongBearerTracker) tryDeferBackslashRun(buf string, i int, phase overlongBackslashPhase, atEOF, flushBeforePEM bool) bool {
	if atEOF || flushBeforePEM || i >= len(buf) || buf[i] != '\\' {
		return false
	}
	j := i + repeatedStringByteRunLen(buf[i:])
	for j < len(buf) && buf[j] == '\\' {
		j++
	}
	if j < len(buf) && len(buf)-j >= 12 {
		return false
	}
	if i > 0 {
		t.hist = overlongBearerPrefixTail(t.hist, buf[:i])
	}
	t.hist = overlongBearerPrefixTail(t.hist, "\\")
	t.pendingBS = phase
	t.pendingBSCount = uint8(min(3, j-i))
	t.pendingBSMod4 = uint8((j - i) & 3)
	if j < len(buf) {
		t.carry = buf[j:]
	}
	return true
}

func (t *overlongBearerTracker) resolvePendingBackslash(buf string, atEOF, flushBeforePEM bool) (nextIdx int, stopped bool) {
	phase := t.pendingBS
	j := 0
	if len(buf) > 0 && buf[0] == '\\' {
		j = repeatedStringByteRunLen(buf)
	}
	for j < len(buf) && buf[j] == '\\' {
		j++
	}
	totalBS := min(3, int(t.pendingBSCount)+j)
	bsMod4 := uint8((int(t.pendingBSMod4) + j) & 3)
	if j == len(buf) || (!atEOF && !flushBeforePEM && len(buf)-j < 12) {
		if !atEOF && !flushBeforePEM {
			t.hist = overlongBearerPrefixTail(t.hist, "\\")
			t.pendingBSCount = uint8(totalBS)
			t.pendingBSMod4 = bsMod4
			if j < len(buf) {
				t.carry = buf[j:]
			}
			return 0, true
		}
		t.pendingBS = overlongBSNone
		t.pendingBSCount = 0
		t.pendingBSMod4 = 0
		if atEOF && !flushBeforePEM && j == len(buf) {
			switch phase {
			case overlongBSSep:
				if t.sepFromCurrentLineIntro && !t.trackingStartFold && t.minFoldBytes == 8 {
					return len(buf), false
				}
			case overlongBSIntro:
				t.enterSepFromCurrentLineIntro(t.introExplicit)
				return len(buf), false
			}
		}
		t.resetFromBackslashFail(phase)
		return len(buf), false
	}
	t.pendingBS = overlongBSNone
	t.pendingBSCount = 0
	t.pendingBSMod4 = 0
	var scratch [13]byte
	scratch[0] = '\\'
	n := copy(scratch[1:], buf[j:])
	tailSample := string(scratch[:1+n])
	escNonNL := matchBearerEscapedSepLen(tailSample, false)
	switch phase {
	case overlongBSLineStart:
		t.atLineStart = false
		switch {
		case t.startPendingBearerFold && escNonNL > 0:
			t.phase = overlongBearerSep
			t.minFoldBytes = max(1, int(t.startPendingBearerFoldMin))
			t.trackingStartFold = true
			t.sepAllowsPendingBearer = false
			t.sepExplicit = t.startPendingFoldExplicit
			t.tokenExplicit = false
			return j + escNonNL - 1, false
		case t.startPendingBearer:
			if escAllowNL := matchBearerEscapedSepLen(tailSample, true); escAllowNL > 0 {
				t.phase = overlongBearerSep
				t.minFoldBytes = 8
				t.sepAllowsPendingBearer = true
				t.sepExplicit = t.startPendingExplicit
				t.sepFromCurrentLineIntro = false
				t.headerOnlyState = overlongHeaderOnlyNone
				t.canStartBearer = true
				t.canStartPendingBearer = true
				return j + escAllowNL - 1, false
			}
		}
	case overlongBSSep:
		allowNL := !t.trackingStartFold && t.minFoldBytes == 8
		if t.sepFromCurrentLineIntro && allowNL && atEOF && !flushBeforePEM && j+1 == len(buf) && buf[j] == '\r' {
			return len(buf), false
		}
		escLen := escNonNL
		if allowNL {
			escLen = matchBearerEscapedSepLen(tailSample, true)
		}
		if escLen > 0 {
			t.headerOnlyState = overlongHeaderOnlyNone
			t.canStartBearer = true
			t.canStartPendingBearer = true
			return j + escLen - 1, false
		}
	case overlongBSToken:
		if t.trackingStartFold && t.tokenBytes >= t.minFoldBytes && isFoldContinuationBoundary(tailSample, 0) {
			t.startFoldCompleted = true
		}
		if t.canTrackExplicitStartFoldQuoteClose() {
			if j < len(buf) && buf[j] == '"' {
				if bsMod4%2 == 0 {
					t.resetBearerMatchKeepCompleted(true)
					return j + 1, false
				}
				if bsMod4 == 1 {
					t.phase = overlongBearerExplicitEscCloseWS
					return j + 1, false
				}
			}
			if escNonNL > 0 {
				t.phase = overlongBearerExplicitFoldWS
				t.headerOnlyState = overlongHeaderOnlyNone
				t.canStartBearer = true
				t.canStartPendingBearer = true
				return j + escNonNL - 1, false
			}
		}
	case overlongBSExplicitFoldWS:
		if t.canTrackExplicitStartFoldQuoteClose() {
			if j < len(buf) && buf[j] == '"' {
				if bsMod4%2 == 0 {
					t.resetBearerMatchKeepCompleted(true)
					return j + 1, false
				}
				if bsMod4 == 1 {
					t.phase = overlongBearerExplicitEscCloseWS
					return j + 1, false
				}
			}
			if escNonNL > 0 {
				t.headerOnlyState = overlongHeaderOnlyNone
				t.canStartBearer = true
				t.canStartPendingBearer = true
				return j + escNonNL - 1, false
			}
		}
	case overlongBSExplicitEscCloseWS:
		if escNonNL > 0 {
			return j + escNonNL - 1, false
		}
		if totalBS <= 2 {
			var nlScratch [14]byte
			nlScratch[0] = '\\'
			if totalBS == 2 {
				nlScratch[1] = '\\'
			}
			m := copy(nlScratch[totalBS:], buf[j:])
			if nlLen := matchBearerFoldedNewlinePrefix(string(nlScratch[:totalBS+m])); nlLen > 0 {
				t.resetBearerMatchKeepCompleted(true)
				return j + nlLen - totalBS, false
			}
		}
	case overlongBSFoldGap:
		if escNonNL > 0 {
			t.headerOnlyState = overlongHeaderOnlyNone
			t.canStartBearer = true
			t.canStartPendingBearer = true
			return j + escNonNL - 1, false
		}
		if t.foldGapPendingBearer {
			if escAllowNL := matchBearerEscapedSepLen(tailSample, true); escAllowNL > 0 {
				t.promoteFoldGapPendingToSep()
				return j + escAllowNL - 1, false
			}
		}
	case overlongBSIntro:
		if t.phase == overlongBearerFoldGap || t.phase == overlongBearerToken {
			candBytes := min(8, t.tokenBytes+6)
			if candBytes >= t.minFoldBytes && isFoldContinuationBoundary(tailSample, 0) {
				escAllowNL := matchBearerEscapedSepLen(tailSample, true)
				if totalBS <= 2 && escNonNL == 0 && escAllowNL > 0 {
					rest := buf[j+escAllowNL-1:]
					hasIndent := len(rest) > 0 && (isHorizontalOrVerticalSpace(rest[0]) || matchBearerEscapedSepLen(rest, false) > 0)
					pairNL := 0
					if !hasIndent && len(rest) > 0 && rest[0] == '\\' {
						isCR := len(tailSample) > 1 && (tailSample[1] == 'r' || tailSample[1] == 'R' ||
							strings.HasPrefix(tailSample[1:], "u000d") || strings.HasPrefix(tailSample[1:], "u000D"))
						if isCR && ((totalBS == 1 && (strings.HasPrefix(rest, `\n`) || strings.HasPrefix(rest, `\u000a`) || strings.HasPrefix(rest, `\u000A`))) ||
							(totalBS == 2 && strings.HasPrefix(rest, `\\n`))) && hasBearerFoldedGapPrefix(rest) {
							pairNL = matchBearerFoldedNewlinePrefix(rest)
						}
					}
					if hasIndent || pairNL > 0 {
						if t.trackingStartFold {
							t.startFoldCompleted = true
						}
						t.phase = overlongBearerFoldGap
						t.tokenBytes = candBytes
						t.headerOnlyState = overlongHeaderOnlyNone
						t.foldGapPendingBearer = false
						t.foldGapPendingExplicit = false
						t.canStartBearer = true
						t.canStartPendingBearer = true
						return j + escAllowNL - 1 + pairNL, false
					}
				}
				if t.trackingStartFold {
					t.startFoldCompleted = true
				}
				t.resetFromBackslashFail(phase)
				if escAllowNL > 0 {
					return j + escAllowNL - 1, false
				}
				return j, false
			}
		}
		if atEOF && !flushBeforePEM && j+1 == len(buf) && buf[j] == '\r' {
			t.enterSepFromCurrentLineIntro(t.introExplicit)
			return len(buf), false
		}
		if escAllowNL := matchBearerEscapedSepLen(tailSample, true); escAllowNL > 0 {
			if t.trackingStartFold && min(8, t.tokenBytes+6) >= t.minFoldBytes && isFoldContinuationBoundary(tailSample, 0) {
				t.startFoldCompleted = true
			}
			t.enterSepFromCurrentLineIntro(t.introExplicit)
			return j + escAllowNL - 1, false
		}
		if t.phase != overlongBearerNone && t.trackingStartFold && min(8, t.tokenBytes+6) >= t.minFoldBytes && isFoldContinuationBoundary(tailSample, 0) {
			t.startFoldCompleted = true
		}
	}
	t.resetFromBackslashFail(phase)
	if escAllowNL := matchBearerEscapedSepLen(tailSample, true); escAllowNL > 0 {
		return j + escAllowNL - 1, false
	}
	return j, false
}

func (t *overlongBearerTracker) feedWithLimit(data []byte, atEOF, flushBeforePEM bool) {
	buf := t.carry + string(data)
	t.carry = ""
	if atEOF && len(buf) > 0 && buf[len(buf)-1] == '\r' {
		buf = buf[:len(buf)-1]
	}
	if !atEOF && !flushBeforePEM && len(buf) <= overlongCarryReserveBytes {
		t.carry = buf
		return
	}
	limit := len(buf)
	if !atEOF && !flushBeforePEM {
		limit = len(buf) - overlongCarryReserveBytes
		for limit > 0 && buf[limit] == '\\' && len(buf)-limit < 128 {
			limit--
		}
		if limit > 0 && buf[limit-1] == '\\' {
			for limit > 0 && buf[limit-1] == '\\' && len(buf)-limit < 128 {
				limit--
			}
		}
	}
	i := 0
	if t.pendingBS != overlongBSNone {
		var stopped bool
		i, stopped = t.resolvePendingBackslash(buf, atEOF, flushBeforePEM)
		if stopped {
			return
		}
	}
	if t.atLineStart && limit > 0 {
		t.atLineStart = false
		if buf[0] == '\\' && (t.startPendingBearerFold || t.startPendingBearer) &&
			t.tryDeferBackslashRun(buf, 0, overlongBSLineStart, atEOF, flushBeforePEM) {
			return
		}
		switch {
		case t.startPendingBearerFold && (isHorizontalOrVerticalSpace(buf[0]) || matchBearerEscapedSepLen(buf, false) > 0):
			t.phase = overlongBearerSep
			t.minFoldBytes = max(1, int(t.startPendingBearerFoldMin))
			t.trackingStartFold = true
			t.sepAllowsPendingBearer = false
			t.sepExplicit = t.startPendingFoldExplicit
			t.tokenExplicit = false
		case t.startPendingBearer:
			t.phase = overlongBearerSep
			t.minFoldBytes = 8
			t.sepAllowsPendingBearer = true
			t.sepExplicit = t.startPendingExplicit
			t.sepFromCurrentLineIntro = false
		}
	}
	nonSkipUntil := 0
	cycleWarmAt := -1
	cycleSnapIdx := -1
	cyclePeriod := 0
	cycleEnd := 0
	var cycleSnap overlongBearerTracker
	for i < limit {
		if cyclePeriod > 0 {
			if i >= cycleEnd {
				cyclePeriod = 0
				cycleWarmAt = -1
				cycleSnapIdx = -1
			} else if cycleSnapIdx < 0 {
				if i >= cycleWarmAt {
					cycleSnap = *t
					cycleSnapIdx = i
				}
			} else if delta := i - cycleSnapIdx; delta > 0 {
				if delta%cyclePeriod == 0 && *t == cycleSnap {
					// Preserve a 64-byte trailing lookahead guard before cycleEnd so multi-byte
					// intro/escape/PEM lookaheads that straddle cycleEnd are always evaluated.
					if safeEnd := cycleEnd - 64; safeEnd > i {
						if remCycles := (safeEnd - i) / delta; remCycles > 0 {
							i += remCycles * delta
							nonSkipUntil = cycleEnd
							cyclePeriod = 0
							cycleWarmAt = -1
							cycleSnapIdx = -1
							continue
						}
					}
					nonSkipUntil = cycleEnd
					cyclePeriod = 0
					cycleWarmAt = -1
					cycleSnapIdx = -1
				} else if delta >= cyclePeriod*8 {
					nonSkipUntil = cycleEnd
					cyclePeriod = 0
					cycleWarmAt = -1
					cycleSnapIdx = -1
				}
			}
		} else if i >= nonSkipUntil && limit-i >= 512 && buf[i] != buf[i+1] {
			if p, run := detectSmallPeriodString(buf[i:limit]); p > 0 {
				if run >= 256+64+p*12 {
					cyclePeriod = p
					cycleWarmAt = i + 160
					cycleSnapIdx = -1
					cycleEnd = i + run
				} else {
					nonSkipUntil = i + run
				}
			}
		}
		if i+16 <= limit {
			c := buf[i]
			if c != '\\' && buf[i+1] == c && buf[i+15] == c {
				if run := repeatedStringByteRunLen(buf[i:limit]); run > 16 {
					// Every phase reaches its steady state within <= 9 identical bytes of c.
					i += run - 10
				}
			}
		}
		switch t.phase {
		case overlongBearerNone:
			if buf[i] == 'b' || buf[i] == 'B' {
				if nextIdx, ok, deferred := t.tryConsumeBearerIntro(buf, i, true, true, atEOF, flushBeforePEM); deferred {
					return
				} else if ok {
					i = nextIdx
					continue
				}
			}
			if buf[i] == '\\' {
				t.atIndentOnly = false
				t.headerOnlyState = overlongHeaderOnlyNone
				if escLen := matchBearerEscapedSepLen(buf[i:], true); escLen > 0 {
					t.canStartBearer = true
					t.canStartPendingBearer = true
					i += escLen
					continue
				}
				t.canStartBearer = true
				t.canStartPendingBearer = true
				i += repeatedStringByteRunLen(buf[i:limit])
				for i < limit && buf[i] == '\\' {
					i++
				}
				continue
			}
			c := buf[i]
			if !isHorizontalOrVerticalSpace(c) {
				t.atIndentOnly = false
			}
			if c == ':' || t.headerOnlyState != overlongHeaderOnlyNone {
				t.advanceHeaderOnlyByte(buf, i)
			}
			t.canStartBearer = !isASCIIWordByte(c)
			t.canStartPendingBearer = !isBearerTokenByte(c) || c == '='
			i++
		case overlongBearerIntroWord:
			if sepLen := matchBearerIntroSepAt(buf[i:]); sepLen > 0 {
				t.enterSepFromCurrentLineIntro(t.introExplicit)
				i += sepLen
				continue
			}
			if buf[i] == '\\' {
				if atEOF && !flushBeforePEM && hasOnlyTrailingBackslashesToEOL(buf, i) {
					t.enterSepFromCurrentLineIntro(t.introExplicit)
					i = len(buf)
					continue
				}
				if t.tryDeferBackslashRun(buf, i, overlongBSIntro, atEOF, flushBeforePEM) {
					return
				}
			}
			t.phase = overlongBearerNone
			t.minFoldBytes = 8
			t.trackingStartFold = false
			t.introExplicit = false
			t.sepExplicit = false
			t.tokenExplicit = false
		case overlongBearerSep:
			if isHorizontalOrVerticalSpace(buf[i]) || (!t.trackingStartFold && t.minFoldBytes == 8 && buf[i] == '\r') {
				t.advanceHeaderOnlyByte(buf, i)
				t.canStartBearer = true
				t.canStartPendingBearer = true
				i++
				continue
			}
			if buf[i] == '\\' {
				if escLen := matchBearerEscapedSepLen(buf[i:], !t.trackingStartFold && t.minFoldBytes == 8); escLen > 0 {
					t.headerOnlyState = overlongHeaderOnlyNone
					t.canStartBearer = true
					t.canStartPendingBearer = true
					i += escLen
					continue
				}
				if t.sepFromCurrentLineIntro && !t.trackingStartFold && t.minFoldBytes == 8 &&
					atEOF && !flushBeforePEM && hasOnlyTrailingBackslashesToEOL(buf, i) {
					i = len(buf)
					continue
				}
				if t.tryDeferBackslashRun(buf, i, overlongBSSep, atEOF, flushBeforePEM) {
					return
				}
			}
			if buf[i] == 'b' || buf[i] == 'B' {
				if nextIdx, ok, deferred := t.tryConsumeBearerIntro(buf, i, true, false, atEOF, flushBeforePEM); deferred {
					return
				} else if ok {
					i = nextIdx
					continue
				}
			}
			if isBearerTokenByte(buf[i]) {
				t.advanceHeaderOnlyByte(buf, i)
				t.phase = overlongBearerToken
				t.tokenBytes = 1
				t.tokenExplicit = t.sepExplicit
				t.sepExplicit = false
				t.canStartBearer = !isASCIIWordByte(buf[i])
				t.canStartPendingBearer = buf[i] == '='
				i++
				continue
			}
			if buf[i] == '\\' {
				t.resetFromBackslashFail(overlongBSSep)
				if escLen := matchBearerEscapedSepLen(buf[i:], true); escLen > 0 {
					i += escLen
					continue
				}
			} else {
				t.phase = overlongBearerNone
				t.minFoldBytes = 8
				t.trackingStartFold = false
				t.sepExplicit = false
				t.tokenExplicit = false
			}
		case overlongBearerToken:
			if buf[i] == 'b' || buf[i] == 'B' {
				if nextIdx, ok, deferred := t.tryConsumeBearerIntro(buf, i, t.canStartPendingBearer, false, atEOF, flushBeforePEM); deferred {
					return
				} else if ok {
					i = nextIdx
					continue
				}
			}
			if isBearerTokenByte(buf[i]) {
				t.advanceHeaderOnlyByte(buf, i)
				if t.tokenBytes < 8 {
					t.tokenBytes++
				}
				t.foldGapPendingBearer = false
				t.foldGapPendingExplicit = false
				t.canStartBearer = !isASCIIWordByte(buf[i])
				t.canStartPendingBearer = buf[i] == '='
				i++
				continue
			}
			if buf[i] == '\\' {
				if nlLen := matchBearerFoldedNewlinePrefix(buf[i:]); nlLen > 0 {
					gapReady := hasBearerFoldedGapPrefix(buf[i:])
					deferGap := !gapReady && t.tryDeferBackslashRun(buf, i+nlLen, overlongBSFoldGap, atEOF, flushBeforePEM)
					if gapReady || deferGap {
						// Every matchBearerFoldedNewlinePrefix arm already satisfies
						// isFoldContinuationBoundary(buf, i), so a completed start-fold
						// remains valid regardless of how a deferred trailing backslash gap resolves.
						if t.trackingStartFold && t.tokenBytes >= t.minFoldBytes {
							t.startFoldCompleted = true
						}
						t.headerOnlyState = overlongHeaderOnlyNone
						t.phase = overlongBearerFoldGap
						t.canStartBearer = true
						// Keep canStartPendingBearer=true so tryConsumeBearerIntro after
						// whitespace/escaped-space sets sepAllowsPendingBearer=true cleanly.
						t.canStartPendingBearer = true
						if deferGap {
							return
						}
						i += nlLen
						continue
					}
					if t.foldGapPendingBearer {
						t.promoteFoldGapPendingToSep()
						i += nlLen
						continue
					}
				} else if t.tryDeferBackslashRun(buf, i, overlongBSToken, atEOF, flushBeforePEM) {
					return
				} else {
					if t.trackingStartFold && t.tokenBytes >= t.minFoldBytes && isFoldContinuationBoundary(buf, i) {
						t.startFoldCompleted = true
					}
					if t.canTrackExplicitStartFoldQuoteClose() {
						k := i
						for k < len(buf) && buf[k] == '\\' {
							k++
						}
						if k < len(buf) && buf[k] == '"' {
							bsMod4 := (k - i) & 3
							if bsMod4%2 == 0 {
								t.resetBearerMatchKeepCompleted(true)
								i = k + 1
								continue
							}
							if bsMod4 == 1 {
								t.phase = overlongBearerExplicitEscCloseWS
								i = k + 1
								continue
							}
						}
						if escLen := matchBearerEscapedSepLen(buf[i:], false); escLen > 0 {
							t.phase = overlongBearerExplicitFoldWS
							t.headerOnlyState = overlongHeaderOnlyNone
							t.canStartBearer = true
							t.canStartPendingBearer = true
							i += escLen
							continue
						}
					}
				}
			}
			if buf[i] != '\\' {
				if t.trackingStartFold && t.tokenBytes >= t.minFoldBytes && isFoldContinuationBoundary(buf, i) {
					t.startFoldCompleted = true
				}
				if t.canTrackExplicitStartFoldQuoteClose() {
					if buf[i] == '"' {
						t.resetBearerMatchKeepCompleted(true)
						i++
						continue
					}
					if isHorizontalOrVerticalSpace(buf[i]) {
						t.phase = overlongBearerExplicitFoldWS
						t.headerOnlyState = overlongHeaderOnlyNone
						t.canStartBearer = true
						t.canStartPendingBearer = true
						i++
						continue
					}
				}
			}
			if t.trackingStartFold && t.tokenBytes >= t.minFoldBytes && isFoldContinuationBoundary(buf, i) {
				t.startFoldCompleted = true
			}
			if buf[i] == '\\' {
				t.resetFromBackslashFail(overlongBSToken)
				if escLen := matchBearerEscapedSepLen(buf[i:], true); escLen > 0 {
					i += escLen
					continue
				}
			} else {
				t.phase = overlongBearerNone
				t.tokenBytes = 0
				t.minFoldBytes = 8
				t.trackingStartFold = false
				t.introExplicit = false
				t.sepExplicit = false
				t.tokenExplicit = false
				t.foldGapPendingBearer = false
				t.foldGapPendingExplicit = false
			}
		case overlongBearerExplicitFoldWS:
			if isHorizontalOrVerticalSpace(buf[i]) {
				i++
				continue
			}
			if buf[i] == '"' {
				t.resetBearerMatchKeepCompleted(true)
				i++
				continue
			}
			if buf[i] == '\\' {
				if escLen := matchBearerEscapedSepLen(buf[i:], false); escLen > 0 {
					i += escLen
					continue
				}
				if t.tryDeferBackslashRun(buf, i, overlongBSExplicitFoldWS, atEOF, flushBeforePEM) {
					return
				}
				k := i
				for k < len(buf) && buf[k] == '\\' {
					k++
				}
				if k < len(buf) && buf[k] == '"' {
					bsMod4 := (k - i) & 3
					if bsMod4%2 == 0 {
						t.resetBearerMatchKeepCompleted(true)
						i = k + 1
						continue
					}
					if bsMod4 == 1 {
						t.phase = overlongBearerExplicitEscCloseWS
						i = k + 1
						continue
					}
				}
				t.resetBearerMatchKeepCompleted(false)
				if escLen := matchBearerEscapedSepLen(buf[i:], true); escLen > 0 {
					i += escLen
				}
				continue
			}
			if flushBeforePEM && buf[i] == '-' && isPartialPEMBeginPrefix(buf[i:]) {
				t.resetBearerMatchKeepCompleted(true)
				i = len(buf)
				continue
			}
			t.resetBearerMatchKeepCompleted(false)
			continue
		case overlongBearerExplicitEscCloseWS:
			if isHorizontalOrVerticalSpace(buf[i]) || buf[i] == '\r' {
				i++
				continue
			}
			if isExplicitEscapedCloseQuoteDelimByte(buf[i]) {
				t.resetBearerMatchKeepCompleted(true)
				continue
			}
			if buf[i] == '\\' {
				if escLen := matchBearerEscapedSepLen(buf[i:], false); escLen > 0 {
					i += escLen
					continue
				}
				if nlLen := matchBearerFoldedNewlinePrefix(buf[i:]); nlLen > 0 {
					t.resetBearerMatchKeepCompleted(true)
					i += nlLen
					continue
				}
				if t.tryDeferBackslashRun(buf, i, overlongBSExplicitEscCloseWS, atEOF, flushBeforePEM) {
					return
				}
				t.resetBearerMatchKeepCompleted(false)
				continue
			}
			t.resetBearerMatchKeepCompleted(false)
			continue
		case overlongBearerFoldGap:
			if isHorizontalOrVerticalSpace(buf[i]) {
				t.advanceHeaderOnlyByte(buf, i)
				t.canStartBearer = true
				t.canStartPendingBearer = true
				i++
				continue
			}
			if buf[i] == '\\' {
				if escLen := matchBearerEscapedSepLen(buf[i:], false); escLen > 0 {
					t.headerOnlyState = overlongHeaderOnlyNone
					t.canStartBearer = true
					t.canStartPendingBearer = true
					i += escLen
					continue
				}
				if t.tryDeferBackslashRun(buf, i, overlongBSFoldGap, atEOF, flushBeforePEM) {
					return
				}
			}
			if t.foldGapPendingBearer {
				if buf[i] == '\r' {
					t.promoteFoldGapPendingToSep()
					i++
					continue
				}
				if buf[i] == '\\' {
					if escLen := matchBearerEscapedSepLen(buf[i:], true); escLen > 0 {
						t.promoteFoldGapPendingToSep()
						i += escLen
						continue
					}
				}
			}
			// Keep allowIntroWordAtEOF=false so a bare "Bearer" after an outer folded
			// gap stays in outer tokenBytes instead of converting into an intro word.
			if buf[i] == 'b' || buf[i] == 'B' {
				if nextIdx, ok, deferred := t.tryConsumeBearerIntro(buf, i, false, false, atEOF, flushBeforePEM); deferred {
					return
				} else if ok {
					i = nextIdx
					continue
				}
			}
			if isBearerTokenByte(buf[i]) {
				t.advanceHeaderOnlyByte(buf, i)
				t.phase = overlongBearerToken
				if t.tokenBytes < 8 {
					t.tokenBytes++
				}
				t.foldGapPendingBearer = false
				t.foldGapPendingExplicit = false
				t.canStartBearer = !isASCIIWordByte(buf[i])
				t.canStartPendingBearer = buf[i] == '='
				i++
				continue
			}
			if buf[i] == '\\' {
				t.resetFromBackslashFail(overlongBSFoldGap)
				if escLen := matchBearerEscapedSepLen(buf[i:], true); escLen > 0 {
					i += escLen
					continue
				}
			} else {
				t.phase = overlongBearerNone
				t.tokenBytes = 0
				t.minFoldBytes = 8
				t.trackingStartFold = false
				t.introExplicit = false
				t.sepExplicit = false
				t.tokenExplicit = false
				t.foldGapPendingBearer = false
				t.foldGapPendingExplicit = false
			}
		}
	}
	if atEOF && t.pendingBS == overlongBSNone && t.phase == overlongBearerExplicitEscCloseWS {
		t.resetBearerMatchKeepCompleted(true)
	}
	if flushBeforePEM && t.pendingBS == overlongBSNone &&
		(t.phase == overlongBearerToken || t.phase == overlongBearerExplicitFoldWS) &&
		t.canTrackExplicitStartFoldQuoteClose() {
		t.resetBearerMatchKeepCompleted(true)
	}
	if i > 0 {
		t.hist = overlongBearerPrefixTail(t.hist, buf[:i])
	}
	if !atEOF && i < len(buf) {
		t.carry = buf[i:]
	}
}

type overlongSpacePhase uint8

const (
	overlongSpaceBase overlongSpacePhase = iota
	overlongSpaceBS
	overlongSpaceU0
	overlongSpaceU1
	overlongSpaceU2
	overlongSpaceU3
	overlongSpaceFail
)

type overlongSpaceOnlyTracker struct {
	phase                overlongSpacePhase
	bsClamped            uint8
	jsonEscFail          bool
	bracketState         uint8 // 0=before '[', 1=after '[' WS/escWS, 2=after '[' non-WS, 3=failed
	bracketEscBS         uint8
	bracketPrefixEscWS   bool
	bracketAfterEscWS    bool
	lastByteWasCR        bool
	bracketTailOverflow  bool
	bracketAfterBytesCap uint16
	bracketTailBytes     uint16
}

func (t *overlongSpaceOnlyTracker) markBracketNonWS(rem int) {
	if t.bracketTailOverflow || int(t.bracketTailBytes)+rem >= maxDroppedPEMTailBytes {
		t.bracketTailOverflow = true
		t.bracketState = 3
		return
	}
	t.bracketTailBytes += uint16(rem)
	t.bracketState = 2
}

func (t *overlongSpaceOnlyTracker) feed(data []byte) {
	if len(data) > 0 {
		t.lastByteWasCR = data[len(data)-1] == '\r'
	}
	if t.phase == overlongSpaceFail && t.bracketState >= 2 {
		if t.bracketState == 2 {
			t.markBracketNonWS(len(data))
		}
		return
	}
	nonSkipUntil := 0
	cycleSnapAt := -1
	cycleCheckAt := -1
	cycleEnd := 0
	cycleStride := 0
	var cycleSnap overlongSpaceOnlyTracker
	for idx := 0; idx < len(data); idx++ {
		if cycleSnapAt >= 0 {
			if idx == cycleSnapAt {
				cycleSnap = *t
				cycleSnapAt = -1
			} else if idx > cycleSnapAt {
				cycleSnapAt = -1
				cycleCheckAt = -1
			}
		} else if cycleCheckAt >= 0 {
			if idx == cycleCheckAt {
				if *t == cycleSnap {
					if remCycles := (cycleEnd - idx) / cycleStride; remCycles > 0 {
						idx += remCycles * cycleStride
						nonSkipUntil = cycleEnd
						cycleCheckAt = -1
						if idx >= len(data) {
							break
						}
					}
				} else {
					nonSkipUntil = cycleEnd
				}
				cycleCheckAt = -1
			} else if idx > cycleCheckAt {
				cycleCheckAt = -1
			}
		}
		if cycleSnapAt < 0 && cycleCheckAt < 0 && idx >= nonSkipUntil && len(data)-idx >= 512 && data[idx] != data[idx+1] {
			if p, run := detectSmallPeriodBytes(data[idx:]); p > 0 {
				warmIn := maxDroppedPEMTailBytes + 16
				stride := p * 4
				if run >= warmIn+2*stride {
					cycleSnapAt = idx + warmIn
					cycleCheckAt = cycleSnapAt + stride
					cycleEnd = idx + run
					cycleStride = stride
				} else {
					nonSkipUntil = idx + run
				}
			}
		}
		b := data[idx]
		if t.phase == overlongSpaceFail {
			if t.bracketState != 1 {
				return
			}
			if t.bracketEscBS == 0 && (b == ' ' || b == '\t') && len(data)-idx >= 16 && data[idx+1] == b && data[idx+15] == b {
				run := repeatedByteRunLen(data[idx:])
				if int(t.bracketTailBytes)+run > maxDroppedPEMTailBytes-1 {
					t.bracketTailBytes = maxDroppedPEMTailBytes - 1
					t.bracketTailOverflow = true
				} else {
					t.bracketTailBytes += uint16(run)
				}
				t.bracketAfterBytesCap = uint16(min(int(t.bracketAfterBytesCap)+run, maxJSONAuthArrayLookbackBytes))
				idx += run - 1
				continue
			}
			if int(t.bracketTailBytes) >= maxDroppedPEMTailBytes-1 {
				t.bracketTailOverflow = true
			} else {
				t.bracketTailBytes++
			}
			if t.bracketEscBS == 1 {
				t.bracketEscBS = 0
				if b == 'n' || b == 'r' || b == 't' {
					t.bracketAfterEscWS = true
					t.bracketAfterBytesCap = uint16(min(int(t.bracketAfterBytesCap)+2, maxJSONAuthArrayLookbackBytes))
					continue
				}
				t.markBracketNonWS(len(data) - idx - 1)
				return
			}
			if isHorizontalOrVerticalSpace(b) || b == '\r' || b == '\n' {
				t.bracketAfterBytesCap = uint16(min(int(t.bracketAfterBytesCap)+1, maxJSONAuthArrayLookbackBytes))
				continue
			}
			if b == '\\' {
				t.bracketEscBS = 1
				continue
			}
			t.markBracketNonWS(len(data) - idx - 1)
			return
		}
		switch t.phase {
		case overlongSpaceFail:
			return
		case overlongSpaceBase:
			if (b == ' ' || b == '\t') && len(data)-idx >= 16 && data[idx+1] == b && data[idx+15] == b {
				idx += repeatedByteRunLen(data[idx:]) - 1
				continue
			}
			if isHorizontalOrVerticalSpace(b) || b == '\r' || b == '\n' {
				continue
			}
			if b == '\\' {
				t.phase = overlongSpaceBS
				t.bsClamped = 1
				continue
			}
			if b == '[' && t.bracketState == 0 {
				t.bracketState = 1
				t.bracketEscBS = 0
				t.bracketAfterEscWS = t.bracketPrefixEscWS
				t.bracketAfterBytesCap = 0
				t.bracketTailBytes = 0
			} else {
				t.bracketState = 3
			}
			t.phase = overlongSpaceFail
			t.jsonEscFail = true
			if t.bracketState != 1 {
				return
			}
		case overlongSpaceBS:
			if b == '\\' {
				t.bsClamped = 2
				t.jsonEscFail = true
				t.bracketState = 3
				continue
			}
			low := b
			if low >= 'A' && low <= 'Z' {
				low += 'a' - 'A'
			}
			switch low {
			case 'n', 'r', 't':
				if t.bsClamped != 1 || b != low {
					t.jsonEscFail = true
					t.bracketState = 3
				} else if t.bracketState == 0 {
					t.bracketPrefixEscWS = true
				}
				t.phase = overlongSpaceBase
				t.bsClamped = 0
			case 'f', 'v':
				t.jsonEscFail = true
				t.bracketState = 3
				t.phase = overlongSpaceBase
				t.bsClamped = 0
			case 'u':
				t.jsonEscFail = true
				t.bracketState = 3
				t.phase = overlongSpaceU0
				t.bsClamped = 0
			default:
				t.bracketState = 3
				t.phase = overlongSpaceFail
				t.jsonEscFail = true
				return
			}
		case overlongSpaceU0:
			if b == '0' {
				t.phase = overlongSpaceU1
			} else {
				t.phase = overlongSpaceFail
				return
			}
		case overlongSpaceU1:
			if b == '0' {
				t.phase = overlongSpaceU2
			} else {
				t.phase = overlongSpaceFail
				return
			}
		case overlongSpaceU2:
			if b == '0' {
				t.phase = overlongSpaceU3
			} else {
				t.phase = overlongSpaceFail
				return
			}
		case overlongSpaceU3:
			low := b
			if low >= 'A' && low <= 'Z' {
				low += 'a' - 'A'
			}
			switch low {
			case '9', 'a', 'b', 'c', 'd':
				t.phase = overlongSpaceBase
			default:
				t.phase = overlongSpaceFail
				return
			}
		}
	}
}

func (t *overlongSpaceOnlyTracker) status() (bearerSepOnly, jsonEscWSOnly bool) {
	if t.phase != overlongSpaceBase {
		return false, false
	}
	return true, !t.jsonEscFail
}

func (t *overlongSpaceOnlyTracker) authArrayContinuation(tail string, sawPEM, entryAllowPlain bool, entryHeaderMode uint8) (pendingAuthArrayState, bool) {
	if !entryAllowPlain && entryHeaderMode == pendingAuthHeaderNone {
		return pendingAuthArrayState{}, false
	}
	switch t.bracketState {
	case 1:
		if sawPEM || t.bracketEscBS != 0 {
			return pendingAuthArrayState{}, false
		}
		afterEscWS := t.bracketPrefixEscWS || t.bracketAfterEscWS
		if entryHeaderMode == pendingAuthHeaderPlainQuotedOnly && afterEscWS {
			return pendingAuthArrayState{}, false
		}
		var openQuoteBS int32
		switch {
		case entryHeaderMode == pendingAuthHeaderEscapedOnly || afterEscWS:
			openQuoteBS = -2
		case entryHeaderMode == pendingAuthHeaderPlainQuotedOnly:
			openQuoteBS = 0
		default:
			openQuoteBS = -1
		}
		return pendingAuthArrayState{
			active:          true,
			distToLastDelim: 0,
			distToEOL:       uint16(min(int(t.bracketAfterBytesCap)+1, maxJSONAuthArrayLookbackBytes)),
			quoteBS:         openQuoteBS,
		}, true
	case 2:
		if t.bracketTailOverflow || int(t.bracketTailBytes) >= maxDroppedPEMTailBytes {
			return pendingAuthArrayState{}, false
		}
		rawLen := len(tail)
		if t.lastByteWasCR {
			rawLen++
		}
		if int(t.bracketTailBytes) >= rawLen {
			return pendingAuthArrayState{}, false
		}
		pos := rawLen - 1 - int(t.bracketTailBytes)
		if pos < 0 || pos >= len(tail) || tail[pos] != '[' {
			return pendingAuthArrayState{}, false
		}
		sub := tail[pos:]
		cleanSub := sub
		if sawPEM {
			pemSpans, stillInPEM := collectPEMLineSpans(sub)
			if stillInPEM {
				return pendingAuthArrayState{}, false
			}
			if len(pemSpans) > 0 {
				cleanSub = applyDiagRedactionSpans(sub, pemSpans)
			}
		}
		eolBytes := 1
		if t.lastByteWasCR {
			eolBytes = 2
		}
		if t.bracketPrefixEscWS {
			if entryHeaderMode == pendingAuthHeaderPlainQuotedOnly {
				return pendingAuthArrayState{}, false
			}
			entryAllowPlain = false
			entryHeaderMode = pendingAuthHeaderEscapedOnly
		}
		return detectContinuationAuthArrayFromPendingHeader(sub, cleanSub, eolBytes, entryAllowPlain, entryHeaderMode)
	}
	return pendingAuthArrayState{}, false
}

type diagPendingShortFoldLine struct {
	metaID int32
	token  string
}

type overlongLinePat struct {
	pat        string
	kmp        []int
	wantPrefix bool
	wantSuffix bool
}

type overlongMultilineSpec struct {
	lines                 []string
	sanitLines            []string
	linePatIDs            []int
	prefixHasNonCredBlock []bool
}

type overlongLineMatchResult struct {
	exactMask  []bool
	prefixMask []bool
	suffixMask []bool
}

type overlongLineMatcherState struct {
	hasPendingCR       bool
	prefixPos          []int
	sawExtraAfter      []bool
	kmpPos             []int
	nonCredBlockPrefix []bool
}

type overlongPreSpecMatch struct {
	firstMetaID      int32
	canCapturePrefix bool
	hasSafePrefix    bool
	safeCleanPrefix  string
}

type overlongPreSpecTracker struct {
	valid  []bool
	active []overlongPreSpecMatch
}

const maxJSONAuthArrayLookbackBytes = 4096

const (
	pendingAuthHeaderNone uint8 = iota
	pendingAuthHeaderEscapedOnly
	pendingAuthHeaderQuotedOnly
	pendingAuthHeaderPlainQuotedOnly
	pendingAuthHeaderDirectToken
	pendingAuthHeaderAfterBlank
	pendingAuthHeaderDirectTokenArray
)

type pendingAuthArrayState struct {
	distToLastDelim uint16
	distToEOL       uint16
	quoteBS         int32
	active          bool
	headerMode      uint8
}

type diagRawLineEntry struct {
	rawLine                    string
	rawWithNL                  string
	cleanLine                  string
	deferShortFoldTok          string
	deferAuthFoldTok           string
	collapsedAppliedSpans      []diagSpan
	quoteBarriersRel           []diagQuoteBarrier
	cleanStart                 int
	cleanEnd                   int
	resolvedShortFoldStart     int
	resolvedShortFoldEnd       int
	collapsedPrefixLen         int
	segID                      int
	pendSecretArray            diagSecretArrayState
	pendCredContainer          diagCredContainerState
	pendNonCredJSON            diagNonCredJSONState
	pendExplicitAuthArray      pendingAuthArrayState
	metaID                     int32
	metaMinID                  int32
	metaMaxID                  int32
	pemMarkerOcc               int32
	pendFoldMin                uint8
	pendQuote                  diagOpenQuoteKind
	pendAuthQuote              diagOpenQuoteKind
	exitQuote                  diagOpenQuoteKind
	inPEM                      bool
	exitInPEM                  bool
	pendBearer                 bool
	pendFold                   bool
	continuedShortFold         bool
	pendExplicitBearer         bool
	pendExplicitAuthHeaderOnly bool
	pendLogfmt                 bool
	suppress                   bool
	trimmedTail                bool
	overlapPreserved           bool
	collapsedIntoNext          bool
	collapsedPrefixContrib     bool
	collapsedAppliedCross      bool
	quoteBarrierAfter          bool
	quoteBarrierKnown          bool
	quoteBarrierLogfmt         bool
	fromRetained               bool
	exitLogfmtKnown            bool
	exitLogfmt                 bool
}

type diagRetainedLineMeta struct {
	cleanStart         int32
	cleanEnd           int32
	minID              int32
	maxID              int32
	pemMarkerOcc       int32
	inPEM              bool
	exitInPEM          bool
	pendQuote          diagOpenQuoteKind
	exitQuote          diagOpenQuoteKind
	collapsedPrefixLen int32
	exitLogfmtKnown    bool
	exitLogfmt         bool
}

type overlongNonCredBlockPat struct {
	pat           string
	kmp           []int
	stringNeutral bool
}
