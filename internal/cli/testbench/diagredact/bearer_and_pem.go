// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"slices"
	"strings"
)

func isBearerTokenByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '.' || b == '_' || b == '~' || b == '+' || b == '/' || b == '=' || b == '-'
}

func skipFoldedBearerIndent(s string) int {
	ws := 0
	for ws < len(s) {
		switch {
		case isHorizontalOrVerticalSpace(s[ws]):
			ws++
		case s[ws] == '\\':
			if escLen := matchBearerEscapedSepLen(s[ws:], false); escLen > 0 {
				ws += escLen
				continue
			}
			return ws
		default:
			return ws
		}
	}
	return ws
}

func matchBearerFoldedGap(s string) int {
	pos := matchBearerFoldedNewlinePrefix(s)
	if pos == 0 {
		return 0
	}
	ws := skipFoldedBearerIndent(s[pos:])
	if ws == 0 {
		return 0
	}
	return pos + ws
}

func isFoldContinuationBoundary(s string, pos int) bool {
	if pos >= len(s) {
		return true
	}
	switch s[pos] {
	case '\r', '\n', '\f', '\v', '"':
		return true
	}
	if s[pos] == '\\' {
		bs := 1
		for pos+bs < len(s) && s[pos+bs] == '\\' {
			bs++
		}
		if pos+bs < len(s) {
			switch s[pos+bs] {
			case '"', 'n', 'r', 'f', 'v':
				return true
			}
			if strings.HasPrefix(s[pos+bs:], "u000") && pos+bs+4 < len(s) {
				switch s[pos+bs+4] {
				case 'a', 'A', 'b', 'B', 'c', 'C', 'd', 'D':
					return true
				}
			}
		}
	}
	return matchBearerFoldedGap(s[pos:]) > 0
}

func applyResolvedShortFoldToTailSegOut(tailSegOut string, segStart int, segMeta []diagRetainedLineMeta, pending []diagPendingShortFoldLine) (string, []diagRetainedLineMeta) {
	type tailPatch struct {
		start    int
		end      int
		absStart int
		absEnd   int
		delta    int
		metaIdx  int
		repl     string
	}
	var patches []tailPatch
	for _, ps := range pending {
		if ps.token == "" {
			continue
		}
		mIdx, found := slices.BinarySearchFunc(segMeta, ps.metaID, func(m diagRetainedLineMeta, id int32) int {
			if m.maxID < id {
				return -1
			}
			if m.minID > id {
				return 1
			}
			return 0
		})
		if !found {
			continue
		}
		m := segMeta[mIdx]
		relStart := int(m.cleanStart) - segStart
		relEnd := int(m.cleanEnd) - segStart
		if relEnd > relStart && relEnd <= len(tailSegOut) && tailSegOut[relEnd-1] == '\n' {
			relEnd--
		}
		if relEnd > relStart && relEnd <= len(tailSegOut) && tailSegOut[relEnd-1] == '\r' {
			relEnd--
		}
		minStart := relStart + int(m.collapsedPrefixLen)
		posStart, patchEnd, ok := matchDiagDeferTokenEnd(tailSegOut, minStart, relEnd, ps.token)
		if !ok {
			continue
		}
		if len(patches) > 0 && (posStart < patches[len(patches)-1].end || mIdx <= patches[len(patches)-1].metaIdx) {
			continue
		}
		repl := replaceDeferTokenPreservingPEM(ps.token)
		patches = append(patches, tailPatch{
			start:    posStart,
			end:      patchEnd,
			absStart: segStart + posStart,
			absEnd:   segStart + patchEnd,
			delta:    len(repl) - (patchEnd - posStart),
			metaIdx:  mIdx,
			repl:     repl,
		})
	}
	if len(patches) == 0 {
		return tailSegOut, segMeta
	}
	var sb strings.Builder
	delta := 0
	minMetaIdx := patches[0].metaIdx
	for _, pt := range patches {
		delta += pt.delta
		if pt.metaIdx < minMetaIdx {
			minMetaIdx = pt.metaIdx
		}
	}
	if growCap := len(tailSegOut) + delta; growCap > 0 {
		sb.Grow(growCap)
	}
	cur := 0
	for _, pt := range patches {
		if pt.start > cur {
			sb.WriteString(tailSegOut[cur:pt.start])
		}
		sb.WriteString(pt.repl)
		cur = pt.end
	}
	if cur < len(tailSegOut) {
		sb.WriteString(tailSegOut[cur:])
	}
	outStr := sb.String()
	outMaxEnd := segStart + len(outStr)
	outMeta := slices.Clone(segMeta)
	shiftPatches := make([]diagFoldShiftPatch, len(patches))
	for i, pt := range patches {
		shiftPatches[i] = diagFoldShiftPatch{
			posStart: pt.absStart,
			posEnd:   pt.absEnd,
			delta:    pt.delta,
		}
	}
	rawShiftStart, rawShiftEnd := buildDiagFoldShiftFuncs(shiftPatches)
	shiftStartPos := func(oldPos int) int {
		return min(outMaxEnd, max(segStart, rawShiftStart(oldPos)))
	}
	shiftEndPos := func(oldPos int) int {
		return min(outMaxEnd, max(segStart, rawShiftEnd(oldPos)))
	}
	for i := minMetaIdx; i < len(outMeta); i++ {
		shiftedStart := shiftStartPos(int(outMeta[i].cleanStart))
		shiftedEnd := max(shiftedStart, shiftEndPos(int(outMeta[i].cleanEnd)))
		outMeta[i].cleanStart = int32(shiftedStart)
		outMeta[i].cleanEnd = int32(shiftedEnd)
	}
	return outStr, outMeta
}

func scanBearerTokenSpanFrom(raw string, tokStart int) (diagSpan, int, bool) {
	return scanBearerTokenSpanMinBytes(raw, tokStart, 8)
}

func scanBearerTokenSpanMinBytes(raw string, tokStart, minTokenBytes int) (diagSpan, int, bool) {
	sp, end, _, ok := scanBearerTokenSpanMinBytesWithLen(raw, tokStart, minTokenBytes)
	return sp, end, ok
}

func isValidEscapedBearerCloseQuoteSuffix(rest string) bool {
	k := 0
	for k < len(rest) {
		if isHorizontalOrVerticalSpace(rest[k]) || rest[k] == '\r' {
			k++
			continue
		}
		if escLen := matchBearerEscapedSepLen(rest[k:], false); escLen > 0 {
			k += escLen
			continue
		}
		break
	}
	if k >= len(rest) {
		return true
	}
	return isExplicitEscapedCloseQuoteDelimByte(rest[k]) || matchBearerFoldedNewlinePrefix(rest[k:]) > 0
}

func hasExplicitFoldedBearerCloseQuoteTrailer(s string, pos int) bool {
	p := pos
	for p < len(s) {
		if isHorizontalOrVerticalSpace(s[p]) {
			p++
			continue
		}
		if escLen := matchBearerEscapedSepLen(s[p:], false); escLen > 0 {
			p += escLen
			continue
		}
		break
	}
	if p >= len(s) {
		return false
	}
	q := p
	for q < len(s) && s[q] == '\\' {
		q++
	}
	if q >= len(s) || s[q] != '"' {
		return false
	}
	bs := q - p
	if bs%2 == 1 {
		return bs%4 == 1 && isValidEscapedBearerCloseQuoteSuffix(s[q+1:])
	}
	return true
}

func hasHorizontalSpaceToPEMBegin(s string, pos int) bool {
	p := pos
	for p < len(s) && isHorizontalOrVerticalSpace(s[p]) {
		p++
	}
	if p >= len(s) || s[p] != '-' || len(s)-p < len("-----BEGIN PRIVATE KEY-----") {
		return false
	}
	loc := reDiagPEMBegin.FindStringIndex(s[p:])
	return loc != nil && loc[0] == 0
}

func scanBearerTokenSpanMinBytesWithLen(raw string, tokStart, minTokenBytes int) (diagSpan, int, int, bool) {
	return scanBearerTokenSpanMinBytesWithLenOpts(raw, tokStart, minTokenBytes, false)
}

func scanBearerTokenSpanMinBytesWithLenOpts(raw string, tokStart, minTokenBytes int, allowExplicitCloseQuote bool) (diagSpan, int, int, bool) {
	if tokStart >= len(raw) {
		return diagSpan{}, tokStart, 0, false
	}
	tok1End := tokStart
	for tok1End < len(raw) && isBearerTokenByte(raw[tok1End]) {
		tok1End++
	}
	if tok1End == tokStart {
		return diagSpan{}, tokStart, 0, false
	}
	curEnd := tok1End
	tokenBytes := tok1End - tokStart
	for curEnd < len(raw) && isFoldContinuationBoundary(raw, curEnd) {
		gap := matchBearerFoldedGap(raw[curEnd:])
		if gap == 0 {
			break
		}
		segStart := curEnd + gap
		segEnd := segStart
		for segEnd < len(raw) && isBearerTokenByte(raw[segEnd]) {
			segEnd++
		}
		if segEnd == segStart {
			break
		}
		if !isFoldContinuationBoundary(raw, segEnd) {
			if hasHorizontalSpaceToPEMBegin(raw, segEnd) || (allowExplicitCloseQuote && hasExplicitFoldedBearerCloseQuoteTrailer(raw, segEnd)) {
				tokenBytes += segEnd - segStart
				curEnd = segEnd
			}
			break
		}
		tokenBytes += segEnd - segStart
		curEnd = segEnd
	}
	if tokenBytes >= minTokenBytes {
		return diagSpan{
			start: tokStart,
			end:   curEnd,
			kind:  diagSpanCred,
			repl:  "[REDACTED]",
		}, curEnd, tokenBytes, true
	}
	return diagSpan{}, tokStart, 0, false
}

func scanExplicitFoldedBearerEndWithCheck(s string, tokStart int) (int, bool) {
	if sp, end, _, ok := scanBearerTokenSpanMinBytesWithLenOpts(s, tokStart, 1, true); ok &&
		sp.end > tokStart && (hasHorizontalSpaceToPEMBegin(s, end) || hasExplicitFoldedBearerCloseQuoteTrailer(s, end)) {
		return end, true
	}
	if tokEnd := scanSingleBearerTokenEnd(s, tokStart); tokEnd > tokStart &&
		isShortExplicitBearerEndTrailer(s, tokEnd) {
		return tokEnd, true
	}
	return 0, false
}

func hasBearerWordFoldASCII(s string, pos int) bool {
	return pos+6 <= len(s) &&
		(s[pos]|0x20) == 'b' &&
		(s[pos+1]|0x20) == 'e' &&
		(s[pos+2]|0x20) == 'a' &&
		(s[pos+3]|0x20) == 'r' &&
		(s[pos+4]|0x20) == 'e' &&
		(s[pos+5]|0x20) == 'r'
}

func hasBearerIntroLeftBoundary(s string, bStart int) bool {
	if bStart == 0 {
		return true
	}
	prev := s[bStart-1]
	if !isASCIIWordByte(prev) {
		return true
	}
	lowPrev := prev
	if lowPrev >= 'A' && lowPrev <= 'Z' {
		lowPrev += 'a' - 'A'
	}
	switch lowPrev {
	case 'n', 'r', 't', 'f', 'v':
		return bStart >= 2 && s[bStart-2] == '\\'
	case '9', 'a', 'b', 'c', 'd':
		return bStart >= 6 && s[bStart-6] == '\\' && hasSuffixEqualFoldASCII(s, bStart-1, "u000")
	default:
		return false
	}
}

func consumeBearerIntroSepEnd(s string, p int) int {
	sawRawNL := false
	for p < len(s) {
		ch := s[p]
		if isHorizontalOrVerticalSpace(ch) || ch == '\r' {
			p++
			continue
		}
		if ch == '\n' {
			sawRawNL = true
			p++
			continue
		}
		if ch == '\\' {
			if escLen := matchBearerEscapedSepLen(s[p:], true); escLen > 0 {
				p += escLen
				continue
			}
			if !sawRawNL {
				bsEnd := p
				for bsEnd < len(s) && s[bsEnd] == '\\' {
					bsEnd++
				}
				if (bsEnd < len(s) && s[bsEnd] == '\n') || (bsEnd+1 < len(s) && s[bsEnd] == '\r' && s[bsEnd+1] == '\n') {
					p = bsEnd
					continue
				}
			}
		}
		break
	}
	return p
}

func matchBearerIntroAt(s string, pos int) (tokStart int, ok bool) {
	if !hasBearerWordFoldASCII(s, pos) {
		return 0, false
	}
	tokStart = consumeBearerIntroSepEnd(s, pos+6)
	if tokStart <= pos+6 {
		return 0, false
	}
	return tokStart, true
}

type bearerIntroScanner struct {
	s        string
	pos      int
	nextLow  int
	nextHigh int
}

func newBearerIntroScanner(s string) bearerIntroScanner {
	return bearerIntroScanner{s: s, nextLow: -2, nextHigh: -2}
}

func (sc *bearerIntroScanner) next() (bStart, tokStart int, ok bool) {
	for sc.pos+6 < len(sc.s) {
		if sc.nextLow != -1 && sc.nextLow < sc.pos {
			if rel := strings.IndexByte(sc.s[sc.pos:], 'b'); rel >= 0 {
				sc.nextLow = sc.pos + rel
			} else {
				sc.nextLow = -1
			}
		}
		if sc.nextHigh != -1 && sc.nextHigh < sc.pos {
			if rel := strings.IndexByte(sc.s[sc.pos:], 'B'); rel >= 0 {
				sc.nextHigh = sc.pos + rel
			} else {
				sc.nextHigh = -1
			}
		}
		var cand int
		switch {
		case sc.nextLow >= 0 && sc.nextHigh >= 0:
			cand = min(sc.nextLow, sc.nextHigh)
		case sc.nextLow >= 0:
			cand = sc.nextLow
		case sc.nextHigh >= 0:
			cand = sc.nextHigh
		default:
			sc.pos = len(sc.s)
			return 0, 0, false
		}
		if cand+6 >= len(sc.s) {
			sc.pos = len(sc.s)
			return 0, 0, false
		}
		if hasBearerWordFoldASCII(sc.s, cand) && hasBearerIntroLeftBoundary(sc.s, cand) {
			if tokEnd := consumeBearerIntroSepEnd(sc.s, cand+6); tokEnd > cand+6 {
				sc.pos = tokEnd
				return cand, tokEnd, true
			}
		}
		sc.pos = cand + 1
	}
	return 0, 0, false
}

func collectPendingExplicitBearerSpans(
	pendingTrim string,
	inPEMBlock, pendingBearer, pendingExplicitBearer, pendingExplicitAuthHeaderOnly bool,
	pendingQuotedSecret diagOpenQuoteKind,
) []diagSpan {
	return collectPendingExplicitBearerSpansWithAuthArray(
		pendingTrim,
		inPEMBlock, pendingBearer, pendingExplicitBearer, pendingExplicitAuthHeaderOnly, pendingAuthArrayState{},
		pendingQuotedSecret,
	)
}

func collectPendingExplicitBearerSpansWithAuthArray(
	pendingTrim string,
	inPEMBlock, pendingBearer, pendingExplicitBearer, pendingExplicitAuthHeaderOnly bool,
	pendingExplicitAuthArray pendingAuthArrayState,
	pendingQuotedSecret diagOpenQuoteKind,
) []diagSpan {
	if pendingTrim == "" {
		return nil
	}
	slice := pendingTrim
	baseOff := 0
	if inPEMBlock {
		endLoc := reDiagPEMEnd.FindStringIndex(pendingTrim)
		if endLoc == nil || endLoc[1] >= len(pendingTrim) {
			return nil
		}
		baseOff = endLoc[1]
		slice = pendingTrim[baseOff:]
	}
	var out []diagSpan
	if !inPEMBlock && pendingBearer && pendingExplicitBearer && pendingQuotedSecret == diagOpenQuoteNone {
		const bearerPrefix = "Bearer\n"
		combined := bearerPrefix + slice
		if tokStart, ok := matchBearerIntroAt(combined, 0); ok {
			if tokEnd, ok := scanExplicitFoldedBearerEndWithCheck(combined, tokStart); ok && tokEnd > len(bearerPrefix) {
				out = append(out, diagSpan{
					start: baseOff + max(0, tokStart-len(bearerPrefix)),
					end:   baseOff + tokEnd - len(bearerPrefix),
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
		}
	}
	if !inPEMBlock && !pendingBearer && (pendingExplicitAuthHeaderOnly || pendingExplicitAuthArray.active || pendingExplicitAuthArray.headerMode != pendingAuthHeaderNone) && pendingQuotedSecret == diagOpenQuoteNone {
		out = append(out, collectFoldedAuthHeaderBearerSpansWithMode(slice, baseOff, pendingExplicitAuthHeaderOnly, pendingExplicitAuthArray)...)
	}
	if strings.IndexByte(slice, 'b') < 0 && strings.IndexByte(slice, 'B') < 0 {
		return out
	}
	for sc := newBearerIntroScanner(slice); ; {
		bStart, tokStart, ok := sc.next()
		if !ok {
			break
		}
		if bStart > 0 && isHTTPAuthHeaderPrefixBeforeBearer(slice[:bStart]) && tokStart < len(slice) {
			if tokEnd, ok := scanExplicitFoldedBearerEndWithCheck(slice, tokStart); ok {
				out = append(out, diagSpan{
					start: baseOff + tokStart,
					end:   baseOff + tokEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
				sc.pos = tokEnd
			}
		}
	}
	return out
}

func isPendingExplicitBearerHeaderLine(tail, clean string) bool {
	for _, candidate := range []string{clean, tail} {
		if candidate == "" || (strings.IndexByte(candidate, 'b') < 0 && strings.IndexByte(candidate, 'B') < 0) {
			continue
		}
		if m := reDiagPendingBearerLine.FindStringSubmatchIndex(candidate); len(m) >= 4 {
			bStart := m[2]
			if bStart > 0 && (isHTTPAuthHeaderPrefixBeforeBearer(candidate[:bStart]) || isLogfmtCredKeyPrefixBeforeBearer(candidate[:bStart])) {
				return true
			}
		}
	}
	return false
}

func isJSONEscapedQuoteBS(bs int) bool {
	return bs > 0 && (bs&(bs+1)) == 0
}

func authArrayQuoteMatches(expectedQuoteBS, actualQuoteBS int) bool {
	switch expectedQuoteBS {
	case -1:
		return true
	case -2:
		return isJSONEscapedQuoteBS(actualQuoteBS)
	default:
		return actualQuoteBS == expectedQuoteBS
	}
}

func findPendingExplicitAuthArrayCommaBracket(trimmed string) (bracketIdx, valQuoteBS int, ok bool) {
	if !strings.ContainsRune(trimmed, '[') || len(trimmed) < 2 || trimmed[len(trimmed)-1] != ',' {
		return -1, -1, false
	}
	elemEnd := trimRightJSONWhitespaceEndFrom(trimmed, len(trimmed)-1, 0, true)
	if elemEnd <= 0 || trimmed[elemEnd-1] != '"' {
		return -1, -1, false
	}
	bsClose := countBackslashesBefore(trimmed, elemEnd-1)
	if len(trimmed)-(elemEnd-1) >= maxJSONAuthArrayLookbackBytes || bsClose >= maxJSONAuthArrayLookbackBytes {
		return -1, -1, false
	}
	var candBS [13]int
	candCount := 0
	if bsClose%2 == 0 {
		candBS[candCount] = 0
		candCount++
	} else {
		for d := 1; d <= bsClose && candCount < len(candBS); d = 2*d + 1 {
			if d == bsClose || classifyJSONEscapedQuoteBS(bsClose, d) == jsonEscapedQuoteClose {
				candBS[candCount] = d
				candCount++
			}
		}
	}
	for _, bs := range candBS[:candCount] {
		probeSuffix := `"`
		if bs > 0 {
			probeSuffix = strings.Repeat(`\`, bs) + `"`
		}
		matched, bIdx := isHTTPAuthHeaderPrefixBeforeBearerWithBracket(trimmed + probeSuffix)
		if matched && bIdx >= 0 && len(trimmed)-(bIdx+1) < maxJSONAuthArrayLookbackBytes {
			return bIdx, bs, true
		}
	}
	return -1, -1, false
}

func classifyAuthArrayOpenBracketPrefix(beforeBracket string, escapedWS bool) (quoteBS int, ok bool) {
	if len(beforeBracket) < 2 || (beforeBracket[len(beforeBracket)-1] != ':' && beforeBracket[len(beforeBracket)-1] != '=') {
		return -1, false
	}
	if isHTTPAuthHeaderPrefixBeforeBearer(beforeBracket) {
		if escapedWS {
			return -2, true
		}
		return -1, true
	}
	if beforeBracket[len(beforeBracket)-1] == '=' {
		hasPlain := !escapedWS && isHTTPAuthHeaderPrefixBeforeBearer(beforeBracket+`"`)
		hasEscaped := isHTTPAuthHeaderPrefixBeforeBearer(beforeBracket + `\"`)
		switch {
		case hasPlain && hasEscaped:
			return -1, true
		case hasPlain:
			return 0, true
		case hasEscaped:
			return -2, true
		}
	}
	return -1, false
}

func isDirectTokenColonAuthHeaderPrefix(trimmed string) bool {
	if len(trimmed) < 2 || trimmed[len(trimmed)-1] != ':' {
		return false
	}
	colonIdx := len(trimmed) - 1
	var keyLen int
	switch {
	case hasSuffixEqualFoldASCII(trimmed, colonIdx, "x-goog-iap-jwt-assertion"):
		keyLen = len("x-goog-iap-jwt-assertion")
	case hasSuffixEqualFoldASCII(trimmed, colonIdx, "x_goog_iap_jwt_assertion"):
		keyLen = len("x_goog_iap_jwt_assertion")
	case hasSuffixEqualFoldASCII(trimmed, colonIdx, "iap-jwt-assertion"):
		keyLen = len("iap-jwt-assertion")
	case hasSuffixEqualFoldASCII(trimmed, colonIdx, "iap_jwt_assertion"):
		keyLen = len("iap_jwt_assertion")
	case hasSuffixEqualFoldASCII(trimmed, colonIdx, "x-api-key"):
		keyLen = len("x-api-key")
	case hasSuffixEqualFoldASCII(trimmed, colonIdx, "x_api_key"):
		keyLen = len("x_api_key")
	case hasSuffixEqualFoldASCII(trimmed, colonIdx, "x-goog-api-key"):
		keyLen = len("x-goog-api-key")
	case hasSuffixEqualFoldASCII(trimmed, colonIdx, "x_goog_api_key"):
		keyLen = len("x_goog_api_key")
	default:
		return false
	}
	keyStart := colonIdx - keyLen
	if keyStart > 0 {
		prev := trimmed[keyStart-1]
		if isASCIIWordByte(prev) || prev == '-' || prev == '_' {
			return false
		}
	}
	return true
}

func classifyExplicitAuthHeaderOrArrayOpener(candidate string) (headerOnly bool, headerMode uint8, bracketIdx, trimmedLen, quoteBS int, isArray bool) {
	trimmed := strings.TrimRight(candidate, " \t\v\f\r")
	if len(trimmed) < 2 {
		return false, pendingAuthHeaderNone, -1, 0, -1, false
	}
	switch trimmed[len(trimmed)-1] {
	case ':':
		if isHTTPAuthHeaderPrefixBeforeBearer(trimmed) {
			return true, pendingAuthHeaderNone, -1, len(trimmed), -1, false
		}
		if isDirectTokenColonAuthHeaderPrefix(trimmed) {
			return false, pendingAuthHeaderDirectToken, -1, len(trimmed), -1, false
		}
	case '=':
		if isHTTPAuthHeaderPrefixBeforeBearer(trimmed) {
			return false, pendingAuthHeaderQuotedOnly, -1, len(trimmed), -1, false
		}
		hasPlain := isHTTPAuthHeaderPrefixBeforeBearer(trimmed + `"`)
		hasEscaped := isHTTPAuthHeaderPrefixBeforeBearer(trimmed + `\"`)
		switch {
		case hasPlain && hasEscaped:
			return false, pendingAuthHeaderQuotedOnly, -1, len(trimmed), -1, false
		case hasPlain:
			return false, pendingAuthHeaderPlainQuotedOnly, -1, len(trimmed), -1, false
		case hasEscaped:
			return false, pendingAuthHeaderEscapedOnly, -1, len(trimmed), -1, false
		}
	case '[':
		beforeBracketRaw := strings.TrimRight(trimmed[:len(trimmed)-1], " \t\v\f\r")
		if qBS, ok := classifyAuthArrayOpenBracketPrefix(beforeBracketRaw, false); ok {
			return false, pendingAuthHeaderNone, len(trimmed) - 1, len(trimmed), qBS, true
		}
		beforeBracketEsc := trimRightJSONWhitespaceEndFrom(trimmed, len(trimmed)-1, 0, true)
		if beforeBracketEsc < len(beforeBracketRaw) {
			if qBS, ok := classifyAuthArrayOpenBracketPrefix(trimmed[:beforeBracketEsc], true); ok {
				return false, pendingAuthHeaderNone, len(trimmed) - 1, len(trimmed), qBS, true
			}
		}
	case ',':
		if bIdx, qBS, ok := findPendingExplicitAuthArrayCommaBracket(trimmed); ok {
			return false, pendingAuthHeaderNone, bIdx, len(trimmed), qBS, true
		}
	default:
		escEnd := trimRightJSONWhitespaceEndFrom(trimmed, len(trimmed), 0, true)
		if escEnd < len(trimmed) && escEnd >= 2 {
			switch trimmed[escEnd-1] {
			case ':', '=':
				hdr := trimmed[:escEnd]
				if isHTTPAuthHeaderPrefixBeforeBearer(hdr) || (trimmed[escEnd-1] == '=' && isHTTPAuthHeaderPrefixBeforeBearer(hdr+`\"`)) {
					return false, pendingAuthHeaderEscapedOnly, -1, escEnd, -1, false
				}
			case '[':
				beforeBracketEsc := trimRightJSONWhitespaceEndFrom(trimmed, escEnd-1, 0, true)
				if qBS, ok := classifyAuthArrayOpenBracketPrefix(trimmed[:beforeBracketEsc], true); ok {
					return false, pendingAuthHeaderNone, escEnd - 1, escEnd, qBS, true
				}
			case ',':
				if bIdx, qBS, ok := findPendingExplicitAuthArrayCommaBracket(trimmed[:escEnd]); ok && qBS > 0 {
					return false, pendingAuthHeaderNone, bIdx, escEnd, qBS, true
				}
			}
		}
	}
	return false, pendingAuthHeaderNone, -1, 0, -1, false
}

func detectPendingExplicitAuthHeaderAndArrayState(tail, clean string, eolBytes int) (headerOnly bool, arr pendingAuthArrayState) {
	for _, candidate := range []string{clean, tail} {
		if candidate == "" {
			continue
		}
		isHdr, hMode, bIdx, tLen, qBS, isArr := classifyExplicitAuthHeaderOrArrayOpener(candidate)
		if isHdr {
			return true, pendingAuthArrayState{}
		}
		if hMode != pendingAuthHeaderNone {
			return false, pendingAuthArrayState{headerMode: hMode}
		}
		if !isArr {
			continue
		}
		// Measure byte distances from raw tail when it also classifies as the array opener,
		// matching direct span offsets across lines containing earlier redacted values.
		offCand := candidate
		if tail != "" && tail != candidate {
			if _, _, tailBIdx, tailTLen, tailQBS, tailArr := classifyExplicitAuthHeaderOrArrayOpener(tail); tailArr {
				offCand = tail
				bIdx = tailBIdx
				tLen = tailTLen
				qBS = tailQBS
			}
		}
		distToDelim := tLen - (bIdx + 1)
		if distToDelim >= maxJSONAuthArrayLookbackBytes {
			return false, pendingAuthArrayState{}
		}
		return false, pendingAuthArrayState{
			active:          true,
			distToLastDelim: uint16(distToDelim),
			distToEOL:       uint16(min((len(offCand)-(bIdx+1))+eolBytes, maxJSONAuthArrayLookbackBytes)),
			quoteBS:         int32(qBS),
		}
	}
	return false, pendingAuthArrayState{}
}

func findLeadingAuthArrayBracketFromPendingHeader(line string, leadWS int, allowPlainHeaderOnly bool, headerMode uint8) (bracketPos, openQuoteBS int, ok bool) {
	if headerMode == pendingAuthHeaderDirectToken || headerMode == pendingAuthHeaderDirectTokenArray || (!allowPlainHeaderOnly && headerMode == pendingAuthHeaderNone) {
		return -1, -1, false
	}
	if leadWS >= len(line) {
		return -1, -1, false
	}
	pos := leadWS
	usedEscBeforeBracket := false
	if line[pos] != '[' {
		if headerMode == pendingAuthHeaderPlainQuotedOnly {
			return -1, -1, false
		}
		pEsc := skipJSONArrayWhitespaceForward(line, pos, true)
		if pEsc <= pos || pEsc >= len(line) || line[pEsc] != '[' {
			return -1, -1, false
		}
		pos = pEsc
		usedEscBeforeBracket = true
	}
	switch {
	case headerMode == pendingAuthHeaderEscapedOnly || usedEscBeforeBracket:
		openQuoteBS = -2
	case headerMode == pendingAuthHeaderPlainQuotedOnly:
		openQuoteBS = 0
	default:
		openQuoteBS = -1
	}
	return pos, openQuoteBS, true
}

func detectContinuationAuthArrayFromPendingHeader(tail, clean string, eolBytes int, allowPlainHeaderOnly bool, headerMode uint8) (pendingAuthArrayState, bool) {
	if !allowPlainHeaderOnly && headerMode == pendingAuthHeaderNone {
		return pendingAuthArrayState{}, false
	}
	matchCand := func(cand string) (distToDelim, distToEOL int, qBS int, matched bool) {
		if cand == "" {
			return 0, 0, -1, false
		}
		leadWS := skipJSONArrayWhitespaceForward(cand, 0, false)
		bPos, openQuoteBS, ok := findLeadingAuthArrayBracketFromPendingHeader(cand, leadWS, allowPlainHeaderOnly, headerMode)
		if !ok {
			return 0, 0, -1, false
		}
		afterBracket := cand[bPos+1:]
		if strings.TrimRight(afterBracket, " \t\v\f\r") == "" {
			return 0, len(afterBracket) + eolBytes, openQuoteBS, true
		}
		if trimRightJSONWhitespaceEndFrom(afterBracket, len(afterBracket), 0, true) == 0 {
			if openQuoteBS == 0 {
				return 0, 0, -1, false
			}
			if openQuoteBS == -1 {
				openQuoteBS = -2
			}
			return 0, len(afterBracket) + eolBytes, openQuoteBS, true
		}
		commaEnd, outBS, ok := matchJSONArrayElementsOnlyLine(afterBracket, openQuoteBS)
		if !ok || commaEnd >= maxJSONAuthArrayLookbackBytes {
			return 0, 0, -1, false
		}
		return commaEnd, len(afterBracket) + eolBytes, outBS, true
	}
	for _, cand := range []string{clean, tail} {
		if dDelim, dEOL, qBS, ok := matchCand(cand); ok {
			if tail != "" && tail != cand {
				if tDelim, tEOL, tQBS, tailOK := matchCand(tail); tailOK {
					dDelim, dEOL, qBS = tDelim, tEOL, tQBS
				}
			}
			return pendingAuthArrayState{
				active:          true,
				distToLastDelim: uint16(dDelim),
				distToEOL:       uint16(min(dEOL, maxJSONAuthArrayLookbackBytes)),
				quoteBS:         int32(qBS),
			}, true
		}
	}
	return pendingAuthArrayState{}, false
}

func isPendingExplicitAuthHeaderOnlyLine(tail, clean string) bool {
	for _, candidate := range []string{clean, tail} {
		if candidate == "" {
			continue
		}
		isHdr, hMode, _, _, _, _ := classifyExplicitAuthHeaderOrArrayOpener(candidate)
		if isHdr || hMode != pendingAuthHeaderNone {
			return true
		}
	}
	return false
}

func findClosingJSONQuoteForBS(s string, valQuoteBS int) int {
	if valQuoteBS == 0 {
		rel := scanUnescapedQuoteOrEOL(s)
		if rel >= len(s) {
			return -1
		}
		return rel + 1
	}
	bsRun := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			bsRun++
			continue
		}
		if s[i] == '\n' {
			return -1
		}
		if s[i] == '"' {
			switch classifyJSONEscapedQuoteBS(bsRun, valQuoteBS) {
			case jsonEscapedQuoteClose:
				return i + 1
			case jsonEscapedQuoteInner:
			default:
				return -1
			}
		}
		bsRun = 0
	}
	return -1
}

func skipJSONArrayWhitespaceForward(s string, pos int, allowEscapedWS bool) int {
	for pos < len(s) {
		if isHorizontalOrVerticalSpace(s[pos]) || s[pos] == '\r' {
			pos++
			continue
		}
		if allowEscapedWS && pos+1 < len(s) && s[pos] == '\\' && (s[pos+1] == 'n' || s[pos+1] == 'r' || s[pos+1] == 't') {
			pos += 2
			continue
		}
		break
	}
	return pos
}

func matchJSONArrayElementsOnlyLine(candidate string, expectedQuoteBS int) (commaEnd, outQuoteBS int, ok bool) {
	rightTrimmed := strings.TrimRight(candidate, " \t\v\f\r")
	workEnd := len(rightTrimmed)
	trimmedEscTrail := false
	if workEnd < 3 || rightTrimmed[workEnd-1] != ',' {
		if expectedQuoteBS == 0 {
			return 0, -1, false
		}
		escEnd := trimRightJSONWhitespaceEndFrom(rightTrimmed, workEnd, 0, true)
		if escEnd == workEnd || escEnd < 3 || rightTrimmed[escEnd-1] != ',' {
			return 0, -1, false
		}
		workEnd = escEnd
		trimmedEscTrail = true
	}
	work := rightTrimmed[:workEnd]
	pos := skipJSONArrayWhitespaceForward(work, 0, expectedQuoteBS > 0 || expectedQuoteBS == -2)
	if expectedQuoteBS == -1 {
		if pEsc := skipJSONArrayWhitespaceForward(work, pos, true); pEsc > pos {
			bs := 0
			for pEsc+bs < len(work) && work[pEsc+bs] == '\\' {
				bs++
			}
			if isJSONEscapedQuoteBS(bs) && pEsc+bs < len(work) && work[pEsc+bs] == '"' {
				pos = pEsc
			}
		}
	}
	elemCount := 0
	outBS := expectedQuoteBS
	for pos < len(work) {
		if elemCount > 0 {
			pos = skipJSONArrayWhitespaceForward(work, pos, outBS > 0)
		}
		if pos >= len(work) {
			return 0, -1, false
		}
		bs := 0
		for pos+bs < len(work) && work[pos+bs] == '\\' {
			bs++
		}
		if (bs > 0 && !isJSONEscapedQuoteBS(bs)) || pos+bs >= len(work) || work[pos+bs] != '"' {
			return 0, -1, false
		}
		if !authArrayQuoteMatches(outBS, bs) {
			return 0, -1, false
		}
		if outBS < 0 {
			outBS = bs
		}
		pos += bs + 1
		step := findClosingJSONQuoteForBS(work[pos:], bs)
		if step < 0 {
			return 0, -1, false
		}
		pos += step
		elemCount++
		pos = skipJSONArrayWhitespaceForward(work, pos, outBS > 0)
		if pos >= len(work) || work[pos] != ',' {
			return 0, -1, false
		}
		pos++
		if pos == len(work) {
			break
		}
	}
	if elemCount > 0 && (!trimmedEscTrail || outBS > 0) {
		return len(work), outBS, true
	}
	return 0, -1, false
}

func matchPendingExplicitAuthArrayElementLine(tail, clean string, expectedQuoteBS int) (commaEnd int, matched string, outQuoteBS int, ok bool) {
	for _, candidate := range []string{clean, tail} {
		if candidate == "" {
			continue
		}
		cEnd, cBS, matchedOK := matchJSONArrayElementsOnlyLine(candidate, expectedQuoteBS)
		if !matchedOK {
			continue
		}
		if tail != "" && tail != candidate {
			if tailCEnd, tailBS, tailOK := matchJSONArrayElementsOnlyLine(tail, expectedQuoteBS); tailOK {
				return tailCEnd, tail, tailBS, true
			}
		}
		return cEnd, candidate, cBS, true
	}
	return 0, "", -1, false
}

func hasFoldedAuthHeaderBearerIntroAt(s string, bStart int, allowPlainHeaderOnly bool, authArray pendingAuthArrayState) bool {
	hasPendingHeader := allowPlainHeaderOnly || (authArray.headerMode != pendingAuthHeaderNone && authArray.headerMode != pendingAuthHeaderDirectToken && authArray.headerMode != pendingAuthHeaderDirectTokenArray)
	if !hasPendingHeader && !authArray.active {
		return false
	}
	leadWS := skipJSONArrayWhitespaceForward(s, 0, false)
	if bStart < leadWS || leadWS >= len(s) {
		return false
	}
	elemZeroOK := false
	if wordStart, leadQuoteBS, quotedStart, ok := matchFoldedBearerQuotePrefixAt(s, leadWS); ok && wordStart == bStart {
		elemZeroOK = canMatchFoldedBearerElementZero(allowPlainHeaderOnly, authArray, quotedStart, false, leadQuoteBS)
	} else if leadEsc := skipJSONArrayWhitespaceForward(s, leadWS, true); leadEsc > leadWS {
		if wordStart, leadQuoteBS, quotedStart, escOK := matchFoldedBearerQuotePrefixAt(s, leadEsc); escOK && quotedStart && isJSONEscapedQuoteBS(leadQuoteBS) && wordStart == bStart {
			elemZeroOK = canMatchFoldedBearerElementZero(allowPlainHeaderOnly, authArray, true, true, leadQuoteBS)
		}
	}
	if elemZeroOK {
		return true
	}
	if !authArray.active && hasPendingHeader {
		if bPos, openQuoteBS, bOK := findLeadingAuthArrayBracketFromPendingHeader(s, leadWS, allowPlainHeaderOnly, authArray.headerMode); bOK && bPos+1 < bStart {
			subState := pendingAuthArrayState{active: true, quoteBS: int32(openQuoteBS)}
			if isJSONArrayElementsOnlyPrefixWithAuthState(s[bPos+1:], 0, bStart-(bPos+1), subState) {
				return true
			}
		}
	}
	if authArray.active && bStart > leadWS {
		return isJSONArrayElementsOnlyPrefixWithAuthState(s, leadWS, bStart, authArray)
	}
	return false
}

func isFoldedBearerContinuationIntroLine(line, tail, clean string, allowPlainHeaderOnly bool, authArray pendingAuthArrayState) bool {
	if !allowPlainHeaderOnly && !authArray.active && (authArray.headerMode == pendingAuthHeaderNone || authArray.headerMode == pendingAuthHeaderDirectToken || authArray.headerMode == pendingAuthHeaderDirectTokenArray) {
		return false
	}
	cand := tail
	if tail != line {
		cand = clean
	}
	if cand == "" || (strings.IndexByte(cand, 'b') < 0 && strings.IndexByte(cand, 'B') < 0) {
		return false
	}
	m := reDiagPendingBearerLine.FindStringSubmatchIndex(cand)
	if len(m) < 4 {
		return false
	}
	return hasFoldedAuthHeaderBearerIntroAt(cand, m[2], allowPlainHeaderOnly, authArray)
}

func scanSingleBearerTokenEnd(raw string, tokStart int) int {
	tokEnd := tokStart
	for tokEnd < len(raw) && isBearerTokenByte(raw[tokEnd]) {
		tokEnd++
	}
	return tokEnd
}

func isExplicitBearerTrailerDelimiter(b byte) bool {
	switch b {
	case '"', ',', ';', ')', ']', '}':
		return true
	default:
		return false
	}
}

func looksLikeHTTPHeaderPrefixAfterNewline(rem string) bool {
	if rem == "" {
		return false
	}
	first := rem[0]
	if (first < 'a' || first > 'z') && (first < 'A' || first > 'Z') {
		return false
	}
	i := 1
	for i < len(rem) && i < 64 {
		b := rem[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' {
			i++
			continue
		}
		break
	}
	if i >= len(rem) || rem[i] != ':' {
		return false
	}
	if i+1 < len(rem) && (rem[i+1] == '/' || rem[i+1] == ':') {
		return false
	}
	return true
}

func isShortExplicitBearerEndTrailer(s string, pos int) bool {
	p := pos
	sawEscapedNL := false
	hadIndentAfterLastEscNL := false
	for p < len(s) {
		if isHorizontalOrVerticalSpace(s[p]) {
			if sawEscapedNL {
				hadIndentAfterLastEscNL = true
			}
			p++
			continue
		}
		if escAll := matchBearerEscapedSepLen(s[p:], true); escAll > 0 {
			if matchBearerEscapedSepLen(s[p:], false) == 0 {
				sawEscapedNL = true
				hadIndentAfterLastEscNL = false
			} else if sawEscapedNL {
				hadIndentAfterLastEscNL = true
			}
			p += escAll
			continue
		}
		break
	}
	if p < len(s) && s[p] == '\\' {
		q := p
		for q < len(s) && s[q] == '\\' {
			q++
		}
		if q < len(s) && s[q] == '"' {
			return true
		}
	}
	if sawEscapedNL && !hadIndentAfterLastEscNL && looksLikeHTTPHeaderPrefixAfterNewline(s[p:]) {
		return true
	}
	if p < len(s) && s[p] == '-' && len(s)-p >= len("-----BEGIN PRIVATE KEY-----") {
		if loc := reDiagPEMBegin.FindStringIndex(s[p:]); loc != nil && loc[0] == 0 {
			return true
		}
	}
	return p >= len(s) || s[p] == '\n' || s[p] == '\r' ||
		isExplicitBearerTrailerDelimiter(s[p])
}

func hasPrecedingFoldedExplicitAuthHeader(raw string, bStart int) bool {
	p := bStart
	for p > 0 && isHorizontalOrVerticalSpace(raw[p-1]) {
		p--
	}
	if p == 0 || (raw[p-1] != '\n' && raw[p-1] != '\r') {
		return false
	}
	lineEnd := p
	for lineEnd > 0 {
		ch := raw[lineEnd-1]
		if ch == '\n' || ch == '\r' || isHorizontalOrVerticalSpace(ch) {
			lineEnd--
			continue
		}
		break
	}
	if lineEnd < 2 || raw[lineEnd-1] != ':' {
		return false
	}
	return isHTTPAuthHeaderPrefixBeforeBearer(raw[:lineEnd])
}

func collectBearerTokenSpans(raw string) []diagSpan {
	if raw == "" || (strings.IndexByte(raw, 'b') < 0 && strings.IndexByte(raw, 'B') < 0) {
		return nil
	}
	var spans []diagSpan
	for sc := newBearerIntroScanner(raw); ; {
		bStart, tokStart, ok := sc.next()
		if !ok {
			break
		}
		if sp, nextPos, ok := scanBearerTokenSpanFrom(raw, tokStart); ok {
			spans = append(spans, sp)
			sc.pos = nextPos
			continue
		}
		if (bStart > 0 && (isHTTPAuthHeaderPrefixBeforeBearer(raw[:bStart]) || isLogfmtCredKeyPrefixBeforeBearer(raw[:bStart]))) ||
			hasPrecedingFoldedExplicitAuthHeader(raw, bStart) {
			if tokEnd, ok := scanExplicitFoldedBearerEndWithCheck(raw, tokStart); ok {
				spans = append(spans, diagSpan{
					start: tokStart,
					end:   tokEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
				sc.pos = tokEnd
			}
		}
	}
	return spans
}

func matchFoldedBearerQuotePrefixAt(s string, start int) (wordStart, leadQuoteBS int, quoted, ok bool) {
	if start >= len(s) {
		return 0, 0, false, false
	}
	bs := 0
	for start+bs < len(s) && s[start+bs] == '\\' {
		bs++
	}
	if (bs == 0 || isJSONEscapedQuoteBS(bs)) && start+bs < len(s) && s[start+bs] == '"' {
		quoted = true
		leadQuoteBS = bs
		wordStart = start + bs + 1
		for wordStart < len(s) && isHorizontalOrVerticalSpace(s[wordStart]) {
			wordStart++
		}
		return wordStart, leadQuoteBS, true, true
	}
	if bs > 0 {
		return 0, 0, false, false
	}
	return start, 0, false, true
}

func matchFoldedAuthHeaderBearerIntroAt(s string, leadWS int) (tokStart, leadQuoteBS int, quoted, ok bool) {
	wordStart, leadQuoteBS, quoted, ok := matchFoldedBearerQuotePrefixAt(s, leadWS)
	if !ok || wordStart >= len(s) {
		return 0, 0, false, false
	}
	tokStart, matched := matchBearerIntroAt(s, wordStart)
	return tokStart, leadQuoteBS, quoted, matched
}

func isJSONArrayElementsOnlyPrefixWithAuthState(s string, leadWS, bStart int, authArray pendingAuthArrayState) bool {
	if !authArray.active || bStart <= leadWS {
		return false
	}
	end := bStart
	for end > leadWS && isHorizontalOrVerticalSpace(s[end-1]) {
		end--
	}
	if end <= leadWS || s[end-1] != '"' {
		return false
	}
	valQuoteBS := countBackslashesBefore(s, end-1)
	if valQuoteBS > 0 && !isJSONEscapedQuoteBS(valQuoteBS) {
		return false
	}
	if !authArrayQuoteMatches(int(authArray.quoteBS), valQuoteBS) {
		return false
	}
	hasEscapedValQuote := valQuoteBS > 0
	cur := trimRightJSONWhitespaceEndFrom(s, end-1-valQuoteBS, leadWS, hasEscapedValQuote)
	if cur == leadWS {
		return int(authArray.distToLastDelim) < maxJSONAuthArrayLookbackBytes
	}
	if int(authArray.distToEOL)+cur >= maxJSONAuthArrayLookbackBytes {
		return false
	}
	minBound := leadWS
	for cur > minBound {
		if cur <= minBound || s[cur-1] != ',' {
			return false
		}
		elemEnd := trimRightJSONWhitespaceEndFrom(s, cur-1, minBound, hasEscapedValQuote)
		if elemEnd <= minBound || s[elemEnd-1] != '"' {
			return false
		}
		elemStart, ok := findPrevJSONArrayStringStart(s, elemEnd-1, hasEscapedValQuote, valQuoteBS, minBound)
		if !ok {
			return false
		}
		cur = trimRightJSONWhitespaceEndFrom(s, elemStart, minBound, hasEscapedValQuote)
	}
	return cur == leadWS
}

func isJSONArrayElementsOnlyPrefix(s string, leadWS, bStart int) bool {
	return isJSONArrayElementsOnlyPrefixWithAuthState(s, leadWS, bStart, pendingAuthArrayState{active: true, quoteBS: -1})
}

func canMatchFoldedBearerElementZero(
	allowPlainHeaderOnly bool,
	authArray pendingAuthArrayState,
	quotedStart, usedEscapedLeadWS bool,
	leadQuoteBS int,
) bool {
	switch {
	case allowPlainHeaderOnly || authArray.headerMode == pendingAuthHeaderAfterBlank:
		return !usedEscapedLeadWS || (quotedStart && leadQuoteBS > 0)
	case authArray.headerMode == pendingAuthHeaderQuotedOnly:
		return quotedStart && (!usedEscapedLeadWS || leadQuoteBS > 0)
	case authArray.headerMode == pendingAuthHeaderPlainQuotedOnly:
		return quotedStart && !usedEscapedLeadWS && leadQuoteBS == 0
	case authArray.headerMode == pendingAuthHeaderEscapedOnly:
		return quotedStart && isJSONEscapedQuoteBS(leadQuoteBS)
	}
	if authArray.active && quotedStart && int(authArray.distToLastDelim) < maxJSONAuthArrayLookbackBytes {
		return authArrayQuoteMatches(int(authArray.quoteBS), leadQuoteBS) && (!usedEscapedLeadWS || leadQuoteBS > 0)
	}
	return false
}

func webhookSubdomainCapabilityPrefixEnd(hostLow string) int {
	best := -1
	for _, marker := range []string{".hooks.", ".hook.", ".webhook.", ".webhooks.", ".callback."} {
		if idx := strings.LastIndex(hostLow, marker); idx > best {
			best = idx
		}
	}
	return best
}

func isWebhookSubdomainCapabilityHost(hostLow string) bool {
	return webhookSubdomainCapabilityPrefixEnd(hostLow) > 0
}

func isWebhookURLHost(hostLow string) bool {
	return strings.HasPrefix(hostLow, "hooks.") ||
		strings.HasPrefix(hostLow, "hook.") ||
		strings.HasPrefix(hostLow, "webhook.") ||
		strings.HasPrefix(hostLow, "webhooks.") ||
		strings.HasPrefix(hostLow, "callback.") ||
		isWebhookSubdomainCapabilityHost(hostLow)
}

func isSlackWebhookPathAfterServices(rest string) bool {
	// Match /services/T<alnum>/B<alnum>/<secret> while leaving non-webhook
	// paths like /services/health or /services/v1/status untouched.
	s1 := strings.IndexByte(rest, '/')
	if s1 < 5 || rest[0] != 'T' {
		return false
	}
	for i := 1; i < s1; i++ {
		if !isASCIIAlnum(rest[i]) {
			return false
		}
	}
	afterT := rest[s1+1:]
	s2 := strings.IndexByte(afterT, '/')
	if s2 < 5 || afterT[0] != 'B' || s2+1 >= len(afterT) {
		return false
	}
	for i := 1; i < s2; i++ {
		if !isASCIIAlnum(afterT[i]) {
			return false
		}
	}
	return true
}

func matchDiscordVersionedWebhooksPrefixLen(pathLow string) int {
	// Match /api/v<digits>/webhooks/ (e.g. /api/v10/webhooks/, /api/v9/webhooks/).
	const lead = "/api/v"
	if !strings.HasPrefix(pathLow, lead) {
		return -1
	}
	i := len(lead)
	for i < len(pathLow) && pathLow[i] >= '0' && pathLow[i] <= '9' {
		i++
	}
	if i == len(lead) || !strings.HasPrefix(pathLow[i:], "/webhooks/") {
		return -1
	}
	return i + len("/webhooks/")
}

func isHeartbeatCapabilityHost(hostLow string) bool {
	switch hostLow {
	case "hc-ping.com", "hchk.io", "nosnch.in", "cronitor.link", "deadmanssnitch.com", "heartbeat.uptimerobot.com":
		return true
	}
	return strings.HasSuffix(hostLow, ".hc-ping.com") ||
		strings.HasSuffix(hostLow, ".hchk.io") ||
		strings.HasSuffix(hostLow, ".nosnch.in") ||
		strings.HasSuffix(hostLow, ".cronitor.link") ||
		strings.HasSuffix(hostLow, ".deadmanssnitch.com")
}

func isBenignWebhookStaticLeaf(low string) bool {
	switch low {
	case "status", "health", "healthz", "ready", "readyz", "live", "livez",
		"ping", "metrics", "info", "version", "list", "docs", "help", "schema",
		"config", "events", "types", "subscriptions", "endpoints", "deliveries",
		"test", "verify", "v1", "v2":
		return true
	default:
		return false
	}
}

func isAllBenignWebhookStaticPath(pathLow string) bool {
	if len(pathLow) <= 1 || pathLow[0] != '/' {
		return false
	}
	count := 0
	for i := 1; i < len(pathLow); {
		j := i
		for j < len(pathLow) && pathLow[j] != '/' {
			j++
		}
		if j > i {
			seg := pathLow[i:j]
			if semi := findMatrixParamStart(seg); semi >= 0 {
				seg = seg[:semi]
			}
			if seg != "" {
				if seg != "api" && seg != "webhooks" && seg != "webhook" && seg != "hooks" && seg != "services" && !isBenignWebhookStaticLeaf(seg) {
					return false
				}
				count++
			}
		}
		i = j + 1
	}
	return count > 0
}

func matchTelegramBotTokenSegment(seg string) (tokStartRel, tokEndRel int, ok bool) {
	// Match Telegram Bot API segment `bot<digits>:<token>` (e.g. bot123456789:AAH...).
	if len(seg) < 16 || !strings.HasPrefix(strings.ToLower(seg), "bot") {
		return 0, 0, false
	}
	colon := strings.IndexByte(seg[3:], ':')
	if colon < 5 {
		return 0, 0, false
	}
	colonIdx := 3 + colon
	for i := 3; i < colonIdx; i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return 0, 0, false
		}
	}
	tok := seg[colonIdx+1:]
	if len(tok) < 8 || tok == "[REDACTED]" || tok == "[REDACTED_PRIVATE_KEY]" {
		return 0, 0, false
	}
	return 3, len(seg), true
}

func isStandardUUIDLower(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isHumanDelimitedServiceLabel(s string, sep byte) bool {
	if strings.IndexByte(s, sep) < 0 {
		return false
	}
	parts := strings.Split(s, string(sep))
	if len(parts) < 2 {
		return false
	}
	hasAlphaWord := false
	for idx, seg := range parts {
		if seg == "" {
			return false
		}
		allAlpha := true
		allDigit := true
		hasDigit := false
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if c < 'a' || c > 'z' {
				allAlpha = false
			}
			if c < '0' || c > '9' {
				allDigit = false
			} else {
				hasDigit = true
			}
		}
		if len(seg) >= 12 && hasDigit && isLowerHexToken(seg) {
			return false
		}
		if allAlpha {
			if len(seg) >= 2 {
				hasAlphaWord = true
			}
			continue
		}
		isShortVersion := len(seg) >= 2 && len(seg) <= 3 && seg[0] == 'v' && isAllASCIIDigitsStr(seg[1:])
		isShortReplica := idx == len(parts)-1 && allDigit && len(seg) <= 3
		// Allow cloud region segments such as "central1" or "west4" (alpha>=3 + 1 trailing digit).
		isRegionWord := len(seg) >= 4 && len(seg) <= 12 && seg[len(seg)-1] >= '0' && seg[len(seg)-1] <= '9' && func() bool {
			for i := 0; i < len(seg)-1; i++ {
				if seg[i] < 'a' || seg[i] > 'z' {
					return false
				}
			}
			return true
		}()
		if !isShortVersion && !isShortReplica && !isRegionWord {
			return false
		}
	}
	return hasAlphaWord
}

// isDelimitedCryptoPathToken matches unambiguously cryptographic hyphen- or
// underscore-delimited path tokens such as Django password-reset tokens
// (`d0rz23-657af33d83ec47ac25d1c3a2bcc5e968`) or `<prefix>-<16+ hex digest>`
// without matching standard UUIDs (max part len 12) or human service slugs.
func isDelimitedCryptoPathToken(low string) bool {
	if len(low) < 18 || (!strings.Contains(low, "-") && !strings.Contains(low, "_")) {
		return false
	}
	for i := 0; i < len(low); {
		j := i
		for j < len(low) && low[j] != '-' && low[j] != '_' {
			j++
		}
		part := low[i:j]
		if len(part) >= 16 && isLowerHexToken(part) {
			hasDigit := false
			hasHexAlpha := false
			for k := 0; k < len(part); k++ {
				c := part[k]
				if c >= '0' && c <= '9' {
					hasDigit = true
				} else if c >= 'a' && c <= 'f' {
					hasHexAlpha = true
				}
			}
			if (hasDigit && hasHexAlpha) || (len(part) >= 20 && hasDigit) {
				return true
			}
		}
		i = j + 1
	}
	return false
}

func isSensitiveCapabilityActionPathSeg(low string) bool {
	switch low {
	case "reset", "password-reset", "password_reset", "reset-password", "reset_password",
		"forgot-password", "forgot_password",
		"set-password", "set_password",
		"magic-link", "magic_link", "magic", "verify", "verification", "verify-email", "verify_email",
		"email-verify", "email_verify", "email-verification", "email_verification", "passwordless",
		"confirm", "confirmation", "confirmations", "confirm-email", "confirm_email",
		"email-confirm", "email_confirm",
		"invite", "invitations", "accept-invite", "accept_invite",
		"activate", "activation", "activations", "account-activation", "account_activation",
		"unlock", "unlock-account", "unlock_account",
		"unsubscribe", "recover", "recovery", "redeem", "claim",
		"reset-token", "reset_token", "verify-token", "verify_token",
		"auth-callback", "auth_callback", "oauth-callback", "oauth_callback",
		"otp", "totp", "hotp", "passcode", "2fa", "mfa":
		return true
	default:
		return false
	}
}

func isBenignSensitiveSubRouteWord(low string) bool {
	switch low {
	case "complete", "completed", "confirm", "confirmed", "confirmation", "confirmations",
		"request", "requested", "requests", "resend", "status", "success", "succeeded",
		"expired", "invalid", "cancel", "canceled", "cancelled", "callback", "callbacks",
		"verify", "verified", "verification", "instructions", "password", "passwords",
		"recovery", "activate", "activated", "activation", "activations",
		"continue", "redirect", "challenge", "exchange", "authorize", "authorized",
		"authorization", "authenticate", "authenticated", "authentication",
		"unsubscribe", "unsubscribed", "application", "notification", "notifications",
		"callbackurl", "returnurl", "redirecturl", "redirecturi",
		"setup", "enroll", "enrollment", "guide", "overview", "docs",
		"settings", "config", "disable", "enable", "backup", "devices", "methods", "factors":
		return true
	default:
		return false
	}
}

// stripTerminalBase64Padding strips up to 2 trailing base64/base64url padding
// units ('=', '%3D'/'%3d', or '%253D'/'%253d') from the end of seg and returns
// the core segment and the count of stripped padding units (0..2). Non-terminal
// '=' (e.g. path k=v pairs like "step=1") is left intact.
func stripTerminalBase64Padding(seg string) (core string, padUnits int) {
	cur := seg
	for range 2 {
		switch {
		case strings.HasSuffix(cur, "="):
			cur = cur[:len(cur)-1]
			padUnits++
		case len(cur) >= 3 && strings.EqualFold(cur[len(cur)-3:], "%3d"):
			cur = cur[:len(cur)-3]
			padUnits++
		case len(cur) >= 5 && strings.EqualFold(cur[len(cur)-5:], "%253d"):
			cur = cur[:len(cur)-5]
			padUnits++
		default:
			return cur, padUnits
		}
	}
	return cur, padUnits
}

// scanBase64PercentCore inspects a path-segment core (after stripping terminal
// padding) allowing standard Base64/Base64URL characters plus percent-encoded
// Base64 symbols (%2F, %2B, %252F, %252B) while rejecting non-Base64 percent
// markers (such as %3F, %26, %3D, %3B, %40, %23).
func scanBase64PercentCore(core string) (decodedLen int, hasUpper, hasLower, hasDigit, hasBase64Sym, hasNonB64Percent, allB64Chars bool) {
	allB64Chars = true
	for i := 0; i < len(core); {
		c := core[i]
		if c == '%' {
			switch {
			case i+3 <= len(core) && (strings.EqualFold(core[i:i+3], "%2f") || strings.EqualFold(core[i:i+3], "%2b")):
				hasBase64Sym = true
				decodedLen++
				i += 3
				continue
			case i+5 <= len(core) && (strings.EqualFold(core[i:i+5], "%252f") || strings.EqualFold(core[i:i+5], "%252b")):
				hasBase64Sym = true
				decodedLen++
				i += 5
				continue
			default:
				hasNonB64Percent = true
				allB64Chars = false
				i++
				continue
			}
		}
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '+' || c == '~' || c == '_':
			hasBase64Sym = true
		case c == '-':
		default:
			allB64Chars = false
		}
		decodedLen++
		i++
	}
	return decodedLen, hasUpper, hasLower, hasDigit, hasBase64Sym, hasNonB64Percent, allB64Chars
}

func isOpaquePathCapabilitySegment(seg string, allowAmbiguousOpaque bool) bool {
	return isOpaquePathCapabilitySegmentOnRoute(seg, allowAmbiguousOpaque, false)
}

func isBenignStaticFileExtensionLow(ext string) bool {
	switch ext {
	case "yaml", "yml", "json", "html", "htm", "js", "mjs", "cjs", "css", "txt", "md", "xml",
		"php", "jsp", "asp", "aspx", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "pdf",
		"toml", "conf", "ini", "cfg", "map", "woff", "woff2", "ttf", "eot", "log",
		"gz", "tgz", "zip", "bz2", "xz", "zst", "tar":
		return true
	default:
		return false
	}
}

func isTokenLikeDottedStemPart(p string) bool {
	if len(p) >= 16 || strings.HasPrefix(p, "eyJ") {
		return true
	}
	if len(p) >= 9 && isAllASCIIDigitsStr(p) {
		return true
	}
	low := strings.ToLower(p)
	if len(p) >= 8 && isLowerHexToken(low) {
		return true
	}
	dLen, hasUpper, hasLower, hasDigit, _, _, _ := scanBase64PercentCore(p)
	if dLen >= 8 && hasUpper && hasLower && hasDigit {
		return true
	}
	return dLen >= 12 && hasUpper && hasLower
}

func normalizeSignedCapabilityTokenSeps(core string) (string, bool) {
	if strings.IndexByte(core, '%') < 0 {
		return core, false
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(core); {
		if core[i] == '%' && i+3 <= len(core) {
			switch {
			case strings.EqualFold(core[i:i+3], "%3a"):
				if !changed {
					b.Grow(len(core))
					b.WriteString(core[:i])
					changed = true
				}
				b.WriteByte(':')
				i += 3
				continue
			case strings.EqualFold(core[i:i+3], "%2e"):
				if !changed {
					b.Grow(len(core))
					b.WriteString(core[:i])
					changed = true
				}
				b.WriteByte('.')
				i += 3
				continue
			case strings.EqualFold(core[i:i+3], "%40"):
				if !changed {
					b.Grow(len(core))
					b.WriteString(core[:i])
					changed = true
				}
				b.WriteByte('@')
				i += 3
				continue
			}
		}
		if changed {
			b.WriteByte(core[i])
		}
		i++
	}
	if !changed {
		return core, false
	}
	return b.String(), true
}

func isValidSignedTokenPayloadPart(p string) bool {
	if p == "" {
		return false
	}
	for i := 0; i < len(p); {
		c := p[i]
		if c == '%' {
			if i+3 <= len(p) && hexNibble(p[i+1]) >= 0 && hexNibble(p[i+2]) >= 0 {
				i += 3
				continue
			}
			return false
		}
		if !isASCIIAlnum(c) && c != '.' && c != '@' && c != '-' && c != '_' && c != '+' && c != '~' {
			return false
		}
		i++
	}
	return true
}

func isTrailingSignedTokenSig(sig, firstPart string) bool {
	if len(sig) < 16 || strings.IndexByte(sig, '.') >= 0 {
		return false
	}
	dLen, hasUpper, hasLower, hasDigit, _, hasNonB64, allB64 := scanBase64PercentCore(sig)
	if hasNonB64 || !allB64 || dLen < 16 {
		return false
	}
	// Check human-delimited slug exclusion on the original case so mixed-case
	// URL-safe base64 HMACs containing '-' or '_' are never lowercased into
	// benign service labels before entropy checks run.
	if isHumanDelimitedServiceLabel(sig, '-') || isHumanDelimitedServiceLabel(sig, '_') {
		return false
	}
	sigLow := strings.ToLower(sig)
	if isBenignStaticFileExtensionLow(sigLow) {
		return false
	}
	return hasUpper || (hasDigit && hasLower) ||
		(dLen >= 24 && isLowerHexToken(sigLow)) || strings.HasPrefix(firstPart, "eyJ")
}

func isSignedDottedCapabilityToken(core string) bool {
	if len(core) < 8 || strings.HasSuffix(core, ".") || strings.HasSuffix(core, ":") ||
		strings.Contains(core, "..") || strings.Contains(core, "::") ||
		strings.Contains(core, ".:") || strings.Contains(core, ":.") {
		return false
	}
	leadingDot := false
	if strings.HasPrefix(core, ".") {
		leadingDot = true
		core = core[1:]
		if len(core) < 8 {
			return false
		}
	}
	hasColon := strings.IndexByte(core, ':') >= 0
	if hasColon {
		colonParts := strings.Split(core, ":")
		if len(colonParts) < 2 || strings.EqualFold(colonParts[0], "urn") {
			return false
		}
		if leadingDot {
			hasTokenPart := strings.HasPrefix(colonParts[0], "eJ")
			for _, p := range colonParts {
				if p == "" {
					return false
				}
				_, _, _, _, _, hasNonB64, allB64 := scanBase64PercentCore(p)
				if hasNonB64 || !allB64 {
					return false
				}
				if !hasTokenPart && isTokenLikeDottedStemPart(p) {
					hasTokenPart = true
				}
			}
			return hasTokenPart && len(colonParts[len(colonParts)-1]) >= 8
		}
		// Uncompressed colon-signed token (e.g. `reader@example.invalid:1tXyZ2:<sig>`,
		// `eyJ...:1tXyZ2:<sig>`, `user42:1tXyZ2:<sig>`): pick the signature from the right
		// so dotted payloads such as emails are masked while timestamps, dates, and
		// static filenames (`2026-01-01T12:00:00.000Z`, `user:2026.01.15`, `v1.0:app.min.js`)
		// and lowercase hyphenated slugs (`user:account-management`) remain preserved.
		sig := colonParts[len(colonParts)-1]
		if !isTrailingSignedTokenSig(sig, colonParts[0]) {
			return false
		}
		for _, p := range colonParts[:len(colonParts)-1] {
			if !isValidSignedTokenPayloadPart(p) {
				return false
			}
		}
		return true
	}
	parts := strings.Split(core, ".")
	if leadingDot && len(parts) == 1 {
		dLen, hasUpper, hasLower, _, _, hasNonB64Percent, allB64 := scanBase64PercentCore(core)
		if hasNonB64Percent || !allB64 {
			return false
		}
		if strings.HasPrefix(core, "eJ") && dLen >= 16 && strings.IndexByte(core, '-') < 0 {
			return true
		}
		return dLen >= 20 && hasUpper && hasLower && isTokenLikeDottedStemPart(core)
	}
	if len(parts) < 2 {
		return false
	}
	// Dot-separated email-signed tokens (e.g. itsdangerous
	// `reader@example.invalid.1tXyZ2.<sig>`): inspect the trailing signature from the
	// right so bare email addresses (`alice.smith@sub.corp.example.invalid`) stay intact
	// while signed email capability links are redacted.
	if strings.IndexByte(core, '@') >= 0 {
		sig := parts[len(parts)-1]
		if !isTrailingSignedTokenSig(sig, parts[0]) {
			return false
		}
		for _, p := range parts[:len(parts)-1] {
			if !isValidSignedTokenPayloadPart(p) {
				return false
			}
		}
		return true
	}
	// Reject version-like dotted segments such as v1.0 or v2.1.3.
	if !leadingDot && (parts[0][0] == 'v' || parts[0][0] == 'V') && len(parts[0]) >= 2 && isAllASCIIDigitsStr(parts[0][1:]) {
		allVerDigits := true
		for _, p := range parts[1:] {
			if p == "" || !isAllASCIIDigitsStr(p) {
				allVerDigits = false
				break
			}
		}
		if allVerDigits {
			return false
		}
	}
	// Reject 3-part calendar dates such as 2026.01.15.
	if !leadingDot && len(parts) == 3 && len(parts[0]) == 4 && len(parts[1]) == 2 && len(parts[2]) == 2 &&
		isAllASCIIDigitsStr(parts[0]) && isAllASCIIDigitsStr(parts[1]) && isAllASCIIDigitsStr(parts[2]) {
		yr := int(parts[0][0]-'0')*1000 + int(parts[0][1]-'0')*100 + int(parts[0][2]-'0')*10 + int(parts[0][3]-'0')
		mo := int(parts[1][0]-'0')*10 + int(parts[1][1]-'0')
		dy := int(parts[2][0]-'0')*10 + int(parts[2][1]-'0')
		if yr >= 1900 && yr <= 2199 && mo >= 1 && mo <= 12 && dy >= 1 && dy <= 31 {
			return false
		}
	}
	// Reject static web/config/archive filenames (including multi-dot names such as
	// app.min.js, styles.min.css, otel.v1.yaml, backup.tar.gz, .eslintrc.json, .prettierrc.yaml)
	// when no stem part looks like a token.
	if isBenignStaticFileExtensionLow(strings.ToLower(parts[len(parts)-1])) {
		hasTokenStem := false
		for _, p := range parts[:len(parts)-1] {
			if isTokenLikeDottedStemPart(p) {
				hasTokenStem = true
				break
			}
		}
		if !hasTokenStem {
			return false
		}
	}
	maxPartLen := 0
	hasTokenPart := strings.HasPrefix(parts[0], "eJ")
	for _, p := range parts {
		if p == "" {
			return false
		}
		dLen, _, _, _, _, hasNonB64Percent, allB64 := scanBase64PercentCore(p)
		if hasNonB64Percent || !allB64 {
			return false
		}
		if dLen > maxPartLen {
			maxPartLen = dLen
		}
		if !hasTokenPart && isTokenLikeDottedStemPart(p) {
			hasTokenPart = true
		}
	}
	if leadingDot && !hasTokenPart {
		return false
	}
	if len(parts) >= 3 {
		return true
	}
	return len(core) >= 12 && maxPartLen >= 8
}

func isBenignShortTechTokenLow(low string) bool {
	switch low {
	case "oauth2", "base64", "base64url", "base32", "sha256", "sha384", "sha512", "crc32",
		"hmacsha1", "hmacsha256", "hmacsha512",
		"v1beta1", "v1alpha1", "v1alpha", "v2beta1", "v2alpha1", "v2alpha",
		"tls12", "tls13", "utf16", "utf32", "http2", "http3", "ipv4", "ipv6",
		"x509", "pkcs12", "ed25519":
		return true
	default:
		return false
	}
}

func isAPIVersionPathSegmentLow(low string) bool {
	if len(low) < 4 || len(low) > 12 || low[0] != 'v' {
		return false
	}
	i := 1
	for i < len(low) && low[i] >= '0' && low[i] <= '9' {
		i++
	}
	if i == 1 || i-1 > 2 || i >= len(low) {
		return false
	}
	rest := low[i:]
	switch {
	case strings.HasPrefix(rest, "alpha"):
		rest = rest[len("alpha"):]
	case strings.HasPrefix(rest, "beta"):
		rest = rest[len("beta"):]
	case strings.HasPrefix(rest, "rc"):
		rest = rest[len("rc"):]
	default:
		return false
	}
	if len(rest) > 2 {
		return false
	}
	for j := 0; j < len(rest); j++ {
		if rest[j] < '0' || rest[j] > '9' {
			return false
		}
	}
	return true
}

func isOpaquePathCapabilitySegmentOnRoute(seg string, allowAmbiguousOpaque, onSensitiveRoute bool) bool {
	if seg == "" || seg == "[REDACTED]" || seg == "[REDACTED_PRIVATE_KEY]" {
		return false
	}
	if onSensitiveRoute && len(seg) >= 4 && isAllASCIIDigitsStr(seg) {
		return true
	}
	if onSensitiveRoute && len(seg) >= 6 {
		allAlnum := true
		hasAlpha := false
		hasDigit := false
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			switch {
			case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
				hasAlpha = true
			case c >= '0' && c <= '9':
				hasDigit = true
			default:
				allAlnum = false
			}
		}
		if allAlnum && hasAlpha && hasDigit {
			segLow := strings.ToLower(seg)
			if !isBenignShortTechTokenLow(segLow) && !isAPIVersionPathSegmentLow(segLow) && !isVersionedServiceIdentifier(segLow) {
				return true
			}
		}
	}
	if len(seg) < 8 {
		return false
	}
	core, padUnits := stripTerminalBase64Padding(seg)
	if len(core) < 8 || strings.ContainsAny(core, ";=\\[]") {
		return false
	}
	if strings.IndexByte(core, '@') >= 0 &&
		(!onSensitiveRoute || (strings.IndexByte(core, ':') < 0 && strings.IndexByte(core, '.') < 0 &&
			!containsASCIIFold(core, "%3a") && !containsASCIIFold(core, "%2e"))) {
		return false
	}
	if onSensitiveRoute {
		if normSigned, changed := normalizeSignedCapabilityTokenSeps(core); changed {
			if isSignedDottedCapabilityToken(normSigned) {
				return true
			}
			firstPart := normSigned
			if colon := strings.IndexByte(normSigned, ':'); colon > 0 {
				firstPart = normSigned[:colon]
			}
			firstLow := strings.ToLower(firstPart)
			if hasSecretTokenPrefix(firstLow) ||
				(strings.Count(firstPart, ".") == 2 && strings.HasPrefix(firstPart, "eyJ")) ||
				isStandardUUIDLower(firstLow) ||
				isDelimitedCryptoPathToken(strings.ToLower(normSigned)) {
				return true
			}
			return false
		}
	}
	decodedLen, hasUpper, hasLower, hasDigit, hasBase64Sym, hasNonB64Percent, allB64Chars := scanBase64PercentCore(core)
	if hasNonB64Percent {
		return false
	}
	low := strings.ToLower(core)
	if hasSecretTokenPrefix(low) || (strings.Count(core, ".") == 2 && strings.HasPrefix(core, "eyJ")) || isDelimitedCryptoPathToken(low) {
		return true
	}
	if !allowAmbiguousOpaque && !onSensitiveRoute {
		return false
	}
	if isStandardUUIDLower(low) || (len(core) >= 16 && isLowerHexToken(low)) ||
		(onSensitiveRoute && len(core) >= 8 && hasDigit && (hasLower || hasUpper) && isLowerHexToken(low)) {
		return true
	}
	if strings.IndexByte(core, '.') >= 0 || (onSensitiveRoute && strings.IndexByte(core, ':') >= 0) {
		if onSensitiveRoute {
			if colon := strings.IndexByte(core, ':'); colon > 0 && isStandardUUIDLower(strings.ToLower(core[:colon])) {
				return true
			}
			return isSignedDottedCapabilityToken(core)
		}
		return false
	}
	if isVersionedServiceIdentifier(low) {
		return false
	}
	if isHumanDelimitedServiceLabel(low, '-') || isHumanDelimitedServiceLabel(low, '_') {
		allowDelimitedToken := onSensitiveRoute && allB64Chars &&
			((decodedLen >= 16 && hasUpper) || (decodedLen >= 20 && strings.IndexByte(core, '_') >= 0))
		if !allowDelimitedToken {
			return false
		}
	}
	if padUnits > 0 {
		if !allB64Chars {
			return false
		}
		if (padUnits == 2 && decodedLen >= 12) || decodedLen >= 16 || (decodedLen >= 12 && hasDigit) || (hasBase64Sym && decodedLen >= 10) {
			return true
		}
		return false
	}
	if onSensitiveRoute && allB64Chars {
		if decodedLen >= 16 {
			return true
		}
		if decodedLen >= 12 && hasUpper && hasLower {
			upperCount, lowerCount := 0, 0
			for i := 0; i < len(core); i++ {
				c := core[i]
				switch {
				case c >= 'A' && c <= 'Z':
					upperCount++
				case c >= 'a' && c <= 'z':
					lowerCount++
				}
			}
			if upperCount >= 2 && lowerCount >= 2 {
				return true
			}
		}
		if allowAmbiguousOpaque && decodedLen >= 11 && strings.IndexByte(core, '-') < 0 && strings.IndexByte(core, '_') < 0 && !isBenignSensitiveSubRouteWord(low) {
			return true
		}
	}
	if decodedLen < 16 {
		return false
	}
	if hasUpper && hasLower && hasDigit {
		return true
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasBase64Sym {
		classes++
	}
	if classes >= 2 && hasDigit {
		return true
	}
	return decodedLen >= 24 && hasBase64Sym && classes >= 2 && strings.IndexByte(core, '-') < 0
}

// secretWebhookPathRedactSpan returns the [start, end) byte range inside path
// (which begins with '/') covering the secret capability portion of a webhook
// or heartbeat URL (both full host+path URLs and origin-less access-log paths),
// or ok=false if (hostLow, path) does not match a provider-scoped pattern.
func secretWebhookPathRedactSpan(hostLow, path string) (int, int, bool) {
	if len(path) <= 1 || path[0] != '/' {
		return 0, 0, false
	}
	pathLow := strings.ToLower(path)
	// PagerDuty integration key: /integration/<key>/enqueue (or on pagerduty host).
	if strings.HasPrefix(pathLow, "/integration/") && len(path) > len("/integration/") {
		keyStart := len("/integration/")
		rest := path[keyStart:]
		keyEnd := len(path)
		hasEnqueue := false
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			keyEnd = keyStart + slash
			hasEnqueue = strings.HasPrefix(strings.ToLower(rest[slash:]), "/enqueue")
		}
		if keyEnd > keyStart && (hasEnqueue || strings.Contains(hostLow, "pagerduty")) {
			return keyStart, keyEnd, true
		}
	}
	// BetterUptime / BetterStack heartbeat: /api/v1/heartbeat/<token>.
	if strings.HasPrefix(pathLow, "/api/v1/heartbeat/") && len(path) > len("/api/v1/heartbeat/") {
		rest := path[len("/api/v1/heartbeat/"):]
		if !isBenignWebhookStaticLeaf(strings.ToLower(rest)) {
			return len("/api/v1/heartbeat/"), len(path), true
		}
	}
	// Dedicated heartbeat/ping capability hosts (hc-ping.com, hchk.io, nosnch.in, cronitor.link, deadmanssnitch.com).
	if isHeartbeatCapabilityHost(hostLow) {
		if strings.HasPrefix(pathLow, "/p/") && len(path) > 3 {
			return 3, len(path), true
		}
		rest := path[1:]
		segEnd := len(path)
		if slash := strings.IndexByte(rest, '/'); slash > 0 {
			tailLow := strings.ToLower(rest[slash+1:])
			if tailLow == "start" || tailLow == "fail" || tailLow == "log" || isAllASCIIDigitsStr(tailLow) {
				segEnd = 1 + slash
			}
		}
		if segEnd > 1 && !isBenignWebhookStaticLeaf(strings.ToLower(path[1:segEnd])) {
			return 1, segEnd, true
		}
	}
	// Discord versioned webhooks: /api/v<digits>/webhooks/<id>/<token>.
	if pLen := matchDiscordVersionedWebhooksPrefixLen(pathLow); pLen > 0 && len(path) > pLen {
		restTrim := strings.TrimRight(path[pLen:], "/")
		if restTrim == "" || isAllBenignWebhookStaticPath("/"+strings.ToLower(restTrim)) {
			return 0, 0, false
		}
		if slash := strings.IndexByte(restTrim, '/'); slash > 0 && slash+1 < len(restTrim) {
			return pLen, len(path), true
		}
		if strings.Contains(hostLow, "discord") {
			return pLen, len(path), true
		}
	}
	// Known path-scoped webhook platforms (Discord, Zapier, Teams, Slack).
	for _, prefix := range []string{
		"/api/webhooks/",
		"/webhooks/",
		"/webhookb2/",
		"/incomingwebhooks/",
		"/hooks/catch/",
		"/services/",
	} {
		if !strings.HasPrefix(pathLow, prefix) || len(path) <= len(prefix) {
			continue
		}
		rest := path[len(prefix):]
		restTrim := strings.TrimRight(rest, "/")
		switch prefix {
		case "/services/":
			if isWebhookURLHost(hostLow) || isSlackWebhookPathAfterServices(rest) {
				return len(prefix), len(path), true
			}
		case "/api/webhooks/", "/hooks/catch/":
			if restTrim == "" || isAllBenignWebhookStaticPath("/"+strings.ToLower(restTrim)) {
				return 0, 0, false
			}
			if slash := strings.IndexByte(restTrim, '/'); slash > 0 && slash+1 < len(restTrim) {
				return len(prefix), len(path), true
			}
			if isWebhookURLHost(hostLow) || strings.Contains(hostLow, "discord") || strings.Contains(hostLow, "zapier") {
				return len(prefix), len(path), true
			}
		case "/webhooks/":
			if restTrim == "" || isAllBenignWebhookStaticPath("/"+strings.ToLower(restTrim)) {
				return 0, 0, false
			}
			if slash := strings.IndexByte(restTrim, '/'); slash > 0 && slash+1 < len(restTrim) {
				seg1 := restTrim[:slash]
				seg2 := restTrim[slash+1:]
				if isWebhookURLHost(hostLow) || isOpaquePathCapabilitySegment(seg1, true) || isOpaquePathCapabilitySegmentOnRoute(seg2, true, true) || isAllASCIIDigitsStr(seg1) {
					return len(prefix), len(path), true
				}
				return 0, 0, false
			}
			if isWebhookURLHost(hostLow) {
				return len(prefix), len(path), true
			}
		case "/webhookb2/", "/incomingwebhooks/":
			if hostLow != "" || strings.Contains(strings.ToLower(rest), "/incomingwebhook") || strings.IndexByte(rest, '/') > 0 {
				return len(prefix), len(path), true
			}
		}
	}
	if isWebhookURLHost(hostLow) && !isAllBenignWebhookStaticPath(pathLow) {
		return 1, len(path), true
	}
	return 0, 0, false
}

// matchMatrixParamDelimAt checks whether seg[pos:] starts with an RFC 3986
// matrix-parameter delimiter (';', '%3B', or JSON-escaped '\u003b'/'\\u003b')
// and returns its byte length.
func matchMatrixParamDelimAt(seg string, pos int) int {
	if pos >= len(seg) {
		return 0
	}
	switch seg[pos] {
	case ';':
		return 1
	case '%':
		if pos+3 <= len(seg) && strings.EqualFold(seg[pos:pos+3], "%3b") {
			return 3
		}
	case '\\':
		k := pos
		for k < len(seg) && seg[k] == '\\' {
			k++
		}
		bs := k - pos
		if (bs == 1 || bs == 2) && k+5 <= len(seg) &&
			(seg[k] == 'u' || seg[k] == 'U') &&
			seg[k+1] == '0' && seg[k+2] == '0' && seg[k+3] == '3' &&
			(seg[k+4] == 'b' || seg[k+4] == 'B') {
			return (k - pos) + 5
		}
	}
	return 0
}

// findMatrixParamStart returns the byte index of the first RFC 3986 path
// matrix-parameter delimiter (';', '%3B', or JSON-escaped '\u003b'/'\\u003b')
// inside seg, or -1 if none is present.
func findMatrixParamStart(seg string) int {
	for i := 0; i < len(seg); i++ {
		if matchMatrixParamDelimAt(seg, i) > 0 {
			return i
		}
	}
	return -1
}

func findMatrixParamEqInSeg(seg string) (eqStart, eqEnd int, ok bool) {
	eqStart, eqEnd, ok = findQueryParamEqInSegWithOpts(seg, true, true)
	if pct := indexASCIIFold(seg, "%3d"); pct > 0 && (!ok || pct < eqStart) {
		eqStart, eqEnd, ok = pct, pct+3, true
	}
	return eqStart, eqEnd, ok
}

// emitSensitiveMatrixParamSpans emits value spans (relative to tail) for
// sensitive RFC 3986 matrix parameters (e.g. ;jsessionid=<val>) so plain URLs
// outside key=value fields redact both the base segment and matrix session IDs.
func emitSensitiveMatrixParamSpans(tail string, emit func(relStart, relEnd int)) {
	for i := 0; i < len(tail); {
		dLen := matchMatrixParamDelimAt(tail, i)
		if dLen == 0 {
			i++
			continue
		}
		pStart := i + dLen
		pEnd := pStart
		for pEnd < len(tail) && matchMatrixParamDelimAt(tail, pEnd) == 0 {
			pEnd++
		}
		seg := tail[pStart:pEnd]
		if eqStart, eqEnd, ok := findMatrixParamEqInSeg(seg); ok && eqStart > 0 {
			key := decodePercentASCIIKey(seg[:eqStart])
			valStart := pStart + eqEnd
			if valStart < pEnd && isSensitiveURLQueryParamKey(key) {
				emit(valStart, pEnd)
			}
		}
		i = pEnd
	}
}

func isStrictLowerHexID(s string) bool {
	if len(s) < 16 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isCapabilityRouteWord(wordLow string) bool {
	switch wordLow {
	case "auth", "authentication", "authorization", "authorize", "authenticate",
		"credential", "credentials", "cred", "creds",
		"jwt", "jwts", "assertion", "assertions", "saml", "oidc", "sso",
		"cert", "certs", "certificate", "certificates",
		"consent", "impersonate", "impersonation", "delegation",
		"grant", "grants", "exchange", "introspect", "revoke", "revocation",
		"signature", "signatures",
		"otp", "totp", "hotp", "token", "tokens", "secret", "secrets",
		"password", "passwords", "passwd", "passphrase", "passphrases",
		"apikey", "apikeys", "privatekey", "privatekeys", "secretkey", "secretkeys",
		"accesskey", "accesskeys", "clientsecret", "clientsecrets", "bearer",
		"key", "keys", "session", "sessions",
		"login", "oauth", "oauth2", "reset", "verify", "verification",
		"invite", "invitations", "magic", "magiclink", "magiclinks",
		"resetlink", "sharelink", "sharelinks", "signedurl", "presignedurl",
		"download", "downloads", "upload", "uploads", "export", "exports",
		"signed", "presigned", "share", "shares", "shared", "file", "files",
		"hook", "hooks", "webhook", "webhooks", "callback", "callbacks",
		"short":
		return true
	default:
		return false
	}
}

func isRouteSegSeparatorByte(b byte) bool {
	return b == '-' || b == '_' || b == '.' || b == ' ' || b == '/'
}

func hasCapabilityRouteWordInSegment(decodedSeg string) bool {
	var buf [20]byte
	prevWasSingleO := false
	checkTok := func(start, end int) bool {
		n := end - start
		if n <= 0 || n > len(buf) {
			prevWasSingleO = false
			return false
		}
		for k := 0; k < n; k++ {
			buf[k] = foldASCIILowerByte(decodedSeg[start+k])
		}
		word := string(buf[:n])
		if isCapabilityRouteWord(word) {
			return true
		}
		if prevWasSingleO && (word == "auth" || word == "auth2") {
			return true
		}
		prevWasSingleO = n == 1 && buf[0] == 'o'
		return false
	}
	tokStart := -1
	for i := 0; i < len(decodedSeg); i++ {
		b := decodedSeg[i]
		if isRouteSegSeparatorByte(b) {
			if tokStart >= 0 {
				if checkTok(tokStart, i) {
					return true
				}
				tokStart = -1
			}
			prevWasSingleO = false
			continue
		}
		if tokStart < 0 {
			tokStart = i
			continue
		}
		if b >= 'A' && b <= 'Z' {
			prev := decodedSeg[i-1]
			prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
			nextLower := i+1 < len(decodedSeg) && decodedSeg[i+1] >= 'a' && decodedSeg[i+1] <= 'z'
			if prevLowerOrDigit || nextLower {
				if checkTok(tokStart, i) {
					return true
				}
				tokStart = i
			}
		}
	}
	if tokStart >= 0 && checkTok(tokStart, len(decodedSeg)) {
		return true
	}
	return false
}

func isRouteVersionSegment(segLow string) bool {
	if len(segLow) < 2 || len(segLow) > 12 || segLow[0] != 'v' {
		return false
	}
	i := 1
	digits := 0
	for i < len(segLow) && segLow[i] >= '0' && segLow[i] <= '9' {
		digits++
		i++
	}
	if digits == 0 || digits > 2 {
		return false
	}
	if i == len(segLow) {
		return true
	}
	rest := segLow[i:]
	if rest[0] == '.' {
		minor := rest[1:]
		return len(minor) >= 1 && len(minor) <= 2 && isAllASCIIDigitsStr(minor)
	}
	for _, stage := range []string{"alpha", "beta"} {
		if strings.HasPrefix(rest, stage) {
			tail := rest[len(stage):]
			return tail == "" || (len(tail) <= 2 && isAllASCIIDigitsStr(tail))
		}
	}
	return false
}

// isOrdinaryResourceRouteWord reports whether wordLow is in the closed
// allowlist of ordinary REST resource nouns permitted to leave a following
// UUID or hex ID unmasked on explicit 200/201/202/204/304/404 lines. Unknown
// words fail closed by default; add new benign resource nouns here as needed.
func isOrdinaryResourceRouteWord(wordLow string) bool {
	switch wordLow {
	case "item", "items", "user", "users", "order", "orders", "product", "products",
		"record", "records", "event", "events", "job", "jobs", "task", "tasks",
		"run", "runs", "build", "builds", "project", "projects",
		"dataset", "datasets", "table", "tables", "row", "rows", "query", "queries",
		"pipeline", "pipelines", "stream", "streams", "trace", "traces",
		"span", "spans", "log", "logs", "metric", "metrics", "batch", "batches",
		"deployment", "deployments", "release", "releases", "cluster", "clusters",
		"node", "nodes", "pod", "pods", "service", "services", "instance", "instances",
		"workspace", "workspaces", "org", "orgs", "organization", "organizations",
		"tenant", "tenants", "team", "teams", "group", "groups", "member", "members",
		"profile", "profiles", "list", "lists", "dashboard", "dashboards",
		"alert", "alerts", "incident", "incidents", "ticket", "tickets",
		"issue", "issues", "pull", "pulls", "commit", "commits",
		"repo", "repos", "repository", "repositories", "package", "packages",
		"object", "objects", "entity", "entities", "resource", "resources",
		"collection", "collections", "entry", "entries", "page", "pages",
		"post", "posts", "comment", "comments", "message", "messages",
		"thread", "threads", "channel", "channels", "notification", "notifications",
		"customer", "customers", "subscription", "subscriptions", "plan", "plans",
		"catalog", "catalogs", "inventory", "widget", "widgets",
		"book", "books", "article", "articles", "filetype", "filetypes":
		return true
	default:
		return false
	}
}

// isBenignRouteModifierWord reports whether wordLow is in the closed allowlist
// of non-secret modifiers permitted alongside an ordinary resource noun in a
// compound path segment. Unknown words fail closed by default; extend as needed.
func isBenignRouteModifierWord(wordLow string) bool {
	switch wordLow {
	case "s", "r", "go", "api", "public", "active", "default", "all", "by", "sub",
		"meta", "info", "detail", "details", "status", "summary", "history",
		"settings", "config":
		return true
	default:
		return false
	}
}

func isBenignOrdinaryResourceRouteSegment(seg, segLow string) bool {
	if seg == "" || len(seg) > 64 {
		return false
	}
	if seg[0] == '-' || seg[0] == '_' || seg[len(seg)-1] == '-' || seg[len(seg)-1] == '_' {
		return false
	}
	for i := 0; i < len(seg); i++ {
		b := seg[i]
		isLetter := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		if !isLetter && b != '-' && b != '_' {
			return false
		}
	}
	if isOrdinaryResourceRouteWord(segLow) {
		return true
	}
	var buf [20]byte
	hasOrdinaryNoun := false
	validateTok := func(start, end int) bool {
		n := end - start
		if n <= 0 || n > len(buf) {
			return false
		}
		for k := 0; k < n; k++ {
			buf[k] = foldASCIILowerByte(seg[start+k])
		}
		word := string(buf[:n])
		if isOrdinaryResourceRouteWord(word) {
			hasOrdinaryNoun = true
			return true
		}
		return isBenignRouteModifierWord(word)
	}
	tokStart := -1
	for i := 0; i < len(seg); i++ {
		b := seg[i]
		if b == '-' || b == '_' {
			if tokStart >= 0 {
				if !validateTok(tokStart, i) {
					return false
				}
				tokStart = -1
			}
			continue
		}
		if tokStart < 0 {
			tokStart = i
			continue
		}
		if b >= 'A' && b <= 'Z' {
			prev := seg[i-1]
			prevLower := prev >= 'a' && prev <= 'z'
			nextLower := i+1 < len(seg) && seg[i+1] >= 'a' && seg[i+1] <= 'z'
			if prevLower || nextLower {
				if !validateTok(tokStart, i) {
					return false
				}
				tokStart = i
			}
		}
	}
	if tokStart >= 0 && !validateTok(tokStart, len(seg)) {
		return false
	}
	return hasOrdinaryNoun
}

func nextNonEmptyPathBaseSeg(path string, from int) string {
	for i := from; i < len(path); {
		for i < len(path) && path[i] == '/' {
			i++
		}
		if i >= len(path) {
			return ""
		}
		j := i
		for j < len(path) && path[j] != '/' {
			j++
		}
		seg := path[i:j]
		if semi := findMatrixParamStart(seg); semi >= 0 {
			seg = seg[:semi]
		}
		if seg != "" {
			return seg
		}
		i = j + 1
	}
	return ""
}

func isSensitiveOrCapabilityRouteSegmentAt(decodedSeg, decodedLow string, segIdx int, nextSeg string) bool {
	if decodedLow == "s" || decodedLow == "r" {
		return true
	}
	if decodedLow == "go" {
		if segIdx == 0 || nextSeg == "" {
			return true
		}
		return isOpaquePathCapabilitySegmentOnRoute(nextSeg, true, false) ||
			isStandardUUIDLower(strings.ToLower(nextSeg)) ||
			isStrictLowerHexID(nextSeg)
	}
	if isCapabilityRouteWord(decodedLow) {
		return true
	}
	return hasCapabilityRouteWordInSegment(decodedSeg)
}

func isBenignNonAuthPathResourceID(seg string, seenCapabilityOrAuthPrefix, prevResourceSegOK bool) bool {
	if seenCapabilityOrAuthPrefix || !prevResourceSegOK {
		return false
	}
	return isStandardUUIDLower(strings.ToLower(seg)) || isStrictLowerHexID(seg)
}

// emitSensitiveURLPathSpans emits redaction spans (relative to path) for
// provider-scoped webhook/heartbeat URLs, Telegram /bot<digits>:<token> paths,
// explicit secret-prefixed/JWT segments, and—when allowAmbiguousOpaque is true
// (e.g. authorization/401/403/credential-diagnostic context)—ambiguous opaque
// capability segments (UUIDs, >=16-char hex, >=16-char mixed/Base64URL tokens)
// while keeping ordinary 200 OK REST/OTel trace/UUID routes intact.
func emitSensitiveURLPathSpans(hostLow, path string, allowAmbiguousOpaque, exemptNonAuthBenignID bool, isSegBlocked func(relStart, relEnd int) bool, emit func(relStart, relEnd int)) {
	if rStart, rEnd, ok := secretWebhookPathRedactSpan(hostLow, path); ok {
		emit(rStart, rEnd)
		return
	}
	if len(path) <= 1 || path[0] != '/' {
		return
	}
	sensitiveActionDepth := 0
	seenCapabilityOrAuthPrefix := false
	prevResourceSegOK := false
	segIdx := 0
	for i := 1; i < len(path); {
		j := i
		for j < len(path) && path[j] != '/' {
			j++
		}
		if j > i {
			seg := path[i:j]
			baseEnd := len(seg)
			if semi := findMatrixParamStart(seg); semi >= 0 {
				baseEnd = semi
				emitSensitiveMatrixParamSpans(seg[semi:], func(rStart, rEnd int) {
					emit(i+semi+rStart, i+semi+rEnd)
				})
			}
			baseSeg := seg[:baseEnd]
			if baseSeg != "" {
				onSensitiveRoute := sensitiveActionDepth > 0
				if sensitiveActionDepth > 0 {
					sensitiveActionDepth--
				}
				baseLow := strings.ToLower(baseSeg)
				decodedSeg := decodePercentASCIIKey(baseSeg)
				decodedLow := baseLow
				if decodedSeg != baseSeg {
					decodedLow = strings.ToLower(decodedSeg)
				}
				segBlocked := isSegBlocked != nil && isSegBlocked(i, i+baseEnd)
				emittedSeg := false
				if tStart, tEnd, ok := matchTelegramBotTokenSegment(baseSeg); ok {
					emit(i+tStart, i+tEnd)
					emittedSeg = true
				} else if isSensitiveCapabilityActionPathSeg(decodedLow) {
					sensitiveActionDepth = 3
					seenCapabilityOrAuthPrefix = true
				} else if isOpaquePathCapabilitySegmentOnRoute(baseSeg, allowAmbiguousOpaque, onSensitiveRoute) {
					if !exemptNonAuthBenignID || onSensitiveRoute || !isBenignNonAuthPathResourceID(baseSeg, seenCapabilityOrAuthPrefix, prevResourceSegOK) {
						emit(i, i+baseEnd)
						emittedSeg = true
					}
				}
				if !seenCapabilityOrAuthPrefix {
					nextSeg := ""
					if decodedLow == "go" && segIdx > 0 {
						nextSeg = nextNonEmptyPathBaseSeg(path, j+1)
					}
					if isSensitiveOrCapabilityRouteSegmentAt(decodedSeg, decodedLow, segIdx, nextSeg) {
						seenCapabilityOrAuthPrefix = true
					}
				}
				switch {
				case seenCapabilityOrAuthPrefix || emittedSeg || segBlocked || strings.IndexByte(baseSeg, '%') >= 0:
					prevResourceSegOK = false
				case isRouteVersionSegment(baseLow):
					// Preserve positive evidence across an intervening version segment (e.g. /profile/v1/<id>).
				default:
					prevResourceSegOK = isBenignOrdinaryResourceRouteSegment(baseSeg, baseLow)
				}
				segIdx++
			}
		}
		i = j + 1
	}
}

// normalizeJSONEscapedSlashesWithMap collapses JSON-escaped slashes (\/ and \\/)
// into '/' and returns an index map from normalized offsets back to original byte
// offsets in s. Returns (s, nil) with zero allocations when no escaped slashes exist.
func normalizeJSONEscapedSlashesWithMap(s string) (string, []int) {
	if !strings.Contains(s, `\/`) {
		return s, nil
	}
	buf := make([]byte, 0, len(s))
	idxMap := make([]int, 0, len(s)+1)
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			k := i
			for k < len(s) && s[k] == '\\' {
				k++
			}
			bs := k - i
			if k < len(s) && s[k] == '/' && (bs == 1 || bs == 2) {
				buf = append(buf, '/')
				idxMap = append(idxMap, i)
				i = k + 1
				continue
			}
			for j := i; j < k; j++ {
				buf = append(buf, '\\')
				idxMap = append(idxMap, j)
			}
			i = k
			continue
		}
		buf = append(buf, s[i])
		idxMap = append(idxMap, i)
		i++
	}
	idxMap = append(idxMap, len(s))
	return string(buf), idxMap
}

// testWebhookCoverChecksHook is an optional test-only hook invoked with the
// number of covered-range comparisons made during Pass 2 of
// appendSensitiveWebhookURLPathSpans. Nil in production.
var testWebhookCoverChecksHook func(int)

// testWebhookFragProbeBytesHook is an optional test-only hook invoked with the
// number of query bytes inspected by the SPA hash-route lookahead in Pass 1 of
// appendSensitiveWebhookURLPathSpansWithOpts. Nil in production.
var testWebhookFragProbeBytesHook func(int)

func matchHashFragmentDelimWithRunAt(s string, pos int) (hashLen, runLen int) {
	if pos >= len(s) {
		return 0, 0
	}
	if s[pos] == '#' {
		return 1, 1
	}
	if s[pos] == '%' && pos+3 <= len(s) && strings.EqualFold(s[pos:pos+3], "%23") {
		return 3, 3
	}
	if s[pos] == '\\' {
		cp, _, totalLen, ok := matchJSONUnicodeEscapeAt(s, pos)
		if ok && cp == '#' {
			return totalLen, totalLen
		}
		return 0, totalLen
	}
	return 0, 0
}

func matchHashFragmentDelimAt(s string, pos int) int {
	hashLen, _ := matchHashFragmentDelimWithRunAt(s, pos)
	return hashLen
}

func matchHashBangMarkAt(s string, pos int) int {
	if pos >= len(s) {
		return 0
	}
	if s[pos] == '!' {
		return 1
	}
	if s[pos] == '%' && pos+3 <= len(s) && strings.EqualFold(s[pos:pos+3], "%21") {
		return 3
	}
	return 0
}

func isPrecededByHashOnlyDelim(s string, pos int) bool {
	if pos <= 0 {
		return false
	}
	if s[pos-1] == '#' {
		return true
	}
	if pos >= 3 && s[pos-3] == '%' && strings.EqualFold(s[pos-3:pos], "%23") {
		return true
	}
	if pos >= 6 && (s[pos-5] == 'u' || s[pos-5] == 'U') &&
		s[pos-4] == '0' && s[pos-3] == '0' && s[pos-2] == '2' && s[pos-1] == '3' &&
		s[pos-6] == '\\' {
		bs := countBackslashesBefore(s, pos-5)
		return bs%2 == 1 || bs%4 == 2
	}
	return false
}

func isPrecededByHashBangDelim(s string, pos int) bool {
	if pos >= 2 && s[pos-1] == '!' && isPrecededByHashOnlyDelim(s, pos-1) {
		return true
	}
	if pos >= 4 && s[pos-3] == '%' && strings.EqualFold(s[pos-3:pos], "%21") && isPrecededByHashOnlyDelim(s, pos-3) {
		return true
	}
	return false
}

func isPrecededByHashFragmentDelim(s string, pos int) bool {
	return isPrecededByHashOnlyDelim(s, pos) || isPrecededByHashBangDelim(s, pos)
}

// appendSensitiveWebhookURLPathSpans scans HTTP(S) and origin-less path-only
// webhook/capability URLs (including JSON-escaped `\/` slashes) inside a retained
// field value (Slack, Discord, versioned Discord `/api/v10/webhooks/...`, Teams,
// Zapier, PagerDuty `/integration/<key>/enqueue`, and generic hooks/webhooks/
// callback hosts even when there is no '=' query string) and emits redaction
// spans covering only the secret capability portion.
func appendSensitiveWebhookURLPathSpans(val string, baseOff int, appendSpan func(start, end int), enclosingQuote byte) {
	appendSensitiveWebhookURLPathSpansWithOpts(val, baseOff, appendSpan, enclosingQuote, false)
}

func appendSensitiveWebhookURLPathSpansWithOpts(val string, baseOff int, appendSpan func(start, end int), enclosingQuote byte, allowAmbiguousOpaque bool) {
	appendSensitiveWebhookURLPathSpansWithExempt(val, baseOff, appendSpan, enclosingQuote, allowAmbiguousOpaque, false, nil)
}

func appendSensitiveWebhookURLPathSpansWithExempt(val string, baseOff int, appendSpan func(start, end int), enclosingQuote byte, allowAmbiguousOpaque, exemptNonAuthBenignID bool, blockedMasks []diagSpan) {
	if strings.IndexByte(val, '/') < 0 {
		return
	}
	norm, idxMap := normalizeJSONEscapedSlashesWithMap(val)
	var isNormRangeBlocked func(nStart, nEnd int) bool
	if len(blockedMasks) > 0 {
		isNormRangeBlocked = func(nStart, nEnd int) bool {
			if nEnd <= nStart {
				return false
			}
			origStart := nStart
			origEnd := nEnd
			if idxMap != nil {
				origStart = idxMap[nStart]
				origEnd = idxMap[nEnd]
			}
			return isRangeOverlappedBySortedMasks(baseOff+origStart, baseOff+origEnd, blockedMasks)
		}
	}
	makeSegBlocked := func(normBase, leadingSlash int) func(relStart, relEnd int) bool {
		if isNormRangeBlocked == nil {
			return nil
		}
		return func(relStart, relEnd int) bool {
			if relStart < leadingSlash || relEnd <= relStart {
				return false
			}
			return isNormRangeBlocked(normBase+relStart-leadingSlash, normBase+relEnd-leadingSlash)
		}
	}
	emitMapped := func(nStart, nEnd int) {
		if nEnd <= nStart {
			return
		}
		seg := norm[nStart:nEnd]
		if seg == "[REDACTED]" || seg == "[REDACTED_PRIVATE_KEY]" {
			return
		}
		origStart, origEnd := nStart, nEnd
		if idxMap != nil {
			origStart = idxMap[nStart]
			origEnd = idxMap[nEnd]
		}
		appendSpan(baseOff+origStart, baseOff+origEnd)
	}
	scanPathEnd := func(s string, pathStart int, tokenOpenQuote byte, wrappedInParen bool) int {
		urlEnd := pathStart
		bsRun := 0
		for urlEnd < len(s) {
			c := s[urlEnd]
			if c == '\\' {
				bsRun++
				urlEnd++
				continue
			}
			if bsRun > 0 {
				if c == '"' || (bsRun%2 == 1 && (c == 'n' || c == 'r' || c == 't')) {
					urlEnd -= bsRun
					break
				}
				bsRun = 0
			}
			if c == '[' {
				switch {
				case strings.HasPrefix(s[urlEnd:], "[REDACTED_PRIVATE_KEY]"):
					urlEnd += len("[REDACTED_PRIVATE_KEY]")
					continue
				case strings.HasPrefix(s[urlEnd:], "[REDACTED]"):
					urlEnd += len("[REDACTED]")
					continue
				}
			}
			if c == '?' || c == '#' || c == ' ' || c == '\t' || c == '<' || c == '>' || c == '}' || c == ']' {
				break
			}
			if c == ',' && urlEnd+1 < len(s) && (hasHTTPURLPrefixFold(s[urlEnd+1:]) || strings.HasPrefix(s[urlEnd+1:], "//")) {
				break
			}
			if c == '%' && urlEnd+3 < len(s) && strings.EqualFold(s[urlEnd:urlEnd+3], "%23") {
				afterHash := urlEnd + 3
				if s[afterHash] == '/' || matchHashBangMarkAt(s, afterHash) > 0 {
					break
				}
			}
			if c == '"' && tokenOpenQuote != '\'' {
				break
			}
			if c == '\'' && tokenOpenQuote == '\'' {
				break
			}
			if c == ')' && wrappedInParen {
				break
			}
			urlEnd++
		}
		if urlEnd > pathStart && s[urlEnd-1] == ':' && (urlEnd >= len(s) || s[urlEnd] == ' ' || s[urlEnd] == '\t') {
			urlEnd--
		}
		return urlEnd
	}
	// Pass 1: Full HTTP(S) and scheme-relative (//host/path) webhook/capability URLs.
	hasHashFrag := strings.IndexByte(norm, '#') >= 0 ||
		containsASCIIFold(norm, "%23") ||
		containsASCIIFold(norm, `\u0023`)
	fragProbeBytes := 0
	type coveredRange struct{ start, end int }
	var covered []coveredRange
	if strings.Contains(norm, "//") {
		for pos := 0; pos+4 < len(norm); {
			rel := strings.Index(norm[pos:], "//")
			if rel < 0 {
				break
			}
			slashPos := pos + rel
			pos = slashPos + 2
			isSchemeRelative := true
			schemeStart := slashPos
			if slashPos > 0 && norm[slashPos-1] == ':' {
				sep := slashPos - 1
				isHTTP := (sep >= 4 && strings.EqualFold(norm[sep-4:sep], "http")) ||
					(sep >= 5 && strings.EqualFold(norm[sep-5:sep], "https"))
				if !isHTTP {
					continue
				}
				schemeStart = sep - 4
				if sep >= 5 && strings.EqualFold(norm[sep-5:sep], "https") {
					schemeStart = sep - 5
				}
				if schemeStart > 0 && isURISchemeByte(norm[schemeStart-1]) {
					continue
				}
				isSchemeRelative = false
			} else {
				// Scheme-relative URL (`//hooks.example.invalid/api/webhooks/...`):
				// require clean leading boundary and immediate alnum host start so
				// C/Go/JS comments (`// see hooks.example.invalid`) never match.
				if slashPos > 0 {
					prevB := norm[slashPos-1]
					if prevB != ' ' && prevB != '\t' && prevB != '"' && prevB != '\'' &&
						prevB != '=' && prevB != '(' && prevB != '[' && prevB != '<' && prevB != '{' &&
						prevB != ',' && prevB != ';' && prevB != ':' {
						continue
					}
				}
				if slashPos+2 >= len(norm) || (!isASCIIAlnum(norm[slashPos+2]) && norm[slashPos+2] != '[') {
					continue
				}
			}
			tokenOpenQuote := enclosingQuote
			wrappedInParen := false
			if schemeStart > 0 {
				switch norm[schemeStart-1] {
				case '\'':
					tokenOpenQuote = '\''
				case '"':
					tokenOpenQuote = '"'
				case '(':
					wrappedInParen = true
				}
			}
			hostStart := slashPos + 2
			hostEnd := hostStart
			inIPv6 := false
			for hostEnd < len(norm) {
				c := norm[hostEnd]
				if c == '[' {
					switch {
					case strings.HasPrefix(norm[hostEnd:], "[REDACTED_PRIVATE_KEY]"):
						hostEnd += len("[REDACTED_PRIVATE_KEY]")
						continue
					case strings.HasPrefix(norm[hostEnd:], "[REDACTED]"):
						hostEnd += len("[REDACTED]")
						continue
					}
					if !inIPv6 && (hostEnd == hostStart || norm[hostEnd-1] == '@') {
						inIPv6 = true
						hostEnd++
						continue
					}
				}
				if c == ']' && inIPv6 {
					inIPv6 = false
					hostEnd++
					continue
				}
				if c == '/' || c == '?' || c == '#' || c == ' ' || c == '\t' || c == '"' || c == '\'' ||
					c == '\\' || c == '<' || c == '>' || c == ')' || c == '}' || c == ']' || c == ',' || c == ';' {
					break
				}
				hostEnd++
			}
			hostNameStart := hostStart
			if at := strings.LastIndexByte(norm[hostStart:hostEnd], '@'); at >= 0 {
				hostNameStart = hostStart + at + 1
			}
			hostNameEnd := hostEnd
			if hostNameStart < hostEnd && norm[hostNameStart] == '[' {
				if closeBr := strings.IndexByte(norm[hostNameStart:hostEnd], ']'); closeBr > 0 {
					hostNameEnd = hostNameStart + closeBr + 1
				}
			} else if colon := strings.LastIndexByte(norm[hostNameStart:hostEnd], ':'); colon >= 0 {
				hostNameEnd = hostNameStart + colon
			}
			host := norm[hostNameStart:hostNameEnd]
			isIPv6Host := len(host) >= 4 && host[0] == '[' && host[len(host)-1] == ']'
			if host == "" || (isSchemeRelative && !isIPv6Host && strings.IndexByte(host, '.') <= 0) {
				continue
			}
			hostLow := strings.ToLower(host)
			isTeamsTenantPath := strings.HasSuffix(hostLow, ".webhook.office.com") &&
				hostEnd < len(norm) && norm[hostEnd] == '/' &&
				((len(norm)-hostEnd >= len("/webhookb2/") && strings.EqualFold(norm[hostEnd:hostEnd+len("/webhookb2/")], "/webhookb2/")) ||
					(len(norm)-hostEnd >= len("/incomingwebhooks/") && strings.EqualFold(norm[hostEnd:hostEnd+len("/incomingwebhooks/")], "/incomingwebhooks/")))
			if !isTeamsTenantPath {
				if subEnd := webhookSubdomainCapabilityPrefixEnd(hostLow); subEnd > 0 {
					emitMapped(hostNameStart, hostNameStart+subEnd)
				}
			}
			urlEnd := hostEnd
			if hostEnd < len(norm) && norm[hostEnd] == '/' {
				pathStart := hostEnd
				urlEnd = scanPathEnd(norm, pathStart, tokenOpenQuote, wrappedInParen)
				emitSensitiveURLPathSpans(hostLow, norm[pathStart:urlEnd], allowAmbiguousOpaque, exemptNonAuthBenignID, makeSegBlocked(pathStart, 0), func(rStart, rEnd int) {
					emitMapped(pathStart+rStart, pathStart+rEnd)
				})
			}
			// Scan SPA hash-route fragments (`#/reset-password/<token>`,
			// `#!/verify/<code>`, `\u0023/reset-password/<token>`) while leaving
			// plain non-route anchors (`#section-2`, `#top`) untouched.
			// Bound fragProbe on list/URL delimiters (including `,` and nested
			// `http(s)://`) and skip completely when the line has no hash marker
			// so comma-separated URL lists stay strictly O(N).
			if hasHashFrag {
				fragProbe := urlEnd
				if fragProbe < len(norm) && norm[fragProbe] == '?' {
					probeStart := fragProbe
					for fragProbe < len(norm) {
						c := norm[fragProbe]
						if c == '#' || c == ',' || c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
							c == '<' || c == '>' || c == '}' || c == ']' ||
							(c == '"' && tokenOpenQuote != '\'') || (c == '\'' && tokenOpenQuote == '\'') ||
							(c == ')' && wrappedInParen) {
							break
						}
						if c == '%' && matchHashFragmentDelimAt(norm, fragProbe) > 0 {
							break
						}
						if c == '\\' {
							hashLen, runLen := matchHashFragmentDelimWithRunAt(norm, fragProbe)
							if hashLen > 0 {
								break
							}
							k := fragProbe + runLen
							if k >= len(norm) || norm[k] == '"' || (runLen%2 == 1 && (norm[k] == 'n' || norm[k] == 'r' || norm[k] == 't')) {
								break
							}
							fragProbe = k
							continue
						}
						fragProbe++
					}
					fragProbeBytes += fragProbe - probeStart
				}
				if hashLen := matchHashFragmentDelimAt(norm, fragProbe); hashLen > 0 {
					fragStart := fragProbe + hashLen
					bangLen := matchHashBangMarkAt(norm, fragStart)
					fragRouteStart := fragStart + bangLen
					if fragRouteStart < len(norm) && norm[fragRouteStart] == '/' {
						fragRouteEnd := scanPathEnd(norm, fragRouteStart, tokenOpenQuote, wrappedInParen)
						emitSensitiveURLPathSpans(hostLow, norm[fragRouteStart:fragRouteEnd], allowAmbiguousOpaque, exemptNonAuthBenignID, makeSegBlocked(fragRouteStart, 0), func(rStart, rEnd int) {
							emitMapped(fragRouteStart+rStart, fragRouteStart+rEnd)
						})
						urlEnd = fragRouteEnd
					} else if bangLen > 0 && fragRouteStart < len(norm) && isASCIIAlnum(norm[fragRouteStart]) {
						fragRouteEnd := scanPathEnd(norm, fragRouteStart, tokenOpenQuote, wrappedInParen)
						rawRoute := norm[fragRouteStart:fragRouteEnd]
						if strings.IndexByte(rawRoute, '/') > 0 {
							emitSensitiveURLPathSpans(hostLow, "/"+rawRoute, allowAmbiguousOpaque, exemptNonAuthBenignID, makeSegBlocked(fragRouteStart, 1), func(rStart, rEnd int) {
								if rStart >= 1 && rEnd > rStart {
									emitMapped(fragRouteStart+rStart-1, fragRouteStart+rEnd-1)
								}
							})
							urlEnd = fragRouteEnd
						}
					}
				}
			}
			if urlEnd > hostEnd {
				covered = append(covered, coveredRange{start: schemeStart, end: urlEnd})
			}
			pos = max(pos, urlEnd)
		}
	}
	if testWebhookFragProbeBytesHook != nil {
		testWebhookFragProbeBytesHook(fragProbeBytes)
	}
	// Pass 2: Origin-less path-only webhook URIs (e.g. uri="/services/T.../B.../...",
	// uri="/api/v10/webhooks/<id>/<tok>", uri="/integration/<key>/enqueue") and
	// origin-less hash-route fragments (`#/reset-password/...`, `#!reset-password/...`,
	// `%23/reset-password/...`).
	// covered spans from Pass 1 are strictly ordered by start/end, so a
	// monotonic coverIdx keeps Pass 2 O(len(norm) + len(covered)).
	coverIdx := 0
	coverChecks := 0
	for pos := 0; pos < len(norm); {
		rel := strings.IndexByte(norm[pos:], '/')
		if rel < 0 {
			break
		}
		pathStart := pos + rel
		pos = pathStart + 1
		hashBangRouteStart := -1
		if pathStart > 0 {
			prev := norm[pathStart-1]
			if prev != ' ' && prev != '\t' && prev != '"' && prev != '\'' && prev != '=' && prev != '(' && prev != ':' &&
				!isPrecededByHashFragmentDelim(norm, pathStart) {
				// Also detect origin-less hashbang routes without a leading slash
				// (`#!reset-password/<tok>`, `%23!reset-password/<tok>`).
				if isASCIIAlnum(prev) || prev == '-' || prev == '_' {
					segStart := pathStart - 1
					minSeg := max(0, pathStart-48)
					for segStart > minSeg && (isASCIIAlnum(norm[segStart-1]) || norm[segStart-1] == '-' || norm[segStart-1] == '_') {
						segStart--
					}
					if isPrecededByHashBangDelim(norm, segStart) {
						hashBangRouteStart = segStart
					}
				}
				if hashBangRouteStart < 0 {
					continue
				}
			}
		}
		checkPos := pathStart
		if hashBangRouteStart >= 0 {
			checkPos = hashBangRouteStart
		}
		for coverIdx < len(covered) && covered[coverIdx].end <= checkPos {
			coverChecks++
			coverIdx++
		}
		if coverIdx < len(covered) {
			coverChecks++
			if checkPos >= covered[coverIdx].start {
				pos = max(pos, covered[coverIdx].end)
				continue
			}
		}
		if hashBangRouteStart >= 0 {
			tokenOpenQuote := enclosingQuote
			wrappedInParen := false
			urlEnd := scanPathEnd(norm, hashBangRouteStart, tokenOpenQuote, wrappedInParen)
			emitSensitiveURLPathSpans("", "/"+norm[hashBangRouteStart:urlEnd], allowAmbiguousOpaque, exemptNonAuthBenignID, makeSegBlocked(hashBangRouteStart, 1), func(rStart, rEnd int) {
				if rStart >= 1 && rEnd > rStart {
					emitMapped(hashBangRouteStart+rStart-1, hashBangRouteStart+rEnd-1)
				}
			})
			pos = max(pos, urlEnd)
			continue
		}
		if pathStart+1 < len(norm) && norm[pathStart+1] == '/' {
			// Skip authority introducer "//" of non-HTTP URI schemes (e.g. postgresql://, redis://).
			pos = pathStart + 2
			continue
		}
		tokenOpenQuote := enclosingQuote
		wrappedInParen := false
		if pathStart > 0 {
			switch norm[pathStart-1] {
			case '\'':
				tokenOpenQuote = '\''
			case '"':
				tokenOpenQuote = '"'
			case '(':
				wrappedInParen = true
			}
		}
		urlEnd := scanPathEnd(norm, pathStart, tokenOpenQuote, wrappedInParen)
		emitSensitiveURLPathSpans("", norm[pathStart:urlEnd], allowAmbiguousOpaque, exemptNonAuthBenignID, makeSegBlocked(pathStart, 0), func(rStart, rEnd int) {
			emitMapped(pathStart+rStart, pathStart+rEnd)
		})
		pos = max(pos, urlEnd)
	}
	if testWebhookCoverChecksHook != nil {
		testWebhookCoverChecksHook(coverChecks)
	}
}

func isBenignSingleHTTPURLToken(s string) bool {
	if strings.ContainsAny(s, " \t\r\n?#@%=") {
		return false
	}
	low := strings.ToLower(s)
	var rest string
	switch {
	case strings.HasPrefix(low, "https://"):
		rest = s[len("https://"):]
	case strings.HasPrefix(low, "http://"):
		rest = s[len("http://"):]
	default:
		return false
	}
	if rest == "" {
		return false
	}
	host := rest
	path := ""
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		host = rest[:slash]
		path = rest[slash:]
	}
	if host == "" {
		return false
	}
	// Strip optional :port before validating host labels; non-numeric ports
	// (e.g. :secretkey) and bracketed IPv6 literals ([dead:beef::cafe]) fail closed.
	hostName := host
	if colon := strings.LastIndexByte(hostName, ':'); colon >= 0 {
		port := hostName[colon+1:]
		if port == "" || !isAllASCIIDigits(port) {
			return false
		}
		hostName = hostName[:colon]
	}
	if hostName == "" || strings.ContainsAny(hostName, ":[]") {
		return false
	}
	hostLow := strings.ToLower(hostName)
	// Always block webhook subdomain capability hosts (e.g. secretkey.hooks.example.invalid)
	// before path checks, while allowing root webhook hosts on explicit static public/verify
	// routes (e.g. https://hooks.example.invalid/verify).
	if isWebhookSubdomainCapabilityHost(hostLow) {
		return false
	}
	// Reject host labels that look like opaque credentials (digits/underscores or long labels).
	for _, label := range strings.Split(hostLow, ".") {
		if label == "" || len(label) >= 20 || strings.ContainsAny(label, "_0123456789") {
			return false
		}
	}
	// Require an explicit allowlisted public/health/verify route path (never
	// exempt bare origin URLs with empty/root path or capability paths).
	normPath := strings.ToLower(strings.TrimSuffix(path, "/"))
	switch normPath {
	case "/verify", "/validate", "/check", "/auth", "/authz", "/authorize",
		"/health", "/healthz", "/ready", "/readyz", "/live", "/livez",
		"/status", "/ping", "/metrics", "/jwks", "/jwks.json",
		"/.well-known/openid-configuration", "/.well-known/jwks.json",
		"/oauth/token", "/oauth2/token",
		"/v1/verify", "/v2/verify", "/api/verify", "/api/v1/verify":
		return true
	default:
		return false
	}
}

func isBenignNonAuthSchemePhraseInArray(schemeLow, payload string) bool {
	payload = strings.TrimSpace(payload)
	if payload == "" {
		return true
	}
	// Preserve a single HTTP(S) URL without query/fragment/userinfo credentials
	// (e.g. "Webhook https://auth.example.com/verify").
	if isBenignSingleHTTPURLToken(payload) {
		return true
	}
	proseScheme := isNonAuthSchemeProseWord(schemeLow)
	wordIdx := 0
	for i := 0; i < len(payload); {
		for i < len(payload) && (payload[i] == ' ' || payload[i] == '\t') {
			i++
		}
		if i >= len(payload) {
			break
		}
		start := i
		for i < len(payload) && payload[i] != ' ' && payload[i] != '\t' {
			i++
		}
		tok := strings.TrimRight(payload[start:i], ".,;:!?")
		if tok == "" {
			continue
		}
		tokLow := strings.ToLower(tok)
		if wordIdx == 0 {
			// Require the first payload token to be an explicitly safe status/prose token
			// (e.g. "ext_authz", "RBAC", "PermissionDenied", "Basic", "misconfigured")
			// or a known prose word when the scheme itself is a prose word.
			if !isSafeUnknownSchemeStatusOrProseToken(tokLow) && (!proseScheme || !isNonAuthSchemeProseWord(tokLow)) {
				return false
			}
		} else {
			if !isSafeUnknownSchemeStatusOrProseToken(tokLow) && !isNonAuthSchemeProseWord(tokLow) {
				return false
			}
		}
		wordIdx++
	}
	return wordIdx > 0
}

func isHTTPAuthArrayNonBearerElemContent(inner string) bool {
	eol := stripSingleTrailingCR(inner, len(inner))
	inner = inner[:eol]
	i := 0
	for i < len(inner) && (inner[i] == ' ' || inner[i] == '\t') {
		i++
	}
	if i >= len(inner) {
		return false
	}
	schemeStart := i
	for i < len(inner) {
		b := inner[i]
		if b == ' ' || b == '\t' || b == ',' || b == '\r' || b == '\n' {
			break
		}
		i++
	}
	if i <= schemeStart || i >= len(inner) {
		return false
	}
	scheme := inner[schemeStart:i]
	if strings.EqualFold(scheme, "bearer") {
		return false
	}
	isKnown := isHTTPAuthSchemeToken(scheme)
	if !isKnown && !looksLikeHTTPAuthSchemeWord(scheme) {
		return false
	}
	sep := inner[i]
	if sep != ' ' && sep != '\t' && (sep != ',' || !isKnown) {
		return false
	}
	j := i + 1
	for j < len(inner) && (inner[j] == ' ' || inner[j] == '\t') {
		j++
	}
	if j >= len(inner) || inner[j] == '\r' || inner[j] == '\n' {
		return false
	}
	if mLen, genuine, _ := classifyRedactedPrefixAt(inner, j); genuine {
		rest := strings.TrimSpace(inner[j+mLen:])
		if rest == "" || rest == "." || rest == ":" {
			return false
		}
	}
	if !isKnown && isBenignNonAuthSchemePhraseInArray(strings.ToLower(scheme), inner[j:]) {
		return false
	}
	return true
}

func scanAuthArrayNonBearerSpansInSlice(s string, baseOff, startPos, expectedQuoteBS int, stopAtCloseBracket bool) ([]diagSpan, int) {
	if startPos >= len(s) {
		return nil, startPos
	}
	allowEscWS := expectedQuoteBS == -2 || expectedQuoteBS > 0 || expectedQuoteBS == -1
	var out []diagSpan
	pos := startPos
	for pos < len(s) {
		for pos < len(s) {
			b := s[pos]
			if b == ' ' || b == '\t' || b == '\r' || b == ',' {
				pos++
				continue
			}
			if b == '\n' {
				if pos+1 < len(s) {
					nextNL := strings.IndexByte(s[pos+1:], '\n')
					nextLine := s[pos+1:]
					if nextNL >= 0 {
						nextLine = s[pos+1 : pos+1+nextNL]
					}
					if isFreshDiagStructuredRecordLine(nextLine) {
						return out, pos + 1
					}
				}
				pos++
				continue
			}
			if allowEscWS && b == '\\' && pos+1 < len(s) && (s[pos+1] == 'n' || s[pos+1] == 'r' || s[pos+1] == 't') {
				pos += 2
				continue
			}
			break
		}
		if pos >= len(s) {
			break
		}
		if s[pos] == ']' {
			if stopAtCloseBracket {
				return out, pos + 1
			}
			break
		}
		bs := 0
		for pos+bs < len(s) && s[pos+bs] == '\\' {
			bs++
		}
		if pos+bs >= len(s) || s[pos+bs] != '"' {
			break
		}
		if bs > 0 && !isJSONEscapedQuoteBS(bs) {
			break
		}
		if !authArrayQuoteMatches(expectedQuoteBS, bs) {
			break
		}
		if expectedQuoteBS == -1 {
			expectedQuoteBS = bs
			allowEscWS = bs > 0
		}
		valStart := pos + bs + 1
		valEnd := -1
		nextPos := len(s)
		// Single-pass scan to closing quote or newline so one-line arrays with N elements stay O(N).
		if bs == 0 {
			if closeRel := findClosingDoubleQuoteOnLine(s[valStart:]); closeRel >= 0 {
				valEnd = valStart + closeRel
				nextPos = valEnd + 1
			}
		} else {
			if closeRel := findClosingJSONEscapedQuoteWithBS(s[valStart:], bs); closeRel >= 0 {
				valEnd = valStart + closeRel
				nextPos = valEnd + bs + 1
			}
		}
		if valEnd < 0 {
			lineEnd := len(s)
			if nl := strings.IndexByte(s[valStart:], '\n'); nl >= 0 {
				lineEnd = valStart + nl
			}
			lineEndNoCR := lineEnd
			if lineEndNoCR > valStart && s[lineEndNoCR-1] == '\r' {
				lineEndNoCR--
			}
			if isHTTPAuthArrayNonBearerElemContent(s[valStart:lineEndNoCR]) && lineEndNoCR > valStart {
				out = append(out, diagSpan{
					start: baseOff + valStart,
					end:   baseOff + lineEndNoCR,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
			return out, lineEnd
		}
		if valEnd > valStart && isHTTPAuthArrayNonBearerElemContent(s[valStart:valEnd]) {
			out = append(out, diagSpan{
				start: baseOff + valStart,
				end:   baseOff + valEnd,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
		pos = nextPos
	}
	return out, pos
}

func findClosingJSONEscapedQuoteWithBS(s string, quoteBS int) int {
	if quoteBS <= 1 {
		return findClosingJSONEscapedQuote(s)
	}
	for i := 0; i < len(s); {
		if s[i] == '\n' || s[i] == '"' {
			return -1
		}
		if s[i] == '\\' {
			j := i
			for j < len(s) && s[j] == '\\' {
				j++
			}
			if j < len(s) && s[j] == '"' {
				bs := j - i
				if bs == quoteBS || classifyJSONEscapedQuoteBS(bs, quoteBS) == jsonEscapedQuoteClose {
					return i
				}
				i = j + 1
				continue
			}
			i = j
			continue
		}
		i++
	}
	return -1
}

func collectDirectAuthArrayNonBearerSpans(raw string) []diagSpan {
	if raw == "" || strings.IndexByte(raw, '[') < 0 || strings.IndexByte(raw, '"') < 0 {
		return nil
	}
	var out []diagSpan
	for pos := 0; pos < len(raw); {
		rel := strings.IndexByte(raw[pos:], '[')
		if rel < 0 {
			break
		}
		bIdx := pos + rel
		pos = bIdx + 1
		lookStart := max(0, bIdx-128)
		beforeRaw := strings.TrimRight(raw[lookStart:bIdx], " \t\v\f\r")
		qBS, ok := classifyAuthArrayOpenBracketPrefix(beforeRaw, false)
		if !ok {
			beforeEscEnd := trimRightJSONWhitespaceEndFrom(raw, bIdx, lookStart, true)
			if beforeEscEnd < lookStart+len(beforeRaw) {
				qBS, ok = classifyAuthArrayOpenBracketPrefix(raw[lookStart:beforeEscEnd], true)
			}
		}
		if !ok {
			continue
		}
		spans, nextPos := scanAuthArrayNonBearerSpansInSlice(raw, 0, bIdx+1, qBS, true)
		if len(spans) > 0 {
			out = append(out, spans...)
		}
		if nextPos > pos {
			pos = nextPos
		}
	}
	return out
}

func collectDirectFoldedAuthHeaderNonBearerSpans(raw string) []diagSpan {
	if raw == "" || strings.IndexByte(raw, '\n') < 0 || strings.IndexByte(raw, ':') < 0 {
		return nil
	}
	var out []diagSpan
	pendingHeaderOnly := false
	pendingHeaderMode := pendingAuthHeaderNone
	for off := 0; off < len(raw); {
		nl := strings.IndexByte(raw[off:], '\n')
		lineEnd := len(raw)
		nextOff := len(raw)
		if nl >= 0 {
			lineEnd = off + nl
			nextOff = lineEnd + 1
		}
		line := raw[off:lineEnd]
		if pendingHeaderOnly || pendingHeaderMode != pendingAuthHeaderNone {
			if trimRightJSONWhitespaceEndFrom(line, len(line), 0, false) == 0 {
				if stripSingleTrailingCR(line, len(line)) == 0 {
					if pendingHeaderMode == pendingAuthHeaderDirectToken || pendingHeaderMode == pendingAuthHeaderDirectTokenArray {
						pendingHeaderMode = pendingAuthHeaderNone
					} else if pendingHeaderOnly {
						pendingHeaderOnly = false
						pendingHeaderMode = pendingAuthHeaderAfterBlank
					}
				}
				off = nextOff
				continue
			}
			folded := collectFoldedAuthHeaderBearerSpansWithMode(line, off, pendingHeaderOnly, pendingAuthArrayState{headerMode: pendingHeaderMode})
			if len(folded) > 0 {
				out = append(out, folded...)
			}
		}
		prevMode := pendingHeaderMode
		isHdr, hMode, _, _, _, _ := classifyExplicitAuthHeaderOrArrayOpener(line)
		switch {
		case isHdr:
			pendingHeaderOnly = true
			pendingHeaderMode = pendingAuthHeaderNone
		case hMode == pendingAuthHeaderDirectToken:
			pendingHeaderOnly = false
			pendingHeaderMode = pendingAuthHeaderDirectToken
		case prevMode == pendingAuthHeaderDirectToken && isStandaloneOpenBracketLine(line):
			pendingHeaderOnly = false
			pendingHeaderMode = pendingAuthHeaderDirectTokenArray
		case prevMode == pendingAuthHeaderDirectTokenArray:
			pendingHeaderOnly = false
			if _, stayActive := collectDirectTokenJSONArrayElemSpans(line, 0); stayActive {
				pendingHeaderMode = pendingAuthHeaderDirectTokenArray
			} else {
				pendingHeaderMode = pendingAuthHeaderNone
			}
		default:
			pendingHeaderOnly = false
			pendingHeaderMode = pendingAuthHeaderNone
		}
		off = nextOff
	}
	return out
}

func looksLikeHTTPRequestOrStatusLine(s string) bool {
	if s == "" {
		return false
	}
	if len(s) >= 8 && (strings.HasPrefix(s, "HTTP/") || strings.HasPrefix(s, "http/")) {
		if sp := strings.IndexByte(s, ' '); sp >= 6 && sp+3 < len(s) &&
			s[sp+1] >= '1' && s[sp+1] <= '5' && s[sp+2] >= '0' && s[sp+2] <= '9' && s[sp+3] >= '0' && s[sp+3] <= '9' {
			return true
		}
	}
	sp1 := strings.IndexByte(s, ' ')
	if sp1 < 3 || sp1 > 10 {
		return false
	}
	switch s[:sp1] {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE":
	default:
		return false
	}
	rest := strings.TrimLeft(s[sp1+1:], " \t")
	sp2 := strings.IndexByte(rest, ' ')
	if sp2 <= 0 {
		return false
	}
	ver := strings.TrimLeft(rest[sp2+1:], " \t")
	return strings.HasPrefix(ver, "HTTP/")
}

func isStandaloneOpenBracketLine(line string) bool {
	eol := stripSingleTrailingCR(line, len(line))
	p := 0
	for p < eol && (line[p] == ' ' || line[p] == '\t') {
		p++
	}
	if p >= eol || line[p] != '[' {
		return false
	}
	p++
	for p < eol && (line[p] == ' ' || line[p] == '\t') {
		p++
	}
	return p == eol
}

// collectDirectTokenJSONArrayElemSpans scans quoted string elements on a line
// inside a multi-line JSON array following a direct-token header (e.g.
// `X-Api-Key:\n[\n  "my-custom-api-key-1234"\n]`), redacting each string
// element while leaving JSON objects (`{...}`) untouched and exiting cleanly
// on `]`, blank lines, or non-string-array lines.
func collectDirectTokenJSONArrayElemSpans(line string, baseOff int) ([]diagSpan, bool) {
	eol := stripSingleTrailingCR(line, len(line))
	p := 0
	for p < eol && (line[p] == ' ' || line[p] == '\t') {
		p++
	}
	if p >= eol || line[p] == ']' || line[p] == '{' || line[p] != '"' {
		return nil, false
	}
	var out []diagSpan
	for p < eol {
		for p < eol && (line[p] == ' ' || line[p] == '\t' || line[p] == ',') {
			p++
		}
		if p >= eol {
			return out, true
		}
		if line[p] == ']' {
			return out, false
		}
		if line[p] != '"' || looksLikeJSONObjectKeyAt(line[:eol], p) {
			return out, false
		}
		valStart := p + 1
		rel := findClosingDoubleQuoteOnLine(line[valStart:eol])
		if rel < 0 {
			if valStart < eol {
				inner := line[valStart:eol]
				if inner != "[REDACTED]" && inner != "[REDACTED_PRIVATE_KEY]" {
					out = append(out, diagSpan{
						start: baseOff + valStart,
						end:   baseOff + eol,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
			}
			return out, false
		}
		valEnd := valStart + rel
		if valEnd > valStart {
			inner := line[valStart:valEnd]
			if inner != "[REDACTED]" && inner != "[REDACTED_PRIVATE_KEY]" {
				out = append(out, diagSpan{
					start: baseOff + valStart,
					end:   baseOff + valEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
		}
		p = valEnd + 1
	}
	return out, true
}

func isJSONNumberToken(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		i++
		if i >= len(s) {
			return false
		}
	}
	if s[i] == '0' {
		i++
		if i < len(s) && s[i] >= '0' && s[i] <= '9' {
			return false
		}
	} else {
		hasIntDigit := false
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			hasIntDigit = true
			i++
		}
		if !hasIntDigit {
			return false
		}
	}
	if i < len(s) && s[i] == '.' {
		i++
		hasFracDigit := false
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			hasFracDigit = true
			i++
		}
		if !hasFracDigit {
			return false
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		hasExpDigit := false
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			hasExpDigit = true
			i++
		}
		if !hasExpDigit {
			return false
		}
	}
	return i == len(s)
}

func isCompactJSONPrimitiveArray(s string) bool {
	trimmed := strings.TrimRight(s, " \t")
	if len(trimmed) < 3 || trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']' {
		return false
	}
	inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
	if inner == "" {
		return true
	}
	count := 0
	allNums := true
	for elem := range strings.SplitSeq(inner, ",") {
		e := strings.TrimSpace(elem)
		if e == "" {
			return false
		}
		count++
		switch e {
		case "true", "false", "null":
			allNums = false
		default:
			if !isJSONNumberToken(e) {
				return false
			}
		}
	}
	// Preserve multi-element primitive arrays (`[1,2,3]`, `[true,false]`) and
	// boolean/null arrays (`[null]`), while keeping single bracketed numeric
	// tokens (`[624831]`) redacted.
	return count > 0 && (count != 1 || !allNums)
}

func looksLikeJSONContainerStart(s string) bool {
	if len(s) == 0 {
		return false
	}
	switch s[0] {
	case '{':
		p := 1
		for p < len(s) && (s[p] == ' ' || s[p] == '\t') {
			p++
		}
		if p >= len(s) || s[p] == '"' || s[p] == '}' {
			return true
		}
		return s[p] == '\\' && p+1 < len(s) && s[p+1] == '"'
	case '[':
		p := 1
		for p < len(s) && (s[p] == ' ' || s[p] == '\t') {
			p++
		}
		if p >= len(s) || s[p] == ']' {
			return true
		}
		if s[p] == '{' {
			return looksLikeJSONContainerStart(s[p:])
		}
		return isCompactJSONPrimitiveArray(s)
	default:
		return false
	}
}

func collectFoldedAuthHeaderBearerSpansWithMode(line string, baseOff int, allowPlainHeaderOnly bool, authArray pendingAuthArrayState) []diagSpan {
	if authArray.headerMode == pendingAuthHeaderDirectTokenArray {
		spans, _ := collectDirectTokenJSONArrayElemSpans(line, baseOff)
		return spans
	}
	if authArray.headerMode == pendingAuthHeaderDirectToken {
		if line == "" {
			return nil
		}
		eol := stripSingleTrailingCR(line, len(line))
		leadWS := skipJSONArrayWhitespaceForward(line, 0, false)
		if leadWS >= eol || looksLikeJSONContainerStart(line[leadWS:eol]) || isFreshDiagStructuredRecordLine(line) ||
			looksLikeHTTPHeaderPrefixAfterNewline(line[leadWS:eol]) ||
			looksLikeHTTPRequestOrStatusLine(line[leadWS:eol]) {
			return nil
		}
		if leadWS == 0 {
			tok := strings.TrimRight(line[:eol], " \t")
			isNonJSONCommaBracketArray := len(tok) >= 3 && tok[0] == '[' && tok[len(tok)-1] == ']' && strings.IndexByte(tok, ',') >= 0
			if tok == "" || (strings.ContainsAny(tok, " \t") && !isNonJSONCommaBracketArray) || isSafeHTTPAuthSingleTokenProseWord(strings.ToLower(tok)) {
				return nil
			}
		}
		return collectDirectColonAuthTokenSpansAt(line, baseOff, leadWS, nil)
	}
	hasPendingHeader := allowPlainHeaderOnly || authArray.headerMode != pendingAuthHeaderNone
	if (!hasPendingHeader && !authArray.active) || line == "" {
		return nil
	}
	leadWS := skipJSONArrayWhitespaceForward(line, 0, false)
	if leadWS >= len(line) {
		return nil
	}
	var out []diagSpan
	hasB := strings.IndexByte(line, 'b') >= 0 || strings.IndexByte(line, 'B') >= 0
	scanFrom := 0
	if hasB {
		tokStart, leadQuoteBS, quotedStart, ok := matchFoldedAuthHeaderBearerIntroAt(line, leadWS)
		usedEscapedLeadWS := false
		if !ok {
			if leadEsc := skipJSONArrayWhitespaceForward(line, leadWS, true); leadEsc > leadWS {
				if tStart, lBS, qStart, escOK := matchFoldedAuthHeaderBearerIntroAt(line, leadEsc); escOK && qStart && isJSONEscapedQuoteBS(lBS) {
					tokStart, leadQuoteBS, quotedStart, ok = tStart, lBS, qStart, true
					usedEscapedLeadWS = true
				}
			}
		}
		if ok && tokStart < len(line) {
			if canMatchFoldedBearerElementZero(allowPlainHeaderOnly, authArray, quotedStart, usedEscapedLeadWS, leadQuoteBS) {
				if tokEnd := scanSingleBearerTokenEnd(line, tokStart); tokEnd > tokStart && isShortExplicitBearerEndTrailer(line, tokEnd) {
					out = append(out, diagSpan{
						start: baseOff + tokStart,
						end:   baseOff + tokEnd,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
					if !authArray.active {
						if allowPlainHeaderOnly || authArray.headerMode == pendingAuthHeaderAfterBlank {
							eol := stripSingleTrailingCR(line, len(line))
							out = append(out, collectTrailingCommaHTTPAuthSchemeSpans(line[:eol], baseOff, tokEnd)...)
						}
						return out
					}
					scanFrom = tokEnd
				}
			}
		}
	}
	if !authArray.active && hasPendingHeader {
		if bPos, openQuoteBS, bOK := findLeadingAuthArrayBracketFromPendingHeader(line, leadWS, allowPlainHeaderOnly, authArray.headerMode); bOK && bPos+1 < len(line) {
			sub := line[bPos+1:]
			subBase := baseOff + bPos + 1
			subState := pendingAuthArrayState{active: true, quoteBS: int32(openQuoteBS)}
			if hasB {
				for sc := newBearerIntroScanner(sub); ; {
					bStart, tokStart, ok := sc.next()
					if !ok {
						break
					}
					if tokStart >= len(sub) || !isJSONArrayElementsOnlyPrefixWithAuthState(sub, 0, bStart, subState) {
						continue
					}
					if tokEnd := scanSingleBearerTokenEnd(sub, tokStart); tokEnd > tokStart && isShortExplicitBearerEndTrailer(sub, tokEnd) {
						out = append(out, diagSpan{
							start: subBase + tokStart,
							end:   subBase + tokEnd,
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						})
						sc.pos = tokEnd
					}
				}
			}
			elemSpans, _ := scanAuthArrayNonBearerSpansInSlice(sub, subBase, 0, openQuoteBS, true)
			out = append(out, elemSpans...)
		} else if allowPlainHeaderOnly || authArray.headerMode == pendingAuthHeaderAfterBlank {
			// Single-line folded or unindented value after `Authorization:\n  Basic dTpwdw==`,
			// `Authorization:\nBasic dTpwdw==`, or (for known auth schemes) after an empty line
			// `Authorization:\n\nBasic dTpwdw==` while still preserving HTTP request lines.
			eol := stripSingleTrailingCR(line, len(line))
			if eol > leadWS && !isFreshDiagStructuredRecordLine(line) &&
				!looksLikeHTTPHeaderPrefixAfterNewline(line[leadWS:eol]) &&
				!looksLikeHTTPRequestOrStatusLine(line[leadWS:eol]) &&
				isHTTPAuthArrayNonBearerElemContent(line[leadWS:eol]) {
				schemeEnd := leadWS
				for schemeEnd < eol && line[schemeEnd] != ' ' && line[schemeEnd] != '\t' && line[schemeEnd] != ',' {
					schemeEnd++
					if schemeEnd-leadWS > 32 {
						break
					}
				}
				if schemeEnd-leadWS <= 32 {
					scheme := line[leadWS:schemeEnd]
					isKnown := isHTTPAuthSchemeToken(scheme)
					if isKnown || (allowPlainHeaderOnly && looksLikeHTTPAuthSchemeWord(scheme)) {
						afterScheme := strings.TrimSpace(line[schemeEnd:eol])
						hasUnclosedQuote := strings.HasPrefix(afterScheme, `"`) && findClosingDoubleQuoteOnLine(afterScheme[1:]) < 0
						if isKnown || !hasUnclosedQuote {
							firstTokEnd := schemeEnd
							if firstTokEnd < eol && line[firstTokEnd] == ',' {
								firstTokEnd++
							}
							vEnd, _, _, sawAuthParam, tokenCount, _ := scanHTTPAuthSchemePayloadEndWithMetaMode(line[:eol], leadWS, firstTokEnd, true)
							schemeLow := strings.ToLower(scheme)
							shouldRedact := vEnd > schemeEnd && shouldRedactColonHTTPAuthPayloadForScheme(line[:eol], schemeLow, schemeEnd, vEnd, isKnown, sawAuthParam, tokenCount)
							if !shouldRedact && !isKnown && !sawAuthParam && vEnd > schemeEnd {
								if trailEnd, ok := scanTrailingCredentialAfterSafeAuthToken(line[:eol], vEnd, isNonAuthSchemeProseWord(schemeLow)); ok {
									vEnd = trailEnd
									shouldRedact = true
								}
							}
							if shouldRedact {
								out = append(out, diagSpan{
									start: baseOff + leadWS,
									end:   baseOff + vEnd,
									kind:  diagSpanCred,
									repl:  "[REDACTED]",
								})
								out = append(out, collectTrailingCommaHTTPAuthSchemeSpans(line[:eol], baseOff, vEnd)...)
							}
						}
					}
				}
			}
		}
	}
	if !authArray.active {
		return out
	}
	if hasB {
		sc := newBearerIntroScanner(line)
		sc.pos = scanFrom
		for {
			bStart, tokStart, ok := sc.next()
			if !ok {
				break
			}
			if bStart <= leadWS || tokStart >= len(line) {
				continue
			}
			if !isJSONArrayElementsOnlyPrefixWithAuthState(line, leadWS, bStart, authArray) {
				continue
			}
			if tokEnd := scanSingleBearerTokenEnd(line, tokStart); tokEnd > tokStart && isShortExplicitBearerEndTrailer(line, tokEnd) {
				out = append(out, diagSpan{
					start: baseOff + tokStart,
					end:   baseOff + tokEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
				sc.pos = tokEnd
			}
		}
	}
	elemSpans, _ := scanAuthArrayNonBearerSpansInSlice(line, baseOff, leadWS, int(authArray.quoteBS), true)
	out = append(out, elemSpans...)
	return out
}

func collectFoldedAuthHeaderBearerSpansWithBase(line string, baseOff int) []diagSpan {
	return collectFoldedAuthHeaderBearerSpansWithMode(line, baseOff, true, pendingAuthArrayState{active: true, quoteBS: -1})
}

func collectFoldedAuthHeaderBearerSpans(line string) []diagSpan {
	return collectFoldedAuthHeaderBearerSpansWithBase(line, 0)
}

func spanOverlapsAny(target diagSpan, spans []diagSpan) bool {
	for _, sp := range spans {
		if sp.start < target.end && target.start < sp.end {
			return true
		}
	}
	return false
}

func trimUncoveredBearerFoldSpan(fullLine string, cand diagSpan, existing []diagSpan) *diagSpan {
	if cand.start >= cand.end || spansCoverRange(existing, cand.start, cand.end) {
		return nil
	}
	if !spanOverlapsAny(cand, existing) {
		trimmed := cand
		return &trimmed
	}
	uncoveredStart := cand.start
	for {
		advanced := false
		for _, sp := range existing {
			if sp.start <= uncoveredStart && sp.end > uncoveredStart {
				uncoveredStart = sp.end
				advanced = true
			}
		}
		if !advanced {
			break
		}
	}
	if uncoveredStart > cand.start && uncoveredStart < cand.end {
		if gap := matchBearerFoldedGap(fullLine[uncoveredStart:cand.end]); gap > 0 {
			uncoveredStart += gap
		}
	}
	if uncoveredStart >= cand.end {
		return nil
	}
	trimmed := diagSpan{
		start: uncoveredStart,
		end:   cand.end,
		kind:  cand.kind,
		repl:  cand.repl,
	}
	if spanOverlapsAny(trimmed, existing) {
		return nil
	}
	return &trimmed
}

func collectWrappedBearerSpansWithExplicitAndDefer(line string, preparedSecrets []string, explicitBearer bool) (spans []diagSpan, foldActiveAtEOL bool, foldMinAtEOL uint8, deferSpan *diagSpan) {
	const bearerPrefix = "Bearer\n"
	rawCombined := bearerPrefix + line
	var out []diagSpan
	for _, sp := range collectLiteralSecretSpans(rawCombined, preparedSecrets) {
		if sp.start < len(bearerPrefix) && sp.end > len(bearerPrefix) {
			end := sp.end - len(bearerPrefix)
			if end == len(line) {
				foldActiveAtEOL = true
				foldMinAtEOL = 0
			}
			out = append(out, diagSpan{
				start: 0,
				end:   end,
				kind:  sp.kind,
				repl:  sp.repl,
			})
		}
	}
	if tokStart, ok := matchBearerIntroAt(rawCombined, 0); ok {
		if sp, _, ok := scanBearerTokenSpanFrom(rawCombined, tokStart); ok && sp.end > len(bearerPrefix) {
			end := sp.end - len(bearerPrefix)
			if end == len(line) {
				foldActiveAtEOL = true
				foldMinAtEOL = 0
			}
			out = append(out, diagSpan{
				start: max(0, sp.start-len(bearerPrefix)),
				end:   end,
				kind:  sp.kind,
				repl:  sp.repl,
			})
		} else {
			handledExplicit := false
			if explicitBearer {
				if tokEnd, ok := scanExplicitFoldedBearerEndWithCheck(rawCombined, tokStart); ok {
					handledExplicit = true
					end := tokEnd - len(bearerPrefix)
					if end == len(line) && tokEnd > len(bearerPrefix) {
						foldActiveAtEOL = true
						foldMinAtEOL = uint8(max(0, 8-(tokEnd-tokStart)))
					}
					out = append(out, diagSpan{
						start: max(0, tokStart-len(bearerPrefix)),
						end:   end,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
			}
			if !handledExplicit {
				if candSp, candEnd, tokBytes, ok := scanBearerTokenSpanMinBytesWithLen(rawCombined, tokStart, 1); ok && candEnd == len(rawCombined) && candEnd > len(bearerPrefix) {
					dStart := max(0, candSp.start-len(bearerPrefix))
					dEnd := candEnd - len(bearerPrefix)
					remMin := uint8(max(0, 8-tokBytes))
					foldActiveAtEOL = true
					foldMinAtEOL = remMin
					if remMin > 0 {
						cand := diagSpan{
							start: dStart,
							end:   dEnd,
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						}
						deferSpan = trimUncoveredBearerFoldSpan(line, cand, out)
					}
				}
			}
		}
	}
	return out, foldActiveAtEOL, foldMinAtEOL, deferSpan
}

func detectTrailingBearerFoldAtEOL(
	tail, fullLine string,
	tailOffset int,
	existingLineSpans []diagSpan,
	wrappedAllowFold bool,
	wrappedFoldMin uint8,
	wrappedDefer *diagSpan,
	authHeaderSpans []diagSpan,
	allowShortTrailingFold bool,
) (foldActive bool, foldMin uint8, deferFold *diagSpan) {
	foldActive, foldMin, deferFold, _ = detectTrailingBearerFoldAtEOLWithExplicit(
		tail, fullLine, tailOffset, existingLineSpans, wrappedAllowFold, false, wrappedFoldMin, wrappedDefer, authHeaderSpans, allowShortTrailingFold,
	)
	return foldActive, foldMin, deferFold
}

func detectTrailingBearerFoldAtEOLWithExplicit(
	tail, fullLine string,
	tailOffset int,
	existingLineSpans []diagSpan,
	wrappedAllowFold, wrappedAllowFoldExplicit bool,
	wrappedFoldMin uint8,
	wrappedDefer *diagSpan,
	authHeaderSpans []diagSpan,
	allowShortTrailingFold bool,
) (foldActive bool, foldMin uint8, deferFold *diagSpan, foldExplicit bool) {
	if strings.IndexByte(tail, 'b') >= 0 || strings.IndexByte(tail, 'B') >= 0 {
		for sc := newBearerIntroScanner(tail); ; {
			bStart, tokStart, ok := sc.next()
			if !ok {
				break
			}
			if sp, nextPos, ok := scanBearerTokenSpanFrom(tail, tokStart); ok {
				if sp.end == len(tail) {
					return true, 0, nil, bStart > 0 && isHTTPAuthHeaderPrefixBeforeBearer(tail[:bStart])
				}
				sc.pos = nextPos
			}
		}
	}
	if wrappedAllowFold && wrappedFoldMin == 0 {
		return true, 0, nil, wrappedAllowFoldExplicit
	}
	if !allowShortTrailingFold {
		return false, 0, nil, false
	}
	if wrappedAllowFold {
		return true, wrappedFoldMin, wrappedDefer, wrappedAllowFoldExplicit
	}
	for _, sp := range authHeaderSpans {
		if sp.end == len(fullLine) && sp.end > sp.start {
			return true, uint8(max(0, 8-(sp.end-sp.start))), nil, true
		}
	}
	if strings.IndexByte(tail, 'b') < 0 && strings.IndexByte(tail, 'B') < 0 {
		return false, 0, nil, false
	}
	for sc := newBearerIntroScanner(tail); ; {
		bStart, tokStart, ok := sc.next()
		if !ok {
			break
		}
		sp, tokEnd, tokBytes, matched := scanBearerTokenSpanMinBytesWithLen(tail, tokStart, 1)
		if !matched {
			continue
		}
		if tokEnd == len(tail) {
			remMin := uint8(max(0, 8-tokBytes))
			explicit := bStart > 0 && isHTTPAuthHeaderPrefixBeforeBearer(tail[:bStart])
			if remMin == 0 {
				return true, 0, nil, explicit
			}
			absSpan := diagSpan{
				start: tailOffset + sp.start,
				end:   tailOffset + sp.end,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			}
			return true, remMin, trimUncoveredBearerFoldSpan(fullLine, absSpan, existingLineSpans), explicit
		}
		if tokBytes >= 8 {
			sc.pos = tokEnd
		}
	}
	return false, 0, nil, false
}

func collectFoldedBearerContinuationSpanWithMinOpts(line string, minBytes uint8, allowExplicitCloseQuote bool) (span diagSpan, matched bool, segBytes int, endsAtEOL bool) {
	indent := skipFoldedBearerIndent(line)
	if indent == 0 || indent >= len(line) {
		return diagSpan{}, false, 0, false
	}
	curEnd := indent
	for curEnd < len(line) && isBearerTokenByte(line[curEnd]) {
		curEnd++
	}
	if curEnd == indent {
		return diagSpan{}, false, 0, false
	}
	segBytes = curEnd - indent
	for curEnd < len(line) && isFoldContinuationBoundary(line, curEnd) {
		gap := matchBearerFoldedGap(line[curEnd:])
		if gap == 0 {
			break
		}
		segStart := curEnd + gap
		segEnd := segStart
		for segEnd < len(line) && isBearerTokenByte(line[segEnd]) {
			segEnd++
		}
		if segEnd == segStart {
			break
		}
		if !isFoldContinuationBoundary(line, segEnd) {
			if hasHorizontalSpaceToPEMBegin(line, segEnd) || (allowExplicitCloseQuote && hasExplicitFoldedBearerCloseQuoteTrailer(line, segEnd)) {
				segBytes += segEnd - segStart
				curEnd = segEnd
			}
			break
		}
		segBytes += segEnd - segStart
		curEnd = segEnd
	}
	pemBoundaryAtEnd := hasHorizontalSpaceToPEMBegin(line, curEnd)
	explicitCloseAtEnd := allowExplicitCloseQuote && hasExplicitFoldedBearerCloseQuoteTrailer(line, curEnd)
	if !isFoldContinuationBoundary(line, curEnd) && !pemBoundaryAtEnd && !explicitCloseAtEnd {
		return diagSpan{}, false, 0, false
	}
	endsAtEOL = curEnd == len(line)
	span = diagSpan{
		start: indent,
		end:   curEnd,
		kind:  diagSpanCred,
		repl:  "[REDACTED]",
	}
	if segBytes >= int(max(1, minBytes)) || pemBoundaryAtEnd || explicitCloseAtEnd {
		return span, true, segBytes, endsAtEOL
	}
	if endsAtEOL {
		return span, false, segBytes, true
	}
	return diagSpan{}, false, 0, false
}

func isBearerTrailerSpaceOnly(s string) bool {
	for i := 0; i < len(s); {
		if isHorizontalOrVerticalSpace(s[i]) || s[i] == '\r' || s[i] == '\n' {
			i++
			continue
		}
		if s[i] == '\\' {
			if escLen := matchBearerEscapedSepLen(s[i:], true); escLen > 0 {
				i += escLen
				continue
			}
		}
		return false
	}
	return true
}

func rawNonPEMTail(line string) string {
	if !strings.Contains(line, "-----") {
		return line
	}
	locs := reDiagPEMEnd.FindAllStringIndex(line, -1)
	if len(locs) == 0 {
		return line
	}
	return line[locs[len(locs)-1][1]:]
}

func trimRightHTTPWhitespaceEnd(s string, end int) int {
	for end > 0 && isHorizontalOrVerticalSpace(s[end-1]) {
		end--
	}
	return end
}

func hasSuffixEqualFoldASCII(s string, end int, lowerSuffix string) bool {
	if end < len(lowerSuffix) {
		return false
	}
	off := end - len(lowerSuffix)
	for i := 0; i < len(lowerSuffix); i++ {
		b := s[off+i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != lowerSuffix[i] {
			return false
		}
	}
	return true
}

func countBackslashesBefore(s string, idx int) int {
	bs := 0
	for idx-bs > 0 && s[idx-1-bs] == '\\' {
		bs++
	}
	return bs
}

func trimRightJSONWhitespaceEndFrom(s string, end, minIdx int, allowEscapedWS bool) int {
	for end > minIdx {
		b := s[end-1]
		if isHorizontalOrVerticalSpace(b) || b == '\r' || b == '\n' {
			end--
			continue
		}
		if allowEscapedWS && end-2 >= minIdx && (b == 'n' || b == 'r' || b == 't') && s[end-2] == '\\' {
			if countBackslashesBefore(s, end-1)%2 == 1 {
				end -= 2
				continue
			}
		}
		break
	}
	return end
}

type jsonEscapedQuoteKind uint8

const (
	jsonEscapedQuoteInvalid jsonEscapedQuoteKind = iota
	jsonEscapedQuoteClose
	jsonEscapedQuoteInner
)

func classifyJSONEscapedQuoteBS(bs, valQuoteBS int) jsonEscapedQuoteKind {
	if valQuoteBS <= 0 {
		if bs%2 == 0 {
			return jsonEscapedQuoteClose
		}
		return jsonEscapedQuoteInvalid
	}
	if !isJSONEscapedQuoteBS(valQuoteBS) || bs%2 == 0 || bs < valQuoteBS {
		return jsonEscapedQuoteInvalid
	}
	period := 2 * (valQuoteBS + 1)
	if (bs-valQuoteBS)%period == 0 {
		return jsonEscapedQuoteClose
	}
	innerBS := 2*valQuoteBS + 1
	if bs >= innerBS && (bs-innerBS)%period == 0 {
		return jsonEscapedQuoteInner
	}
	return jsonEscapedQuoteInvalid
}

func findPrevJSONArrayStringStart(s string, closeQuoteIdx int, hasEscapedValQuote bool, valQuoteBS, minBound int) (int, bool) {
	if closeQuoteIdx < minBound {
		return -1, false
	}
	bsClose := countBackslashesBefore(s, closeQuoteIdx)
	checkBS := 0
	if hasEscapedValQuote {
		checkBS = valQuoteBS
	}
	if classifyJSONEscapedQuoteBS(bsClose, checkBS) != jsonEscapedQuoteClose {
		return -1, false
	}
	for i := closeQuoteIdx - bsClose - 1; i >= minBound; i-- {
		if s[i] == '\n' {
			return -1, false
		}
		if s[i] != '"' {
			continue
		}
		bsOpen := countBackslashesBefore(s, i)
		if hasEscapedValQuote {
			if bsOpen == valQuoteBS {
				return i - bsOpen, true
			}
			if classifyJSONEscapedQuoteBS(bsOpen, checkBS) == jsonEscapedQuoteInner {
				continue
			}
			return -1, false
		}
		if bsOpen%2 == 0 {
			return i, true
		}
	}
	return -1, false
}

func unwrapJSONArrayPrefixBeforeQuoteWithBracket(prefix string, end int, hasEscapedValQuote bool, valQuoteBS int) (headerEnd, bracketIdx int) {
	end = trimRightJSONWhitespaceEndFrom(prefix, end, 0, hasEscapedValQuote)
	minBound := max(0, end-maxJSONAuthArrayLookbackBytes)
	cur := end
	for cur > minBound {
		cur = trimRightJSONWhitespaceEndFrom(prefix, cur, minBound, hasEscapedValQuote)
		if cur <= minBound {
			break
		}
		if prefix[cur-1] == '[' {
			return trimRightJSONWhitespaceEndFrom(prefix, cur-1, 0, hasEscapedValQuote), cur - 1
		}
		if prefix[cur-1] != ',' {
			break
		}
		elemEnd := trimRightJSONWhitespaceEndFrom(prefix, cur-1, minBound, hasEscapedValQuote)
		if elemEnd <= minBound || prefix[elemEnd-1] != '"' {
			break
		}
		elemStart, ok := findPrevJSONArrayStringStart(prefix, elemEnd-1, hasEscapedValQuote, valQuoteBS, minBound)
		if !ok {
			break
		}
		cur = elemStart
	}
	return end, -1
}

func matchJSONKeyAuthBeforeQuote(prefix string, innerEnd int) bool {
	if innerEnd <= 1 {
		return false
	}
	baseEnd := innerEnd
	for {
		if baseEnd >= 3 && prefix[baseEnd-1] == ']' {
			p := baseEnd - 2
			for p >= 0 && prefix[p] >= '0' && prefix[p] <= '9' {
				p--
			}
			if p < baseEnd-2 && p > 0 && prefix[p] == '[' {
				baseEnd = p
				continue
			}
		}
		if baseEnd >= 2 && prefix[baseEnd-1] >= '0' && prefix[baseEnd-1] <= '9' {
			p := baseEnd - 1
			for p > 0 && prefix[p-1] >= '0' && prefix[p-1] <= '9' {
				p--
			}
			if p > 1 && prefix[p-1] == '.' {
				baseEnd = p - 1
				continue
			}
		}
		break
	}
	if baseEnd < len("authorization")+1 || (prefix[baseEnd-1] != 'n' && prefix[baseEnd-1] != 'N') {
		return false
	}
	var leafStart int
	switch {
	case hasSuffixEqualFoldASCII(prefix, baseEnd, "proxy-authorization"):
		leafStart = baseEnd - len("proxy-authorization")
	case hasSuffixEqualFoldASCII(prefix, baseEnd, "proxy_authorization"):
		leafStart = baseEnd - len("proxy_authorization")
	case hasSuffixEqualFoldASCII(prefix, baseEnd, "authorization"):
		leafStart = baseEnd - len("authorization")
	default:
		return false
	}
	if leafStart <= 0 {
		return false
	}
	if prefix[leafStart-1] == '"' {
		return true
	}
	if prefix[leafStart-1] != '.' {
		return false
	}
	k := leafStart - 1
	minK := max(0, innerEnd-128)
	segLen := 0
	for k > minK {
		b := prefix[k-1]
		if b == '"' {
			return segLen > 0
		}
		if b == '.' {
			if segLen == 0 {
				return false
			}
			segLen = 0
			k--
			continue
		}
		if !isDiagSecretKeySegByte(b) {
			return false
		}
		segLen++
		k--
	}
	return false
}

func isHTTPAuthHeaderPrefixBeforeBearerWithBracket(prefix string) (ok bool, bracketIdx int) {
	end := trimRightHTTPWhitespaceEnd(prefix, len(prefix))
	hasEscapedValQuote := false
	hasPlainValQuote := false
	bracketIdx = -1
	if end >= 1 && prefix[end-1] == '"' {
		qEnd := end - 1
		bs := 0
		for qEnd > 0 && prefix[qEnd-1] == '\\' {
			qEnd--
			bs++
		}
		hasEscapedValQuote = isJSONEscapedQuoteBS(bs)
		hasPlainValQuote = bs == 0
		if hasEscapedValQuote || hasPlainValQuote {
			end, bracketIdx = unwrapJSONArrayPrefixBeforeQuoteWithBracket(prefix, qEnd, hasEscapedValQuote, bs)
		} else {
			end = trimRightHTTPWhitespaceEnd(prefix, qEnd)
		}
	}
	if end == 0 {
		return false, -1
	}
	sep := prefix[end-1]
	if sep != ':' && sep != '=' {
		return false, -1
	}
	end = trimRightHTTPWhitespaceEnd(prefix, end-1)
	if (hasEscapedValQuote || sep == ':') && end >= 2 && prefix[end-2] == '\\' && prefix[end-1] == '"' {
		innerEnd := end - 1
		for innerEnd > 0 && prefix[innerEnd-1] == '\\' {
			innerEnd--
		}
		if matchJSONKeyAuthBeforeQuote(prefix, innerEnd) {
			return true, bracketIdx
		}
		return false, -1
	}
	if (hasPlainValQuote || sep == ':') && end >= 1 && prefix[end-1] == '"' {
		innerEnd := end - 1
		if matchJSONKeyAuthBeforeQuote(prefix, innerEnd) {
			return true, bracketIdx
		}
		return false, -1
	}
	if sep == '=' {
		for {
			if end >= 3 && prefix[end-1] == ']' {
				p := end - 2
				for p >= 0 && prefix[p] >= '0' && prefix[p] <= '9' {
					p--
				}
				if p < end-2 && p > 0 && prefix[p] == '[' {
					end = p
					continue
				}
			}
			if end >= 2 && prefix[end-1] >= '0' && prefix[end-1] <= '9' {
				p := end - 1
				for p > 0 && prefix[p-1] >= '0' && prefix[p-1] <= '9' {
					p--
				}
				if p > 1 && prefix[p-1] == '.' {
					end = p - 1
					continue
				}
			}
			break
		}
	}
	matchKey := func(key string) bool {
		if !hasSuffixEqualFoldASCII(prefix, end, key) {
			return false
		}
		idx := end - len(key)
		if idx == 0 {
			return true
		}
		prev := prefix[idx-1]
		return !isASCIIWordByte(prev) && prev != '-'
	}
	if matchKey("proxy-authorization") || matchKey("authorization") || (sep == '=' && matchKey("auth")) {
		return true, bracketIdx
	}
	return false, -1
}

func isHTTPAuthHeaderPrefixBeforeBearer(prefix string) bool {
	ok, _ := isHTTPAuthHeaderPrefixBeforeBearerWithBracket(prefix)
	return ok
}

func extractLogfmtKeyPrefixBeforeBearer(prefix string) (string, bool) {
	end := trimRightHTTPWhitespaceEnd(prefix, len(prefix))
	if end >= 1 && prefix[end-1] == '"' {
		if countBackslashesBefore(prefix, end-1) > 0 {
			return "", false
		}
		end--
	}
	if end < 2 || prefix[end-1] != '=' {
		return "", false
	}
	return scanLogfmtKeyBeforeEq(prefix, end-1)
}

func hasLogfmtKeyPrefixBeforeBearer(prefix string) bool {
	_, ok := extractLogfmtKeyPrefixBeforeBearer(prefix)
	return ok
}

func isLogfmtCredKeyPrefixBeforeBearer(prefix string) bool {
	key, ok := extractLogfmtKeyPrefixBeforeBearer(prefix)
	if !ok {
		return false
	}
	if isExplicitStandaloneCredentialLogfmtKey(key) {
		return true
	}
	return hasLineCollectorCredContext(prefix) && isCredentialBearingLogfmtKey(key)
}

func overlappingSpanDisarmsPendingBearer(rawTail string, bStart, bEnd int, sp diagSpan) bool {
	if sp.start >= bEnd || sp.end <= bStart {
		return false
	}
	if sp.end > bEnd && !isBearerTrailerSpaceOnly(rawTail[bEnd:sp.end]) {
		return true
	}
	if sp.end < bEnd {
		// Partial overlap stopping before the end of "Bearer" (e.g. "Bear", "Authorization: Bear",
		// ": \"Bear", "foo: Bear") leaves part of "Bearer" unredacted and must keep pendingBearer armed.
		return false
	}
	if sp.start > bStart {
		// Strict suffix inside "Bearer" (plus optional trailing whitespace, e.g. "earer" or "earer ")
		// leaves part of "Bearer" unredacted and preserves pendingBearer.
		return false
	}
	return bStart == 0 || !isHTTPAuthHeaderPrefixBeforeBearer(rawTail[:bStart])
}

func indexASCIIFold(s, lowerSub string) int {
	n := len(lowerSub)
	if n == 0 {
		return 0
	}
	if len(s) < n {
		return -1
	}
	pivot := 0
	if len(s) >= 64 && n > 1 {
		pivot = pickASCIIFoldPivot(lowerSub, foldASCIILowerByte(s[len(s)/2]))
	}
	first := lowerSub[pivot]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - ('a' - 'A')
	}
	pLimit := len(s) - n + pivot
	if first == firstUpper {
		for p := pivot; p <= pLimit; {
			rel := strings.IndexByte(s[p:pLimit+1], first)
			if rel < 0 {
				return -1
			}
			p += rel
			i := p - pivot
			matched := true
			for j := 0; j < n; j++ {
				if j != pivot && foldASCIILowerByte(s[i+j]) != lowerSub[j] {
					matched = false
					break
				}
			}
			if matched {
				return i
			}
			p++
		}
		return -1
	}
	nextLo := -2
	nextHi := -2
	for p := pivot; p <= pLimit; {
		if nextLo != -1 && (nextLo == -2 || nextLo < p) {
			if rel := strings.IndexByte(s[p:pLimit+1], first); rel >= 0 {
				nextLo = p + rel
			} else {
				nextLo = -1
			}
		}
		if nextHi != -1 && (nextHi == -2 || nextHi < p) {
			if rel := strings.IndexByte(s[p:pLimit+1], firstUpper); rel >= 0 {
				nextHi = p + rel
			} else {
				nextHi = -1
			}
		}
		switch {
		case nextLo < 0 && nextHi < 0:
			return -1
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
			if j != pivot && foldASCIILowerByte(s[i+j]) != lowerSub[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
		p++
	}
	return -1
}

func containsASCIIFold(s, lowerSub string) bool {
	return indexASCIIFold(s, lowerSub) >= 0
}

func pendingBearerHeaderSurvives(
	rawTail, clean string,
	preparedSecrets, redactedExporterForms []string,
	extraConsumedSpans ...diagSpan,
) bool {
	if containsASCIIFold(clean, "bearer") && reDiagPendingBearerLine.MatchString(clean) {
		return true
	}
	if !containsASCIIFold(rawTail, "bearer") {
		return false
	}
	m := reDiagPendingBearerLine.FindStringSubmatchIndex(rawTail)
	if len(m) < 4 {
		return false
	}
	bStart, bEnd := m[2], m[3]
	for _, sp := range extraConsumedSpans {
		if sp.start < bEnd && sp.end > bStart {
			return false
		}
	}
	for _, sp := range collectStructuralCredentialSpans(rawTail, true) {
		if sp.start < bEnd && sp.end > bStart {
			if sp.start == bStart && sp.end >= bEnd &&
				hasOnlyBearerSepToEOL(rawTail[bEnd:sp.end], 0) &&
				hasLogfmtKeyPrefixBeforeBearer(rawTail[:bStart]) {
				continue
			}
			return false
		}
	}
	for _, sp := range collectLiteralSecretSpans(rawTail, preparedSecrets) {
		if overlappingSpanDisarmsPendingBearer(rawTail, bStart, bEnd, sp) {
			return false
		}
	}
	for _, sp := range collectExporterIDSpans(rawTail, redactedExporterForms) {
		if overlappingSpanDisarmsPendingBearer(rawTail, bStart, bEnd, sp) {
			return false
		}
	}
	return true
}
