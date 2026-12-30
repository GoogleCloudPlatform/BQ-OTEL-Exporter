// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"math/bits"
	"strings"
)

const (
	maxEscapedJSONTailDepth      = 256
	escapedJSONTailMinFailBudget = 4096
	escapedJSONTailPostBudgetCap = 256

	escapedJSONTailEnclosingUn byte = 0
	escapedJSONTailEnclosingOb byte = 1
	escapedJSONTailEnclosingAr byte = 2

	tailStateAfterValue byte = iota
	tailStateExpectValue
	tailStateExpectObjKey
	tailStateExpectObjColon
	tailStateExpectAfterComma
)

type escapedJSONTailFrame struct {
	kind    byte
	openPos int
}

type escapedJSONTailScanState struct {
	tailFailBudget   int
	tailMemo         map[uint64]bool
	tailContainerEnd map[uint64]int
}

func newEscapedJSONTailScanState(eol int) escapedJSONTailScanState {
	return escapedJSONTailScanState{
		tailFailBudget: max(escapedJSONTailMinFailBudget, 8*eol),
	}
}

func escapedJSONTailMemoKey(pos, baseBS int, enclosing byte) uint64 {
	bsBit := bits.TrailingZeros(uint(baseBS + 1))
	return (uint64(pos) << 8) | (uint64(bsBit&0x3f) << 2) | uint64(enclosing&0x3)
}

func escapedJSONContainerKey(openPos, baseBS int) uint64 {
	bsBit := bits.TrailingZeros(uint(baseBS + 1))
	return (uint64(openPos) << 6) | uint64(bsBit&0x3f)
}

// skipEscapedJSONWhitespaceBounded behaves like skipEscapedJSONWhitespace over
// line[:limit] and additionally reports straddled=true when a backslash prefix
// of an escaped whitespace sequence is cut off at limit < len(line), so
// budgeted callers treat the scan as budget-truncated rather than a syntax
// failure.
func skipEscapedJSONWhitespaceBounded(line string, pos, quoteBS, limit int) (int, bool, bool) {
	wsBS1, wsBS2 := 0, 0
	if quoteBS > 0 && quoteBS%2 == 1 {
		baseBS := ((quoteBS + 1) & -(quoteBS + 1)) - 1
		if isJSONEscapedQuoteBS(baseBS) {
			wsBS1 = (baseBS + 1) / 2
			wsBS2 = baseBS + 1
		}
	}
	skippedEsc := false
	for pos < limit {
		switch line[pos] {
		case ' ', '\t', '\r':
			pos++
		case '\\':
			if wsBS1 > 0 {
				runEnd := pos
				for runEnd < limit && line[runEnd] == '\\' && runEnd-pos <= wsBS2 {
					runEnd++
				}
				runLen := runEnd - pos
				if runEnd < limit {
					if (runLen == wsBS1 || runLen == wsBS2) &&
						(line[runEnd] == 'n' || line[runEnd] == 'r' || line[runEnd] == 't') {
						pos = runEnd + 1
						skippedEsc = true
						continue
					}
				} else if limit < len(line) && runLen <= wsBS2 {
					return limit, skippedEsc, true
				}
			}
			return pos, skippedEsc, false
		default:
			return pos, skippedEsc, false
		}
	}
	return pos, skippedEsc, false
}

// skipEscapedJSONWhitespace advances pos over ASCII spaces, tabs, and CRs and,
// for odd-backslash JSON-escaped quote depths (1, 3, 7, ... or closing quotes
// with trailing literal backslashes such as 5 or 11), over escaped and
// pre-escaped JSON whitespace sequences (\n or \\n at depth 1, \\n or \\\\n at
// depth 2, etc.). The returned bool reports whether any escaped whitespace
// sequence was skipped.
func skipEscapedJSONWhitespace(line string, pos, quoteBS int) (int, bool) {
	next, skippedEsc, _ := skipEscapedJSONWhitespaceBounded(line, pos, quoteBS, len(line))
	return next, skippedEsc
}

func isEscapedJSONSeparatorByte(b byte) bool {
	switch b {
	case ',', ':', '[', '{', ']', '}', ';', '(', ')':
		return true
	default:
		return false
	}
}

func isEscapedJSONWhitespaceOnlyBetween(line string, start, end, baseBS int) bool {
	if start > end {
		return false
	}
	p, _ := skipEscapedJSONWhitespace(line[:end], start, baseBS)
	return p == end
}

func isEscapedJSONSeparatorBetween(line string, start, end, baseBS int) bool {
	if start >= end {
		return false
	}
	p := start
	sawSep := false
	for p < end {
		p, _ = skipEscapedJSONWhitespace(line[:end], p, baseBS)
		if p >= end {
			break
		}
		if !isEscapedJSONSeparatorByte(line[p]) {
			return false
		}
		sawSep = true
		p++
	}
	return sawSep
}

func scanEscapedJSONPrimitiveEnd(line string, start int) (int, bool) {
	if start >= len(line) {
		return 0, false
	}
	switch {
	case strings.HasPrefix(line[start:], "true"):
		return start + 4, true
	case strings.HasPrefix(line[start:], "false"):
		return start + 5, true
	case strings.HasPrefix(line[start:], "null"):
		return start + 4, true
	case line[start] == '-' || (line[start] >= '0' && line[start] <= '9'):
		p := start
		limit := min(len(line), start+64)
		if line[p] == '-' {
			p++
		}
		digitsStart := p
		for p < limit && line[p] >= '0' && line[p] <= '9' {
			p++
		}
		if p == digitsStart {
			return 0, false
		}
		if p < limit && line[p] == '.' {
			p++
			fracStart := p
			for p < limit && line[p] >= '0' && line[p] <= '9' {
				p++
			}
			if p == fracStart {
				return 0, false
			}
		}
		if p < limit && (line[p] == 'e' || line[p] == 'E') {
			p++
			if p < limit && (line[p] == '+' || line[p] == '-') {
				p++
			}
			expStart := p
			for p < limit && line[p] >= '0' && line[p] <= '9' {
				p++
			}
			if p == expStart {
				return 0, false
			}
		}
		return p, true
	default:
		return 0, false
	}
}

// scanEscapedJSONStringEnd scans a JSON-escaped string at escaping layer baseBS
// starting at pos and bounded by limit (limit <= len(line)). It stops at the
// exact byte of any raw outer double quote, newline, even-backslash outer quote,
// or shallower enclosing escaped quote (candBaseBS < baseBS), returning
// (endPos, true) only when a same-depth closing escaped quote (candBaseBS ==
// baseBS, including trailing literal backslashes) is reached within limit.
func scanEscapedJSONStringEnd(line string, pos, baseBS, limit int) (int, bool) {
	if pos >= limit || line[pos] != '\\' {
		return pos, false
	}
	m := pos
	for m < limit && line[m] == '\\' {
		m++
	}
	if m >= limit {
		return limit, false
	}
	sibBS := m - pos
	if line[m] != '"' || sibBS != baseBS {
		return m, false
	}
	for i := m + 1; i < limit; {
		b := line[i]
		if b == '"' || b == '\n' {
			return i + 1, false
		}
		if b == '\\' {
			j := i
			for j < limit && line[j] == '\\' {
				j++
			}
			if j >= limit {
				return limit, false
			}
			bs := j - i
			if line[j] == '"' {
				if bs%2 == 0 {
					return j + 1, false
				}
				candBaseBS := ((bs + 1) & -(bs + 1)) - 1
				if !isJSONEscapedQuoteBS(candBaseBS) || candBaseBS < baseBS {
					return j + 1, false
				}
				if candBaseBS == baseBS {
					return j + 1, true
				}
				i = j + 1
				continue
			}
			if line[j] == '\n' {
				return j + 1, false
			}
			if bs%2 == 1 {
				i = j + 1
			} else {
				i = j
			}
			continue
		}
		i++
	}
	return limit, false
}

// validateEscapedJSONTail iteratively validates that line[start:] forms a
// syntactically complete escaped JSON tail at escaping layer startBaseBS up to
// an enclosing outer unescaped double quote, shallower valid escaped closing
// quote, or line end once all enclosing containers have closed.
func validateEscapedJSONTail(line string, start, startBaseBS int, state *colonJSONContainerScanState) bool {
	var tailState *escapedJSONTailScanState
	callLimit := len(line)
	if state != nil {
		tailState = &state.tailScan
		callLimit = min(len(line), start+max(tailState.tailFailBudget, escapedJSONTailPostBudgetCap))
	}

	p := start
	baseBS := startBaseBS
	enclosing := escapedJSONTailEnclosingUn
	st := tailStateAfterValue

	if p < callLimit && line[p] == ':' {
		enclosing = escapedJSONTailEnclosingOb
		p++
		st = tailStateExpectValue
	}

	if tailState != nil && tailState.tailMemo != nil && st == tailStateAfterValue {
		if res, ok := tailState.tailMemo[escapedJSONTailMemoKey(p, baseBS, enclosing)]; ok {
			return res
		}
	}

	var frameBuf [maxEscapedJSONTailDepth]escapedJSONTailFrame
	frames := frameBuf[:0]
	var visitedBuf [64]uint64
	visited := visitedBuf[:0]
	maxScannedPos := p
	budgetExceeded := false

	finish := func(ok bool) bool {
		if tailState != nil {
			if len(visited) > 0 && (ok || !budgetExceeded) {
				if tailState.tailMemo == nil {
					tailState.tailMemo = make(map[uint64]bool, len(visited)*2)
				}
				for _, k := range visited {
					tailState.tailMemo[k] = ok
					if ok && (k&0x3) != uint64(escapedJSONTailEnclosingUn) {
						tailState.tailMemo[k&^uint64(0x3)] = true
					}
				}
			}
			if !ok {
				scanned := max(1, maxScannedPos-start)
				tailState.tailFailBudget = max(0, tailState.tailFailBudget-scanned)
			}
		}
		return ok
	}

	for {
		var straddled bool
		p, _, straddled = skipEscapedJSONWhitespaceBounded(line, p, baseBS, callLimit)
		if p > maxScannedPos {
			maxScannedPos = p
		}
		if straddled || (p >= callLimit && callLimit < len(line)) {
			budgetExceeded = true
			return finish(false)
		}

		switch st {
		case tailStateAfterValue:
			if len(frames) > 0 {
				if p >= len(line) {
					return finish(false)
				}
				top := frames[len(frames)-1]
				if top.kind == '{' {
					switch line[p] {
					case '}':
						frames = frames[:len(frames)-1]
						p++
						if tailState != nil {
							if tailState.tailContainerEnd == nil {
								tailState.tailContainerEnd = make(map[uint64]int, 16)
							}
							tailState.tailContainerEnd[escapedJSONContainerKey(top.openPos, baseBS)] = p
						}
						continue
					case ',':
						p++
						st = tailStateExpectObjKey
						continue
					default:
						return finish(false)
					}
				}
				switch line[p] {
				case ']':
					frames = frames[:len(frames)-1]
					p++
					if tailState != nil {
						if tailState.tailContainerEnd == nil {
							tailState.tailContainerEnd = make(map[uint64]int, 16)
						}
						tailState.tailContainerEnd[escapedJSONContainerKey(top.openPos, baseBS)] = p
					}
					continue
				case ',':
					p++
					st = tailStateExpectValue
					continue
				default:
					return finish(false)
				}
			}

			if tailState != nil {
				memoKey := escapedJSONTailMemoKey(p, baseBS, enclosing)
				if tailState.tailMemo != nil {
					if res, ok := tailState.tailMemo[memoKey]; ok {
						return finish(res)
					}
				}
				visited = append(visited, memoKey)
			}

			if p >= len(line) {
				return finish(enclosing == escapedJSONTailEnclosingUn)
			}
			switch line[p] {
			case '"':
				return finish(enclosing == escapedJSONTailEnclosingUn)
			case '}':
				if enclosing == escapedJSONTailEnclosingAr {
					return finish(false)
				}
				enclosing = escapedJSONTailEnclosingUn
				p++
			case ']':
				if enclosing == escapedJSONTailEnclosingOb {
					return finish(false)
				}
				enclosing = escapedJSONTailEnclosingUn
				p++
			case ',':
				p++
				switch enclosing {
				case escapedJSONTailEnclosingOb:
					st = tailStateExpectObjKey
				case escapedJSONTailEnclosingAr:
					st = tailStateExpectValue
				default:
					st = tailStateExpectAfterComma
				}
			case '\\':
				if enclosing != escapedJSONTailEnclosingUn {
					return finish(false)
				}
				m := p
				for m < callLimit && line[m] == '\\' {
					m++
				}
				if m > maxScannedPos {
					maxScannedPos = m
				}
				if m >= callLimit && callLimit < len(line) {
					budgetExceeded = true
					return finish(false)
				}
				nextBS := m - p
				if nextBS%2 != 1 || m >= len(line) || line[m] != '"' {
					return finish(false)
				}
				nextBaseBS := ((nextBS + 1) & -(nextBS + 1)) - 1
				if !isJSONEscapedQuoteBS(nextBaseBS) || nextBaseBS >= baseBS {
					return finish(false)
				}
				if !isDirectColonClosingOuterQuoteDelim(line, m+1, '"', true) {
					return finish(false)
				}
				baseBS = nextBaseBS
				enclosing = escapedJSONTailEnclosingUn
				p = m + 1
				p2, _, straddled2 := skipEscapedJSONWhitespaceBounded(line, p, baseBS, callLimit)
				if p2 > maxScannedPos {
					maxScannedPos = p2
				}
				if straddled2 || (p2 >= callLimit && callLimit < len(line)) {
					budgetExceeded = true
					return finish(false)
				}
				if p2 >= len(line) || line[p2] == '"' {
					return finish(true)
				}
				if line[p2] == ':' {
					enclosing = escapedJSONTailEnclosingOb
					p = p2 + 1
					st = tailStateExpectValue
					continue
				}
				p = p2
			default:
				return finish(false)
			}

		case tailStateExpectObjKey:
			endPos, ok := scanEscapedJSONStringEnd(line, p, baseBS, callLimit)
			if endPos > maxScannedPos {
				maxScannedPos = endPos
			}
			if !ok {
				if endPos >= callLimit && callLimit < len(line) {
					budgetExceeded = true
				}
				return finish(false)
			}
			p = endPos
			st = tailStateExpectObjColon

		case tailStateExpectObjColon:
			if p >= len(line) || line[p] != ':' {
				return finish(false)
			}
			p++
			st = tailStateExpectValue

		case tailStateExpectValue:
			if p >= len(line) {
				return finish(false)
			}
			switch line[p] {
			case '\\':
				endPos, ok := scanEscapedJSONStringEnd(line, p, baseBS, callLimit)
				if endPos > maxScannedPos {
					maxScannedPos = endPos
				}
				if !ok {
					if endPos >= callLimit && callLimit < len(line) {
						budgetExceeded = true
					}
					return finish(false)
				}
				p = endPos
				st = tailStateAfterValue
			case '{', '[':
				openKind := line[p]
				openPos := p
				if tailState != nil && tailState.tailContainerEnd != nil {
					if endPos, ok := tailState.tailContainerEnd[escapedJSONContainerKey(openPos, baseBS)]; ok {
						if endPos > callLimit && callLimit < len(line) {
							budgetExceeded = true
							return finish(false)
						}
						p = endPos
						st = tailStateAfterValue
						continue
					}
				}
				p++
				p, _, straddled = skipEscapedJSONWhitespaceBounded(line, p, baseBS, callLimit)
				if p > maxScannedPos {
					maxScannedPos = p
				}
				if straddled || (p >= callLimit && callLimit < len(line)) {
					budgetExceeded = true
					return finish(false)
				}
				if p >= len(line) {
					return finish(false)
				}
				if (openKind == '{' && line[p] == '}') || (openKind == '[' && line[p] == ']') {
					p++
					if tailState != nil {
						if tailState.tailContainerEnd == nil {
							tailState.tailContainerEnd = make(map[uint64]int, 16)
						}
						tailState.tailContainerEnd[escapedJSONContainerKey(openPos, baseBS)] = p
					}
					st = tailStateAfterValue
					continue
				}
				if len(frames) >= maxEscapedJSONTailDepth {
					return finish(false)
				}
				frames = append(frames, escapedJSONTailFrame{kind: openKind, openPos: openPos})
				if openKind == '{' {
					st = tailStateExpectObjKey
				} else {
					st = tailStateExpectValue
				}
			default:
				endPos, ok := scanEscapedJSONPrimitiveEnd(line, p)
				if !ok {
					return finish(false)
				}
				if endPos > callLimit && callLimit < len(line) {
					maxScannedPos = callLimit
					budgetExceeded = true
					return finish(false)
				}
				if endPos > maxScannedPos {
					maxScannedPos = endPos
				}
				p = endPos
				st = tailStateAfterValue
			}

		case tailStateExpectAfterComma:
			if p >= len(line) {
				return finish(false)
			}
			if line[p] == '\\' {
				endPos, ok := scanEscapedJSONStringEnd(line, p, baseBS, callLimit)
				if endPos > maxScannedPos {
					maxScannedPos = endPos
				}
				if !ok {
					if endPos >= callLimit && callLimit < len(line) {
						budgetExceeded = true
					}
					return finish(false)
				}
				afterStr, _, straddledStr := skipEscapedJSONWhitespaceBounded(line, endPos, baseBS, callLimit)
				if afterStr > maxScannedPos {
					maxScannedPos = afterStr
				}
				if straddledStr || (afterStr >= callLimit && callLimit < len(line)) {
					budgetExceeded = true
					return finish(false)
				}
				if afterStr < len(line) && line[afterStr] == ':' {
					enclosing = escapedJSONTailEnclosingOb
					p = afterStr + 1
					st = tailStateExpectValue
					continue
				}
				enclosing = escapedJSONTailEnclosingAr
				p = afterStr
				st = tailStateAfterValue
				continue
			}
			enclosing = escapedJSONTailEnclosingAr
			st = tailStateExpectValue
		}
	}
}

// isClosingEscapedOuterQuoteOrControlAt reports whether line[idx:] begins an
// escaped control delimiter (\n/\r/\t) or a closing odd-backslash escaped quote
// of an active enclosing escaped-JSON string (with normalized depth <=
// outerEscBS), without treating an opening escaped quote of a secret token
// (e.g. `\"SEC\"`, `\", eyJ...\"`, or `\"\"`) as a closing boundary.
func isClosingEscapedOuterQuoteOrControlAt(line string, idx, outerEscBS int) bool {
	return isClosingEscapedOuterQuoteOrControlAtWithState(line, idx, outerEscBS, nil)
}

func isClosingEscapedOuterQuoteOrControlAtWithState(line string, idx, outerEscBS int, state *colonJSONContainerScanState) bool {
	if idx+1 >= len(line) || line[idx] != '\\' {
		return false
	}
	if line[idx+1] == 'n' || line[idx+1] == 'r' || line[idx+1] == 't' {
		return true
	}
	if outerEscBS <= 0 {
		return false
	}
	k := idx
	for k < len(line) && line[k] == '\\' {
		k++
	}
	bs := k - idx
	if bs%2 != 1 || k >= len(line) || line[k] != '"' {
		return false
	}
	baseBS := ((bs + 1) & -(bs + 1)) - 1
	if !isJSONEscapedQuoteBS(baseBS) || baseBS > outerEscBS {
		return false
	}
	if !isDirectColonClosingOuterQuoteDelim(line, k+1, '"', true) {
		return false
	}
	p, _ := skipEscapedJSONWhitespace(line, k+1, baseBS)
	if p >= len(line) {
		return true
	}
	switch line[p] {
	case '"':
		return true
	case '}', ']', ',', ':', '\\':
		return validateEscapedJSONTail(line, p, baseBS, state)
	default:
		return false
	}
}

func isClosingEscapedOuterQuoteAfterContainerWithState(line string, idx, outerEscBS int, state *colonJSONContainerScanState) bool {
	if isClosingEscapedOuterQuoteOrControlAtWithState(line, idx, outerEscBS, state) {
		return true
	}
	return isSafeUnbracedEscapedObjectSiblingTailAfterContainer(line, idx, outerEscBS, state)
}

// isSafeUnbracedEscapedObjectSiblingTailAfterContainer handles the narrow
// post-container case where an outer escaped string embeds an unbraced escaped
// key-value fragment immediately after a matched JSON container (for example,
// `"inner \"x-api-key: {}\", \".x\": \"ok\""`) whose sibling pairs all use
// non-sensitive keys and strictly benign scalar values before closing into a
// valid shallower escaped JSON tail. Any colon-after-container, array element,
// sensitive key, non-benign string value, or invalid outer tail fails closed.
func isSafeUnbracedEscapedObjectSiblingTailAfterContainer(line string, idx, outerEscBS int, state *colonJSONContainerScanState) bool {
	if outerEscBS < 3 || idx+1 >= len(line) || line[idx] != '\\' {
		return false
	}
	k := idx
	for k < len(line) && line[k] == '\\' {
		k++
	}
	bs := k - idx
	if bs%2 != 1 || k >= len(line) || line[k] != '"' {
		return false
	}
	baseBS := ((bs + 1) & -(bs + 1)) - 1
	if baseBS < 3 || !isJSONEscapedQuoteBS(baseBS) || baseBS > outerEscBS {
		return false
	}
	if !isDirectColonClosingOuterQuoteDelim(line, k+1, '"', true) {
		return false
	}

	var tailState *escapedJSONTailScanState
	callLimit := len(line)
	if state != nil {
		tailState = &state.tailScan
		callLimit = min(len(line), k+1+max(tailState.tailFailBudget, escapedJSONTailPostBudgetCap))
	}
	maxScannedPos := k + 1
	fail := func() bool {
		if tailState != nil {
			scanned := max(1, maxScannedPos-(k+1))
			tailState.tailFailBudget = max(0, tailState.tailFailBudget-scanned)
		}
		return false
	}

	p, _, straddled := skipEscapedJSONWhitespaceBounded(line, k+1, baseBS, callLimit)
	if p > maxScannedPos {
		maxScannedPos = p
	}
	if straddled || p >= callLimit || line[p] != ',' {
		return fail()
	}

	pairCount := 0
	for p < callLimit && line[p] == ',' {
		p++
		p, _, straddled = skipEscapedJSONWhitespaceBounded(line, p, baseBS, callLimit)
		if p > maxScannedPos {
			maxScannedPos = p
		}
		if straddled || p >= callLimit || line[p] != '\\' {
			return fail()
		}
		keyStart := p
		keyEnd, ok := scanEscapedJSONStringEnd(line, keyStart, baseBS, callLimit)
		if keyEnd > maxScannedPos {
			maxScannedPos = keyEnd
		}
		if !ok || keyEnd-keyStart < 2*(baseBS+1) {
			return fail()
		}
		rawKey := line[keyStart+baseBS+1 : keyEnd-baseBS-1]
		if len(rawKey) == 0 || len(rawKey) > 64 {
			return fail()
		}
		for i := 0; i < len(rawKey); i++ {
			b := rawKey[i]
			if b <= 0x20 || b >= 0x7f || b == '\\' || b == '"' {
				return fail()
			}
		}
		if isDiagJSONCredentialKey(rawKey) || isCredentialBearingLogfmtKey(rawKey) || isSensitiveURLQueryParamKey(rawKey) {
			return fail()
		}

		p, _, straddled = skipEscapedJSONWhitespaceBounded(line, keyEnd, baseBS, callLimit)
		if p > maxScannedPos {
			maxScannedPos = p
		}
		if straddled || p >= callLimit || line[p] != ':' {
			return fail()
		}
		p++
		p, _, straddled = skipEscapedJSONWhitespaceBounded(line, p, baseBS, callLimit)
		if p > maxScannedPos {
			maxScannedPos = p
		}
		if straddled || p >= callLimit {
			return fail()
		}

		switch {
		case line[p] == '\\':
			valStart := p
			valEnd, ok := scanEscapedJSONStringEnd(line, valStart, baseBS, callLimit)
			if valEnd > maxScannedPos {
				maxScannedPos = valEnd
			}
			if !ok || valEnd-valStart < 2*(baseBS+1) {
				return fail()
			}
			rawVal := line[valStart+baseBS+1 : valEnd-baseBS-1]
			if len(rawVal) > 64 || strings.IndexByte(rawVal, '\\') >= 0 || strings.IndexByte(rawVal, '"') >= 0 {
				return fail()
			}
			if rawVal != "" && !isSafeHTTPAuthSingleTokenProseWord(strings.ToLower(rawVal)) {
				return fail()
			}
			p = valEnd
		case strings.HasPrefix(line[p:], "true") && p+4 <= callLimit && (p+4 >= len(line) || !isASCIIWordByte(line[p+4])):
			p += 4
		case strings.HasPrefix(line[p:], "false") && p+5 <= callLimit && (p+5 >= len(line) || !isASCIIWordByte(line[p+5])):
			p += 5
		case strings.HasPrefix(line[p:], "null") && p+4 <= callLimit && (p+4 >= len(line) || !isASCIIWordByte(line[p+4])):
			p += 4
		default:
			return fail()
		}
		if p > maxScannedPos {
			maxScannedPos = p
		}
		pairCount++
		p, _, straddled = skipEscapedJSONWhitespaceBounded(line, p, baseBS, callLimit)
		if p > maxScannedPos {
			maxScannedPos = p
		}
		if straddled || (p >= callLimit && callLimit < len(line)) {
			return fail()
		}
	}
	if pairCount == 0 || p >= callLimit || line[p] != '\\' {
		return fail()
	}

	m := p
	for m < callLimit && line[m] == '\\' {
		m++
	}
	if m > maxScannedPos {
		maxScannedPos = m
	}
	if m >= callLimit && callLimit < len(line) {
		return fail()
	}
	nextBS := m - p
	if nextBS%2 != 1 || m >= len(line) || line[m] != '"' {
		return fail()
	}
	nextBaseBS := ((nextBS + 1) & -(nextBS + 1)) - 1
	if !isJSONEscapedQuoteBS(nextBaseBS) || nextBaseBS >= baseBS {
		return fail()
	}
	if !isDirectColonClosingOuterQuoteDelim(line, m+1, '"', true) {
		return fail()
	}

	p2, _, straddled2 := skipEscapedJSONWhitespaceBounded(line, m+1, nextBaseBS, callLimit)
	if p2 > maxScannedPos {
		maxScannedPos = p2
	}
	if straddled2 || (p2 >= callLimit && callLimit < len(line)) {
		return fail()
	}
	if p2 >= len(line) || line[p2] == '"' {
		return true
	}
	switch line[p2] {
	case '}', ']', ',', ':', '\\':
		return validateEscapedJSONTail(line, p2, nextBaseBS, state)
	default:
		return fail()
	}
}

type outerDoubleQuoteState struct {
	scanPos int
	levels  [16]int
	depth   int
}

func (s *outerDoubleQuoteState) inQuote() bool {
	return s.depth > 0
}

func (s *outerDoubleQuoteState) outerEscBS() int {
	if s.depth <= 0 {
		return 0
	}
	return s.levels[s.depth-1]
}

func (s *outerDoubleQuoteState) advance(line string, target int) {
	if target > len(line) {
		target = len(line)
	}
	for s.scanPos < target {
		b := line[s.scanPos]
		if s.depth == 0 {
			if b == '\\' {
				m := s.scanPos
				for m < target && line[m] == '\\' {
					m++
				}
				if (m-s.scanPos)%2 == 1 && m < target {
					s.scanPos = m + 1
				} else {
					s.scanPos = m
				}
				continue
			}
			// Skip closed POSIX single-quoted spans (e.g. `tr -d '"' f`,
			// `echo 'a"b'`, or `awk -F'"'`) when at a non-word boundary or
			// attached to a standalone short shell flag (`-F`, `-d`, `-e`) so
			// contractions (`it's`) stay untouched while embedded double quotes
			// inside closed single quotes do not desynchronize outer quote depth.
			if b == '\'' {
				isShortFlagBefore := s.scanPos >= 2 &&
					isASCIIWordByte(line[s.scanPos-1]) &&
					line[s.scanPos-2] == '-' &&
					(s.scanPos == 2 || !isASCIIWordByte(line[s.scanPos-3]))
				if s.scanPos == 0 || !isASCIIWordByte(line[s.scanPos-1]) || isShortFlagBefore {
					if rel := strings.IndexByte(line[s.scanPos+1:target], '\''); rel >= 0 {
						s.scanPos = s.scanPos + 1 + rel + 1
						continue
					}
				}
			}
			if b == '"' {
				s.levels[0] = 0
				s.depth = 1
			}
			s.scanPos++
			continue
		}
		if b == '"' {
			s.depth = 0
			s.scanPos++
			continue
		}
		if b == '\\' {
			m := s.scanPos
			for m < target && line[m] == '\\' {
				m++
			}
			bs := m - s.scanPos
			if m < target && line[m] == '"' {
				if bs%2 == 0 {
					s.depth = 0
				} else {
					baseBS := ((bs + 1) & -(bs + 1)) - 1
					if isJSONEscapedQuoteBS(baseBS) {
						closedIdx := -1
						for i := s.depth - 1; i >= 1; i-- {
							if s.levels[i] == baseBS {
								closedIdx = i
								break
							}
						}
						if closedIdx >= 0 {
							s.depth = closedIdx
						} else if isJSONEscapedQuoteBS(bs) && s.depth < len(s.levels) && bs == 2*s.levels[s.depth-1]+1 {
							s.levels[s.depth] = bs
							s.depth++
						}
					}
				}
				s.scanPos = m + 1
				continue
			}
			if bs%2 == 1 && m < target {
				s.scanPos = m + 1
			} else {
				s.scanPos = m
			}
			continue
		}
		s.scanPos++
	}
}

func isRawJSONInlineWS(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r'
}

// matchRawDepth0BridgedQuoteEnd detects POSIX shell-joined bridged double-quoted
// secrets right after a raw Depth-0 closing quote (e.g. `{"a":"x-api-key: " secret""}`
// or `{"a":"x-api-key: " "secret"}`), while rejecting valid JSON object values,
// container closers, and array elements (including spaced/CR `:`, `,`, `}`, `]`,
// primitives, and subsequent quoted strings preceded by `,`, `[`, `{`, or `:`).
func matchRawDepth0BridgedQuoteEnd(line string, quotePos, eol int, jsonState *colonJSONContainerScanState) (int, bool) {
	if quotePos+1 >= eol || line[quotePos] != '"' {
		return 0, false
	}
	nextB := line[quotePos+1]
	if !isRawJSONInlineWS(nextB) && nextB != ':' && nextB != ',' {
		return 0, false
	}
	sepPos := quotePos + 1
	for sepPos < eol && isRawJSONInlineWS(line[sepPos]) {
		sepPos++
	}
	if sepPos >= eol || line[sepPos] == '}' || line[sepPos] == ']' {
		return 0, false
	}
	if line[sepPos] == ':' || line[sepPos] == ',' {
		p := sepPos + 1
		for p < eol && isRawJSONInlineWS(line[p]) {
			p++
		}
		if primEnd, ok := scanEscapedJSONPrimitiveEnd(line[:eol], p); ok {
			for primEnd < eol && isRawJSONInlineWS(line[primEnd]) {
				primEnd++
			}
			if primEnd >= eol || line[primEnd] == ',' || line[primEnd] == '}' || line[primEnd] == ']' {
				return 0, false
			}
		}
	}
	if sepPos > quotePos+1 && line[sepPos] == '"' {
		if looksLikeJSONObjectKeyAt(line[:eol], sepPos) {
			return 0, false
		}
		rel := findClosingDoubleQuoteOnLine(line[sepPos+1 : eol])
		if rel <= 0 {
			return 0, false
		}
		endIdx := sepPos + 1 + rel + 1
		if !isValidDirectColonQuotedCloseDelim(line[:eol], endIdx, eol) {
			return 0, false
		}
		innerTrim := strings.TrimSpace(line[sepPos+1 : endIdx-1])
		if innerTrim == "" || innerTrim == "[REDACTED]" || innerTrim == "[REDACTED_PRIVATE_KEY]" ||
			isSafeHTTPAuthSingleTokenProseWord(strings.ToLower(innerTrim)) ||
			looksLikeAdjacentQuotedHTTPHeader(innerTrim) {
			return 0, false
		}
		// Consume the closing quote at quotePos and the opening quote at sepPos
		// (even parity) while preserving the adjacent token's closing quote.
		return endIdx - 1, true
	}
	endIdx, ok := matchDirectColonQuotedValueEndWithState(line[:eol], quotePos+1, '"', 0, true, 0, jsonState)
	if !ok {
		return 0, false
	}
	prev := endIdx - 2
	for prev > quotePos && isRawJSONInlineWS(line[prev]) {
		prev--
	}
	if prev > quotePos && (line[prev] == ',' || line[prev] == '[' || line[prev] == '{' || line[prev] == ':') {
		return 0, false
	}
	if looksLikeJSONObjectKeyAt(line[:eol], endIdx-1) {
		return 0, false
	}
	if isEscapedJSONSeparatorBetween(line[:eol], quotePos+1, endIdx-1, 0) {
		return 0, false
	}
	innerTrim := strings.TrimSpace(line[quotePos+1 : endIdx-1])
	if strings.HasSuffix(innerTrim, ":") {
		lastTok := innerTrim
		if sp := strings.LastIndexAny(innerTrim, " \t,;"); sp >= 0 {
			lastTok = innerTrim[sp+1:]
		}
		if looksLikeHTTPHeaderPrefixAfterNewline(lastTok) {
			return 0, false
		}
	}
	return endIdx, true
}

// skipDirectColonTrailingLogfmtSep advances past spaces, raw tabs, commas, and
// any power-of-two JSON-escaped tab (`\t`, `\\t`, `\\\\t`, `\\\\\\\\t`, ...)
// that isEscapedJSONIAPDelim treats as an unquoted token boundary, without
// ever crossing `\n` or `\r`.
func skipDirectColonTrailingLogfmtSep(line string, pos, eol int) int {
	for pos < eol {
		b := line[pos]
		if b == ' ' || b == '\t' || b == ',' {
			pos++
			continue
		}
		if b == '\\' {
			k := pos
			for k < eol && line[k] == '\\' {
				k++
			}
			bs := k - pos
			if k < eol && line[k] == 't' && bs > 0 && (bs&(bs-1)) == 0 {
				pos = k + 1
				continue
			}
		}
		break
	}
	return pos
}

// looksLikeAdjacentQuotedHTTPHeader reports whether an adjacent space-separated
// Depth-0 quoted string (e.g. `"Content-Type: application/json"`, `"x-api-key: "`,
// or `"Authorization: Bearer ..."`) is an HTTP header argument rather than a
// credential value for a preceding empty header. Compact `user:password` strings
// without whitespace after `:` return false so they remain redacted.
func looksLikeAdjacentQuotedHTTPHeader(innerTrim string) bool {
	if !looksLikeHTTPHeaderPrefixAfterNewline(innerTrim) {
		return false
	}
	colonIdx := strings.IndexByte(innerTrim, ':')
	return colonIdx >= 0 && (colonIdx+1 >= len(innerTrim) || innerTrim[colonIdx+1] == ' ' || innerTrim[colonIdx+1] == '\t')
}

// hasDirectColonLogfmtKeyAfterComma reports whether commaIdx is followed by a
// logfmt key=value pair after spaces, raw tabs, commas, or power-of-two
// JSON-escaped tabs (`\t`, `\\t`, `\\\\t`, ...), or only trailing separators
// before end of line.
func hasDirectColonLogfmtKeyAfterComma(line string, commaIdx, eol int) bool {
	if hasValidLogfmtKeyAfterComma(line[:eol], commaIdx) {
		return true
	}
	next := skipDirectColonTrailingLogfmtSep(line, commaIdx+1, eol)
	if next >= eol || isTrailingLineCR(line[:eol], next) {
		return true
	}
	k2, inc := scanLogfmtKeyEnd(line, next, eol)
	return !inc && k2 > next && k2 < eol && line[k2] == '=' && !isTrailingBase64PaddingEqAt(line[:eol], k2)
}

// scanDirectColonQuotedLogfmtValueEnd scans a raw-quoted or escaped-quoted
// logfmt value after an empty direct-colon header. When a raw opening quote
// stops at an interior quote not followed by a valid close delimiter (e.g.
// `status="200 note="SEC..."`), it consumes through the attached malformed
// token boundary so Pass 1 redacts cleanly and stays idempotent on Pass 2.
func scanDirectColonQuotedLogfmtValueEnd(line string, valStart, eol int, inOuterDoubleQuote bool, outerEscBS int, jsonState *colonJSONContainerScanState) int {
	qEnd := scanDirectColonAuthHeaderTokenEndWithOuterQuoteState(line[:eol], valStart, inOuterDoubleQuote, outerEscBS, jsonState)
	if qEnd <= valStart {
		return qEnd
	}
	q := line[valStart]
	if q == '"' || q == '\'' {
		for qEnd < eol && line[qEnd-1] == q && !isValidDirectColonQuotedCloseDelim(line, qEnd, eol) {
			nextEnd := scanDirectColonAuthHeaderTokenEndWithOuterQuoteState(line[:eol], qEnd-1, inOuterDoubleQuote, outerEscBS, jsonState)
			if nextEnd <= qEnd {
				break
			}
			qEnd = nextEnd
		}
	}
	return qEnd
}

func hasInteriorSameDepthLogfmtQuote(inner string, quoteByte byte, openBS int) bool {
	if openBS == 0 {
		for i := 0; i < len(inner); i++ {
			if quoteByte == '"' && inner[i] == '\\' && i+1 < len(inner) {
				i++
				continue
			}
			if inner[i] == quoteByte {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(inner); {
		if inner[i] != '\\' {
			i++
			continue
		}
		m := i
		for m < len(inner) && inner[m] == '\\' {
			m++
		}
		bs := m - i
		if m < len(inner) && inner[m] == '"' {
			if bs == openBS || (isJSONEscapedQuoteBS(openBS) && classifyJSONEscapedQuoteBS(bs, openBS) == jsonEscapedQuoteClose) {
				return true
			}
			i = m + 1
			continue
		}
		i = m
	}
	return false
}

// unwrapDirectColonQuotedLogfmtValue unwraps a raw-quoted or escaped-quoted
// logfmt value span line[valStart:qEnd]. It returns the inner content, the
// inner redaction span [redactStart, redactEnd) preserving any matching closing
// quote delimiter (including an escaped quote preceded by trailing backslashes),
// and whether the opening quote was cleanly closed at the same escape level.
func unwrapDirectColonQuotedLogfmtValue(line string, valStart, qEnd, eol int) (inner string, redactStart, redactEnd int, closed bool) {
	if qEnd <= valStart {
		return "", valStart, valStart, false
	}
	b := line[valStart]
	if b == '"' || b == '\'' {
		if unwrapped, ok := unwrapHTTPAuthQuoteToken(line[valStart:qEnd]); ok {
			cleanClose := isValidDirectColonQuotedCloseDelim(line, qEnd, eol) &&
				!hasInteriorSameDepthLogfmtQuote(unwrapped, b, 0)
			return unwrapped, valStart + 1, qEnd - 1, cleanClose
		}
		if valStart+1 < qEnd {
			return line[valStart+1 : qEnd], valStart + 1, qEnd, false
		}
		return "", valStart, valStart, false
	}
	openBS := 0
	for valStart+openBS < qEnd && line[valStart+openBS] == '\\' {
		openBS++
	}
	openLen := openBS + 1
	if openBS > 0 && openBS%2 == 1 && valStart+openBS < qEnd && line[valStart+openBS] == '"' {
		if unwrapped, ok := unwrapHTTPAuthQuoteToken(line[valStart:qEnd]); ok {
			unwrappedTrim := strings.TrimSpace(unwrapped)
			cleanClose := !hasInteriorSameDepthLogfmtQuote(unwrapped, '"', openBS) &&
				!looksLikeFollowingLogfmtKV(unwrappedTrim, 0) &&
				!endsWithLogfmtKeyEq(unwrappedTrim)
			return unwrapped, valStart + openLen, qEnd - openLen, cleanClose
		}
		if qEnd-valStart >= 2*openLen && line[qEnd-1] == '"' {
			trailEnd := qEnd - 1
			trailStart := trailEnd
			for trailStart > valStart+openLen && line[trailStart-1] == '\\' {
				trailStart--
			}
			trailBS := trailEnd - trailStart
			if trailBS%2 == 1 && trailBS >= openBS {
				return line[valStart+openLen : qEnd-openLen], valStart + openLen, qEnd - openLen, false
			}
		}
		if valStart+openLen < qEnd {
			return line[valStart+openLen : qEnd], valStart + openLen, qEnd, false
		}
	}
	return "", valStart, valStart, false
}
