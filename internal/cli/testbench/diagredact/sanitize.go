// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

func collectJSONNumericSecretSpansInLine(line string, lineOffset int, enclosingMasks []diagSpan) []diagSpan {
	if strings.IndexByte(line, '"') < 0 || strings.IndexByte(line, ':') < 0 {
		return nil
	}
	eol := stripSingleTrailingCR(line, len(line))
	var spans []diagSpan
	for pos := 0; pos < eol; {
		rel := strings.IndexByte(line[pos:eol], ':')
		if rel < 0 {
			break
		}
		colonIdx := pos + rel
		pos = colonIdx + 1
		keyEndQ := colonIdx
		for keyEndQ > 0 && (line[keyEndQ-1] == ' ' || line[keyEndQ-1] == '\t') {
			keyEndQ--
		}
		if keyEndQ < 2 || line[keyEndQ-1] != '"' {
			continue
		}
		escapedKey := keyEndQ >= 3 && line[keyEndQ-2] == '\\' && countBackslashesBefore(line, keyEndQ-1)%2 == 1
		keyInnerEnd := keyEndQ - 1
		if escapedKey {
			keyInnerEnd--
		}
		kStart := keyInnerEnd
		minK := max(0, keyInnerEnd-64)
		for kStart > minK {
			b := line[kStart-1]
			if !isASCIIAlnum(b) && b != '_' && b != '-' && b != '.' {
				break
			}
			kStart--
		}
		if kStart == keyInnerEnd || kStart == 0 || line[kStart-1] != '"' {
			continue
		}
		if escapedKey && (kStart < 2 || line[kStart-2] != '\\') {
			continue
		}
		if !isNumericJSONSecretKey(line[kStart:keyInnerEnd]) {
			continue
		}
		vStart := colonIdx + 1
		for vStart < eol && (line[vStart] == ' ' || line[vStart] == '\t') {
			vStart++
		}
		if vStart >= eol {
			break
		}
		vEnd := vStart
		if line[vEnd] == '-' {
			vEnd++
		}
		digStart := vEnd
		for vEnd < eol && line[vEnd] >= '0' && line[vEnd] <= '9' {
			vEnd++
		}
		if vEnd == digStart {
			continue
		}
		if vEnd < eol && line[vEnd] == '.' {
			fracStart := vEnd + 1
			for fracStart < eol && line[fracStart] >= '0' && line[fracStart] <= '9' {
				fracStart++
			}
			if fracStart == vEnd+1 {
				continue
			}
			vEnd = fracStart
		}
		if vEnd < eol && (line[vEnd] == 'e' || line[vEnd] == 'E') {
			expPos := vEnd + 1
			if expPos < eol && (line[expPos] == '+' || line[expPos] == '-') {
				expPos++
			}
			expDigStart := expPos
			for expPos < eol && line[expPos] >= '0' && line[expPos] <= '9' {
				expPos++
			}
			if expPos == expDigStart {
				continue
			}
			vEnd = expPos
		}
		if vEnd < eol {
			nextB := line[vEnd]
			if nextB != ',' && nextB != '}' && nextB != ']' && nextB != ' ' && nextB != '\t' && nextB != '\\' {
				continue
			}
		}
		if isPosCoveredBySortedMasks(lineOffset+vStart, enclosingMasks) {
			continue
		}
		repl := `"[REDACTED]"`
		if escapedKey {
			repl = `\"[REDACTED]\"`
		}
		spans = append(spans, diagSpan{
			start: lineOffset + vStart,
			end:   lineOffset + vEnd,
			kind:  diagSpanCred,
			repl:  repl,
		})
		pos = vEnd
	}
	return spans
}

func collectJSONLogMessageKVSecretSpansInLine(line string, lineOffset int, enclosingMasks []diagSpan) []diagSpan {
	if strings.IndexByte(line, '"') < 0 {
		return nil
	}
	firstColon := strings.IndexByte(line, ':')
	if firstColon < 0 {
		return nil
	}
	hasSecondColon := strings.IndexByte(line[firstColon+1:], ':') >= 0
	hasEqOrURL := strings.IndexByte(line, '=') >= 0 || strings.IndexByte(line, '/') >= 0 ||
		strings.IndexByte(line, '%') >= 0 ||
		strings.Contains(line, "u003d") || strings.Contains(line, "u003D")
	if !hasEqOrURL && !hasSecondColon {
		return nil
	}
	eol := stripSingleTrailingCR(line, len(line))
	bareTokensCtx := bareTokensCtxUncomputed
	var (
		allowAmbiguousOpaqueComputed bool
		allowAmbiguousOpaqueVal      bool
	)
	getAllowAmbiguousOpaque := func() bool {
		if !allowAmbiguousOpaqueComputed {
			allowAmbiguousOpaqueVal = hasLineAuthOrCapabilityContext(line)
			allowAmbiguousOpaqueComputed = true
		}
		return allowAmbiguousOpaqueVal
	}
	var spans []diagSpan
	for pos := 0; pos < eol; {
		rel := strings.IndexByte(line[pos:eol], ':')
		if rel < 0 {
			break
		}
		colonIdx := pos + rel
		pos = colonIdx + 1
		// Check closing quote of preceding JSON key (plain `"msg":` or escaped `\"msg\":`).
		keyEndQ := colonIdx
		for keyEndQ > 0 && (line[keyEndQ-1] == ' ' || line[keyEndQ-1] == '\t') {
			keyEndQ--
		}
		if keyEndQ < 2 || line[keyEndQ-1] != '"' {
			continue
		}
		escapedKey := keyEndQ >= 3 && line[keyEndQ-2] == '\\' && countBackslashesBefore(line, keyEndQ-1)%2 == 1
		keyInnerEnd := keyEndQ - 1
		if escapedKey {
			keyInnerEnd--
		}
		kStart := keyInnerEnd
		minK := max(0, keyInnerEnd-64)
		for kStart > minK {
			b := line[kStart-1]
			if !isASCIIAlnum(b) && b != '_' && b != '-' && b != '.' {
				break
			}
			kStart--
		}
		if kStart == keyInnerEnd || kStart == 0 || line[kStart-1] != '"' {
			continue
		}
		if escapedKey && (kStart < 2 || line[kStart-2] != '\\') {
			continue
		}
		jsonKey := line[kStart:keyInnerEnd]
		isMsgKey := isJSONLogMessageKVScanKey(jsonKey)
		isURIKey := !isMsgKey && isJSONURLQueryScanKey(jsonKey)
		if !isMsgKey && !isURIKey {
			continue
		}
		valOpen := colonIdx + 1
		for valOpen < eol && (line[valOpen] == ' ' || line[valOpen] == '\t') {
			valOpen++
		}
		if escapedKey {
			if valOpen+2 > eol || line[valOpen] != '\\' || line[valOpen+1] != '"' {
				continue
			}
			valStart := valOpen + 2
			closeRel := findClosingJSONEscapedQuote(line[valStart:eol])
			valEnd := eol
			nextPos := eol
			if closeRel >= 0 {
				valEnd = valStart + closeRel
				nextPos = max(pos, valEnd+2)
			}
			if isMsgKey {
				if kvSpans := collectKVSecretSpansInJSONMsgSlice(line, line[valStart:valEnd], lineOffset+valStart, true, getAllowAmbiguousOpaque(), enclosingMasks, &bareTokensCtx); len(kvSpans) > 0 {
					spans = append(spans, kvSpans...)
				}
			} else {
				spans = appendJSONStringURLQuerySpans(spans, line[valStart:valEnd], lineOffset+valStart, getAllowAmbiguousOpaque(), enclosingMasks)
			}
			pos = nextPos
			continue
		}
		if valOpen >= eol || line[valOpen] != '"' {
			continue
		}
		valStart := valOpen + 1
		closeRel := findClosingDoubleQuoteOnLine(line[valStart:eol])
		valEnd := eol
		nextPos := eol
		if closeRel >= 0 {
			valEnd = valStart + closeRel
			nextPos = max(pos, valEnd+1)
		}
		if isMsgKey {
			if kvSpans := collectKVSecretSpansInJSONMsgSlice(line, line[valStart:valEnd], lineOffset+valStart, false, getAllowAmbiguousOpaque(), enclosingMasks, &bareTokensCtx); len(kvSpans) > 0 {
				spans = append(spans, kvSpans...)
			}
		} else {
			spans = appendJSONStringURLQuerySpans(spans, line[valStart:valEnd], lineOffset+valStart, getAllowAmbiguousOpaque(), enclosingMasks)
		}
		pos = nextPos
	}
	return spans
}

func appendNonQuotedStructuralSpansCore(
	spans []diagSpan,
	raw string,
	includePEMRegex, includeBearer bool,
	entryContainer diagCredContainerState,
	entryNonCredJSON diagNonCredJSONState,
	entryInLogfmtQuoted, trackLogfmt, trackNonCredState, allowFreshRecord bool,
	enclosingMasks, extraNonCredBlocked []diagSpan,
) ([]diagSpan, []diagSpan, diagCredContainerState, diagNonCredJSONState) {
	pemBearerStart := len(spans)
	if includePEMRegex {
		spans = appendPEMRegexSpans(spans, raw)
	}
	var pemMasks []diagSpan
	if len(spans) > pemBearerStart {
		pemMasks = mergeSortedDiagIntervals(slices.Clone(spans[pemBearerStart:]))
	} else if !includePEMRegex && strings.Contains(raw, "-----") {
		if ps, _ := collectPEMLineSpans(raw); len(ps) > 0 {
			pemMasks = mergeSortedDiagIntervals(ps)
		}
	}
	if includeBearer {
		spans = append(spans, collectBearerTokenSpans(raw)...)
		spans = append(spans, collectDirectAuthArrayNonBearerSpans(raw)...)
		spans = append(spans, collectDirectFoldedAuthHeaderNonBearerSpans(raw)...)
	}
	hasNonCredPotential := trackNonCredState && (entryNonCredJSON.active || strings.IndexByte(raw, '{') >= 0 || strings.IndexByte(raw, '[') >= 0)
	if !entryContainer.active && !hasNonCredPotential &&
		strings.IndexByte(raw, 'c') < 0 && strings.IndexByte(raw, 'C') < 0 &&
		strings.IndexByte(raw, '=') < 0 && strings.IndexByte(raw, ':') < 0 &&
		strings.IndexByte(raw, '/') < 0 &&
		!strings.Contains(raw, "Str(") && !strings.Contains(raw, "Slice([") &&
		!strings.Contains(raw, "open {") {
		return spans, nil, diagCredContainerState{}, diagNonCredJSONState{}
	}
	var containerMaskSpans []diagSpan
	containerState := entryContainer
	nonCredJSON := entryNonCredJSON
	curLogfmt := entryInLogfmtQuoted
	hasEqInRaw := strings.IndexByte(raw, '=') >= 0
	var preBlockedMasks []diagSpan
	if len(enclosingMasks) > 0 || len(extraNonCredBlocked) > 0 || len(spans) > pemBearerStart {
		var pemBearerSorted []diagSpan
		if len(spans) > pemBearerStart {
			pemBearerSorted = mergeSortedDiagIntervals(slices.Clone(spans[pemBearerStart:]))
		}
		preBlockedMasks = combineSortedMaskEnvelopes(enclosingMasks, combineSortedMaskEnvelopes(extraNonCredBlocked, pemBearerSorted))
	}
	preBlockedCursor := 0
	extraLogfmtCursor := 0
	processLine := func(line string, offset int) {
		if containerState.active && (offset > 0 || allowFreshRecord) && !isPosCoveredBySortedMasks(offset, pemMasks) && isFreshDiagStructuredRecordLine(line) {
			containerState = diagCredContainerState{}
			curLogfmt = false
		}
		allowFreshHere := offset > 0 || allowFreshRecord
		if containerState.active {
			nonCredJSON.reset()
			curLogfmt = false
			maskEnd, nextState := stepDiagCredContainerLineWithMasks(line, offset, containerState, pemMasks)
			if maskEnd > 0 && strings.TrimSpace(line[:maskEnd]) != "" {
				spans = append(spans, diagSpan{
					start: offset,
					end:   offset + maskEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
				containerMaskSpans = append(containerMaskSpans, diagSpan{
					start: offset,
					end:   offset + maskEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
			containerState = nextState
			if containerState.active || maskEnd >= len(line) {
				return
			}
			line = line[maskEnd:]
			offset += maskEnd
			allowFreshHere = false
		}
		colonSpans := collectColonHTTPAuthSchemeSpansInLine(line, offset, enclosingMasks)
		if bareDebugSpans := collectBareDebugAuthWrapperSpansInLine(line, offset, enclosingMasks); len(bareDebugSpans) > 0 {
			colonSpans = append(colonSpans, bareDebugSpans...)
		}
		if dataURISpans := collectStandaloneDataURISpansInLine(line, offset, enclosingMasks); len(dataURISpans) > 0 {
			colonSpans = append(colonSpans, dataURISpans...)
		}
		if dsnSpans := collectDSNUserinfoSpansInLine(line, offset, enclosingMasks); len(dsnSpans) > 0 {
			colonSpans = append(colonSpans, dsnSpans...)
		}
		if strings.IndexByte(line, '/') >= 0 {
			eolLine := stripSingleTrailingCR(line, len(line))
			appendSensitiveWebhookURLPathSpansWithOpts(line[:eolLine], offset, func(s, e int) {
				if !isPosCoveredBySortedMasks(s, enclosingMasks) {
					colonSpans = append(colonSpans, diagSpan{
						start: s,
						end:   e,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
			}, 0, false)
			appendBareHTTPRequestTargetSpans(line[:eolLine], offset, extraNonCredBlocked, func(s, e int) {
				if !isPosCoveredBySortedMasks(s, enclosingMasks) {
					colonSpans = append(colonSpans, diagSpan{
						start: s,
						end:   e,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
			})
		}
		if strings.IndexByte(line, '&') >= 0 || containsASCIIFold(line, `\u0026`) {
			eolLine := stripSingleTrailingCR(line, len(line))
			appendStandaloneFormEncodedSecretSpans(line[:eolLine], offset, func(s, e int) {
				if !isPosCoveredBySortedMasks(s, enclosingMasks) {
					colonSpans = append(colonSpans, diagSpan{
						start: s,
						end:   e,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
			})
		}
		if (strings.IndexByte(line, ';') >= 0 || containsASCIIFold(line, `\u003b`) || hasLibpqAnchorHint(line)) &&
			(strings.IndexByte(line, '=') >= 0 || containsASCIIFold(line, `\u003d`)) {
			eolLine := stripSingleTrailingCR(line, len(line))
			appendConnectionStringKVSecretSpansInLine(line[:eolLine], offset, func(s, e int) {
				if !isPosCoveredBySortedMasks(s, enclosingMasks) {
					colonSpans = append(colonSpans, diagSpan{
						start: s,
						end:   e,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
			})
		}
		if !nonCredJSON.active || !nonCredJSON.inString || nonCredJSON.topEffCred() {
			if yamlSpans := collectYAMLCredentialLineSpans(line, offset, enclosingMasks); len(yamlSpans) > 0 {
				colonSpans = append(colonSpans, yamlSpans...)
			}
		}
		if jsonKVSpans := collectJSONLogMessageKVSecretSpansInLine(line, offset, enclosingMasks); len(jsonKVSpans) > 0 {
			colonSpans = append(colonSpans, jsonKVSpans...)
		}
		if jsonNumSpans := collectJSONNumericSecretSpansInLine(line, offset, enclosingMasks); len(jsonNumSpans) > 0 {
			colonSpans = append(colonSpans, jsonNumSpans...)
		}
		if jsonDigestSpans := collectJSONDigestResponseSpansInLine(line, offset, enclosingMasks); len(jsonDigestSpans) > 0 {
			colonSpans = append(colonSpans, jsonDigestSpans...)
		}
		spans = append(spans, colonSpans...)
		lineBaseLogfmtMasks := enclosingMasks
		if len(extraNonCredBlocked) > 0 {
			if extraRel := sliceSortedMasksForLine(extraNonCredBlocked, &extraLogfmtCursor, offset, offset+len(line)); len(extraRel) > 0 {
				if safeAbs := filterSafeLogfmtBlockedMasksForLine(line, offset, hasLineCollectorCredContext(line), extraRel); len(safeAbs) > 0 {
					lineBaseLogfmtMasks = combineSortedMaskEnvelopes(enclosingMasks, safeAbs)
				}
			}
		}
		lineLogfmtMasks := lineBaseLogfmtMasks
		var nextNonCred diagNonCredJSONState
		isFreshHere := allowFreshHere && isFreshDiagStructuredRecordLine(line)
		lineEntryLogfmt := curLogfmt && !isFreshHere
		needNonCredStep := (trackNonCredState || hasEqInRaw) && (!trackLogfmt || !lineEntryLogfmt || nonCredJSON.active)
		var blockedRel []diagSpan
		if needNonCredStep {
			if len(preBlockedMasks) > 0 {
				blockedRel = sliceSortedMasksForLine(preBlockedMasks, &preBlockedCursor, offset, offset+len(line))
			}
			if len(colonSpans) > 0 {
				for _, sp := range colonSpans {
					relStart := max(0, sp.start-offset)
					relEnd := min(len(line), sp.end-offset)
					if relEnd > relStart {
						blockedRel = append(blockedRel, diagSpan{start: relStart, end: relEnd})
					}
				}
				if len(blockedRel) > 1 {
					blockedRel = mergeSortedDiagIntervals(blockedRel)
				}
			}
			var nonCredSkipRel []diagSpan
			nonCredSkipRel, nextNonCred = stepNonCredJSONLine(line, nonCredJSON, allowFreshHere, blockedRel)
			if len(nonCredSkipRel) > 0 {
				shiftedSkip := make([]diagSpan, len(nonCredSkipRel))
				for i, sp := range nonCredSkipRel {
					shiftedSkip[i] = diagSpan{start: offset + sp.start, end: offset + sp.end}
				}
				lineLogfmtMasks = combineSortedMaskEnvelopes(lineBaseLogfmtMasks, shiftedSkip)
			}
		}
		lineSpans, nextCont := collectCollectorPathErrorSpansInLineWithContainerStateAndEnclosingMasks(line, offset, lineLogfmtMasks, allowFreshHere)
		if needNonCredStep && !nextCont.active && anyRelativeSpanTouchesNonCredOpen(line, offset, lineSpans) {
			for _, sp := range lineSpans {
				relStart := max(0, sp.start-offset)
				relEnd := min(len(line), sp.end-offset)
				if relEnd > relStart {
					blockedRel = append(blockedRel, diagSpan{start: relStart, end: relEnd})
				}
			}
			if len(blockedRel) > 1 {
				blockedRel = mergeSortedDiagIntervals(blockedRel)
			}
			lineLogfmtMasks = lineBaseLogfmtMasks
			var nonCredSkipRel []diagSpan
			nonCredSkipRel, nextNonCred = stepNonCredJSONLine(line, nonCredJSON, allowFreshHere, blockedRel)
			if len(nonCredSkipRel) > 0 {
				shiftedSkip := make([]diagSpan, len(nonCredSkipRel))
				for i, sp := range nonCredSkipRel {
					shiftedSkip[i] = diagSpan{start: offset + sp.start, end: offset + sp.end}
				}
				lineLogfmtMasks = combineSortedMaskEnvelopes(lineBaseLogfmtMasks, shiftedSkip)
			}
			lineSpans, nextCont = collectCollectorPathErrorSpansInLineWithContainerStateAndEnclosingMasks(line, offset, lineLogfmtMasks, allowFreshHere)
		}
		spans = append(spans, lineSpans...)
		containerState = nextCont
		if containerState.active {
			nonCredJSON.reset()
			curLogfmt = false
			if len(lineSpans) > 0 {
				last := lineSpans[len(lineSpans)-1]
				containerMaskSpans = append(containerMaskSpans, diagSpan{
					start: last.start,
					end:   last.end,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
		} else {
			if needNonCredStep {
				nonCredJSON = nextNonCred
			} else {
				nonCredJSON.reset()
			}
			if trackLogfmt {
				if nonCredJSON.active {
					curLogfmt = false
				} else {
					curLogfmt = stepLogfmtQuotedSlice(line, curLogfmt, allowFreshHere)
				}
			}
		}
	}
	offset := 0
	for {
		nl := strings.IndexByte(raw[offset:], '\n')
		if nl < 0 {
			processLine(raw[offset:], offset)
			break
		}
		processLine(raw[offset:offset+nl], offset)
		offset += nl + 1
	}
	return spans, containerMaskSpans, containerState, nonCredJSON
}

func appendQuotedCredentialPrefixSpansWithEntryState(spans []diagSpan, raw string, baseOffset int, entryInLogfmtQuoted, atLineStart bool) ([]diagSpan, diagOpenQuoteKind) {
	return appendQuotedCredentialPrefixSpansWithEntryKnownState(spans, raw, baseOffset, entryInLogfmtQuoted, true, atLineStart)
}

func scanJSONArrayNonStringScalarEnd(raw string, start int, escapedJSON bool) (int, bool) {
	n := len(raw)
	if start >= n {
		return start, false
	}
	end := start
	switch raw[start] {
	case 'n':
		if strings.HasPrefix(raw[start:], "null") {
			end = start + 4
		}
	case 't':
		if strings.HasPrefix(raw[start:], "true") {
			end = start + 4
		}
	case 'f':
		if strings.HasPrefix(raw[start:], "false") {
			end = start + 5
		}
	default:
		if raw[start] == '-' || (raw[start] >= '0' && raw[start] <= '9') {
			i := start
			if raw[i] == '-' {
				i++
			}
			digits := 0
			for i < n && raw[i] >= '0' && raw[i] <= '9' {
				i++
				digits++
			}
			if digits > 0 {
				if i < n && raw[i] == '.' {
					i++
					fracDigits := 0
					for i < n && raw[i] >= '0' && raw[i] <= '9' {
						i++
						fracDigits++
					}
					if fracDigits == 0 {
						return start, false
					}
				}
				if i < n && (raw[i] == 'e' || raw[i] == 'E') {
					i++
					if i < n && (raw[i] == '+' || raw[i] == '-') {
						i++
					}
					expDigits := 0
					for i < n && raw[i] >= '0' && raw[i] <= '9' {
						i++
						expDigits++
					}
					if expDigits == 0 {
						return start, false
					}
				}
				end = i
			}
		}
	}
	if end <= start {
		return start, false
	}
	if end >= n {
		return end, true
	}
	b := raw[end]
	if b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == ',' || b == ']' || (escapedJSON && b == '"') ||
		(escapedJSON && b == '\\' && end+1 < n && (raw[end+1] == 'n' || raw[end+1] == 'r' || raw[end+1] == 't')) {
		return end, true
	}
	return start, false
}

func classifyJSONSecretArrayKeyRange(raw string, start, end int, escapedJSON bool) overlongKeyMatchKind {
	qLen := 1
	if escapedJSON {
		qLen = 2
	}
	if start < 0 || end-start <= 2*qLen || end > len(raw) {
		return overlongKeyMatchNone
	}
	return classifyDiagJSONKey(raw[start+qLen : end-qLen])
}

func stepJSONSecretArrayNonElem(
	raw string,
	start int,
	escapedJSON bool,
	state diagSecretArrayState,
	initInQuote, allowFreshAtZero bool,
) (nextState diagSecretArrayState, nextIdx int, stoppedFresh, closedBare, inQuoteAtExit bool) {
	j := start
	inStr := initInQuote
	plainEsc := false
	escBS := 0
	lastStrStart := -1
	for j < len(raw) {
		if j == 0 && allowFreshAtZero && state.active() && isFreshDiagStructuredRecordLine(raw) {
			return state, 0, true, false, false
		}
		b := raw[j]
		if b == '\n' {
			plainEsc = false
			escBS = 0
			if j+1 < len(raw) {
				nextNL := strings.IndexByte(raw[j+1:], '\n')
				nextLine := raw[j+1:]
				if nextNL >= 0 {
					nextLine = raw[j+1 : j+1+nextNL]
				}
				if isFreshDiagStructuredRecordLine(nextLine) {
					return state, j + 1, true, false, false
				}
			}
			j++
			continue
		}
		if inStr {
			if !escapedJSON {
				switch {
				case plainEsc:
					plainEsc = false
				case b == '\\':
					plainEsc = true
				case b == '"':
					inStr = false
					top := state.topFrame()
					switch {
					case top == diagJSONFrameSecretObj:
						state.pendingKeyState = diagSecretArrPendingKey
					case top == diagJSONFrameObj && lastStrStart >= 0:
						switch classifyJSONSecretArrayKeyRange(raw, lastStrStart, j+1, false) {
						case overlongKeyMatchSecret:
							state.pendingKeyState = diagSecretArrPendingKey
						case overlongKeyMatchAuth:
							state.pendingKeyState = diagSecretArrPendingAuthKey
						default:
							state.pendingKeyState = diagSecretArrPendingNone
						}
					default:
						state.pendingKeyState = diagSecretArrPendingNone
					}
					lastStrStart = -1
				}
				j++
				continue
			}
			if b == '\\' {
				escBS = (escBS + 1) & 3
				j++
				continue
			}
			if b == '"' {
				bs := escBS
				escBS = 0
				if bs == 1 {
					inStr = false
					top := state.topFrame()
					switch {
					case top == diagJSONFrameSecretObj:
						state.pendingKeyState = diagSecretArrPendingKey
					case top == diagJSONFrameObj && lastStrStart >= 0:
						switch classifyJSONSecretArrayKeyRange(raw, lastStrStart, j+1, true) {
						case overlongKeyMatchSecret:
							state.pendingKeyState = diagSecretArrPendingKey
						case overlongKeyMatchAuth:
							state.pendingKeyState = diagSecretArrPendingAuthKey
						default:
							state.pendingKeyState = diagSecretArrPendingNone
						}
					default:
						state.pendingKeyState = diagSecretArrPendingNone
					}
					lastStrStart = -1
				} else if bs%2 == 0 {
					return state, j, false, true, false
				}
				j++
				continue
			}
			escBS = 0
			j++
			continue
		}
		if escapedJSON && escBS == 0 && b == '\\' && j+1 < len(raw) &&
			(raw[j+1] == 'n' || raw[j+1] == 'r' || raw[j+1] == 't') {
			j += 2
			continue
		}
		if escapedJSON && b == '\\' {
			escBS = (escBS + 1) & 3
			j++
			continue
		}
		bs := escBS
		escBS = 0
		switch b {
		case ' ', '\t', '\r':
		case ':':
			top := state.topFrame()
			switch {
			case (top == diagJSONFrameObj || top == diagJSONFrameSecretObj) && state.pendingKeyState == diagSecretArrPendingKey:
				state.pendingKeyState = diagSecretArrPendingColon
			case top == diagJSONFrameObj && state.pendingKeyState == diagSecretArrPendingAuthKey:
				state.pendingKeyState = diagSecretArrPendingAuthColon
			default:
				state.pendingKeyState = diagSecretArrPendingNone
			}
		case '"':
			top := state.topFrame()
			switch {
			case !escapedJSON:
				if (top == diagJSONFrameObj || top == diagJSONFrameSecretObj) && state.pendingKeyState == diagSecretArrPendingColon {
					state.pendingKeyState = diagSecretArrPendingNone
					return state, j, false, false, false
				}
				inStr = true
				plainEsc = false
				lastStrStart = j
				state.pendingKeyState = diagSecretArrPendingNone
			case bs == 1:
				if (top == diagJSONFrameObj || top == diagJSONFrameSecretObj) && state.pendingKeyState == diagSecretArrPendingColon {
					state.pendingKeyState = diagSecretArrPendingNone
					return state, j - 1, false, false, false
				}
				inStr = true
				lastStrStart = j - 1
				state.pendingKeyState = diagSecretArrPendingNone
			case bs%2 == 0:
				return state, j, false, true, false
			}
		case '{':
			top := state.topFrame()
			isSecretObj := top == diagJSONFrameSecretObj || state.inSecretObjAncestor() ||
				(top == diagJSONFrameObj && (state.pendingKeyState == diagSecretArrPendingColon || state.pendingKeyState == diagSecretArrPendingAuthColon))
			if isSecretObj {
				state.pushFrame(diagJSONFrameSecretObj)
			} else {
				state.pushFrame(diagJSONFrameObj)
			}
			lastStrStart = -1
			state.pendingKeyState = diagSecretArrPendingNone
			if state.topFrame() == diagJSONFrameSecretArr {
				return state, j + 1, false, false, false
			}
		case '}':
			lastStrStart = -1
			state.pendingKeyState = diagSecretArrPendingNone
			top := state.topFrame()
			if top == diagJSONFrameObj || top == diagJSONFrameSecretObj {
				state.popFrame()
			}
			if !state.active() || state.topFrame() == diagJSONFrameSecretArr {
				return state, j + 1, false, false, false
			}
		case '[':
			top := state.topFrame()
			isSecretArr := (top == diagJSONFrameObj || top == diagJSONFrameSecretObj) && state.pendingKeyState == diagSecretArrPendingColon
			lastStrStart = -1
			state.pendingKeyState = diagSecretArrPendingNone
			if isSecretArr {
				state.pushFrame(diagJSONFrameSecretArr)
				return state, j + 1, false, false, false
			}
			state.pushFrame(diagJSONFrameBenignArr)
			if state.topFrame() == diagJSONFrameSecretArr {
				return state, j + 1, false, false, false
			}
		case ']':
			lastStrStart = -1
			state.pendingKeyState = diagSecretArrPendingNone
			if state.topFrame() == diagJSONFrameBenignArr {
				state.popFrame()
			}
			if !state.active() || state.topFrame() == diagJSONFrameSecretArr {
				return state, j + 1, false, false, false
			}
		default:
			lastStrStart = -1
			state.pendingKeyState = diagSecretArrPendingNone
		}
		j++
	}
	return state, len(raw), false, false, inStr
}

func scanJSONSecretArrayFrom(
	raw string,
	startPos int,
	entry diagSecretArrayState,
	tailCache *logfmtTailLineCache,
	entryInLogfmtQuoted bool,
	entryInLogfmtKnown bool,
	atLineStart bool,
) (spans []diagSpan, nextCursor int, exitState diagSecretArrayState, unclosedOpenStart int, unclosedQuote diagOpenQuoteKind, closedBare bool) {
	if !entry.active() {
		return nil, startPos, diagSecretArrayState{}, -1, diagOpenQuoteNone, false
	}
	escapedJSON := entry.kind.isEscaped()
	unclosedOpenStart = -1
	unclosedQuote = diagOpenQuoteNone
	state := entry
	j := startPos
	inObjQuote := entry.topIsObjectOrBenign() && entry.objInQuote
	logfmtSc := logfmtPrefixScanner{
		pos:      0,
		inQuoted: entryInLogfmtKnown && entryInLogfmtQuoted,
		unknown:  !entryInLogfmtKnown,
	}
	if atLineStart && nextLineStartsStructuredRecord(raw, 0) {
		logfmtSc.inQuoted = false
		logfmtSc.unknown = false
	}
	checkLogfmtTail := func(valStart int) bool {
		if !escapedJSON {
			return false
		}
		if valStart < logfmtSc.pos {
			logfmtSc = logfmtPrefixScanner{
				pos:      0,
				inQuoted: entryInLogfmtKnown && entryInLogfmtQuoted,
				unknown:  !entryInLogfmtKnown,
			}
			if atLineStart && nextLineStartsStructuredRecord(raw, 0) {
				logfmtSc.inQuoted = false
				logfmtSc.unknown = false
			}
		}
		return logfmtSc.advanceTo(raw, valStart)
	}
	computeUnclosedQuote := func(openAt int) diagOpenQuoteKind {
		if !escapedJSON {
			return diagOpenQuotePlain
		}
		if checkLogfmtTail(openAt) {
			return diagOpenQuoteEscapedLogfmt
		}
		return diagOpenQuoteEscaped
	}
	currentExitKind := func(openAt int) diagOpenQuoteKind {
		if !escapedJSON {
			return diagOpenQuotePlain
		}
		if entry.kind == diagOpenQuoteEscapedLogfmt || (openAt >= 0 && checkLogfmtTail(openAt)) {
			return diagOpenQuoteEscapedLogfmt
		}
		if checkLogfmtTail(j) {
			return diagOpenQuoteEscapedLogfmt
		}
		return entry.kind
	}
	computeExitState := func(openAt int, inQuote bool) diagSecretArrayState {
		if !state.active() {
			return diagSecretArrayState{}
		}
		exit := state
		exit.kind = currentExitKind(openAt)
		exit.objInQuote = state.topIsObjectOrBenign() && inQuote
		if !exit.topIsObjectOrBenign() {
			exit.pendingKeyState = diagSecretArrPendingNone
		}
		return exit
	}
	computeUnclosedState := func(unclosedKind diagOpenQuoteKind) diagSecretArrayState {
		if !state.active() || unclosedKind == diagOpenQuoteNone {
			return diagSecretArrayState{}
		}
		exit := state
		exit.kind = unclosedKind
		exit.objInQuote = false
		exit.pendingKeyState = diagSecretArrPendingNone
		return exit
	}
	if j >= len(raw) {
		return spans, len(raw), computeExitState(-1, inObjQuote), -1, diagOpenQuoteNone, false
	}

elemLoop:
	for j < len(raw) && state.active() {
		if state.topFrame() != diagJSONFrameSecretArr {
			allowFresh := j == 0 && atLineStart
			var stoppedFresh, bareClosed, exitInQuote bool
			state, j, stoppedFresh, bareClosed, exitInQuote = stepJSONSecretArrayNonElem(raw, j, escapedJSON, state, inObjQuote, allowFresh)
			inObjQuote = false
			if stoppedFresh {
				return spans, j, diagSecretArrayState{}, -1, diagOpenQuoteNone, false
			}
			if bareClosed {
				return spans, j, diagSecretArrayState{}, -1, diagOpenQuoteNone, true
			}
			if !state.active() {
				return spans, j, diagSecretArrayState{}, -1, diagOpenQuoteNone, false
			}
			if j >= len(raw) {
				return spans, len(raw), computeExitState(-1, exitInQuote), -1, diagOpenQuoteNone, false
			}
		}
		for j < len(raw) {
			b := raw[j]
			if b == ' ' || b == '\t' || b == '\r' || b == ',' {
				j++
				continue
			}
			if b == '\n' {
				if j+1 < len(raw) {
					nextNL := strings.IndexByte(raw[j+1:], '\n')
					nextLine := raw[j+1:]
					if nextNL >= 0 {
						nextLine = raw[j+1 : j+1+nextNL]
					}
					if isFreshDiagStructuredRecordLine(nextLine) {
						return spans, j + 1, diagSecretArrayState{}, -1, diagOpenQuoteNone, false
					}
				}
				j++
				continue
			}
			if escapedJSON && b == '\\' && j+1 < len(raw) &&
				(raw[j+1] == 'n' || raw[j+1] == 'r' || raw[j+1] == 't') {
				j += 2
				continue
			}
			break
		}
		if j >= len(raw) {
			return spans, len(raw), computeExitState(-1, false), -1, diagOpenQuoteNone, false
		}
		switch raw[j] {
		case '[':
			state.pushFrame(diagJSONFrameSecretArr)
			state.pendingKeyState = diagSecretArrPendingNone
			j++
			continue
		case ']':
			state.popFrame()
			state.pendingKeyState = diagSecretArrPendingNone
			j++
			if !state.active() {
				return spans, j, diagSecretArrayState{}, -1, diagOpenQuoteNone, false
			}
			continue
		case '{':
			if state.inSecretObjAncestor() {
				state.pushFrame(diagJSONFrameSecretObj)
			} else {
				state.pushFrame(diagJSONFrameObj)
			}
			state.pendingKeyState = diagSecretArrPendingNone
			j++
			continue
		case '}', ':':
			if state.depthPinned {
				j++
				continue
			}
			break elemLoop
		case 'n', 't', 'f', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			if end, ok := scanJSONArrayNonStringScalarEnd(raw, j, escapedJSON); ok {
				j = end
				continue
			}
			return spans, j, diagSecretArrayState{}, -1, diagOpenQuoteNone, false
		}
		var valStart int
		var qLen int
		if escapedJSON {
			if raw[j] == '"' {
				return spans, j, diagSecretArrayState{}, -1, diagOpenQuoteNone, true
			}
			if j+2 > len(raw) || raw[j] != '\\' || raw[j+1] != '"' {
				break elemLoop
			}
			valStart = j + 2
			qLen = 2
		} else {
			if raw[j] != '"' {
				break elemLoop
			}
			valStart = j + 1
			qLen = 1
		}
		lineStart, lineEnd, hasNL := nextCachedLineBounds(raw, valStart, tailCache)
		lineEndNoCR := lineEnd
		if lineEndNoCR > valStart && raw[lineEndNoCR-1] == '\r' {
			lineEndNoCR--
		}
		seg1 := raw[min(valStart, lineEndNoCR):lineEndNoCR]
		if escapedJSON {
			endRel := findClosingJSONEscapedQuote(seg1)
			if endRel >= 0 {
				if endRel > 0 {
					spans = append(spans, diagSpan{start: valStart, end: valStart + endRel, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				j = valStart + endRel + qLen
				continue
			}
			allowLogfmtTail := checkLogfmtTail(valStart)
			bareRel, suffixSpans := findEscapedQuoteOuterCloseWithTailCache(raw, lineStart, lineEndNoCR, min(valStart, lineEndNoCR), allowLogfmtTail, true, tailCache)
			if bareRel >= 0 {
				if bareRel > 0 {
					spans = append(spans, diagSpan{start: valStart, end: valStart + bareRel, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				if len(suffixSpans) > 0 {
					spans = append(spans, suffixSpans...)
				}
				return spans, max(valStart+1, valStart+bareRel), diagSecretArrayState{}, -1, diagOpenQuoteNone, true
			}
			// Bridge across newline unless a fresh structured record stops the string element.
			lastSegEnd := lineEndNoCR
			if !hasNL {
				if lastSegEnd > valStart {
					spans = append(spans, diagSpan{start: valStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				unclosedQuote = computeUnclosedQuote(valStart)
				return spans, len(raw), computeUnclosedState(unclosedQuote), valStart, unclosedQuote, false
			}
			resolved := false
			for pos := lineEnd + 1; pos < len(raw); {
				nextNL := strings.IndexByte(raw[pos:], '\n')
				nextLineEnd := len(raw)
				if nextNL >= 0 {
					nextLineEnd = pos + nextNL
				}
				nextLineEndNoCR := nextLineEnd
				if nextLineEndNoCR > pos && raw[nextLineEndNoCR-1] == '\r' {
					nextLineEndNoCR--
				}
				nextLine := raw[pos:nextLineEndNoCR]
				if isFreshDiagStructuredRecordLine(nextLine) {
					if lastSegEnd > valStart {
						spans = append(spans, diagSpan{start: valStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
					}
					return spans, max(valStart+1, pos), diagSecretArrayState{}, -1, diagOpenQuoteNone, false
				}
				nextEndRel := findClosingJSONEscapedQuote(nextLine)
				if nextEndRel >= 0 && state.topFrame() == diagJSONFrameSecretObj {
					nextEndRel = findClosingJSONEscapedQuoteForSecretObjContinuation(nextLine)
				}
				if nextEndRel >= 0 {
					if pos+nextEndRel > valStart {
						spans = append(spans, diagSpan{start: valStart, end: pos + nextEndRel, kind: diagSpanCred, repl: "[REDACTED]"})
					}
					j = pos + nextEndRel + qLen
					resolved = true
					break
				}
				if nextBareRel, nextSuffix := findEscapedQuoteOuterCloseWithTailCache(raw, pos, nextLineEndNoCR, pos, allowLogfmtTail, true, tailCache); nextBareRel >= 0 {
					if pos+nextBareRel > valStart {
						spans = append(spans, diagSpan{start: valStart, end: pos + nextBareRel, kind: diagSpanCred, repl: "[REDACTED]"})
					}
					if len(nextSuffix) > 0 {
						spans = append(spans, nextSuffix...)
					}
					return spans, max(valStart+1, pos+nextBareRel), diagSecretArrayState{}, -1, diagOpenQuoteNone, true
				}
				lastSegEnd = pos + len(nextLine)
				if nextNL < 0 {
					break
				}
				pos = nextLineEnd + 1
			}
			if resolved {
				continue
			}
			if lastSegEnd > valStart {
				spans = append(spans, diagSpan{start: valStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			unclosedQuote = computeUnclosedQuote(valStart)
			return spans, len(raw), computeUnclosedState(unclosedQuote), valStart, unclosedQuote, false
		}
		if endRel := findClosingDoubleQuoteOnLine(seg1); endRel >= 0 {
			if endRel > 0 {
				spans = append(spans, diagSpan{start: valStart, end: valStart + endRel, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			j = valStart + endRel + qLen
			continue
		}
		lastSegEnd := lineEndNoCR
		if !hasNL {
			if lastSegEnd > valStart {
				spans = append(spans, diagSpan{start: valStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			unclosedQuote = diagOpenQuotePlain
			return spans, len(raw), computeUnclosedState(diagOpenQuotePlain), valStart, unclosedQuote, false
		}
		resolved := false
		for pos := lineEnd + 1; pos < len(raw); {
			nextNL := strings.IndexByte(raw[pos:], '\n')
			nextLineEnd := len(raw)
			if nextNL >= 0 {
				nextLineEnd = pos + nextNL
			}
			nextLineEndNoCR := nextLineEnd
			if nextLineEndNoCR > pos && raw[nextLineEndNoCR-1] == '\r' {
				nextLineEndNoCR--
			}
			nextLine := raw[pos:nextLineEndNoCR]
			if isFreshDiagStructuredRecordLine(nextLine) {
				if lastSegEnd > valStart {
					spans = append(spans, diagSpan{start: valStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				return spans, max(valStart+1, pos), diagSecretArrayState{}, -1, diagOpenQuoteNone, false
			}
			nextEndRel := findClosingDoubleQuoteOnLine(nextLine)
			if nextEndRel >= 0 && state.topFrame() == diagJSONFrameSecretObj {
				nextEndRel = findClosingDoubleQuoteForSecretObjContinuation(nextLine)
			}
			if nextEndRel >= 0 {
				if pos+nextEndRel > valStart {
					spans = append(spans, diagSpan{start: valStart, end: pos + nextEndRel, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				j = pos + nextEndRel + qLen
				resolved = true
				break
			}
			lastSegEnd = pos + len(nextLine)
			if nextNL < 0 {
				break
			}
			pos = nextLineEnd + 1
		}
		if resolved {
			continue
		}
		if lastSegEnd > valStart {
			spans = append(spans, diagSpan{start: valStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
		}
		unclosedQuote = diagOpenQuotePlain
		return spans, len(raw), computeUnclosedState(diagOpenQuotePlain), valStart, unclosedQuote, false
	}
	return spans, max(startPos, j), diagSecretArrayState{}, -1, diagOpenQuoteNone, false
}

func findClosingDoubleQuoteForSecretObjContinuation(line string) int {
	for i := 0; i < len(line); {
		rel := findClosingDoubleQuoteOnLine(line[i:])
		if rel < 0 {
			return -1
		}
		q := i + rel
		next := q + 1
		for next < len(line) && (line[next] == ' ' || line[next] == '\t') {
			next++
		}
		if next >= len(line) || line[next] == ',' || line[next] == '}' {
			return q
		}
		i = q + 1
	}
	return -1
}

func findClosingJSONEscapedQuoteForSecretObjContinuation(line string) int {
	for i := 0; i < len(line); {
		rel := findClosingJSONEscapedQuote(line[i:])
		if rel < 0 {
			return -1
		}
		q := i + rel
		next := q + 2
		for next < len(line) && (line[next] == ' ' || line[next] == '\t') {
			next++
		}
		if next >= len(line) || line[next] == ',' || line[next] == '}' || line[next] == '"' {
			return q
		}
		i = q + 2
	}
	return -1
}

func collectJSONSecretArraySpansWithStateAndEnvelopes(
	raw string,
	_ *regexp.Regexp,
	escapedJSON bool,
	entryInLogfmtQuoted bool,
	entryInLogfmtKnown bool,
	atLineStart bool,
	tailCache *logfmtTailLineCache,
) (spans []diagSpan, trailingPrefixEnd int, exitState diagSecretArrayState, trailingOpenStart int, trailingOpenQuote diagOpenQuoteKind, envelopes []diagSpan) {
	if (strings.IndexByte(raw, '[') < 0 && strings.IndexByte(raw, '{') < 0) || strings.IndexByte(raw, ':') < 0 {
		return nil, -1, diagSecretArrayState{}, -1, diagOpenQuoteNone, nil
	}
	trailingPrefixEnd = -1
	trailingOpenStart = -1
	trailingOpenQuote = diagOpenQuoteNone
	initKind := diagOpenQuotePlain
	if escapedJSON {
		initKind = diagOpenQuoteEscaped
		if entryInLogfmtKnown && entryInLogfmtQuoted {
			initKind = diagOpenQuoteEscapedLogfmt
		}
	}
	for cursor := 0; cursor < len(raw); {
		prefixEnd, openByte, ok := findNextJSONContainerSecretPrefix(raw, cursor, escapedJSON)
		if !ok {
			break
		}
		initSt := diagSecretArrayState{kind: initKind}
		if openByte == '{' {
			initSt.pushFrame(diagJSONFrameSecretObj)
		} else {
			initSt.pushFrame(diagJSONFrameSecretArr)
		}
		subSpans, nextPos, st, openStart, openQuote, _ := scanJSONSecretArrayFrom(
			raw, prefixEnd, initSt,
			tailCache, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart,
		)
		spans = append(spans, subSpans...)
		if openByte == '{' {
			// Omit malformed crossed-newline secret-object value spans from enclosing masks
			// so embedded unclosed logfmt containers (e.g. token_json={) still arm continuation masking.
			for _, sp := range subSpans {
				if sp.start >= 0 && sp.end <= len(raw) && strings.IndexByte(raw[sp.start:sp.end], '\n') >= 0 {
					continue
				}
				envelopes = append(envelopes, sp)
			}
		} else {
			envelopes = append(envelopes, subSpans...)
		}
		if st.active() {
			trailingPrefixEnd = prefixEnd
			exitState = st
			trailingOpenStart = openStart
			trailingOpenQuote = openQuote
		} else {
			trailingPrefixEnd = -1
			exitState = diagSecretArrayState{}
			trailingOpenStart = -1
			trailingOpenQuote = diagOpenQuoteNone
		}
		cursor = max(prefixEnd+1, nextPos)
	}
	return spans, trailingPrefixEnd, exitState, trailingOpenStart, trailingOpenQuote, envelopes
}

func isPosCoveredBySortedMasks(pos int, masks []diagSpan) bool {
	if len(masks) == 0 {
		return false
	}
	idx, found := slices.BinarySearchFunc(masks, pos, func(sp diagSpan, target int) int {
		if sp.end <= target {
			return -1
		}
		if sp.start > target {
			return 1
		}
		return 0
	})
	return found && idx < len(masks)
}

func isRangeOverlappedBySortedMasks(start, end int, masks []diagSpan) bool {
	if len(masks) == 0 || end <= start {
		return false
	}
	idx, found := slices.BinarySearchFunc(masks, start, func(sp diagSpan, target int) int {
		if sp.end <= target {
			return -1
		}
		if sp.start > target {
			return 1
		}
		return 0
	})
	if found {
		return true
	}
	return idx < len(masks) && masks[idx].start < end
}

func appendQuotedCredentialPrefixSpansWithEntryKnownState(spans []diagSpan, raw string, baseOffset int, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart bool) ([]diagSpan, diagOpenQuoteKind) {
	out, quote, _ := appendQuotedCredentialPrefixSpansWithEntryKnownStateFull(spans, raw, baseOffset, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart, nil)
	return out, quote
}

func clipSortedMasksToEnd(masks []diagSpan, maxEnd int) []diagSpan {
	if len(masks) == 0 {
		return nil
	}
	var out []diagSpan
	for _, sp := range masks {
		if sp.start >= maxEnd {
			break
		}
		out = append(out, diagSpan{start: sp.start, end: min(sp.end, maxEnd), kind: sp.kind, repl: sp.repl})
	}
	return out
}

func shiftAndClipSortedMasksFrom(masks []diagSpan, offset int) []diagSpan {
	if len(masks) == 0 {
		return nil
	}
	var out []diagSpan
	for _, sp := range masks {
		if sp.end <= offset {
			continue
		}
		out = append(out, diagSpan{start: max(0, sp.start-offset), end: sp.end - offset, kind: sp.kind, repl: sp.repl})
	}
	return out
}

type diagQuotedArrayResult struct {
	sp      []diagSpan
	prefEnd int
	st      diagSecretArrayState
	openSt  int
	openQ   diagOpenQuoteKind
}

type diagQuotedGroupResult struct {
	sp        []diagSpan
	openStart int
	escaped   bool
}

type diagQuotedScanBundle struct {
	arrResults          []diagQuotedArrayResult
	quotedGroups        []diagQuotedGroupResult
	envelopes           []diagSpan
	entryInLogfmtQuoted bool
	entryInLogfmtKnown  bool
}

func scanQuotedAndArrayWithEnvelopes(
	raw string,
	entryInLogfmtQuoted bool,
	entryInLogfmtKnown bool,
	atLineStart bool,
) diagQuotedScanBundle {
	if strings.IndexByte(raw, '"') < 0 {
		return diagQuotedScanBundle{}
	}
	if atLineStart && nextLineStartsStructuredRecord(raw, 0) {
		entryInLogfmtQuoted = false
		entryInLogfmtKnown = true
	}
	bundle := diagQuotedScanBundle{
		entryInLogfmtQuoted: entryInLogfmtQuoted,
		entryInLogfmtKnown:  entryInLogfmtKnown,
	}
	hasColon := strings.IndexByte(raw, ':') >= 0
	hasEscaped := strings.Contains(raw, `\"`)
	tailCache := logfmtTailLineCache{lineStart: -1, invalidAtAbs: -1}
	var allEnvelopes []diagSpan
	if hasColon && (strings.IndexByte(raw, '[') >= 0 || strings.IndexByte(raw, '{') >= 0) {
		runArr := func(arrayPrefixRe *regexp.Regexp, escapedJSON bool) {
			arrSpans, prefEnd, st, arrOpenStart, arrOpenQuote, arrEnvs := collectJSONSecretArraySpansWithStateAndEnvelopes(
				raw, arrayPrefixRe, escapedJSON, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart, &tailCache,
			)
			bundle.arrResults = append(bundle.arrResults, diagQuotedArrayResult{
				sp:      arrSpans,
				prefEnd: prefEnd,
				st:      st,
				openSt:  arrOpenStart,
				openQ:   arrOpenQuote,
			})
			allEnvelopes = append(allEnvelopes, arrEnvs...)
		}
		runArr(reDiagJSONSecretArrayPlainPrefix, false)
		if hasEscaped {
			runArr(reDiagJSONSecretArrayEscapedPrefix, true)
		}
	}
	scanQuoted := func(prefixRe *regexp.Regexp, escapedJSON, unclosedFallback, authHeader bool) {
		qSpans, openStart, qEnvs := collectQuotedDiagSpansWithEntryKnownStateWithCacheAuthAndEnvelopes(
			raw, prefixRe, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart, &tailCache, authHeader,
		)
		bundle.quotedGroups = append(bundle.quotedGroups, diagQuotedGroupResult{
			sp:        qSpans,
			openStart: openStart,
			escaped:   escapedJSON,
		})
		allEnvelopes = append(allEnvelopes, qEnvs...)
	}
	if hasColon {
		if hasEscaped {
			scanQuoted(reDiagJSONSecretEscapedPrefix, true, true, false)
			scanQuoted(reDiagJSONAuthEscapedPrefix, true, true, true)
		}
		scanQuoted(reDiagJSONSecretPlainPrefix, false, true, false)
		scanQuoted(reDiagJSONAuthPlainPrefix, false, true, true)
	}
	if strings.Contains(raw, "type") {
		if hasEscaped {
			scanQuoted(reDiagUnsupportedTypeEscapedPrefix, true, true, false)
		}
		scanQuoted(reDiagUnsupportedTypePlainPrefix, false, true, false)
	}
	if strings.Contains(raw, "credentials") {
		if hasEscaped {
			scanQuoted(reDiagCredFileQuotedEscapedPrefix, true, true, false)
		}
		scanQuoted(reDiagCredFileQuotedPlainPrefix, false, false, false)
	}
	if len(allEnvelopes) > 0 {
		bundle.envelopes = mergeSortedDiagIntervals(allEnvelopes)
	}
	return bundle
}

func resolveQuotedAndArrayCandidates(
	spans []diagSpan,
	raw string,
	baseOffset int,
	bundle diagQuotedScanBundle,
	skipMasks []diagSpan,
) ([]diagSpan, diagOpenQuoteKind, diagSecretArrayState) {
	if len(bundle.arrResults) == 0 && len(bundle.quotedGroups) == 0 {
		return spans, diagOpenQuoteNone, diagSecretArrayState{}
	}
	var closedArrMasks []diagSpan
	for _, ar := range bundle.arrResults {
		for _, sp := range ar.sp {
			if ar.openSt >= 0 && sp.start == ar.openSt {
				continue
			}
			closedArrMasks = append(closedArrMasks, diagSpan{start: sp.start, end: sp.end, kind: sp.kind, repl: sp.repl})
		}
	}
	if len(closedArrMasks) > 1 {
		closedArrMasks = mergeSortedDiagIntervals(closedArrMasks)
	}
	quotedSkipMasks := skipMasks
	if len(closedArrMasks) > 0 {
		combined := make([]diagSpan, 0, len(skipMasks)+len(closedArrMasks))
		combined = append(combined, skipMasks...)
		combined = append(combined, closedArrMasks...)
		quotedSkipMasks = mergeSortedDiagIntervals(combined)
	}
	bestOpenStart := -1
	trailingQuote := diagOpenQuoteNone
	for _, grp := range bundle.quotedGroups {
		for _, sp := range grp.sp {
			if isPosCoveredBySortedMasks(sp.start, quotedSkipMasks) {
				continue
			}
			spans = append(spans, diagSpan{
				start: sp.start + baseOffset,
				end:   sp.end + baseOffset,
				kind:  sp.kind,
				repl:  sp.repl,
			})
		}
		if grp.openStart >= 0 && !isPosCoveredBySortedMasks(max(0, grp.openStart-1), skipMasks) && !isPosCoveredBySortedMasks(grp.openStart, closedArrMasks) && (bestOpenStart < 0 || grp.openStart < bestOpenStart) {
			bestOpenStart = grp.openStart
			if grp.escaped {
				sc := logfmtPrefixScanner{pos: 0, inQuoted: bundle.entryInLogfmtKnown && bundle.entryInLogfmtQuoted, unknown: !bundle.entryInLogfmtKnown}
				if sc.advanceTo(raw, grp.openStart) {
					trailingQuote = diagOpenQuoteEscapedLogfmt
				} else {
					trailingQuote = diagOpenQuoteEscaped
				}
			} else {
				trailingQuote = diagOpenQuotePlain
			}
		}
	}
	bestArrPrefixEnd := -1
	var exitSecretArray diagSecretArrayState
	for _, ar := range bundle.arrResults {
		for _, sp := range ar.sp {
			if isPosCoveredBySortedMasks(sp.start, skipMasks) {
				continue
			}
			spans = append(spans, diagSpan{start: sp.start + baseOffset, end: sp.end + baseOffset, kind: sp.kind, repl: sp.repl})
		}
		if ar.st.active() && !isPosCoveredBySortedMasks(max(0, ar.prefEnd-1), skipMasks) && (bestOpenStart < 0 || ar.prefEnd <= bestOpenStart || ar.st.topIsObjectOrBenign()) {
			if bestArrPrefixEnd < 0 || ar.prefEnd > bestArrPrefixEnd {
				bestArrPrefixEnd = ar.prefEnd
				exitSecretArray = ar.st
			}
			if ar.openSt >= 0 && (bestOpenStart < 0 || ar.openSt < bestOpenStart) {
				bestOpenStart = ar.openSt
				trailingQuote = ar.openQ
			}
		}
	}
	if bestOpenStart >= 0 && exitSecretArray.active() && bestOpenStart < bestArrPrefixEnd && !exitSecretArray.topIsObjectOrBenign() {
		exitSecretArray = diagSecretArrayState{}
	}
	return spans, trailingQuote, exitSecretArray
}

func appendQuotedCredentialPrefixSpansWithEntryKnownStateFull(
	spans []diagSpan,
	raw string,
	baseOffset int,
	entryInLogfmtQuoted bool,
	entryInLogfmtKnown bool,
	atLineStart bool,
	skipMasks []diagSpan,
) ([]diagSpan, diagOpenQuoteKind, diagSecretArrayState) {
	bundle := scanQuotedAndArrayWithEnvelopes(raw, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart)
	return resolveQuotedAndArrayCandidates(spans, raw, baseOffset, bundle, skipMasks)
}

func collectStructuralCredentialSpansWithOpenState(raw string, includePEMRegex bool) ([]diagSpan, diagOpenQuoteKind) {
	return collectStructuralCredentialSpansWithEntryState(raw, includePEMRegex, false)
}

func collectStructuralCredentialSpansWithEntryState(raw string, includePEMRegex, entryInLogfmtQuoted bool) ([]diagSpan, diagOpenQuoteKind) {
	spans, quote, _, _ := collectStructuralCredentialSpansWithEntryArrayAndContainer(
		raw, includePEMRegex, entryInLogfmtQuoted, diagSecretArrayState{}, diagCredContainerState{}, true,
	)
	return spans, quote
}

func collectStructuralCredentialSpansWithEntryArrayAndContainer(
	raw string,
	includePEMRegex bool,
	entryInLogfmtQuoted bool,
	entrySecretArray diagSecretArrayState,
	entryCredContainer diagCredContainerState,
	allowFreshRecord bool,
) ([]diagSpan, diagOpenQuoteKind, diagSecretArrayState, diagCredContainerState) {
	spans, quote, arr, cont, _ := collectStructuralCredentialSpansCoreWithCarry(
		raw, includePEMRegex, true, entryInLogfmtQuoted, entrySecretArray, entryCredContainer, allowFreshRecord, true, nil, diagNonCredJSONState{}, true, nil,
	)
	return spans, quote, arr, cont
}

func filterSafeLogfmtBlockedMasksForLine(line string, lineOffset int, credContext bool, lineExtraRel []diagSpan) []diagSpan {
	if len(lineExtraRel) == 0 {
		return nil
	}
	var safe []diagSpan
	for _, sp := range lineExtraRel {
		s, e := sp.start, sp.end
		if s < 0 || e <= s || e > len(line) {
			continue
		}
		if !strings.ContainsAny(line[s:e], `{"[\`) {
			continue
		}
		hasInteriorCredKey := false
		for pos := s; pos < e; {
			relEq := strings.IndexByte(line[pos:e], '=')
			if relEq < 0 {
				break
			}
			eq := pos + relEq
			if hasActiveCredLogfmtKeyBeforeEq(line, eq, credContext) {
				hasInteriorCredKey = true
				break
			}
			pos = eq + 1
		}
		if hasInteriorCredKey {
			continue
		}
		if s > 0 && line[s-1] == '=' {
			if hasActiveCredLogfmtKeyBeforeEq(line, s-1, credContext) {
				continue
			}
		}
		if e < len(line) && (line[e] == '=' || isLogfmtKeyByte(line[e]) || line[e] == '[' || line[e] == ']') {
			tokStart := e
			for tokStart > s && (isLogfmtKeyByte(line[tokStart-1]) || line[tokStart-1] == '[' || line[tokStart-1] == ']') {
				tokStart--
			}
			if kEndFull, _ := scanLogfmtKeyEnd(line, tokStart, len(line)); kEndFull >= e && kEndFull < len(line) && line[kEndFull] == '=' {
				if hasActiveCredLogfmtKeyBeforeEq(line, kEndFull, credContext) {
					continue
				}
			}
		}
		safe = append(safe, diagSpan{start: lineOffset + s, end: lineOffset + e})
	}
	return safe
}

func combineSortedMaskEnvelopes(a, b []diagSpan) []diagSpan {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	combined := make([]diagSpan, 0, len(a)+len(b))
	combined = append(combined, a...)
	combined = append(combined, b...)
	return mergeSortedDiagIntervals(combined)
}

func collectStructuralCredentialSpansCoreWithCarry(
	raw string,
	includePEMRegex, includeBearer, entryInLogfmtQuoted bool,
	entrySecretArray diagSecretArrayState,
	entryCredContainer diagCredContainerState,
	allowFreshRecord, atLineStart bool,
	entryEnclosingMasks []diagSpan,
	entryNonCredJSON diagNonCredJSONState,
	trackNonCredState bool,
	extraNonCredBlocked []diagSpan,
) ([]diagSpan, diagOpenQuoteKind, diagSecretArrayState, diagCredContainerState, diagNonCredJSONState) {
	if raw == "" {
		return nil, diagOpenQuoteNone, entrySecretArray, entryCredContainer, entryNonCredJSON
	}
	if allowFreshRecord && isFreshDiagStructuredRecordLine(raw) {
		entrySecretArray = diagSecretArrayState{}
		entryCredContainer = diagCredContainerState{}
		entryNonCredJSON.reset()
		entryInLogfmtQuoted = false
		entryEnclosingMasks = nil
	}
	arrStartPos := 0
	if entrySecretArray.hasTopPendingColon() {
		pendKind := entrySecretArray.kind
		pendState := entrySecretArray.pendingKeyState
		entrySecretArray = diagSecretArrayState{}
		skipCarryWS := func(pos int) int {
			if pendKind.isEscaped() {
				for pos < len(raw) {
					if raw[pos] == ' ' || raw[pos] == '\t' || raw[pos] == '\r' {
						pos++
						continue
					}
					if raw[pos] == '\\' && pos+1 < len(raw) && (raw[pos+1] == 'n' || raw[pos+1] == 'r' || raw[pos+1] == 't') {
						pos += 2
						continue
					}
					break
				}
				return pos
			}
			for pos < len(raw) && (raw[pos] == ' ' || raw[pos] == '\t' || raw[pos] == '\r' || raw[pos] == '\f') {
				pos++
			}
			return pos
		}
		j := skipCarryWS(0)
		if j < len(raw) && (pendState == diagSecretArrPendingKey || pendState == diagSecretArrPendingAuthKey) {
			if raw[j] == ':' {
				if pendState == diagSecretArrPendingAuthKey {
					pendState = diagSecretArrPendingAuthColon
				} else {
					pendState = diagSecretArrPendingColon
				}
				j = skipCarryWS(j + 1)
			} else {
				pendState = diagSecretArrPendingNone
			}
		}
		switch {
		case pendState == diagSecretArrPendingNone:
		case j >= len(raw):
			return nil, diagOpenQuoteNone, diagSecretArrayState{kind: pendKind, pendingKeyState: pendState}, entryCredContainer, entryNonCredJSON
		case pendState == diagSecretArrPendingColon && raw[j] == '[':
			entrySecretArray = diagSecretArrayState{kind: pendKind}
			entrySecretArray.pushFrame(diagJSONFrameSecretArr)
			arrStartPos = j + 1
		case (pendState == diagSecretArrPendingColon || pendState == diagSecretArrPendingAuthColon) && raw[j] == '{':
			entrySecretArray = diagSecretArrayState{kind: pendKind}
			entrySecretArray.pushFrame(diagJSONFrameSecretObj)
			arrStartPos = j + 1
		case pendState == diagSecretArrPendingColon && !pendKind.isEscaped() && raw[j] == '"':
			valStart := j + 1
			if closeRel := findClosingDoubleQuoteOnLine(raw[valStart:]); closeRel >= 0 {
				valEnd := valStart + closeRel
				tailStart := valEnd + 1
				var spans []diagSpan
				if includePEMRegex {
					spans = appendPEMRegexSpans(spans, raw)
				}
				if includeBearer {
					spans = append(spans, collectBearerTokenSpans(raw)...)
				}
				if valEnd > valStart {
					spans = append(spans, diagSpan{start: valStart, end: valEnd, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				nextNonCred := entryNonCredJSON
				if trackNonCredState && nextNonCred.active {
					_, nextNonCred = stepNonCredJSONLine(raw[j:tailStart], nextNonCred, allowFreshRecord, nil)
				}
				if tailStart < len(raw) {
					tailAtLineStart := raw[tailStart-1] == '\n'
					remSpans, remQuote, remArr, remCont, remNonCred := collectStructuralCredentialSpansCoreWithCarry(
						raw[tailStart:], false, false, entryInLogfmtQuoted, diagSecretArrayState{}, entryCredContainer,
						false, tailAtLineStart,
						shiftAndClipSortedMasksFrom(entryEnclosingMasks, tailStart),
						nextNonCred, trackNonCredState, shiftAndClipSortedMasksFrom(extraNonCredBlocked, tailStart),
					)
					for _, sp := range remSpans {
						spans = append(spans, diagSpan{
							start: sp.start + tailStart,
							end:   sp.end + tailStart,
							kind:  sp.kind,
							repl:  sp.repl,
						})
					}
					return spans, remQuote, remArr, remCont, remNonCred
				}
				return spans, diagOpenQuoteNone, diagSecretArrayState{}, entryCredContainer, nextNonCred
			}
			var spans []diagSpan
			if includePEMRegex {
				spans = appendPEMRegexSpans(spans, raw)
			}
			if includeBearer {
				spans = append(spans, collectBearerTokenSpans(raw)...)
			}
			eol := stripSingleTrailingCR(raw, len(raw))
			if valStart < eol {
				spans = append(spans, diagSpan{start: valStart, end: eol, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			nextNonCred := entryNonCredJSON
			if trackNonCredState && nextNonCred.active {
				_, nextNonCred = stepNonCredJSONLine(raw, nextNonCred, allowFreshRecord, extraNonCredBlocked)
			}
			return spans, diagOpenQuotePlain, diagSecretArrayState{}, diagCredContainerState{}, nextNonCred
		case pendState == diagSecretArrPendingColon && pendKind.isEscaped() && j+1 < len(raw) && raw[j] == '\\' && raw[j+1] == '"':
			valStart := j + 2
			escRel := findClosingJSONEscapedQuote(raw[valStart:])
			bareRel := findEscapedQuoteOuterCloseFallback(raw[valStart:], pendKind == diagOpenQuoteEscapedLogfmt)
			valEnd := -1
			closedBare := false
			if escRel >= 0 && (bareRel < 0 || escRel <= bareRel) {
				valEnd = valStart + escRel
			} else if bareRel >= 0 {
				valEnd = valStart + bareRel
				closedBare = true
			}
			if valEnd >= 0 {
				tailStart := min(len(raw), valEnd+2)
				if closedBare {
					tailStart = min(len(raw), valEnd+1)
				}
				var spans []diagSpan
				if includePEMRegex {
					spans = appendPEMRegexSpans(spans, raw)
				}
				if includeBearer {
					spans = append(spans, collectBearerTokenSpans(raw)...)
				}
				if valEnd > valStart {
					spans = append(spans, diagSpan{start: valStart, end: valEnd, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				nextNonCred := entryNonCredJSON
				tailInLogfmtQuoted := entryInLogfmtQuoted
				if closedBare {
					tailInLogfmtQuoted = false
					if pendKind == diagOpenQuoteEscaped && nextNonCred.active && nextNonCred.inString {
						nextNonCred.inString = false
						nextNonCred.esc = false
						nextNonCred.phase = diagNonCredPhaseExpectCommaOrClose
					} else if pendKind == diagOpenQuoteEscapedLogfmt {
						nextNonCred.reset()
					}
				} else {
					tailInLogfmtQuoted = entryInLogfmtQuoted || pendKind == diagOpenQuoteEscapedLogfmt
					if trackNonCredState && nextNonCred.active {
						_, nextNonCred = stepNonCredJSONLine(raw[:tailStart], nextNonCred, allowFreshRecord, nil)
					}
				}
				if tailStart < len(raw) {
					tailAtLineStart := raw[tailStart-1] == '\n'
					remSpans, remQuote, remArr, remCont, remNonCred := collectStructuralCredentialSpansCoreWithCarry(
						raw[tailStart:], false, false, tailInLogfmtQuoted, diagSecretArrayState{}, entryCredContainer,
						false, tailAtLineStart,
						shiftAndClipSortedMasksFrom(entryEnclosingMasks, tailStart),
						nextNonCred, trackNonCredState, shiftAndClipSortedMasksFrom(extraNonCredBlocked, tailStart),
					)
					for _, sp := range remSpans {
						spans = append(spans, diagSpan{
							start: sp.start + tailStart,
							end:   sp.end + tailStart,
							kind:  sp.kind,
							repl:  sp.repl,
						})
					}
					return spans, remQuote, remArr, remCont, remNonCred
				}
				return spans, diagOpenQuoteNone, diagSecretArrayState{}, entryCredContainer, nextNonCred
			}
			var spans []diagSpan
			if includePEMRegex {
				spans = appendPEMRegexSpans(spans, raw)
			}
			if includeBearer {
				spans = append(spans, collectBearerTokenSpans(raw)...)
			}
			eol := stripSingleTrailingCR(raw, len(raw))
			if valStart < eol {
				spans = append(spans, diagSpan{start: valStart, end: eol, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			nextNonCred := entryNonCredJSON
			if pendKind == diagOpenQuoteEscapedLogfmt {
				nextNonCred.reset()
			} else if trackNonCredState && nextNonCred.active {
				_, nextNonCred = stepNonCredJSONLine(raw, nextNonCred, allowFreshRecord, extraNonCredBlocked)
			}
			return spans, pendKind, diagSecretArrayState{}, diagCredContainerState{}, nextNonCred
		}
	}
	if entrySecretArray.active() {
		tailCache := logfmtTailLineCache{lineStart: -1, invalidAtAbs: -1}
		entryArrSpans, arrEndPos, arrExitState, arrOpenStart, arrOpenQuote, arrClosedBare := scanJSONSecretArrayFrom(
			raw, arrStartPos, entrySecretArray, &tailCache, entryInLogfmtQuoted, true, allowFreshRecord,
		)
		if !arrExitState.active() && arrEndPos < len(raw) {
			var spans []diagSpan
			if includePEMRegex {
				spans = appendPEMRegexSpans(spans, raw)
			}
			if includeBearer {
				spans = append(spans, collectBearerTokenSpans(raw)...)
			}
			spans = append(spans, entryArrSpans...)
			sortedArrMasks := mergeSortedDiagIntervals(slices.Clone(entryArrSpans))
			preMask := clipSortedMasksToEnd(sortedArrMasks, arrEndPos)
			preEnclosing := combineSortedMaskEnvelopes(clipSortedMasksToEnd(entryEnclosingMasks, arrEndPos), preMask)
			preNonQuoted, preContainerMasks, preExitCont, preExitNonCred := appendNonQuotedStructuralSpansCore(
				nil, raw[:arrEndPos], false, false, entryCredContainer, entryNonCredJSON, false, false, trackNonCredState, allowFreshRecord, preEnclosing, clipSortedMasksToEnd(extraNonCredBlocked, arrEndPos),
			)
			spans = append(spans, preNonQuoted...)
			preQuotedSkip := combineSortedMaskEnvelopes(clipSortedMasksToEnd(entryEnclosingMasks, arrEndPos), combineSortedMaskEnvelopes(clipSortedMasksToEnd(preContainerMasks, arrEndPos), preMask))
			spans, _, _ = appendQuotedCredentialPrefixSpansWithEntryKnownStateFull(
				spans, raw[:arrEndPos], 0, entryInLogfmtQuoted, true, atLineStart, preQuotedSkip,
			)
			tailCredCont := diagCredContainerState{}
			if entryCredContainer.active {
				tailCredCont = preExitCont
			}
			tailStart := arrEndPos
			tailInLogfmtQuoted := entryInLogfmtQuoted
			if arrClosedBare {
				if tailStart < len(raw) && raw[tailStart] == '"' {
					tailStart++
				}
				tailInLogfmtQuoted = false
				if entrySecretArray.kind == diagOpenQuoteEscaped && preExitNonCred.active && preExitNonCred.inString {
					preExitNonCred.inString = false
					preExitNonCred.esc = false
					preExitNonCred.phase = diagNonCredPhaseExpectCommaOrClose
				} else if entrySecretArray.kind == diagOpenQuoteEscapedLogfmt {
					preExitNonCred.reset()
				}
			}
			if tailStart < len(raw) {
				tailAtLineStart := tailStart == 0 || raw[tailStart-1] == '\n'
				remSpans, remQuote, remArr, remCont, remNonCred := collectStructuralCredentialSpansCoreWithCarry(
					raw[tailStart:], false, false, tailInLogfmtQuoted, diagSecretArrayState{}, tailCredCont, false, tailAtLineStart,
					shiftAndClipSortedMasksFrom(entryEnclosingMasks, tailStart),
					preExitNonCred, trackNonCredState, shiftAndClipSortedMasksFrom(extraNonCredBlocked, tailStart),
				)
				for _, sp := range remSpans {
					spans = append(spans, diagSpan{
						start: sp.start + tailStart,
						end:   sp.end + tailStart,
						kind:  sp.kind,
						repl:  sp.repl,
					})
				}
				return spans, remQuote, remArr, remCont, remNonCred
			}
			return spans, diagOpenQuoteNone, diagSecretArrayState{}, tailCredCont, preExitNonCred
		}
		arrMask := mergeSortedDiagIntervals(slices.Clone(entryArrSpans))
		enclosing := combineSortedMaskEnvelopes(entryEnclosingMasks, arrMask)
		spans, containerMaskSpans, exitCont, exitNonCred := appendNonQuotedStructuralSpansCore(
			nil, raw, includePEMRegex, includeBearer, entryCredContainer, entryNonCredJSON, false, false, trackNonCredState, allowFreshRecord, enclosing, extraNonCredBlocked,
		)
		spans = append(spans, entryArrSpans...)
		quotedSkipMasks := combineSortedMaskEnvelopes(entryEnclosingMasks, combineSortedMaskEnvelopes(containerMaskSpans, arrMask))
		spans, trailingQuote, _ := appendQuotedCredentialPrefixSpansWithEntryKnownStateFull(
			spans, raw, 0, entryInLogfmtQuoted, true, atLineStart, quotedSkipMasks,
		)
		if arrExitState.active() {
			if arrOpenStart >= 0 {
				trailingQuote = arrOpenQuote
			} else if !arrExitState.topIsObjectOrBenign() {
				trailingQuote = diagOpenQuoteNone
			}
			return spans, trailingQuote, arrExitState, diagCredContainerState{}, exitNonCred
		}
		if exitCont.active && entryCredContainer.active {
			return spans, diagOpenQuoteNone, diagSecretArrayState{}, exitCont, diagNonCredJSONState{}
		}
		return spans, diagOpenQuoteNone, diagSecretArrayState{}, diagCredContainerState{}, exitNonCred
	}
	if entryCredContainer.active {
		var spans []diagSpan
		if includePEMRegex {
			spans = appendPEMRegexSpans(spans, raw)
		}
		var pemMasks []diagSpan
		if len(spans) > 0 {
			pemMasks = mergeSortedDiagIntervals(slices.Clone(spans))
		} else if !includePEMRegex && strings.Contains(raw, "-----") {
			if ps, _ := collectPEMLineSpans(raw); len(ps) > 0 {
				pemMasks = mergeSortedDiagIntervals(ps)
			}
		}
		if includeBearer {
			spans = append(spans, collectBearerTokenSpans(raw)...)
		}
		curCont := entryCredContainer
		offset := 0
		for offset < len(raw) {
			nlRel := strings.IndexByte(raw[offset:], '\n')
			lineEndNoNL := len(raw)
			nextOffset := len(raw)
			if nlRel >= 0 {
				lineEndNoNL = offset + nlRel
				nextOffset = lineEndNoNL + 1
			}
			line := raw[offset:lineEndNoNL]
			if (offset > 0 || allowFreshRecord) && !isPosCoveredBySortedMasks(offset, pemMasks) && isFreshDiagStructuredRecordLine(line) {
				remAtLineStart := offset == 0 || raw[offset-1] == '\n'
				remSpans, remQuote, remArr, remCont, remNonCred := collectStructuralCredentialSpansCoreWithCarry(
					raw[offset:], false, false, false, diagSecretArrayState{}, diagCredContainerState{}, true, remAtLineStart,
					shiftAndClipSortedMasksFrom(entryEnclosingMasks, offset),
					diagNonCredJSONState{}, trackNonCredState, shiftAndClipSortedMasksFrom(extraNonCredBlocked, offset),
				)
				for _, sp := range remSpans {
					spans = append(spans, diagSpan{
						start: sp.start + offset,
						end:   sp.end + offset,
						kind:  sp.kind,
						repl:  sp.repl,
					})
				}
				return spans, remQuote, remArr, remCont, remNonCred
			}
			maskEnd, nextState := stepDiagCredContainerLineWithMasks(line, offset, curCont, pemMasks)
			if maskEnd > 0 && strings.TrimSpace(line[:maskEnd]) != "" {
				spans = append(spans, diagSpan{
					start: offset,
					end:   offset + maskEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
			curCont = nextState
			if !curCont.active {
				closePos := offset + maskEnd
				if maskEnd >= len(strings.TrimSuffix(line, "\r")) && nlRel >= 0 {
					closePos = nextOffset
				}
				if closePos < len(raw) {
					tailAtLineStart := closePos == 0 || raw[closePos-1] == '\n'
					remSpans, remQuote, remArr, remCont, remNonCred := collectStructuralCredentialSpansCoreWithCarry(
						raw[closePos:], false, false, false, diagSecretArrayState{}, diagCredContainerState{}, tailAtLineStart, tailAtLineStart,
						shiftAndClipSortedMasksFrom(entryEnclosingMasks, closePos),
						diagNonCredJSONState{}, trackNonCredState, shiftAndClipSortedMasksFrom(extraNonCredBlocked, closePos),
					)
					for _, sp := range remSpans {
						spans = append(spans, diagSpan{
							start: sp.start + closePos,
							end:   sp.end + closePos,
							kind:  sp.kind,
							repl:  sp.repl,
						})
					}
					return spans, remQuote, remArr, remCont, remNonCred
				}
				return spans, diagOpenQuoteNone, diagSecretArrayState{}, diagCredContainerState{}, diagNonCredJSONState{}
			}
			offset = nextOffset
		}
		return spans, diagOpenQuoteNone, diagSecretArrayState{}, curCont, diagNonCredJSONState{}
	}
	bundle := scanQuotedAndArrayWithEnvelopes(raw, entryInLogfmtQuoted, true, atLineStart)
	enclosing := combineSortedMaskEnvelopes(entryEnclosingMasks, bundle.envelopes)
	spans, containerMaskSpans, exitCont, exitNonCred := appendNonQuotedStructuralSpansCore(
		nil, raw, includePEMRegex, includeBearer, diagCredContainerState{}, entryNonCredJSON, entryInLogfmtQuoted, true, trackNonCredState, allowFreshRecord, enclosing, extraNonCredBlocked,
	)
	spans, trailingQuote, newExitArr := resolveQuotedAndArrayCandidates(
		spans, raw, 0, bundle, combineSortedMaskEnvelopes(entryEnclosingMasks, mergeSortedDiagIntervals(containerMaskSpans)),
	)
	if exitCont.active && !newExitArr.active() && trailingQuote == diagOpenQuoteNone {
		return spans, diagOpenQuoteNone, diagSecretArrayState{}, exitCont, diagNonCredJSONState{}
	}
	if !exitCont.active && !newExitArr.active() && trailingQuote == diagOpenQuoteNone {
		var spanMasks []diagSpan
		if len(spans) > 0 {
			spanMasks = mergeSortedDiagIntervals(slices.Clone(spans))
		}
		colonBlocked := combineSortedMaskEnvelopes(
			combineSortedMaskEnvelopes(entryEnclosingMasks, extraNonCredBlocked),
			combineSortedMaskEnvelopes(mergeSortedDiagIntervals(containerMaskSpans), spanMasks),
		)
		newExitArr = detectTrailingJSONSecretPendingColon(raw, entryInLogfmtQuoted, atLineStart, colonBlocked)
	}
	return spans, trailingQuote, newExitArr, diagCredContainerState{}, exitNonCred
}

func detectTrailingJSONSecretPendingColon(
	raw string,
	entryInLogfmtQuoted, atLineStart bool,
	blockedMasks []diagSpan,
) diagSecretArrayState {
	lineStart := strings.LastIndexByte(raw, '\n') + 1
	end := len(raw)
	trimEscWSBack := func(pos int) int {
		for pos > lineStart {
			b := raw[pos-1]
			if b == ' ' || b == '\t' || b == '\r' || b == '\f' {
				pos--
				continue
			}
			if pos-2 >= lineStart && raw[pos-2] == '\\' && (b == 'n' || b == 'r' || b == 't') {
				bs := 0
				for p := pos - 2; p >= lineStart && raw[p] == '\\'; p-- {
					bs++
				}
				if bs%2 == 1 {
					pos -= 2
					continue
				}
			}
			break
		}
		return pos
	}
	endEsc := trimEscWSBack(end)
	if endEsc <= lineStart {
		return diagSecretArrayState{}
	}
	hasColon := false
	colonPos := endEsc
	qEnd := endEsc
	usedEscWSAfterEnd := false
	switch raw[endEsc-1] {
	case ':':
		hasColon = true
		colonPos = endEsc - 1
		for p := colonPos + 1; p < end; p++ {
			if raw[p] == '\\' {
				usedEscWSAfterEnd = true
				break
			}
		}
		qEnd = trimEscWSBack(colonPos)
		if qEnd <= lineStart || raw[qEnd-1] != '"' {
			return diagSecretArrayState{}
		}
	case '"':
		for p := qEnd; p < end; p++ {
			if raw[p] == '\\' {
				usedEscWSAfterEnd = true
				break
			}
		}
	default:
		return diagSecretArrayState{}
	}
	closeBS := 0
	for p := qEnd - 2; p >= lineStart && raw[p] == '\\'; p-- {
		closeBS++
	}
	hasBlockedOverlap := func(s, e int) bool {
		if len(blockedMasks) == 0 {
			return false
		}
		idx, _ := slices.BinarySearchFunc(blockedMasks, s, func(sp diagSpan, target int) int {
			if sp.end <= target {
				return -1
			}
			if sp.start > target {
				return 1
			}
			return 0
		})
		for idx < len(blockedMasks) && blockedMasks[idx].start < e {
			if blockedMasks[idx].end > s {
				return true
			}
			idx++
		}
		return false
	}
	overlapEnd := qEnd
	if hasColon {
		overlapEnd = colonPos + 1
	}
	pendingStateForKey := func(keyKind overlongKeyMatchKind) uint8 {
		if hasColon {
			if keyKind == overlongKeyMatchAuth {
				return diagSecretArrPendingAuthColon
			}
			return diagSecretArrPendingColon
		}
		if keyKind == overlongKeyMatchAuth {
			return diagSecretArrPendingAuthKey
		}
		return diagSecretArrPendingKey
	}
	if closeBS == 0 {
		if usedEscWSAfterEnd {
			return diagSecretArrayState{}
		}
		if hasColon {
			for p := qEnd; p < colonPos; p++ {
				if raw[p] == '\\' {
					return diagSecretArrayState{}
				}
			}
		}
		openQ := -1
		for p := qEnd - 2; p >= lineStart; p-- {
			if raw[p] != '"' {
				continue
			}
			bs := 0
			for b := p - 1; b >= lineStart && raw[b] == '\\'; b-- {
				bs++
			}
			if bs%2 == 0 {
				openQ = p
				break
			}
		}
		if openQ < lineStart {
			return diagSecretArrayState{}
		}
		keyKind := classifyDiagJSONKey(raw[openQ+1 : qEnd-1])
		if keyKind != overlongKeyMatchSecret && keyKind != overlongKeyMatchAuth {
			return diagSecretArrayState{}
		}
		if hasBlockedOverlap(openQ, overlapEnd) {
			return diagSecretArrayState{}
		}
		return diagSecretArrayState{kind: diagOpenQuotePlain, pendingKeyState: pendingStateForKey(keyKind)}
	}
	if closeBS == 1 {
		openQ := -1
		for p := qEnd - 3; p >= lineStart; p-- {
			if raw[p] != '"' {
				continue
			}
			bs := 0
			for b := p - 1; b >= lineStart && raw[b] == '\\'; b-- {
				bs++
			}
			if bs == 1 {
				openQ = p - 1
				break
			}
			if bs%2 == 0 {
				break
			}
		}
		if openQ < lineStart {
			return diagSecretArrayState{}
		}
		keyKind := classifyDiagJSONKey(raw[openQ+2 : qEnd-2])
		if keyKind != overlongKeyMatchSecret && keyKind != overlongKeyMatchAuth {
			return diagSecretArrayState{}
		}
		if hasBlockedOverlap(openQ, overlapEnd) {
			return diagSecretArrayState{}
		}
		kind := diagOpenQuoteEscaped
		logfmtSc := logfmtPrefixScanner{inQuoted: entryInLogfmtQuoted}
		if atLineStart && nextLineStartsStructuredRecord(raw, 0) {
			logfmtSc.inQuoted = false
		}
		if logfmtSc.advanceTo(raw, openQ) {
			kind = diagOpenQuoteEscapedLogfmt
		}
		return diagSecretArrayState{kind: kind, pendingKeyState: pendingStateForKey(keyKind)}
	}
	return diagSecretArrayState{}
}

func applyDiagRedactionSpans(raw string, spans []diagSpan) string {
	out, _ := applyDiagRedactionSpansWithMappedPositions(raw, spans, nil)
	return out
}

func applyDiagRedactionSpansWithMappedPositions(raw string, spans []diagSpan, positions []int) (string, []int) {
	out, mapped, _, _ := applyDiagRedactionSpansWithMeta(raw, spans, positions, 0, nil, nil)
	return out, mapped
}

func applyDiagRedactionSpansWithTypedMappedPositions(raw string, spans []diagSpan, barriers []diagQuoteBarrier) (string, []diagQuoteBarrier) {
	out, mapped, _, _ := applyDiagRedactionSpansWithTypedMetaWithMinPos(raw, spans, barriers, 0, nil, nil, 0)
	return out, mapped
}

func applyDiagRedactionSpansWithMeta(
	raw string,
	spans []diagSpan,
	positions []int,
	segStart int,
	meta []diagRetainedLineMeta,
	lineMetaIdx []int,
) (string, []int, []diagRetainedLineMeta, []int) {
	var barriers []diagQuoteBarrier
	if len(positions) > 0 {
		barriers = make([]diagQuoteBarrier, len(positions))
		for i, p := range positions {
			barriers[i] = diagQuoteBarrier{pos: p}
		}
	}
	out, mappedBarriers, outMeta, outIdx := applyDiagRedactionSpansWithTypedMetaWithMinPos(raw, spans, barriers, segStart, meta, lineMetaIdx, 1)
	var mapped []int
	if len(mappedBarriers) > 0 {
		mapped = make([]int, len(mappedBarriers))
		for i, b := range mappedBarriers {
			mapped[i] = b.pos
		}
	}
	return out, mapped, outMeta, outIdx
}

func applyDiagRedactionSpansWithTypedMeta(
	raw string,
	spans []diagSpan,
	positions []diagQuoteBarrier,
	segStart int,
	meta []diagRetainedLineMeta,
	lineMetaIdx []int,
) (string, []diagQuoteBarrier, []diagRetainedLineMeta, []int) {
	return applyDiagRedactionSpansWithTypedMetaWithMinPos(raw, spans, positions, segStart, meta, lineMetaIdx, 1)
}

func mergeDiagRedactionSpans(spans []diagSpan) []diagSpan {
	if len(spans) == 0 {
		return nil
	}
	slices.SortFunc(spans, func(a, b diagSpan) int {
		if a.start != b.start {
			return cmp.Compare(a.start, b.start)
		}
		if a.end != b.end {
			return cmp.Compare(b.end, a.end)
		}
		return cmp.Compare(b.kind, a.kind)
	})
	merged := make([]diagSpan, 0, len(spans))
	cur := spans[0]
	for _, next := range spans[1:] {
		if next.start < cur.end || (next.start == cur.end && cur.kind == diagSpanCred && next.kind == diagSpanCred && cur.repl == next.repl) {
			if next.end > cur.end {
				cur.end = next.end
			}
			if next.kind > cur.kind {
				cur.kind = next.kind
				cur.repl = next.repl
			}
			continue
		}
		merged = append(merged, cur)
		cur = next
	}
	return append(merged, cur)
}

func applyDiagRedactionSpansWithLeadPrefix(raw string, spans []diagSpan) (string, string, bool) {
	out, lead, hasLead, _ := applyDiagRedactionSpansWithAllowedLeadMarkers(raw, spans, false)
	return out, lead, hasLead
}

func applyDiagRedactionSpansWithLeadMarker(raw string, spans []diagSpan) (string, string, bool) {
	out, lead, hasLead, _ := applyDiagRedactionSpansWithAllowedLeadMarkers(raw, spans, true)
	return out, lead, hasLead
}

func applyDiagRedactionSpansWithLeadMarkerAndPEMOcc(raw string, spans []diagSpan) (string, string, bool, int32) {
	return applyDiagRedactionSpansWithAllowedLeadMarkers(raw, spans, true)
}

func applyDiagRedactionSpansWithAllowedLeadMarkers(raw string, spans []diagSpan, allowPEMMarker bool) (string, string, bool, int32) {
	merged := mergeDiagRedactionSpans(spans)
	out, _, _, _, firstPEMOcc := applyDiagRedactionMergedSpansWithTypedMetaAndPEMOcc(raw, merged, nil, 0, nil, nil, 0)
	isAllowedMarker := func(repl string) bool {
		return repl == "[REDACTED]" || (allowPEMMarker && repl == "[REDACTED_PRIVATE_KEY]")
	}
	if len(merged) > 0 && merged[0].start == 0 {
		if isAllowedMarker(merged[0].repl) && merged[0].end <= len(raw) {
			return out, raw[:merged[0].end], true, firstPEMOcc
		}
		return out, "", false, firstPEMOcc
	}
	for _, marker := range []string{"[REDACTED]", "[REDACTED_PRIVATE_KEY]"} {
		if isAllowedMarker(marker) && strings.HasPrefix(raw, marker) && (len(merged) == 0 || merged[0].start >= len(marker)) {
			return out, raw[:len(marker)], true, firstPEMOcc
		}
	}
	return out, "", false, firstPEMOcc
}

func applyDiagRedactionSpansWithTypedMetaWithMinPos(
	raw string,
	spans []diagSpan,
	positions []diagQuoteBarrier,
	segStart int,
	meta []diagRetainedLineMeta,
	lineMetaIdx []int,
	minPos int,
) (string, []diagQuoteBarrier, []diagRetainedLineMeta, []int) {
	return applyDiagRedactionMergedSpansWithTypedMeta(raw, mergeDiagRedactionSpans(spans), positions, segStart, meta, lineMetaIdx, minPos)
}

func applyDiagRedactionMergedSpansWithTypedMeta(
	raw string,
	merged []diagSpan,
	positions []diagQuoteBarrier,
	segStart int,
	meta []diagRetainedLineMeta,
	lineMetaIdx []int,
	minPos int,
) (string, []diagQuoteBarrier, []diagRetainedLineMeta, []int) {
	out, mapped, outMeta, outIdx, _ := applyDiagRedactionMergedSpansWithTypedMetaAndPEMOcc(
		raw, merged, positions, segStart, meta, lineMetaIdx, minPos,
	)
	return out, mapped, outMeta, outIdx
}

func applyDiagRedactionMergedSpansWithTypedMetaAndPEMOcc(
	raw string,
	merged []diagSpan,
	positions []diagQuoteBarrier,
	segStart int,
	meta []diagRetainedLineMeta,
	lineMetaIdx []int,
	minPos int,
) (string, []diagQuoteBarrier, []diagRetainedLineMeta, []int, int32) {
	if len(merged) == 0 {
		var mapped []diagQuoteBarrier
		if len(positions) > 0 {
			mapped = slices.Clone(positions)
		}
		var outMeta []diagRetainedLineMeta
		if len(meta) > 0 {
			outMeta = slices.Clone(meta)
		}
		var outIdx []int
		if len(lineMetaIdx) > 0 {
			outIdx = slices.Clone(lineMetaIdx)
		}
		return raw, mapped, outMeta, outIdx, 0
	}

	var mapped []diagQuoteBarrier
	if len(positions) > 0 {
		mapped = make([]diagQuoteBarrier, 0, len(positions))
	}
	pIdx := 0
	var b strings.Builder
	b.Grow(len(raw))
	pos := 0
	appendMapped := func(val int, src diagQuoteBarrier) {
		if val >= minPos {
			nextBr := diagQuoteBarrier{
				pos:               val,
				enterLogfmtKnown:  src.enterLogfmtKnown,
				enterLogfmtQuoted: src.enterLogfmtQuoted,
				untypedInherit:    src.untypedInherit,
			}
			if len(mapped) == 0 || val > mapped[len(mapped)-1].pos {
				mapped = append(mapped, nextBr)
			} else if val == mapped[len(mapped)-1].pos {
				mapped[len(mapped)-1] = nextBr
			}
		}
	}

	hasMeta := len(meta) > 0
	var outMeta []diagRetainedLineMeta
	var remap []int
	var mappedStarts []int
	mIdx := 0
	cIdx := 0
	curNewStart := segStart
	inGroup := false
	groupFirstInPEM := false
	groupFirstPendQuote := diagOpenQuoteNone
	var groupMinID, groupMaxID, groupPEMOcc, firstPEMOcc int32
	pMetaCursor := 0
	if hasMeta {
		outMeta = make([]diagRetainedLineMeta, 0, len(meta))
		remap = make([]int, len(meta))
		mappedStarts = make([]int, len(meta))
	}
	resolvePEMUntil := func(limit int) {
		for pMetaCursor < len(meta) {
			m := meta[pMetaCursor]
			if m.pemMarkerOcc <= 0 {
				pMetaCursor++
				continue
			}
			mStart := int(m.cleanStart) - segStart
			mEnd := int(m.cleanEnd) - segStart
			if mEnd <= pos {
				pMetaCursor++
				continue
			}
			rel := nthSubstringIndex(raw[mStart:mEnd], "[REDACTED_PRIVATE_KEY]", int(m.pemMarkerOcc))
			if rel < 0 {
				pMetaCursor++
				continue
			}
			pemAbsPos := mStart + rel
			if pemAbsPos >= limit {
				break
			}
			if pemAbsPos >= pos && groupPEMOcc == 0 {
				lineOutRel := max(0, curNewStart-segStart)
				if lineOutRel <= b.Len() {
					outPrefix := b.String()[lineOutRel:]
					groupPEMOcc = int32(strings.Count(outPrefix, "[REDACTED_PRIVATE_KEY]")+strings.Count(raw[pos:pemAbsPos], "[REDACTED_PRIVATE_KEY]")) + 1
				} else {
					rawLineStart := min(pemAbsPos, pos+(lineOutRel-b.Len()))
					groupPEMOcc = int32(strings.Count(raw[rawLineStart:pemAbsPos], "[REDACTED_PRIVATE_KEY]")) + 1
				}
			}
			pMetaCursor++
		}
	}
	emitMeta := func(endAbs int, tailIdx int) {
		tail := meta[tailIdx]
		firstInPEM := tail.inPEM
		firstPend := tail.pendQuote
		minID := tail.minID
		maxID := tail.maxID
		if inGroup {
			firstInPEM = groupFirstInPEM
			firstPend = groupFirstPendQuote
			if groupMinID > 0 && (minID == 0 || groupMinID < minID) {
				minID = groupMinID
			}
			if groupMaxID > maxID {
				maxID = groupMaxID
			}
		}
		cPrefLen := min(max(0, mappedStarts[tailIdx]-(curNewStart-segStart)), max(0, endAbs-curNewStart))
		outMeta = append(outMeta, diagRetainedLineMeta{
			cleanStart:         int32(curNewStart),
			cleanEnd:           int32(endAbs),
			minID:              minID,
			maxID:              maxID,
			pemMarkerOcc:       groupPEMOcc,
			inPEM:              firstInPEM,
			exitInPEM:          tail.exitInPEM,
			pendQuote:          firstPend,
			exitQuote:          tail.exitQuote,
			collapsedPrefixLen: int32(cPrefLen),
		})
		remap[mIdx] = len(outMeta) - 1
		curNewStart = endAbs
		inGroup = false
		groupMinID = 0
		groupMaxID = 0
		groupPEMOcc = 0
	}

	for _, sp := range merged {
		for pIdx < len(positions) && positions[pIdx].pos <= sp.start {
			if positions[pIdx].pos >= pos {
				appendMapped(b.Len()+(positions[pIdx].pos-pos), positions[pIdx])
			}
			pIdx++
		}
		for cIdx < len(meta) {
			oldRel := int(meta[cIdx].cleanStart) - segStart + int(meta[cIdx].collapsedPrefixLen)
			if oldRel > sp.start {
				break
			}
			mappedStarts[cIdx] = b.Len() + (oldRel - pos)
			cIdx++
		}
		for hasMeta && mIdx < len(meta) {
			oldEnd := int(meta[mIdx].cleanEnd) - segStart
			if oldEnd > sp.start {
				break
			}
			resolvePEMUntil(oldEnd)
			emitMeta(segStart+b.Len()+(oldEnd-pos), mIdx)
			mIdx++
		}
		if hasMeta && sp.start > pos {
			resolvePEMUntil(sp.start)
		}
		if sp.start > pos {
			b.WriteString(raw[pos:sp.start])
		}
		if !hasMeta && firstPEMOcc == 0 && sp.kind == diagSpanPEM {
			firstPEMOcc = int32(strings.Count(b.String(), "[REDACTED_PRIVATE_KEY]")) + 1
		}
		if hasMeta && sp.kind == diagSpanPEM && groupPEMOcc == 0 {
			outStart := min(b.Len(), max(0, curNewStart-segStart))
			groupPEMOcc = int32(strings.Count(b.String()[outStart:], "[REDACTED_PRIVATE_KEY]")) + 1
		}
		spStartOut := b.Len()
		b.WriteString(sp.repl)
		pos = sp.end
		if hasMeta {
			resolvePEMUntil(sp.end)
		}
		for pIdx < len(positions) && positions[pIdx].pos <= sp.end {
			appendMapped(b.Len(), positions[pIdx])
			pIdx++
		}
		for cIdx < len(meta) {
			oldRel := int(meta[cIdx].cleanStart) - segStart + int(meta[cIdx].collapsedPrefixLen)
			if oldRel >= sp.end {
				break
			}
			mappedStarts[cIdx] = spStartOut
			cIdx++
		}
		for hasMeta && mIdx < len(meta) {
			oldEnd := int(meta[mIdx].cleanEnd) - segStart
			if oldEnd > sp.end {
				break
			}
			if !inGroup {
				inGroup = true
				groupFirstInPEM = meta[mIdx].inPEM
				groupFirstPendQuote = meta[mIdx].pendQuote
				groupMinID = meta[mIdx].minID
				groupMaxID = meta[mIdx].maxID
			} else {
				if meta[mIdx].minID > 0 && (groupMinID == 0 || meta[mIdx].minID < groupMinID) {
					groupMinID = meta[mIdx].minID
				}
				if meta[mIdx].maxID > groupMaxID {
					groupMaxID = meta[mIdx].maxID
				}
			}
			remap[mIdx] = len(outMeta)
			mIdx++
		}
	}
	for pIdx < len(positions) {
		if positions[pIdx].pos >= pos {
			appendMapped(b.Len()+(positions[pIdx].pos-pos), positions[pIdx])
		}
		pIdx++
	}
	for cIdx < len(meta) {
		oldRel := int(meta[cIdx].cleanStart) - segStart + int(meta[cIdx].collapsedPrefixLen)
		mappedStarts[cIdx] = b.Len() + (oldRel - pos)
		cIdx++
	}
	for hasMeta && mIdx < len(meta) {
		oldEnd := int(meta[mIdx].cleanEnd) - segStart
		resolvePEMUntil(oldEnd)
		emitMeta(segStart+b.Len()+(oldEnd-pos), mIdx)
		mIdx++
	}
	if pos < len(raw) {
		b.WriteString(raw[pos:])
	}
	outStr := b.String()
	var outIdx []int
	if hasMeta {
		if inGroup {
			if segStart+len(outStr) > curNewStart {
				mIdx = len(meta) - 1
				emitMeta(segStart+len(outStr), len(meta)-1)
			} else if len(outMeta) > 0 {
				prev := &outMeta[len(outMeta)-1]
				if groupMinID > 0 && (prev.minID == 0 || groupMinID < prev.minID) {
					prev.minID = groupMinID
				}
				if groupMaxID > prev.maxID {
					prev.maxID = groupMaxID
				}
				if prev.pemMarkerOcc == 0 && groupPEMOcc > 0 {
					prev.pemMarkerOcc = groupPEMOcc
				}
				for k := range remap {
					if remap[k] >= len(outMeta) {
						remap[k] = len(outMeta) - 1
					}
				}
			}
		}
		if len(lineMetaIdx) > 0 {
			outIdx = make([]int, len(lineMetaIdx))
			for k, oldM := range lineMetaIdx {
				if oldM >= 0 && oldM < len(remap) && remap[oldM] >= 0 && remap[oldM] < len(outMeta) {
					outIdx[k] = remap[oldM]
				} else {
					outIdx[k] = -1
				}
			}
		}
	}
	return outStr, mapped, outMeta, outIdx, firstPEMOcc
}

func collectSegmentSpansWithQuoteBarriers(seg string, quoteBarriers []int, entryInLogfmtQuoted bool, secrets, redactedExporterForms []string) []diagSpan {
	if len(quoteBarriers) == 0 {
		return collectSegmentSpansWithTypedQuoteBarriers(seg, nil, entryInLogfmtQuoted, secrets, redactedExporterForms)
	}
	barriers := make([]diagQuoteBarrier, len(quoteBarriers))
	for i, br := range quoteBarriers {
		barriers[i] = diagQuoteBarrier{pos: br, untypedInherit: true}
	}
	return collectSegmentSpansWithTypedQuoteBarriers(seg, barriers, entryInLogfmtQuoted, secrets, redactedExporterForms)
}

func collectSegmentSpansWithTypedQuoteBarriers(seg string, quoteBarriers []diagQuoteBarrier, entryInLogfmtQuoted bool, secrets, redactedExporterForms []string) []diagSpan {
	return collectSegmentSpansWithTypedQuoteBarriersAndNonCred(seg, quoteBarriers, entryInLogfmtQuoted, diagNonCredJSONState{}, secrets, redactedExporterForms)
}

func collectSegmentSpansWithTypedQuoteBarriersAndNonCred(seg string, quoteBarriers []diagQuoteBarrier, entryInLogfmtQuoted bool, entryNonCredJSON diagNonCredJSONState, secrets, redactedExporterForms []string) []diagSpan {
	spans := collectLiteralSecretSpans(seg, secrets)
	spans = append(spans, collectExporterIDSpans(seg, redactedExporterForms)...)
	spans = appendNonQuotedStructuralSpansWithEntryLogfmtAndNonCredState(spans, seg, true, entryNonCredJSON, entryInLogfmtQuoted, len(quoteBarriers) == 0, true)
	if len(quoteBarriers) == 0 {
		spans, _ = appendQuotedCredentialPrefixSpansWithEntryState(spans, seg, 0, entryInLogfmtQuoted, true)
		return spans
	}
	nextSubInLogfmt := func(sub string, subEntryLogfmt, subEntryKnown, atLineStart bool) (bool, bool) {
		if sub == "" {
			return subEntryLogfmt, subEntryKnown
		}
		if atLineStart && nextLineStartsStructuredRecord(sub, 0) {
			subEntryLogfmt = false
			subEntryKnown = true
		}
		sc := logfmtPrefixScanner{
			pos:      0,
			inQuoted: subEntryKnown && subEntryLogfmt,
			unknown:  !subEntryKnown,
		}
		quoted := sc.advanceTo(sub, len(sub))
		return quoted, !sc.unknown
	}
	subStart := 0
	subInLogfmt := entryInLogfmtQuoted && !nextLineStartsStructuredRecord(seg, 0)
	subLogfmtKnown := true
	for _, br := range quoteBarriers {
		if br.pos == 0 && subStart == 0 {
			switch {
			case br.enterLogfmtKnown:
				subInLogfmt = br.enterLogfmtQuoted && !nextLineStartsStructuredRecord(seg, 0)
				subLogfmtKnown = true
			case !br.untypedInherit:
				subInLogfmt = false
				subLogfmtKnown = false
			}
			continue
		}
		if br.pos > subStart && br.pos < len(seg) {
			sub := seg[subStart:br.pos]
			atLineStart := subStart == 0 || seg[subStart-1] == '\n'
			spans, _ = appendQuotedCredentialPrefixSpansWithEntryKnownState(spans, sub, subStart, subInLogfmt, subLogfmtKnown, atLineStart)
			switch {
			case br.enterLogfmtKnown:
				subInLogfmt = br.enterLogfmtQuoted
				subLogfmtKnown = true
			case br.untypedInherit:
				subInLogfmt, subLogfmtKnown = nextSubInLogfmt(sub, subInLogfmt, subLogfmtKnown, atLineStart)
			default:
				subInLogfmt = false
				subLogfmtKnown = false
			}
			subStart = br.pos
		}
	}
	if subStart < len(seg) {
		atLineStart := subStart == 0 || seg[subStart-1] == '\n'
		spans, _ = appendQuotedCredentialPrefixSpansWithEntryKnownState(spans, seg[subStart:], subStart, subInLogfmt, subLogfmtKnown, atLineStart)
	}
	return spans
}

func sanitizeCollectorDiagnosticsWithExporterID(raw string, secrets, redactedExporterForms []string) string {
	return sanitizeCollectorDiagnosticsWithExporterIDAndEntryState(raw, secrets, redactedExporterForms, false)
}

func sanitizeCollectorDiagnosticsWithExporterIDAndEntryState(raw string, secrets, redactedExporterForms []string, entryInLogfmtQuoted bool) string {
	if raw == "" {
		return ""
	}
	spans := collectLiteralSecretSpans(raw, secrets)
	spans = append(spans, collectExporterIDSpans(raw, redactedExporterForms)...)
	var extraBlocked []diagSpan
	if len(spans) > 0 {
		extraBlocked = mergeSortedDiagIntervals(slices.Clone(spans))
	}
	structSpans, _, _, _, _ := collectStructuralCredentialSpansCoreWithCarry(
		raw, true, true, entryInLogfmtQuoted, diagSecretArrayState{}, diagCredContainerState{}, true, true, nil, diagNonCredJSONState{}, true, extraBlocked,
	)
	spans = append(spans, structSpans...)
	return applyDiagRedactionSpans(raw, spans)
}

func sanitizeRetainedSegmentWithTypedQuoteBarriersMapped(seg string, quoteBarriers []diagQuoteBarrier, entryInLogfmtQuoted bool, secrets, redactedExporterForms []string) (string, []diagQuoteBarrier) {
	return sanitizeRetainedSegmentWithTypedQuoteBarriersMappedWithNonCred(seg, quoteBarriers, entryInLogfmtQuoted, diagNonCredJSONState{}, secrets, redactedExporterForms)
}

func sanitizeRetainedSegmentWithTypedQuoteBarriersMappedWithNonCred(seg string, quoteBarriers []diagQuoteBarrier, entryInLogfmtQuoted bool, entryNonCredJSON diagNonCredJSONState, secrets, redactedExporterForms []string) (string, []diagQuoteBarrier) {
	if len(quoteBarriers) == 0 && !entryNonCredJSON.active {
		return sanitizeCollectorDiagnosticsWithExporterIDAndEntryState(seg, secrets, redactedExporterForms, entryInLogfmtQuoted), nil
	}
	spans := collectSegmentSpansWithTypedQuoteBarriersAndNonCred(seg, quoteBarriers, entryInLogfmtQuoted, entryNonCredJSON, secrets, redactedExporterForms)
	return applyDiagRedactionSpansWithTypedMappedPositions(seg, spans, quoteBarriers)
}

func sanitizeRetainedSegmentWithTypedQuoteBarriersAndMetaWithNonCred(
	seg string,
	quoteBarriers []diagQuoteBarrier,
	segStart int,
	meta []diagRetainedLineMeta,
	lineMetaIdx []int,
	entryInLogfmtQuoted bool,
	entryNonCredJSON diagNonCredJSONState,
	secrets, redactedExporterForms []string,
) (string, []diagQuoteBarrier, []diagRetainedLineMeta, []int) {
	spans := collectSegmentSpansWithTypedQuoteBarriersAndNonCred(seg, quoteBarriers, entryInLogfmtQuoted, entryNonCredJSON, secrets, redactedExporterForms)
	out, mappedBarriers, outMeta, outIdx := applyDiagRedactionSpansWithTypedMeta(seg, spans, quoteBarriers, segStart, meta, lineMetaIdx)
	if len(quoteBarriers) == 0 {
		mappedBarriers = nil
	}
	return out, mappedBarriers, outMeta, outIdx
}

func newCollectorDiagBuffers() (stdoutDiag, stderrDiag *BoundedDiagBuffer) {
	return &BoundedDiagBuffer{}, &BoundedDiagBuffer{noPostTrunc: true}
}

const minCombinedStdoutFragmentBytes = 64

func diagTrailingMarker(s string) string {
	switch {
	case strings.HasSuffix(s, collectorDiagTruncatedMarker):
		return collectorDiagTruncatedMarker
	case strings.HasSuffix(s, collectorDiagOverlongPEMOmittedMarker):
		return collectorDiagOverlongPEMOmittedMarker
	case strings.HasSuffix(s, collectorDiagOverlongOmittedMarker):
		return collectorDiagOverlongOmittedMarker
	default:
		return ""
	}
}

func truncateDiagToBudget(s string, budget int) string {
	if budget <= 0 || s == "" {
		return ""
	}
	if len(s) <= budget {
		return s
	}
	kept := s[:budget]
	if s[budget] == '\n' {
		return kept
	}
	if lastNL := strings.LastIndexByte(kept, '\n'); lastNL >= 0 {
		return kept[:lastNL+1]
	}
	if !utf8.RuneStart(s[budget]) {
		i := budget - 1
		for i > 0 && budget-i < utf8.UTFMax && !utf8.RuneStart(kept[i]) {
			i--
		}
		if utf8.RuneStart(kept[i]) && !utf8.FullRuneInString(kept[i:]) {
			kept = kept[:i]
		}
	}
	return kept
}

func truncateDiagPreservingMarker(s string, budget int) string {
	if budget <= 0 || s == "" {
		return ""
	}
	if len(s) <= budget {
		return s
	}
	if marker := diagTrailingMarker(s); marker != "" && budget >= len(marker) {
		if budget <= len(marker)+1 {
			return marker
		}
		body := strings.TrimRight(s[:len(s)-len(marker)], "\n")
		if body == "" {
			return marker
		}
		keptBody := strings.TrimRight(truncateDiagToBudget(body, budget-len(marker)-1), "\n")
		if keptBody == "" {
			return marker
		}
		return keptBody + "\n" + marker
	}
	return truncateDiagToBudget(s, budget)
}

func (b *BoundedDiagBuffer) redactionInputs() (preparedSecrets, redactedExporterForms []string, droppingSawPEMEnd, droppingNonSpace bool) {
	if b == nil {
		return nil, nil, false, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	sawEnd := b.droppingLine && (b.droppedLineSawPEMEnd || (b.droppingStartedInBlock && !b.inPEMKeyBlock)) && !b.droppedLineSawPEM
	nonSpace := b.droppingLine && b.droppingSawNonSpace
	if b.truncated && b.postTrunc != nil {
		b.postTrunc.mu.Lock()
		sawEnd = b.postTrunc.droppingLine && (b.postTrunc.droppedLineSawPEMEnd || (b.postTrunc.droppingStartedInBlock && !b.postTrunc.inPEMKeyBlock)) && !b.postTrunc.droppedLineSawPEM
		nonSpace = b.postTrunc.droppingLine && b.postTrunc.droppingSawNonSpace
		b.postTrunc.mu.Unlock()
	}
	return b.preparedSecrets, b.redactedExporterForms, sawEnd, nonSpace
}

func (b *BoundedDiagBuffer) crossStreamExitState() diagCrossStreamState {
	if b == nil {
		return diagCrossStreamState{}
	}
	b.mu.Lock()
	truncated := b.truncated
	postTrunc := b.postTrunc
	dropping := b.droppingLine
	droppingStartedInBlock := b.droppingStartedInBlock
	pendingRaw := b.pending.String()
	cur := b.currentCrossStreamStateLocked()
	preparedSecrets := b.preparedSecrets
	redactedExporterForms := b.redactedExporterForms
	droppedTailCopy := b.droppedTail
	nonSpaceCopy := b.droppingSawNonSpace
	sawPEMCopy := b.droppedLineSawPEM
	var overlongTrackerCopy overlongBearerTracker
	var spaceTrackerCopy overlongSpaceOnlyTracker
	var quoteTrackerCopy overlongQuotedSecretTracker
	overlongMatchedNonCred := b.overlongMatchedNonCredBlock
	if !truncated && dropping {
		overlongTrackerCopy = b.overlongTracker
		spaceTrackerCopy = b.overlongSpaceTracker
		quoteTrackerCopy = b.overlongQuoteTracker
	}
	b.mu.Unlock()

	if truncated {
		if postTrunc != nil {
			return postTrunc.crossStreamExitState()
		}
		return diagCrossStreamState{}
	}
	if dropping {
		overlongTrackerCopy.feed(nil, true)
		out := computeOverlongLineExitState(overlongLineExitInput{
			entry:                   cur,
			omitLineStartedInBlock:  droppingStartedInBlock,
			nonSpace:                nonSpaceCopy,
			sawPEM:                  sawPEMCopy,
			tailStr:                 strings.TrimSuffix(droppedTailCopy, "\r"),
			overlongTracker:         overlongTrackerCopy,
			spaceTracker:            spaceTrackerCopy,
			quoteTracker:            quoteTrackerCopy,
			nonCredBlockedByLiteral: overlongMatchedNonCred,
			preparedSecrets:         preparedSecrets,
			redactedExporterForms:   redactedExporterForms,
		})
		return out.next
	}
	if pendingRaw == "" {
		return cur
	}
	pendingTrim := strings.TrimSuffix(pendingRaw, "\r")
	_, next, _ := sanitizeCrossStreamLine(cur, pendingTrim, len(pendingRaw)+1-len(pendingTrim), preparedSecrets, redactedExporterForms)
	return next
}

func nthSubstringIndex(s, sub string, occ int) int {
	if occ <= 0 || sub == "" {
		return -1
	}
	pos := 0
	for i := 1; i <= occ; i++ {
		rel := strings.Index(s[pos:], sub)
		if rel < 0 {
			return -1
		}
		idx := pos + rel
		if i == occ {
			return idx
		}
		pos = idx + len(sub)
	}
	return -1
}

type diagCrossDeferEntry struct {
	lineIdx int
	token   string
}

func resolveCrossDeferSlice(outLines []string, defers []diagCrossDeferEntry) {
	for _, d := range defers {
		if d.token == "" || d.lineIdx < 0 || d.lineIdx >= len(outLines) {
			continue
		}
		curLine := outLines[d.lineIdx]
		hasCR := strings.HasSuffix(curLine, "\r")
		noCR := strings.TrimSuffix(curLine, "\r")
		if ts, te, ok := matchDiagDeferTokenEnd(noCR, 0, len(noCR), d.token); ok {
			patched := noCR[:ts] + replaceDeferTokenPreservingPEM(d.token) + noCR[te:]
			if hasCR {
				patched += "\r"
			}
			outLines[d.lineIdx] = patched
		}
	}
}

func exitCrossStreamPEM(cur diagCrossStreamState, closedNonCredQuoteInPEM bool) diagCrossStreamState {
	cur.inPEMKeyBlock = false
	cur.pendingBearer = false
	cur.pendingBearerFold = false
	cur.pendingBearerFoldMin = 0
	cur.pendingExplicitBearer = false
	cur.pendingExplicitAuthHeaderOnly = false
	cur.pendingExplicitAuthArray = pendingAuthArrayState{}
	if closedNonCredQuoteInPEM || !cur.pendingNonCredJSON.inString {
		cur.pendingNonCredJSON = diagNonCredJSONState{}
	}
	return cur
}

func enterCrossStreamPEM(cur diagCrossStreamState) diagCrossStreamState {
	cur.inPEMKeyBlock = true
	cur.pendingBearer = false
	cur.pendingBearerFold = false
	cur.pendingBearerFoldMin = 0
	cur.pendingExplicitBearer = false
	cur.pendingExplicitAuthHeaderOnly = false
	cur.pendingExplicitAuthArray = pendingAuthArrayState{}
	return cur
}

func applyOmittedSecretSpansWithLineMeta(
	res string,
	spans []diagSpan,
	lineMeta []diagStderrLineMeta,
	trailingMarker string,
	trackLineMeta bool,
) (string, []diagStderrLineMeta, string) {
	merged := mergeDiagRedactionSpans(spans)
	if len(merged) == 0 {
		return res, lineMeta, trailingMarker
	}
	newTrailing := ""
	if trailingMarker != "" && strings.HasSuffix(res, trailingMarker) {
		markerStart := len(res) - len(trailingMarker)
		if merged[len(merged)-1].end <= markerStart {
			newTrailing = trailingMarker
		}
	}
	newRes := applyDiagRedactionSpans(res, merged)
	if !trackLineMeta || len(lineMeta) == 0 {
		return newRes, lineMeta, newTrailing
	}
	origMeta := lineMeta
	origBodyEnd := len(res)
	if trailingMarker != "" && strings.HasSuffix(res, trailingMarker) {
		if newTrailing != "" {
			origBodyEnd = len(res) - len(trailingMarker)
			if origBodyEnd > 0 && res[origBodyEnd-1] == '\n' {
				origBodyEnd--
			}
		} else {
			prevExit := lineMeta[len(lineMeta)-1].exitInPEM
			origMeta = append(slices.Clone(lineMeta), diagStderrLineMeta{
				entryInPEM: prevExit,
				exitInPEM:  prevExit,
				omitted:    true,
			})
			if origBodyEnd > 0 && res[origBodyEnd-1] == '\n' {
				origBodyEnd--
			}
		}
	} else if origBodyEnd > 0 && res[origBodyEnd-1] == '\n' {
		origBodyEnd--
	}
	if origBodyEnd <= 0 {
		return newRes, nil, newTrailing
	}
	origBody := res[:origBodyEnd]
	var lineStarts, lineEnds []int
	curStart := 0
	for i := 0; i < len(origBody); i++ {
		if origBody[i] == '\n' {
			lineStarts = append(lineStarts, curStart)
			lineEnds = append(lineEnds, i)
			curStart = i + 1
		}
	}
	lineStarts = append(lineStarts, curStart)
	lineEnds = append(lineEnds, len(origBody))
	if len(lineStarts) != len(origMeta) {
		return newRes, nil, newTrailing
	}
	spanCoversByte := func(pos int) bool {
		for _, sp := range merged {
			if sp.end <= pos {
				continue
			}
			return sp.start <= pos
		}
		return false
	}
	spanOverlapsRange := func(start, end int) bool {
		for _, sp := range merged {
			if sp.end <= start {
				continue
			}
			return sp.start <= end
		}
		return false
	}
	spanOverlapsHalfOpen := func(start, end int) bool {
		for _, sp := range merged {
			if sp.end <= start {
				continue
			}
			return sp.start < end
		}
		return false
	}
	mapUncoveredPos := func(pos int) (int, bool) {
		delta := 0
		for _, sp := range merged {
			if sp.end <= pos {
				delta += len(sp.repl) - (sp.end - sp.start)
				continue
			}
			if sp.start <= pos {
				return -1, false
			}
			break
		}
		return pos + delta, true
	}
	newBody := newRes
	if newTrailing != "" && strings.HasSuffix(newBody, newTrailing) {
		newBody = strings.TrimSuffix(newBody[:len(newBody)-len(newTrailing)], "\n")
	} else {
		newBody = strings.TrimSuffix(newBody, "\n")
	}
	var newLineStarts []int
	if newBody != "" {
		nc := 0
		for _, nl := range strings.Split(newBody, "\n") {
			newLineStarts = append(newLineStarts, nc)
			nc += len(nl) + 1
		}
	}
	remapped := make([]diagStderrLineMeta, 0, len(origMeta))
	gStart := 0
	for gStart < len(origMeta) {
		gEnd := gStart
		for gEnd+1 < len(origMeta) && spanCoversByte(lineEnds[gEnd]) {
			gEnd++
		}
		if gStart == gEnd && !spanOverlapsRange(lineStarts[gStart], lineEnds[gStart]) {
			remapped = append(remapped, origMeta[gStart])
		} else {
			anyOmitted := false
			mergedPEMOcc := 0
			outLineIdx := len(remapped)
			for k := gStart; k <= gEnd; k++ {
				if origMeta[k].omitted {
					anyOmitted = true
				}
				if mergedPEMOcc == 0 && origMeta[k].pemOcc > 0 {
					origLine := origBody[lineStarts[k]:lineEnds[k]]
					if relIdx := nthSubstringIndex(origLine, "[REDACTED_PRIVATE_KEY]", origMeta[k].pemOcc); relIdx >= 0 {
						absStart := lineStarts[k] + relIdx
						absEnd := absStart + len("[REDACTED_PRIVATE_KEY]")
						if !spanOverlapsHalfOpen(absStart, absEnd) {
							if mappedPos, ok := mapUncoveredPos(absStart); ok && outLineIdx < len(newLineStarts) && mappedPos >= newLineStarts[outLineIdx] && mappedPos <= len(newBody) {
								mergedPEMOcc = strings.Count(newBody[newLineStarts[outLineIdx]:mappedPos], "[REDACTED_PRIVATE_KEY]") + 1
							}
						}
					}
				}
			}
			remapped = append(remapped, diagStderrLineMeta{
				pemOcc:     mergedPEMOcc,
				entryInPEM: origMeta[gStart].entryInPEM,
				exitInPEM:  origMeta[gEnd].exitInPEM,
				omitted:    anyOmitted,
			})
		}
		gStart = gEnd + 1
	}
	return newRes, remapped, newTrailing
}

func mergeCrossStreamOverlongExit(
	cur, stderrExit diagCrossStreamState,
	sawPEM, nonSpace, bearerSepOnly, closedEntryAuthQuote bool,
) diagCrossStreamState {
	if !nonSpace && !sawPEM && !stderrExit.inPEMKeyBlock {
		next := cur
		next.pendingBearerFold = false
		next.pendingBearerFoldMin = 0
		if next.pendingExplicitAuthArray.active {
			next.pendingExplicitAuthArray.distToEOL = maxJSONAuthArrayLookbackBytes
		}
		return next
	}
	next := stderrExit
	switch {
	case cur.pendingQuotedSecret != diagOpenQuoteNone:
		next.pendingQuotedSecret = cur.pendingQuotedSecret
		next.pendingLogfmtQuoted = cur.pendingLogfmtQuoted ||
			cur.pendingQuotedSecret == diagOpenQuoteEscapedLogfmt ||
			next.pendingLogfmtQuoted
		next.pendingCredContainer = diagCredContainerState{}
		next.pendingAuthQuote = diagOpenQuoteNone
		if !next.pendingSecretArray.active() && !next.pendingSecretArray.hasTopPendingColon() &&
			(cur.pendingSecretArray.active() || cur.pendingSecretArray.hasTopPendingColon()) {
			next.pendingSecretArray = cur.pendingSecretArray
		}
		if cur.pendingQuotedSecret == diagOpenQuoteEscapedLogfmt || next.pendingSecretArray.isEscapedLogfmt() {
			next.pendingNonCredJSON = diagNonCredJSONState{}
		} else if !next.pendingNonCredJSON.active && cur.pendingNonCredJSON.active &&
			(!next.inPEMKeyBlock || cur.pendingNonCredJSON.inString) {
			next.pendingNonCredJSON = cur.pendingNonCredJSON
		}
	case cur.pendingCredContainer.active || next.pendingCredContainer.active:
		if cur.pendingCredContainer.active {
			next.pendingCredContainer = cur.pendingCredContainer
		}
		next.pendingSecretArray = diagSecretArrayState{}
		next.pendingQuotedSecret = diagOpenQuoteNone
		next.pendingAuthQuote = diagOpenQuoteNone
		next.pendingLogfmtQuoted = false
		next.pendingNonCredJSON = diagNonCredJSONState{}
	default:
		if !next.pendingSecretArray.active() && !next.pendingSecretArray.hasTopPendingColon() &&
			(cur.pendingSecretArray.active() || cur.pendingSecretArray.hasTopPendingColon()) {
			next.pendingSecretArray = cur.pendingSecretArray
		}
		if next.pendingQuotedSecret != diagOpenQuoteNone || next.pendingSecretArray.active() {
			next.pendingAuthQuote = diagOpenQuoteNone
		} else if next.pendingAuthQuote == diagOpenQuoteNone && cur.pendingAuthQuote != diagOpenQuoteNone && !closedEntryAuthQuote {
			next.pendingAuthQuote = cur.pendingAuthQuote
			if next.pendingAuthQuote == diagOpenQuoteEscapedLogfmt {
				next.pendingLogfmtQuoted = true
			}
		}
		if next.pendingSecretArray.isEscapedLogfmt() ||
			next.pendingQuotedSecret == diagOpenQuoteEscapedLogfmt ||
			next.pendingAuthQuote == diagOpenQuoteEscapedLogfmt ||
			(closedEntryAuthQuote && cur.pendingAuthQuote != diagOpenQuoteNone && cur.pendingNonCredJSON.inString && !stderrExit.pendingNonCredJSON.active) {
			next.pendingNonCredJSON = diagNonCredJSONState{}
		} else if !next.pendingNonCredJSON.active && cur.pendingNonCredJSON.active &&
			(!next.inPEMKeyBlock || cur.pendingNonCredJSON.inString) {
			next.pendingNonCredJSON = cur.pendingNonCredJSON
		}
	}
	if next.inPEMKeyBlock {
		return enterCrossStreamPEM(next)
	}
	if !cur.inPEMKeyBlock && !sawPEM {
		hadBearerChain := cur.pendingBearer ||
			cur.pendingBearerFold ||
			cur.pendingExplicitAuthHeaderOnly ||
			cur.pendingExplicitAuthArray.active ||
			cur.pendingExplicitAuthArray.headerMode != pendingAuthHeaderNone
		if hadBearerChain && !next.pendingBearer {
			if cur.pendingBearer && bearerSepOnly && next.pendingQuotedSecret == diagOpenQuoteNone && !next.pendingCredContainer.active {
				next.pendingBearer = true
				next.pendingExplicitBearer = cur.pendingExplicitBearer
			} else if next.pendingQuotedSecret == diagOpenQuoteNone {
				next.pendingBearerFold = true
				next.pendingBearerFoldMin = 0
				next.pendingExplicitBearer = cur.pendingExplicitBearer ||
					cur.pendingExplicitAuthHeaderOnly ||
					cur.pendingExplicitAuthArray.active ||
					cur.pendingExplicitAuthArray.headerMode != pendingAuthHeaderNone ||
					next.pendingExplicitBearer
			}
		}
	}
	return next
}

func sanitizeCrossStreamStderrTail(stdoutDiag, stderrDiag *BoundedDiagBuffer, errRaw string, lineMeta []diagStderrLineMeta, trailingMarker string) (res string, resolvedStdoutShortFold, resolvedStdoutAuthFold bool) {
	if errRaw == "" {
		return "", false, false
	}
	if stdoutDiag == nil {
		return strings.TrimSpace(errRaw), false, false
	}
	cur := stdoutDiag.crossStreamExitState()
	if !cur.active() {
		return strings.TrimSpace(errRaw), false, false
	}
	preparedSecrets, redactedExporterForms, stderrDroppingPEMEnd, stderrDroppingNonSpace := stderrDiag.redactionInputs()
	marker := ""
	if trailingMarker != "" && strings.HasSuffix(errRaw, trailingMarker) {
		marker = trailingMarker
	}
	body := errRaw
	if marker != "" {
		body = strings.TrimSuffix(errRaw[:len(errRaw)-len(marker)], "\n")
	} else {
		body = strings.TrimSuffix(errRaw, "\n")
	}
	trackStdoutShortFold := cur.pendingBearerFold
	trackStdoutAuthFold := cur.pendingAuthQuote != diagOpenQuoteNone
	if strings.TrimSpace(body) == "" {
		if stderrDroppingNonSpace {
			if trackStdoutShortFold {
				resolvedStdoutShortFold = true
			}
			if trackStdoutAuthFold {
				resolvedStdoutAuthFold = true
			}
		}
		if cur.inPEMKeyBlock && marker == collectorDiagOverlongOmittedMarker && stderrDroppingPEMEnd {
			return collectorDiagOverlongPEMOmittedMarker, resolvedStdoutShortFold, resolvedStdoutAuthFold
		}
		return marker, resolvedStdoutShortFold, resolvedStdoutAuthFold
	}
	lines := strings.Split(body, "\n")
	metaAligned := len(lineMeta) == len(lines)
	outLines := make([]string, 0, len(lines))
	var stderrShortDefers []diagCrossDeferEntry
	var stderrAuthDefers []diagCrossDeferEntry
	prevStderrInPEM := false
	sawOmittedAuthFold := false

	failClosedDefers := func() {
		if trackStdoutShortFold {
			resolvedStdoutShortFold = true
			trackStdoutShortFold = false
		}
		if len(stderrShortDefers) > 0 {
			resolveCrossDeferSlice(outLines, stderrShortDefers)
			stderrShortDefers = nil
		}
		if trackStdoutAuthFold {
			resolvedStdoutAuthFold = true
			trackStdoutAuthFold = false
		}
		if len(stderrAuthDefers) > 0 {
			resolveCrossDeferSlice(outLines, stderrAuthDefers)
			stderrAuthDefers = nil
		}
	}

	applyAuthResolution := func(authClosed bool) {
		if authClosed {
			if trackStdoutAuthFold {
				resolvedStdoutAuthFold = true
				trackStdoutAuthFold = false
			}
			if len(stderrAuthDefers) > 0 {
				resolveCrossDeferSlice(outLines, stderrAuthDefers)
				stderrAuthDefers = nil
			}
			sawOmittedAuthFold = false
		} else if cur.pendingAuthQuote == diagOpenQuoteNone {
			trackStdoutAuthFold = false
			stderrAuthDefers = nil
			sawOmittedAuthFold = false
		}
	}

	for i, line := range lines {
		var meta diagStderrLineMeta
		if metaAligned {
			meta = lineMeta[i]
		}
		isOmittedMeta := meta.omitted && (line == collectorDiagOverlongOmittedMarker || line == collectorDiagOverlongPEMOmittedMarker)
		if !cur.active() && !prevStderrInPEM && !trackStdoutShortFold && !trackStdoutAuthFold && len(stderrShortDefers) == 0 && len(stderrAuthDefers) == 0 {
			outLines = append(outLines, lines[i:]...)
			break
		}
		if cur.inPEMKeyBlock && prevStderrInPEM {
			// stderrDiag was already inside a PEM block after an earlier stderr line and suppressed
			// any pure-PEM lines up through the closing END marker before emitting lines[i].
			trackStdoutShortFold = false
			stderrShortDefers = nil
			if isOmittedMeta {
				outLines = append(outLines, collectorDiagOverlongPEMOmittedMarker)
				prevStderrInPEM = meta.exitCross.inPEMKeyBlock
				hadAuth := cur.pendingAuthQuote != diagOpenQuoteNone
				closedAuth := meta.closedEntryAuthQuote(cur.pendingAuthQuote)
				if meta.exitCross.inPEMKeyBlock {
					cur = mergeCrossStreamOverlongExit(cur, meta.exitCross, true, true, false, closedAuth)
				} else {
					cur = mergeCrossStreamOverlongExit(exitCrossStreamPEM(cur, false), meta.exitCross, true, true, false, closedAuth)
				}
				applyAuthResolution(closedAuth || (hadAuth && cur.pendingAuthQuote == diagOpenQuoteNone))
				if cur.pendingAuthQuote != diagOpenQuoteNone {
					sawOmittedAuthFold = true
				}
				continue
			}
			cur = exitCrossStreamPEM(cur, false)
			prevStderrInPEM = false
		}
		if cur.inPEMKeyBlock {
			if isOmittedMeta {
				trackStdoutShortFold = false
				stderrShortDefers = nil
				if meta.sawPEM || meta.sawPEMEnd {
					outLines = append(outLines, collectorDiagOverlongPEMOmittedMarker)
					prevStderrInPEM = meta.exitCross.inPEMKeyBlock
					hadAuth := cur.pendingAuthQuote != diagOpenQuoteNone
					closedAuth := meta.closedEntryAuthQuote(cur.pendingAuthQuote)
					if meta.exitCross.inPEMKeyBlock {
						cur = mergeCrossStreamOverlongExit(cur, meta.exitCross, true, true, false, closedAuth)
					} else {
						cur = mergeCrossStreamOverlongExit(exitCrossStreamPEM(cur, false), meta.exitCross, true, true, false, closedAuth)
					}
					applyAuthResolution(closedAuth || (hadAuth && cur.pendingAuthQuote == diagOpenQuoteNone))
				}
				if cur.pendingAuthQuote != diagOpenQuoteNone {
					sawOmittedAuthFold = true
				}
				continue
			}
			if meta.pemOcc > 0 {
				if idx := nthSubstringIndex(line, "[REDACTED_PRIVATE_KEY]", meta.pemOcc); idx >= 0 {
					trackStdoutShortFold = false
					stderrShortDefers = nil
					prefix := line[:idx]
					rest := line[idx+len("[REDACTED_PRIVATE_KEY]"):]
					pemPrefix := prefix
					keptPrefix := ""
					if endLoc := reDiagPEMEnd.FindStringIndex(prefix); endLoc != nil {
						pemPrefix = prefix[:endLoc[1]]
						keptPrefix = prefix[endLoc[1]:]
					}
					baseCur := exitCrossStreamPEM(cur, findClosingDoubleQuoteOnLine(pemPrefix) >= 0)
					var prefAuthClosed bool
					if keptPrefix != "" && baseCur.active() {
						prefRes := sanitizeCrossStreamLineDetailed(baseCur, keptPrefix, 0, preparedSecrets, redactedExporterForms)
						baseCur = prefRes.next
						prefAuthClosed = prefRes.authClosed
						keptPrefix = prefRes.clean
						if prefRes.suppress {
							keptPrefix = ""
						}
					}
					var cleanRest, deferShort, deferAuth string
					var authClosed bool
					if rest != "" {
						restRes := sanitizeCrossStreamLineDetailed(baseCur, rest, 1, preparedSecrets, redactedExporterForms)
						cur = restRes.next
						authClosed = restRes.authClosed
						if !restRes.suppress {
							cleanRest = restRes.clean
							deferShort = restRes.deferShortTok
							deferAuth = restRes.deferAuthTok
						}
					} else {
						cur = baseCur
					}
					authClosed = prefAuthClosed || authClosed
					applyAuthResolution(authClosed)
					outIdx := len(outLines)
					outLines = append(outLines, keptPrefix+"[REDACTED_PRIVATE_KEY]"+cleanRest)
					if deferShort != "" && !meta.exitInPEM {
						stderrShortDefers = append(stderrShortDefers, diagCrossDeferEntry{lineIdx: outIdx, token: deferShort})
					}
					if deferAuth != "" {
						stderrAuthDefers = append(stderrAuthDefers, diagCrossDeferEntry{lineIdx: outIdx, token: deferAuth})
					}
					if meta.exitInPEM {
						prevStderrInPEM = true
						cur = enterCrossStreamPEM(cur)
					}
					continue
				}
			}
		}
		if isOmittedMeta {
			outLines = append(outLines, line)
			prevStderrInPEM = meta.exitCross.inPEMKeyBlock
			closedAuth := meta.closedEntryAuthQuote(cur.pendingAuthQuote)
			switch {
			case meta.sawPEM:
				failClosedDefers()
				if cur.pendingAuthQuote != diagOpenQuoteNone {
					sawOmittedAuthFold = true
				}
				cur = mergeCrossStreamOverlongExit(cur, meta.exitCross, true, meta.nonSpace, meta.bearerSepOnly, closedAuth)
			case !meta.nonSpace:
				cur = mergeCrossStreamOverlongExit(cur, meta.exitCross, false, false, meta.bearerSepOnly, false)
				trackStdoutShortFold = false
				stderrShortDefers = nil
			default:
				failClosedDefers()
				if cur.pendingAuthQuote != diagOpenQuoteNone {
					sawOmittedAuthFold = true
				}
				cur = mergeCrossStreamOverlongExit(cur, meta.exitCross, false, true, meta.bearerSepOnly, closedAuth)
			}
			if cur.pendingAuthQuote == diagOpenQuoteNone {
				sawOmittedAuthFold = false
			}
			continue
		}

		stepRes := sanitizeCrossStreamLineDetailed(cur, line, 1, preparedSecrets, redactedExporterForms)
		cur = stepRes.next
		applyAuthResolution(stepRes.authClosed)
		if stepRes.resolvedShortFold {
			if trackStdoutShortFold {
				resolvedStdoutShortFold = true
				trackStdoutShortFold = false
			}
			if len(stderrShortDefers) > 0 {
				resolveCrossDeferSlice(outLines, stderrShortDefers)
				stderrShortDefers = nil
			}
		} else if !stepRes.continuedPrevFold || !cur.pendingBearerFold {
			trackStdoutShortFold = false
			stderrShortDefers = nil
		}
		if !stepRes.suppress {
			outIdx := len(outLines)
			outLines = append(outLines, stepRes.clean)
			if stepRes.deferShortTok != "" && !meta.exitInPEM {
				stderrShortDefers = append(stderrShortDefers, diagCrossDeferEntry{lineIdx: outIdx, token: stepRes.deferShortTok})
			}
			if stepRes.deferAuthTok != "" {
				stderrAuthDefers = append(stderrAuthDefers, diagCrossDeferEntry{lineIdx: outIdx, token: stepRes.deferAuthTok})
			}
		}
		prevStderrInPEM = meta.exitInPEM
		if meta.exitInPEM {
			cur = enterCrossStreamPEM(cur)
		}
	}
	if stderrDroppingNonSpace {
		failClosedDefers()
	} else if sawOmittedAuthFold {
		if trackStdoutAuthFold {
			resolvedStdoutAuthFold = true
			trackStdoutAuthFold = false
		}
		if len(stderrAuthDefers) > 0 {
			resolveCrossDeferSlice(outLines, stderrAuthDefers)
			stderrAuthDefers = nil
		}
	}
	res = strings.TrimSpace(strings.Join(outLines, "\n"))
	if cur.inPEMKeyBlock && marker == collectorDiagOverlongOmittedMarker && (stderrDroppingPEMEnd || prevStderrInPEM) {
		marker = collectorDiagOverlongPEMOmittedMarker
	}
	if marker != "" {
		if res != "" {
			res += "\n" + marker
		} else {
			res = marker
		}
	}
	return res, resolvedStdoutShortFold, resolvedStdoutAuthFold
}

func formatCombinedCollectorDiag(stdoutDiag, stderrDiag *BoundedDiagBuffer) string {
	errRaw, errLineMeta, errTrailingMarker := stderrDiag.formatStringWithLineMeta(false, false, false)
	errStr, resOutShort, resOutAuth := sanitizeCrossStreamStderrTail(stdoutDiag, stderrDiag, errRaw, errLineMeta, errTrailingMarker)
	outStr, _, _ := stdoutDiag.formatStringWithLineMeta(true, resOutShort, resOutAuth)
	switch {
	case outStr == "":
		return truncateDiagPreservingMarker(errStr, collectorMaxDiagBytes)
	case errStr == "":
		return truncateDiagPreservingMarker(outStr, collectorMaxDiagBytes)
	}
	errPart := truncateDiagPreservingMarker(errStr, collectorMaxDiagBytes)
	sep := ""
	if !strings.HasSuffix(outStr, "\n") {
		sep = "\n"
	}
	if len(outStr)+len(sep)+len(errPart) <= collectorMaxDiagBytes {
		return outStr + sep + errPart
	}
	omitStdout := func() string {
		if len(errPart) <= collectorMaxDiagBytes-len(collectorDiagTruncatedMarker)-1 {
			return collectorDiagTruncatedMarker + "\n" + errPart
		}
		return errPart
	}
	outBudget := collectorMaxDiagBytes - len(errPart) - 1
	bodyBudget := outBudget - len(collectorDiagTruncatedMarker) - 1
	if bodyBudget <= 0 {
		return omitStdout()
	}
	if m := diagTrailingMarker(outStr); m != "" {
		outStr = strings.TrimSuffix(outStr, m)
	}
	outBody := strings.TrimRight(outStr, "\n")
	if outBody == "" {
		return omitStdout()
	}
	keptOut := truncateDiagToBudget(outBody, bodyBudget)
	hasCompleteLine := strings.HasSuffix(keptOut, "\n") || len(keptOut) == len(outBody) ||
		(len(outBody) > len(keptOut) && outBody[len(keptOut)] == '\n')
	keptOut = strings.TrimRight(keptOut, "\n")
	if keptOut == "" || (!hasCompleteLine && len(keptOut) < minCombinedStdoutFragmentBytes) {
		return omitStdout()
	}
	return keptOut + "\n" + collectorDiagTruncatedMarker + "\n" + errPart
}

// findClosingDoubleQuote returns the index in s of the first unescaped '"',
// tracking backslash escapes ('\\' and '\"') so escaped quotes inside Go-quoted
// errors (such as time.ParseDuration) are not mistaken for closing delimiters.
func findClosingDoubleQuote(s string) int {
	return findClosingDoubleQuoteWithLineLimit(s, false)
}

func findClosingDoubleQuoteOnLine(s string) int {
	return findClosingDoubleQuoteWithLineLimit(s, true)
}

func findClosingDoubleQuoteWithLineLimit(s string, stopOnNewline bool) int {
	escaped := false
	for i := 0; i < len(s); {
		if stopOnNewline && s[i] == '\n' {
			return -1
		}
		if escaped {
			escaped = false
			i++
			continue
		}
		if len(s)-i >= 16 && s[i] != '\\' && s[i] != '"' {
			step := nextQuoteEscapeOrNewline(s[i:], stopOnNewline)
			if step < 0 {
				return -1
			}
			i += step
			continue
		}
		switch s[i] {
		case '\\':
			escaped = true
		case '"':
			return i
		}
		i++
	}
	return -1
}
