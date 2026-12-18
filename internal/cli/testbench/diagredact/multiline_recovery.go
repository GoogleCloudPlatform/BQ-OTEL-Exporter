// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"bytes"
	"cmp"
	"slices"
	"strings"
	"unicode/utf8"
)

func sanitizeSegmentWithMultilineRecoveryDetailed(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int) {
	return sanitizeSegmentWithMultilineRecoveryDetailedWithSegNonCred(
		retainedRaw, segStart, segEnd, segLines, segEntryInLogfmt, diagNonCredJSONState{},
		hasPending, pendingRaw, pendingClean, pendingInPEM, pendingBearer, pendingBearerFold, 0, false, false, pendingAuthArrayState{},
		diagSecretArrayState{}, diagCredContainerState{}, diagNonCredJSONState{},
		pendingQuotedSecret, diagOpenQuoteNone, pendingLogfmt, pendingSuppress,
		quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
	)
}

func sanitizeSegmentWithMultilineRecoveryDetailedWithSegNonCred(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	segEntryNonCredJSON diagNonCredJSONState,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	pendingExplicitBearer bool,
	pendingExplicitAuthHeaderOnly bool,
	pendingExplicitAuthArray pendingAuthArrayState,
	pendingSecretArray diagSecretArrayState,
	pendingCredContainer diagCredContainerState,
	pendingNonCredJSON diagNonCredJSONState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingAuthQuote diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int) {
	cleanSeg, rebuiltPending, pendingHandled, pendingCrossesFromRetained, outBarriers, outMeta, lastMatchedSegLineIdx, lineMetaIdx, _ = sanitizeSegmentWithMultilineRecoveryFullWithSegNonCred(
		retainedRaw, segStart, segEnd, segLines, segEntryInLogfmt, segEntryNonCredJSON,
		hasPending, pendingRaw, pendingClean, pendingInPEM, pendingBearer, pendingBearerFold, pendingBearerFoldMin, pendingExplicitBearer, pendingExplicitAuthHeaderOnly, pendingExplicitAuthArray,
		pendingSecretArray, pendingCredContainer, pendingNonCredJSON, pendingQuotedSecret, pendingAuthQuote, pendingLogfmt, pendingSuppress,
		quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
	)
	return
}

func sanitizeSegmentWithMultilineRecoveryFull(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int, pendingMeta diagPendingCollapseMeta) {
	return sanitizeSegmentWithMultilineRecoveryFullWithExplicitBearer(
		retainedRaw, segStart, segEnd, segLines, segEntryInLogfmt,
		hasPending, pendingRaw, pendingClean, pendingInPEM, pendingBearer, pendingBearerFold, 0, false, false, pendingAuthArrayState{}, pendingQuotedSecret, pendingLogfmt, pendingSuppress,
		quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
	)
}

func sanitizeSegmentWithMultilineRecoveryFullWithExplicitBearer(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	pendingExplicitBearer bool,
	pendingExplicitAuthHeaderOnly bool,
	pendingExplicitAuthArray pendingAuthArrayState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int, pendingMeta diagPendingCollapseMeta) {
	return sanitizeSegmentWithMultilineRecoveryFullWithContainerAndArrayAndAuth(
		retainedRaw, segStart, segEnd, segLines, segEntryInLogfmt,
		hasPending, pendingRaw, pendingClean, pendingInPEM, pendingBearer, pendingBearerFold, pendingBearerFoldMin, pendingExplicitBearer, pendingExplicitAuthHeaderOnly, pendingExplicitAuthArray,
		diagSecretArrayState{}, diagCredContainerState{}, pendingQuotedSecret, diagOpenQuoteNone, pendingLogfmt, pendingSuppress,
		quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
	)
}

func sanitizeSegmentWithMultilineRecoveryFullWithContainerAndArray(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	pendingExplicitBearer bool,
	pendingExplicitAuthHeaderOnly bool,
	pendingExplicitAuthArray pendingAuthArrayState,
	pendingSecretArray diagSecretArrayState,
	pendingCredContainer diagCredContainerState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int, pendingMeta diagPendingCollapseMeta) {
	return sanitizeSegmentWithMultilineRecoveryFullWithContainerAndArrayAndAuth(
		retainedRaw, segStart, segEnd, segLines, segEntryInLogfmt,
		hasPending, pendingRaw, pendingClean, pendingInPEM, pendingBearer, pendingBearerFold, pendingBearerFoldMin, pendingExplicitBearer, pendingExplicitAuthHeaderOnly, pendingExplicitAuthArray,
		pendingSecretArray, pendingCredContainer, pendingQuotedSecret, diagOpenQuoteNone, pendingLogfmt, pendingSuppress,
		quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
	)
}

func sanitizeSegmentWithMultilineRecoveryFullWithContainerAndArrayAndAuth(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	pendingExplicitBearer bool,
	pendingExplicitAuthHeaderOnly bool,
	pendingExplicitAuthArray pendingAuthArrayState,
	pendingSecretArray diagSecretArrayState,
	pendingCredContainer diagCredContainerState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingAuthQuote diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int, pendingMeta diagPendingCollapseMeta) {
	return sanitizeSegmentWithMultilineRecoveryFullWithContainerArrayAuthAndNonCred(
		retainedRaw, segStart, segEnd, segLines, segEntryInLogfmt,
		hasPending, pendingRaw, pendingClean, pendingInPEM, pendingBearer, pendingBearerFold, pendingBearerFoldMin, pendingExplicitBearer, pendingExplicitAuthHeaderOnly, pendingExplicitAuthArray,
		pendingSecretArray, pendingCredContainer, diagNonCredJSONState{}, pendingQuotedSecret, pendingAuthQuote, pendingLogfmt, pendingSuppress,
		quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
	)
}

func sanitizeSegmentWithMultilineRecoveryFullWithContainerArrayAuthAndNonCred(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	pendingExplicitBearer bool,
	pendingExplicitAuthHeaderOnly bool,
	pendingExplicitAuthArray pendingAuthArrayState,
	pendingSecretArray diagSecretArrayState,
	pendingCredContainer diagCredContainerState,
	pendingNonCredJSON diagNonCredJSONState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingAuthQuote diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int, pendingMeta diagPendingCollapseMeta) {
	return sanitizeSegmentWithMultilineRecoveryFullWithSegNonCred(
		retainedRaw, segStart, segEnd, segLines, segEntryInLogfmt, diagNonCredJSONState{},
		hasPending, pendingRaw, pendingClean, pendingInPEM, pendingBearer, pendingBearerFold, pendingBearerFoldMin, pendingExplicitBearer, pendingExplicitAuthHeaderOnly, pendingExplicitAuthArray,
		pendingSecretArray, pendingCredContainer, pendingNonCredJSON, pendingQuotedSecret, pendingAuthQuote, pendingLogfmt, pendingSuppress,
		quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
	)
}

func sanitizeSegmentWithMultilineRecoveryFullWithSegNonCred(
	retainedRaw string,
	segStart, segEnd int,
	segLines []diagRawLineEntry,
	segEntryInLogfmt bool,
	segEntryNonCredJSON diagNonCredJSONState,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	pendingInPEM bool,
	pendingBearer bool,
	pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	pendingExplicitBearer bool,
	pendingExplicitAuthHeaderOnly bool,
	pendingExplicitAuthArray pendingAuthArrayState,
	pendingSecretArray diagSecretArrayState,
	pendingCredContainer diagCredContainerState,
	pendingNonCredJSON diagNonCredJSONState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingAuthQuote diagOpenQuoteKind,
	pendingLogfmt bool,
	pendingSuppress bool,
	quoteBarriers []diagQuoteBarrier,
	retainedMeta []diagRetainedLineMeta,
	preparedSecrets, multilineSecrets, redactedExporterForms []string,
) (cleanSeg string, rebuiltPending string, pendingHandled bool, pendingCrossesFromRetained bool, outBarriers []diagQuoteBarrier, outMeta []diagRetainedLineMeta, lastMatchedSegLineIdx int, lineMetaIdx []int, pendingMeta diagPendingCollapseMeta) {
	fallback := func() (string, string, bool, bool, []diagQuoteBarrier, []diagRetainedLineMeta, int, []int, diagPendingCollapseMeta) {
		if segEnd <= segStart {
			return "", pendingClean, false, false, nil, nil, -1, nil, diagPendingCollapseMeta{}
		}
		seg := retainedRaw[segStart:segEnd]
		relBarriers := extractRelativeDiagQuoteBarriers(quoteBarriers, segStart, segEnd)
		singlePrepared := extractSingleLinePreparedSecrets(preparedSecrets)
		relBarriers = injectSingleLineQuoteSecretUnknownBarriers(seg, relBarriers, segEntryInLogfmt, preparedSecrets, singlePrepared, redactedExporterForms)
		var segMeta []diagRetainedLineMeta
		for _, m := range retainedMeta {
			if int(m.cleanStart) >= segStart && int(m.cleanEnd) <= segEnd {
				segMeta = append(segMeta, m)
			} else if int(m.cleanStart) >= segEnd {
				break
			}
		}
		var outStr string
		var mappedBarriers []diagQuoteBarrier
		var outSegMeta []diagRetainedLineMeta
		if len(segMeta) > 0 {
			inIdx := make([]int, len(segMeta))
			for i := range inIdx {
				inIdx[i] = i
			}
			outStr, mappedBarriers, outSegMeta, _ = sanitizeRetainedSegmentWithTypedQuoteBarriersAndMetaWithNonCred(
				seg,
				relBarriers,
				segStart,
				segMeta,
				inIdx,
				segEntryInLogfmt,
				segEntryNonCredJSON,
				preparedSecrets,
				redactedExporterForms,
			)
		} else {
			outStr, mappedBarriers = sanitizeRetainedSegmentWithTypedQuoteBarriersMappedWithNonCred(
				seg,
				relBarriers,
				segEntryInLogfmt,
				segEntryNonCredJSON,
				preparedSecrets,
				redactedExporterForms,
			)
			outSegMeta = buildPlainRetainedLineMeta(segStart, outStr)
		}
		outPending := pendingClean
		pendHandled := false
		var pendMeta diagPendingCollapseMeta
		if hasPending && segEndsUnknownAtEOF(outStr, mappedBarriers) {
			pendMeta.prevBarrier = true
			pendMeta.prevBarrierKnown = false
			if !pendingInPEM && !pendingSuppress && !pendingBearer && !pendingBearerFold &&
				!pendingCredContainer.active && !pendingSecretArray.active() && !pendingSecretArray.hasTopPendingColon() &&
				pendingQuotedSecret == diagOpenQuoteNone && pendingAuthQuote == diagOpenQuoteNone {
				if sanPending, ok := reSanitizePendingAfterUnknownEOF(pendingRaw, preparedSecrets, redactedExporterForms); ok {
					outPending = sanPending
					pendHandled = true
				}
			}
		}
		return outStr, outPending, pendHandled, false, mappedBarriers, outSegMeta, -1, nil, pendMeta
	}

	singlePreparedSecrets := extractSingleLinePreparedSecrets(preparedSecrets)
	hasCPrefSecret := func(cPref string) bool {
		if cPref == "" {
			return false
		}
		return len(collectLiteralSecretSpans(cPref, singlePreparedSecrets)) > 0 ||
			len(collectExporterIDSpans(cPref, redactedExporterForms)) > 0
	}
	segHasCPrefSecret := false
	for _, ent := range segLines {
		if !ent.suppress && !ent.collapsedIntoNext && !ent.fromRetained &&
			ent.collapsedPrefixLen > 0 && ent.collapsedPrefixLen <= len(ent.cleanLine) &&
			hasCPrefSecret(ent.cleanLine[:ent.collapsedPrefixLen]) {
			segHasCPrefSecret = true
			break
		}
	}

	firstCleanStart := segEnd
	if len(segLines) > 0 && segLines[0].cleanStart >= segStart && segLines[0].cleanStart <= segEnd {
		firstCleanStart = segLines[0].cleanStart
	}
	if (len(multilineSecrets) == 0 && !segHasCPrefSecret) || (len(segLines) == 0 && (!hasPending || firstCleanStart <= segStart)) {
		return fallback()
	}

	hasTrackedCleanLayout := false
	if len(segLines) > 0 {
		hasTrackedCleanLayout = true
		layoutCursor := firstCleanStart
		for _, ent := range segLines {
			if ent.suppress || ent.collapsedIntoNext {
				if ent.cleanStart < segStart || ent.cleanStart > segEnd {
					hasTrackedCleanLayout = false
					break
				}
				continue
			}
			if ent.cleanStart < layoutCursor || ent.cleanEnd <= ent.cleanStart || ent.cleanEnd > segEnd {
				hasTrackedCleanLayout = false
				break
			}
			layoutCursor = ent.cleanEnd
		}
	}

	var allLines []diagRawLineEntry
	var segIdxForAllLine []int
	segLineAllIdx := make([]int, len(segLines))
	qbIdx := 0
	for qbIdx < len(quoteBarriers) && quoteBarriers[qbIdx].pos <= segStart {
		qbIdx++
	}
	rmIdx := 0
	for rmIdx < len(retainedMeta) && int(retainedMeta[rmIdx].cleanStart) < segStart {
		rmIdx++
	}
	appendRetainedGapLines := func(gapStart, gapEnd int) {
		if gapStart >= gapEnd || gapStart < segStart || gapEnd > segEnd {
			return
		}
		gapRaw := retainedRaw[gapStart:gapEnd]
		for rel := 0; rel < len(gapRaw); {
			nl := strings.IndexByte(gapRaw[rel:], '\n')
			lineEndRel := len(gapRaw)
			nextRel := len(gapRaw)
			if nl >= 0 {
				lineEndRel = rel + nl
				nextRel = lineEndRel + 1
			}
			absStart := gapStart + rel
			absEnd := gapStart + nextRel
			barrierAfter := false
			barrierKnown := false
			barrierLogfmt := false
			var lineBarriersRel []diagQuoteBarrier
			for qbIdx < len(quoteBarriers) && quoteBarriers[qbIdx].pos <= absStart {
				qbIdx++
			}
			for qbIdx < len(quoteBarriers) && quoteBarriers[qbIdx].pos <= absEnd {
				br := quoteBarriers[qbIdx]
				if br.pos > absStart && br.pos < absEnd {
					lineBarriersRel = append(lineBarriersRel, diagQuoteBarrier{
						pos:               br.pos - absStart,
						enterLogfmtKnown:  br.enterLogfmtKnown,
						enterLogfmtQuoted: br.enterLogfmtQuoted,
					})
				} else if br.pos == absEnd && (br.pos < segEnd || hasPending) {
					barrierAfter = true
					barrierKnown = br.enterLogfmtKnown
					barrierLogfmt = br.enterLogfmtQuoted
				}
				qbIdx++
			}
			var lineInPEM, lineExitInPEM, lineExitLogfmtKnown, lineExitLogfmt bool
			var linePendQuote, lineExitQuote diagOpenQuoteKind
			var lineMinID, lineMaxID, linePEMOcc int32
			for rmIdx < len(retainedMeta) && int(retainedMeta[rmIdx].cleanStart) < absStart {
				rmIdx++
			}
			pLine := gapRaw[rel:lineEndRel]
			if rmIdx < len(retainedMeta) && int(retainedMeta[rmIdx].cleanStart) == absStart && int(retainedMeta[rmIdx].cleanEnd) == absEnd {
				lineInPEM = retainedMeta[rmIdx].inPEM
				lineExitInPEM = retainedMeta[rmIdx].exitInPEM
				linePendQuote = retainedMeta[rmIdx].pendQuote
				lineExitQuote = retainedMeta[rmIdx].exitQuote
				lineMinID = retainedMeta[rmIdx].minID
				lineMaxID = retainedMeta[rmIdx].maxID
				linePEMOcc = retainedMeta[rmIdx].pemMarkerOcc
				if !lineInPEM && linePendQuote == diagOpenQuoteNone && lineExitQuote == diagOpenQuoteNone &&
					!barrierAfter && len(lineBarriersRel) == 0 && !strings.Contains(pLine, "[REDACTED") {
					lineExitLogfmtKnown = retainedMeta[rmIdx].exitLogfmtKnown
					lineExitLogfmt = lineExitLogfmtKnown && retainedMeta[rmIdx].exitLogfmt
				}
				rmIdx++
			}
			segIdxForAllLine = append(segIdxForAllLine, -1)
			allLines = append(allLines, diagRawLineEntry{
				rawLine:            pLine,
				cleanLine:          pLine,
				metaMinID:          lineMinID,
				metaMaxID:          lineMaxID,
				pemMarkerOcc:       linePEMOcc,
				inPEM:              lineInPEM,
				exitInPEM:          lineExitInPEM,
				pendQuote:          linePendQuote,
				exitQuote:          lineExitQuote,
				quoteBarrierAfter:  barrierAfter,
				quoteBarrierKnown:  barrierKnown,
				quoteBarrierLogfmt: barrierLogfmt,
				quoteBarriersRel:   lineBarriersRel,
				fromRetained:       true,
				exitLogfmtKnown:    lineExitLogfmtKnown,
				exitLogfmt:         lineExitLogfmt,
			})
			rel = nextRel
		}
	}
	if firstCleanStart > segStart {
		appendRetainedGapLines(segStart, firstCleanStart)
	}
	if hasTrackedCleanLayout {
		cleanCursor := firstCleanStart
		for j, ent := range segLines {
			if ent.cleanStart > cleanCursor && ent.cleanStart <= segEnd {
				appendRetainedGapLines(cleanCursor, ent.cleanStart)
				cleanCursor = ent.cleanStart
			}
			segLineAllIdx[j] = len(allLines)
			segIdxForAllLine = append(segIdxForAllLine, j)
			allLines = append(allLines, ent)
			if !ent.suppress && !ent.collapsedIntoNext && ent.cleanEnd > cleanCursor && ent.cleanEnd <= segEnd {
				cleanCursor = ent.cleanEnd
			}
		}
		if cleanCursor < segEnd {
			appendRetainedGapLines(cleanCursor, segEnd)
		}
	} else {
		for j, ent := range segLines {
			segLineAllIdx[j] = len(allLines)
			segIdxForAllLine = append(segIdxForAllLine, j)
			allLines = append(allLines, ent)
		}
	}
	retainedCount := len(allLines)
	if hasPending {
		pendingLine := strings.TrimSuffix(pendingRaw, "\r")
		segIdxForAllLine = append(segIdxForAllLine, -1)
		allLines = append(allLines, diagRawLineEntry{
			rawLine:                    pendingLine,
			rawWithNL:                  pendingRaw,
			cleanLine:                  pendingClean,
			inPEM:                      pendingInPEM,
			pendBearer:                 pendingBearer,
			pendFold:                   pendingBearerFold,
			pendFoldMin:                pendingBearerFoldMin,
			pendExplicitBearer:         pendingExplicitBearer,
			pendExplicitAuthHeaderOnly: pendingExplicitAuthHeaderOnly,
			pendExplicitAuthArray:      pendingExplicitAuthArray,
			pendSecretArray:            pendingSecretArray,
			pendCredContainer:          pendingCredContainer,
			pendNonCredJSON:            pendingNonCredJSON,
			pendQuote:                  pendingQuotedSecret,
			pendAuthQuote:              pendingAuthQuote,
			pendLogfmt:                 pendingLogfmt,
			suppress:                   pendingSuppress,
		})
	}
	var normBuf strings.Builder
	lineStarts := make([]int, len(allLines))
	lineEnds := make([]int, len(allLines))
	for i, ent := range allLines {
		lineStarts[i] = normBuf.Len()
		normBuf.WriteString(ent.rawLine)
		if i < retainedCount || !hasPending {
			normBuf.WriteByte('\n')
		}
		lineEnds[i] = normBuf.Len()
	}
	normJoined := normBuf.String()
	mlSpans := mergeSortedDiagIntervals(collectLiteralSecretSpans(normJoined, multilineSecrets))
	cPrefTainted := make([]bool, len(allLines))
	cPrefSingleTainted := make([]bool, len(allLines))
	cPrefMultiTainted := make([]bool, len(allLines))
	anyCPrefTainted := false
	for k, ent := range allLines {
		if ent.suppress || ent.collapsedIntoNext || ent.fromRetained || ent.collapsedPrefixLen <= 0 || ent.collapsedPrefixLen > len(ent.cleanLine) {
			continue
		}
		if hasCPrefSecret(ent.cleanLine[:ent.collapsedPrefixLen]) {
			cPrefTainted[k] = true
			cPrefSingleTainted[k] = true
			anyCPrefTainted = true
		}
	}
	if len(mlSpans) == 0 && !anyCPrefTainted {
		return fallback()
	}

	extraByLine := make([][]diagSpan, len(allLines))
	crossesNext := make([]bool, len(allLines))
	lastMatchedSegIdx := -1
	lineCursor := 0
	for _, sp := range mlSpans {
		for lineCursor < len(allLines) && lineEnds[lineCursor] <= sp.start {
			lineCursor++
		}
		for j := lineCursor; j < len(allLines) && lineStarts[j] < sp.end; j++ {
			sOff := max(0, sp.start-lineStarts[j])
			eOff := min(len(allLines[j].rawLine), sp.end-lineStarts[j])
			if eOff > sOff {
				extraByLine[j] = append(extraByLine[j], diagSpan{
					start: sOff,
					end:   eOff,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
				if j < retainedCount && segIdxForAllLine[j] > lastMatchedSegIdx {
					lastMatchedSegIdx = segIdxForAllLine[j]
				}
			}
			if sp.end > lineEnds[j] {
				crossesNext[j] = true
			}
		}
		for lineCursor < len(allLines) && lineEnds[lineCursor] <= sp.end {
			lineCursor++
		}
	}

	diagSpansCoveredBy := func(applied, cur []diagSpan) bool {
		if len(cur) == 0 {
			return true
		}
		if len(applied) == 0 {
			return false
		}
		ai := 0
		for _, sp := range cur {
			for ai < len(applied) && applied[ai].end < sp.end {
				ai++
			}
			if ai >= len(applied) || applied[ai].start > sp.start || sp.end > applied[ai].end {
				return false
			}
		}
		return true
	}

	for k, ent := range allLines {
		if ent.suppress || ent.collapsedIntoNext || ent.fromRetained || ent.collapsedPrefixLen <= 0 || ent.collapsedPrefixLen > len(ent.cleanLine) {
			continue
		}
		for j := k - 1; j >= 0 && ((allLines[j].collapsedIntoNext && allLines[j].cleanStart == ent.cleanStart) || allLines[j].suppress); j-- {
			if allLines[j].collapsedIntoNext && allLines[j].collapsedPrefixContrib {
				hasUntrackedExtra := len(extraByLine[j]) > 0 && !diagSpansCoveredBy(allLines[j].collapsedAppliedSpans, extraByLine[j])
				hasUntrackedCross := crossesNext[j] && !allLines[j].collapsedAppliedCross
				if hasUntrackedExtra || hasUntrackedCross {
					cPrefTainted[k] = true
					cPrefMultiTainted[k] = true
					break
				}
			}
		}
	}

	rebuiltLines := make([]string, len(allLines))
	rebuiltLineBarriers := make([][]diagQuoteBarrier, len(allLines))
	rebuiltPEMOccs := make([]int32, len(allLines))
	for k, ent := range allLines {
		rebuiltPEMOccs[k] = ent.pemMarkerOcc
	}
	hasBarrierAtPos := func(barriers []diagQuoteBarrier, pos int) bool {
		for _, br := range barriers {
			if br.pos == pos {
				return true
			}
		}
		return false
	}
	attachTaintedPrefixAndBarrier := func(line string, barriers []diagQuoteBarrier, hadPrefSnap, snapKnown, snapQuoted bool) (string, []diagQuoteBarrier) {
		markerLen := leadingRedactedMarkerLen(line)
		if markerLen == 0 {
			shifted := make([]diagQuoteBarrier, len(barriers))
			for i, br := range barriers {
				shifted[i] = br
				shifted[i].pos += len("[REDACTED]")
			}
			barriers = shifted
			line = "[REDACTED]" + line
			markerLen = len("[REDACTED]")
		}
		if hadPrefSnap && !hasBarrierAtPos(barriers, markerLen) {
			barriers = appendDiagQuoteBarrierRelSorted(barriers, diagQuoteBarrier{
				pos:               markerLen,
				enterLogfmtKnown:  snapKnown,
				enterLogfmtQuoted: snapKnown && snapQuoted,
			})
		}
		return line, barriers
	}
	findKnownBarrierAtPos := func(barriers []diagQuoteBarrier, pos int) (bool, bool) {
		for _, br := range barriers {
			if br.pos == pos && br.enterLogfmtKnown {
				return br.enterLogfmtQuoted, true
			}
		}
		return false, false
	}
	reconcilePreservedLeadingBarrier := func(
		effEnt diagRawLineEntry,
		effExtra []diagSpan,
		tailClean string,
		tailBarriers []diagQuoteBarrier,
		tailMeta diagPreservedTailApplyMeta,
		hadInitRedactedPrefix bool,
		atRawLineStart bool,
		isCPrefUntrusted bool,
	) (string, []diagQuoteBarrier) {
		effEntryLogfmt, _ := computeEffEntryLogfmtWithFreshRecordCheck(effEnt.rawLine, effEnt.inPEM, effEnt.pendQuote, effEnt.pendLogfmt, !effEnt.trimmedTail)
		markerLen := leadingRedactedMarkerLen(tailClean)
		if markerLen == 0 {
			if isCPrefUntrusted {
				return attachTaintedPrefixAndBarrier(tailClean, tailBarriers, true, false, false)
			}
			return attachTaintedPrefixAndBarrier(tailClean, tailBarriers, true, true, effEntryLogfmt)
		}
		probeLeadExitWithSpans := func(probeSpans []diagSpan) (string, bool, bool, string) {
			clean, _, _, _, _, _, leadExit, hasLead, leadRaw := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansLeadAndExplicitBearerOpts(
				effEnt.rawLine,
				effEnt.inPEM,
				effEnt.pendBearer,
				effEnt.pendFold,
				effEnt.pendExplicitBearer,
				effEnt.pendExplicitAuthHeaderOnly,
				effEnt.pendExplicitAuthArray,
				effEnt.pendQuote,
				effEnt.pendLogfmt || effEnt.pendQuote == diagOpenQuoteEscapedLogfmt,
				preparedSecrets,
				redactedExporterForms,
				probeSpans,
				false,
				!effEnt.trimmedTail,
			)
			return clean, leadExit, hasLead, leadRaw
		}
		probeConsumesLeadingTailGap := func(probeClean, leadRaw string) bool {
			tailRest := tailClean[markerLen:]
			if tailRest == "" {
				return len(leadRaw) == len(effEnt.rawLine)
			}
			if len(effEnt.rawLine) > len(tailRest) && strings.HasSuffix(effEnt.rawLine, tailRest) {
				return len(leadRaw) == len(effEnt.rawLine)-len(tailRest)
			}
			if pLen := leadingRedactedMarkerLen(probeClean); pLen > 0 && probeClean[pLen:] == tailRest {
				return true
			}
			return false
		}
		exactKnown := true
		exactQuoted := effEntryLogfmt
		keepExisting := false
		switch markerLen {
		case len("[REDACTED]"), len("[REDACTED_PRIVATE_KEY]"):
			if isCPrefUntrusted {
				exactKnown = false
				exactQuoted = false
				break
			}
			_, hasKnownTail := findKnownBarrierAtPos(tailBarriers, markerLen)
			startPos := 0
			startKnown := true
			startQuoted := effEntryLogfmt
			if hadInitRedactedPrefix {
				startPos = leadingRedactedMarkerLen(effEnt.cleanLine)
				startQuoted, startKnown = findKnownBarrierAtPos(effEnt.quoteBarriersRel, startPos)
			}
			consumedEnd := -1
			if tailMeta.leadCleanValid && tailMeta.leadCleanEnd >= startPos && tailMeta.leadCleanEnd <= len(effEnt.cleanLine) {
				consumedEnd = tailMeta.leadCleanEnd
			} else if tailSuffix := tailClean[markerLen:]; tailSuffix == "" || strings.HasSuffix(effEnt.cleanLine[startPos:], tailSuffix) {
				consumedEnd = len(effEnt.cleanLine) - len(tailSuffix)
			}
			hasExplicitUnknownBarrierInRange := func(lo, hi int) bool {
				for _, br := range effEnt.quoteBarriersRel {
					if br.pos >= lo && br.pos <= hi && !br.enterLogfmtKnown {
						return true
					}
				}
				return false
			}
			if consumedEnd >= startPos {
				curPos := startPos
				curKnown := startKnown
				curQuoted := startQuoted
				for _, br := range effEnt.quoteBarriersRel {
					if br.pos >= startPos && br.pos <= consumedEnd && br.pos >= curPos {
						if !br.enterLogfmtKnown {
							curPos = br.pos
							curKnown = false
							curQuoted = false
							continue
						}
						curPos = br.pos
						curQuoted = br.enterLogfmtQuoted
						curKnown = true
					}
				}
				remaining := effEnt.cleanLine[curPos:consumedEnd]
				switch {
				case curKnown && !strings.Contains(remaining, "[REDACTED"):
					if remaining == "" {
						exactQuoted = curQuoted
					} else {
						exactQuoted = stepLogfmtQuotedSlice(remaining, curQuoted, curPos == 0 && !effEnt.trimmedTail)
					}
				case !effEnt.trimmedTail:
					probeSpans := effExtra
					usedFailClosedResolved := tailMeta.usedFailClosed && tailMeta.failClosedRawEnd > 0
					if usedFailClosedResolved {
						probeSpans = []diagSpan{{
							start: 0,
							end:   min(len(effEnt.rawLine), tailMeta.failClosedRawEnd),
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						}}
					}
					probeClean, leadExit, hasLead, leadRaw := probeLeadExitWithSpans(probeSpans)
					hasExplicitUnknownInGap := hasExplicitUnknownBarrierInRange(startPos, consumedEnd)
					verbatimAlignedPrefix := hadInitRedactedPrefix &&
						startPos > 0 &&
						!hasExplicitUnknownInGap &&
						!effEnt.inPEM &&
						!strings.Contains(remaining, "[REDACTED") &&
						len(effEnt.rawLine) >= consumedEnd &&
						effEnt.rawLine[:consumedEnd] == effEnt.cleanLine[:consumedEnd] &&
						((effEnt.cleanLine[consumedEnd:] == "" && len(effEnt.rawLine) == consumedEnd) ||
							(effEnt.cleanLine[consumedEnd:] != "" && effEnt.rawLine[consumedEnd:] == effEnt.cleanLine[consumedEnd:]))
					switch {
					case hasLead && !hasExplicitUnknownInGap && (usedFailClosedResolved || probeConsumesLeadingTailGap(probeClean, leadRaw)):
						exactQuoted = leadExit
					case hasKnownTail:
						keepExisting = true
					case verbatimAlignedPrefix:
						exactQuoted = stepLogfmtQuotedSlice(effEnt.cleanLine[:consumedEnd], effEntryLogfmt, atRawLineStart)
					default:
						// Untrimmed probe yielded no leading redaction covering the full gap
						// without bypassing an explicit unknown barrier, and no known barrier
						// or verbatim prefix explains the marker; fail closed.
						exactKnown = false
						exactQuoted = false
					}
				case hasKnownTail:
					keepExisting = true
				default:
					// Trimmed line lost prefix bytes and has no known barrier across its leading
					// or intermediate [REDACTED] marker. Only resolve via Round-1 rawLine probing
					// when effExtra is empty and the leading redaction in rawLine consumes all
					// bytes immediately preceding cleanRest; otherwise fail closed.
					resolved := false
					if len(effExtra) == 0 && hadInitRedactedPrefix && startPos > 0 && !strings.Contains(remaining, "[REDACTED") && !hasExplicitUnknownBarrierInRange(startPos, consumedEnd) {
						cleanRest := effEnt.cleanLine[startPos:]
						if cleanRest != "" && len(effEnt.rawLine) > len(cleanRest) && strings.HasSuffix(effEnt.rawLine, cleanRest) {
							rawPrefixLen := len(effEnt.rawLine) - len(cleanRest)
							if _, leadExit, hasLead, leadRaw := probeLeadExitWithSpans(nil); hasLead && len(leadRaw) == rawPrefixLen {
								exactQuoted = leadExit
								resolved = true
							}
						}
					}
					if !resolved {
						exactKnown = false
						exactQuoted = false
					}
				}
			} else {
				switch {
				case !effEnt.trimmedTail:
					probeClean, leadExit, hasLead, leadRaw := probeLeadExitWithSpans(effExtra)
					hasExplicitUnknownAtLead := hasExplicitUnknownBarrierInRange(startPos, len(effEnt.cleanLine))
					switch {
					case hasLead && !hasExplicitUnknownAtLead && probeConsumesLeadingTailGap(probeClean, leadRaw):
						exactQuoted = leadExit
					case hasKnownTail:
						keepExisting = true
					default:
						exactKnown = false
						exactQuoted = false
					}
				case hasKnownTail:
					keepExisting = true
				default:
					exactKnown = false
					exactQuoted = false
				}
			}
		}
		if !keepExisting {
			tailBarriers = appendDiagQuoteBarrierRelSorted(tailBarriers, diagQuoteBarrier{
				pos:               markerLen,
				enterLogfmtKnown:  exactKnown,
				enterLogfmtQuoted: exactKnown && exactQuoted,
			})
		}
		return tailClean, tailBarriers
	}

	prevVisibleCrossed := false
	crossChainActive := false
	crossChainLogfmt := false
	crossChainKnown := false
	computeChainLogfmtBeforeTrailingRedaction := func(lineClean string, lineBarriers []diagQuoteBarrier, effRaw string, trailStart, preservedPrefixLen int, entryLogfmt, entryKnown, atLineStart, opaqueRawFallback, canUseLeadExit bool, leadRaw string, leadExitKnown bool, pendQuote diagOpenQuoteKind) (bool, bool) {
		if !strings.Contains(lineClean, "[REDACTED") {
			if opaqueRawFallback || !entryKnown || lineClean == "" {
				return false, false
			}
			for _, br := range lineBarriers {
				if br.pos <= len(lineClean) && !br.enterLogfmtKnown {
					return false, false
				}
			}
			return stepLogfmtQuotedSlice(effRaw[:min(len(effRaw), trailStart)], entryLogfmt, atLineStart), true
		}
		visLen := len(lineClean)
		if strings.HasSuffix(lineClean, "[REDACTED]") {
			visLen -= len("[REDACTED]")
		} else if strings.HasSuffix(lineClean, "[REDACTED_PRIVATE_KEY]") {
			visLen -= len("[REDACTED_PRIVATE_KEY]")
		}
		visPrefix := lineClean[:max(0, visLen)]
		if len(visPrefix) < preservedPrefixLen || (len(visPrefix) <= preservedPrefixLen && trailStart > 0 && preservedPrefixLen <= len(lineClean) &&
			(strings.HasPrefix(lineClean[preservedPrefixLen:], "[REDACTED]") || strings.HasPrefix(lineClean[preservedPrefixLen:], "[REDACTED_PRIVATE_KEY]"))) {
			return false, false
		}
		curPos := 0
		curQuoted := entryLogfmt
		curKnown := entryKnown
		for _, br := range lineBarriers {
			if br.pos >= curPos && br.pos <= len(visPrefix) {
				if !br.enterLogfmtKnown {
					curKnown = false
					curQuoted = false
					curPos = br.pos
					continue
				}
				curPos = br.pos
				curQuoted = br.enterLogfmtQuoted
				curKnown = true
			}
		}
		rem := visPrefix[curPos:]
		if !curKnown {
			return false, false
		}
		if strings.Contains(rem, "[REDACTED") {
			leadMLen := leadingRedactedMarkerLen(visPrefix)
			leadRawLen := len(leadRaw)
			if canUseLeadExit && curPos == 0 && !opaqueRawFallback && atLineStart && leadExitKnown &&
				leadMLen > 0 && !strings.Contains(visPrefix[leadMLen:], "[REDACTED") &&
				leadRawLen > 0 && leadRawLen <= trailStart && trailStart <= len(effRaw) &&
				visPrefix[leadMLen:] == effRaw[leadRawLen:trailStart] {
				return stepLogfmtAfterLeadRaw(effRaw, pendQuote, entryLogfmt, true, leadRaw, visPrefix[leadMLen:])
			}
			return false, false
		}
		if opaqueRawFallback || !atLineStart || curPos != 0 || trailStart > len(effRaw) || visPrefix != effRaw[:trailStart] {
			return false, false
		}
		if rem == "" {
			return curQuoted, true
		}
		return stepLogfmtQuotedSlice(rem, curQuoted, true), true
	}
	rebuiltLeadExitKnown := make([]bool, len(allLines))
	rebuiltLeadExitLogfmt := make([]bool, len(allLines))
	rebuiltLeadRaw := make([]string, len(allLines))
	rebuiltHasLeadRaw := make([]bool, len(allLines))
	crossChainLeadKnown := make([]bool, len(allLines))
	for i := range crossChainLeadKnown {
		crossChainLeadKnown[i] = true
	}
	cPrefUntrustedByLine := make([]bool, len(allLines))
	cPrefCleanLen := make([]int, len(allLines))
	hiddenCrossChainTrusted := true
	isCleanOverlapCollapsedHead := func(idx int) bool {
		if idx < 0 || idx+1 >= len(allLines) || !crossesNext[idx] || (idx > 0 && crossesNext[idx-1]) {
			return false
		}
		h := allLines[idx]
		nextEnt := allLines[idx+1]
		cLen := nextEnt.collapsedPrefixLen
		if !h.collapsedIntoNext || !h.overlapPreserved || h.suppress || h.inPEM || h.trimmedTail || h.fromRetained ||
			h.pendQuote != diagOpenQuoteNone || h.exitQuote != diagOpenQuoteNone || h.pendLogfmt ||
			h.quoteBarrierAfter || len(h.quoteBarriersRel) > 0 ||
			cLen <= 0 || cLen > len(h.rawLine) || len(nextEnt.cleanLine) < cLen ||
			h.rawLine[:cLen] != nextEnt.cleanLine[:cLen] ||
			len(extraByLine[idx]) == 0 || extraByLine[idx][0].start != cLen ||
			strings.Contains(nextEnt.cleanLine[:cLen], "[REDACTED") {
			return false
		}
		for _, sp := range h.collapsedAppliedSpans {
			if sp.start < cLen {
				return false
			}
		}
		return true
	}
	hasQuoteOrSlash := func(s string) bool {
		return strings.IndexByte(s, '"') >= 0 || strings.IndexByte(s, '\\') >= 0
	}
	isCleanLegacyCollapsedLine := func(idx int, h diagRawLineEntry) bool {
		if !h.collapsedIntoNext || h.overlapPreserved || h.suppress || h.collapsedAppliedCross || len(h.collapsedAppliedSpans) > 0 || len(extraByLine[idx]) == 0 {
			return false
		}
		pos := 0
		for _, sp := range extraByLine[idx] {
			s := max(pos, min(sp.start, len(h.rawLine)))
			if s > pos && hasQuoteOrSlash(h.rawLine[pos:s]) {
				return false
			}
			if sp.end > pos {
				pos = min(sp.end, len(h.rawLine))
			}
		}
		return pos >= len(h.rawLine) || !hasQuoteOrSlash(h.rawLine[pos:])
	}
	isCleanHiddenCrossLine := func(idx int, h diagRawLineEntry) bool {
		if h.inPEM || h.trimmedTail || h.fromRetained ||
			(h.overlapPreserved && !isCleanOverlapCollapsedHead(idx)) ||
			(!h.overlapPreserved && h.collapsedIntoNext && !isCleanLegacyCollapsedLine(idx, h)) ||
			(h.suppress && h.collapsedIntoNext) ||
			h.pendQuote != diagOpenQuoteNone || h.pendLogfmt ||
			(h.quoteBarrierAfter && !h.quoteBarrierKnown) ||
			(h.suppress && !h.quoteBarrierAfter) {
			return false
		}
		for _, br := range h.quoteBarriersRel {
			if !br.enterLogfmtKnown {
				return false
			}
		}
		return true
	}
	prevSegLineExitKnown := segStart == 0
	prevSegLineExitLogfmt := prevSegLineExitKnown && segEntryInLogfmt
	updatePrevSegLineExit := func(ent diagRawLineEntry, cleanLine string, barriers []diagQuoteBarrier, crossing, isUntrusted, rewritten bool) {
		if crossing || isUntrusted || rewritten || ent.trimmedTail || ent.inPEM || ent.pendQuote != diagOpenQuoteNone || ent.exitQuote != diagOpenQuoteNone {
			prevSegLineExitKnown = false
			prevSegLineExitLogfmt = false
			return
		}
		if ent.fromRetained {
			if ent.exitLogfmtKnown && !ent.quoteBarrierAfter && len(barriers) == 0 && !strings.Contains(cleanLine, "[REDACTED") {
				prevSegLineExitKnown = true
				prevSegLineExitLogfmt = ent.exitLogfmt
			} else {
				prevSegLineExitKnown = false
				prevSegLineExitLogfmt = false
			}
			return
		}
		if ent.overlapPreserved {
			if ent.collapsedPrefixLen == 0 && !ent.quoteBarrierAfter && len(barriers) == 0 &&
				cleanLine == ent.rawLine && !strings.Contains(cleanLine, "[REDACTED") {
				prevSegLineExitKnown, prevSegLineExitLogfmt = stepLogfmtWithTypedBarriers(cleanLine, nil, prevSegLineExitKnown, prevSegLineExitLogfmt)
			} else {
				prevSegLineExitKnown = false
				prevSegLineExitLogfmt = false
			}
			return
		}
		if ent.quoteBarrierAfter {
			prevSegLineExitKnown = ent.quoteBarrierKnown
			prevSegLineExitLogfmt = ent.quoteBarrierKnown && ent.quoteBarrierLogfmt
			return
		}
		if len(barriers) == 0 && !strings.Contains(cleanLine, "[REDACTED") {
			prevSegLineExitKnown, prevSegLineExitLogfmt = stepLogfmtWithTypedBarriers(cleanLine, nil, prevSegLineExitKnown, prevSegLineExitLogfmt)
			return
		}
		prevSegLineExitKnown = false
		prevSegLineExitLogfmt = false
	}
	type segShortFoldDefer struct {
		lineIdx int
		token   string
	}
	var segDefers []segShortFoldDefer
	var segAuthDefers []segShortFoldDefer
	applySegDefers := func(defers *[]segShortFoldDefer, syncAuthDefers bool) {
		for _, d := range *defers {
			dk := d.lineIdx
			if allLines[dk].suppress || allLines[dk].collapsedIntoNext || d.token == "" {
				continue
			}
			oldLine := rebuiltLines[dk]
			oldNoCRLen := len(oldLine)
			if oldNoCRLen > 0 && oldLine[oldNoCRLen-1] == '\r' {
				oldNoCRLen--
			}
			if tokStart, tokEnd, ok := matchDiagDeferTokenEnd(oldLine, 0, oldNoCRLen, d.token); ok {
				repl := replaceDeferTokenPreservingPEM(d.token)
				delta := len(repl) - (tokEnd - tokStart)
				rebuiltLines[dk] = oldLine[:tokStart] + repl + oldLine[tokEnd:]
				for bi := range rebuiltLineBarriers[dk] {
					if rebuiltLineBarriers[dk][bi].pos >= tokEnd {
						rebuiltLineBarriers[dk][bi].pos += delta
					} else if rebuiltLineBarriers[dk][bi].pos > tokStart {
						rebuiltLineBarriers[dk][bi].pos = tokStart + len(repl)
					}
				}
				if syncAuthDefers {
					for ai := range segAuthDefers {
						if segAuthDefers[ai].lineIdx == dk && segAuthDefers[ai].token != "" {
							tok := segAuthDefers[ai].token
							if aStart, aEnd, aOK := matchDiagDeferTokenEnd(tok, 0, len(tok), d.token); aOK {
								segAuthDefers[ai].token = tok[:aStart] + repl + tok[aEnd:]
							}
						}
					}
				}
			}
		}
		*defers = nil
	}
	updatePassthroughDefers := func(k int, ent, effEnt diagRawLineEntry) {
		allowFresh := !effEnt.trimmedTail
		freshRec := allowFresh && isFreshDiagStructuredRecordLine(effEnt.rawLine)
		if len(segAuthDefers) > 0 && doesLineCloseAuthQuote(effEnt.rawLine, effEnt.inPEM, ent.pendAuthQuote, allowFresh) {
			applySegDefers(&segAuthDefers, false)
		} else if ent.pendAuthQuote == diagOpenQuoteNone || freshRec {
			segAuthDefers = nil
		}
		if k < retainedCount && ent.deferAuthFoldTok != "" {
			segAuthDefers = append(segAuthDefers, segShortFoldDefer{lineIdx: k, token: ent.deferAuthFoldTok})
		}
		if len(segDefers) > 0 && !effEnt.inPEM && ent.pendFold && !freshRec &&
			doesLineResolveBearerShortFold(effEnt.rawLine, ent.pendFoldMin, ent.pendExplicitBearer) {
			applySegDefers(&segDefers, true)
		} else if k < retainedCount && !ent.continuedShortFold {
			segDefers = nil
		}
		if k < retainedCount && ent.deferShortFoldTok != "" && ent.resolvedShortFoldEnd == 0 {
			segDefers = append(segDefers, segShortFoldDefer{lineIdx: k, token: ent.deferShortFoldTok})
		}
	}
	hasRebuiltCredCont := false
	var curRebuiltCredCont diagCredContainerState
	hasRebuiltNonCred := false
	var curRebuiltNonCred diagNonCredJSONState
	crossNonCredActive := false
	var crossNonCredEntry diagNonCredJSONState
	crossCollapsedLine := ""
	pendingRebuiltCredCont := false
	for k, ent := range allLines {
		if ent.suppress || ent.collapsedIntoNext {
			if hasRebuiltCredCont && !curRebuiltCredCont.active && !ent.pendCredContainer.active {
				hasRebuiltCredCont = false
			}
			if hasRebuiltNonCred {
				if ent.suppress && curRebuiltNonCred.active {
					if !curRebuiltNonCred.inString {
						curRebuiltNonCred.reset()
					} else {
						pemCheck := ent.rawLine
						if strings.Contains(pemCheck, "-----") {
							if endLoc := reDiagPEMEnd.FindStringIndex(pemCheck); endLoc != nil {
								pemCheck = pemCheck[:endLoc[1]]
							}
						}
						if findClosingDoubleQuoteOnLine(pemCheck) >= 0 {
							curRebuiltNonCred.reset()
						}
					}
				}
				if !curRebuiltNonCred.active && !ent.pendNonCredJSON.active {
					hasRebuiltNonCred = false
				}
			}
			if !crossesNext[k] {
				crossNonCredActive = false
				crossCollapsedLine = ""
			}
			if k < retainedCount && !ent.continuedShortFold {
				segDefers = nil
			}
			if k < retainedCount && ent.pendAuthQuote == diagOpenQuoteNone {
				segAuthDefers = nil
			}
			rebuiltLines[k] = ""
			prevVisibleCrossed = prevVisibleCrossed && crossesNext[k]
			if !crossesNext[k] {
				crossChainActive = false
				crossChainKnown = false
				hiddenCrossChainTrusted = true
			} else {
				hiddenCrossChainTrusted = hiddenCrossChainTrusted && isCleanHiddenCrossLine(k, ent) && ent.exitQuote == diagOpenQuoteNone
			}
			if !ent.collapsedIntoNext {
				if !crossesNext[k] && ent.quoteBarrierAfter {
					prevSegLineExitKnown = ent.quoteBarrierKnown
					prevSegLineExitLogfmt = ent.quoteBarrierKnown && ent.quoteBarrierLogfmt
				} else {
					prevSegLineExitKnown = false
					prevSegLineExitLogfmt = false
				}
			} else if !crossesNext[k] || !isCleanHiddenCrossLine(k, ent) || ent.exitQuote != diagOpenQuoteNone {
				prevSegLineExitKnown = false
				prevSegLineExitLogfmt = false
				hiddenCrossChainTrusted = false
			}
			continue
		}
		needCredContRebuild := hasRebuiltCredCont && curRebuiltCredCont != ent.pendCredContainer
		canRebuildNonCred := !ent.fromRetained && !ent.trimmedTail && !ent.overlapPreserved
		needNonCredRebuild := hasRebuiltNonCred && canRebuildNonCred && !diagNonCredJSONEqual(curRebuiltNonCred, ent.pendNonCredJSON)
		needStateRebuild := needCredContRebuild || needNonCredRebuild
		if !cPrefTainted[k] && len(extraByLine[k]) == 0 && !needStateRebuild {
			hasRebuiltCredCont = false
			hasRebuiltNonCred = false
			crossNonCredActive = false
			crossCollapsedLine = ""
			rebuiltLines[k] = ent.cleanLine
			rebuiltLineBarriers[k] = ent.quoteBarriersRel
			updatePassthroughDefers(k, ent, ent)
			prevVisibleCrossed = false
			crossChainActive = false
			crossChainKnown = false
			hiddenCrossChainTrusted = true
			updatePrevSegLineExit(ent, rebuiltLines[k], rebuiltLineBarriers[k], false, false, false)
			continue
		}
		if needStateRebuild {
			if k < retainedCount && segIdxForAllLine[k] > lastMatchedSegIdx {
				lastMatchedSegIdx = segIdxForAllLine[k]
			}
			if needCredContRebuild && hasPending && k == retainedCount {
				pendingRebuiltCredCont = true
			}
		}
		effEnt := ent
		effExtra := extraByLine[k]
		if effEnt.inPEM && (effEnt.trimmedTail || effEnt.overlapPreserved) {
			if effPEMLine, effPEMOff, effPEMExited := effectiveNonPEMDiagLine(effEnt.rawLine, true); effPEMExited && effPEMOff > 0 {
				effEnt.rawLine = effPEMLine
				effEnt.inPEM = false
				effExtra = shiftDiagSpansByOffset(effExtra, effPEMOff)
				if !cPrefTainted[k] && len(effExtra) == 0 && !needStateRebuild {
					hasRebuiltCredCont = false
					hasRebuiltNonCred = false
					crossNonCredActive = false
					crossCollapsedLine = ""
					rebuiltLines[k] = effEnt.cleanLine
					rebuiltLineBarriers[k] = effEnt.quoteBarriersRel
					updatePassthroughDefers(k, ent, effEnt)
					prevVisibleCrossed = false
					crossChainActive = false
					crossChainKnown = false
					hiddenCrossChainTrusted = true
					updatePrevSegLineExit(effEnt, rebuiltLines[k], rebuiltLineBarriers[k], false, false, false)
					continue
				}
			}
		}
		collapseFromPrev := prevVisibleCrossed
		collapseIntoNext := crossesNext[k]
		preferExtraCredOverPEM := collapseFromPrev || collapseIntoNext
		entryNonCredAtLine := effEnt.pendNonCredJSON
		if hasRebuiltNonCred {
			entryNonCredAtLine = curRebuiltNonCred
		}
		var hadInitRedactedPrefix bool
		cPrefUntrusted := false
		var sanitizedCPref string
		var sanitizedPrefBarriers []diagQuoteBarrier
		cPrefExitLogfmt := false
		prependSanitizedCPref := func(tailLine string, tailBarriers []diagQuoteBarrier) (string, []diagQuoteBarrier) {
			if sanitizedCPref == "" {
				return tailLine, tailBarriers
			}
			merged := slices.Clone(sanitizedPrefBarriers)
			for _, br := range tailBarriers {
				merged = appendDiagQuoteBarrierRelSorted(merged, diagQuoteBarrier{
					pos:               len(sanitizedCPref) + br.pos,
					enterLogfmtKnown:  br.enterLogfmtKnown,
					enterLogfmtQuoted: br.enterLogfmtQuoted,
				})
			}
			return sanitizedCPref + tailLine, merged
		}
		skipToCrossUpdate := false
		if cPrefTainted[k] {
			cPrefLen := ent.collapsedPrefixLen
			cPref := ent.cleanLine[:cPrefLen]
			prefixBarriers, rawTailBarriers, hasPrefSnap, prefSnapKnown, _ := splitCollapsedPrefixBarriers(ent.quoteBarriersRel, cPrefLen)
			hasUnknownPrefBarrier := false
			for _, br := range prefixBarriers {
				if !br.enterLogfmtKnown {
					hasUnknownPrefBarrier = true
					break
				}
			}
			cPrefEntryKnown, cPrefEntryLogfmt := prevSegLineExitKnown, prevSegLineExitLogfmt
			if isFreshDiagStructuredRecordLine(cPref) {
				cPrefEntryKnown = true
				cPrefEntryLogfmt = false
			}
			cPrefHasQuote := strings.IndexByte(cPref, '"') >= 0
			mPrefLeadLen := leadingRedactedMarkerLen(cPref)
			mTailLeadLen := leadingRedactedMarkerLen(ent.cleanLine[cPrefLen:])
			tailBarriersAllowCPref := len(rawTailBarriers) == 0 ||
				(!effEnt.trimmedTail &&
					mTailLeadLen > 0 &&
					len(rawTailBarriers) == 1 &&
					rawTailBarriers[0].pos == mTailLeadLen &&
					rawTailBarriers[0].enterLogfmtKnown)
			hiddenCrossChainAllowsCPref := k == 0 ||
				(!allLines[k-1].collapsedIntoNext && (!crossesNext[k-1] || !allLines[k-1].suppress)) ||
				hiddenCrossChainTrusted
			canSanitizeCPref := cPrefSingleTainted[k] &&
				!cPrefMultiTainted[k] &&
				cPrefHasQuote &&
				effEnt.pendQuote == diagOpenQuoteNone &&
				effEnt.pendAuthQuote == diagOpenQuoteNone &&
				tailBarriersAllowCPref &&
				hiddenCrossChainAllowsCPref &&
				!effEnt.trimmedTail &&
				!effEnt.fromRetained &&
				!hasUnknownPrefBarrier &&
				!hasPrefSnap &&
				len(prefixBarriers) == 0 &&
				mPrefLeadLen == 0 &&
				(len(effExtra) > 0 || leadingRedactedMarkerLen(ent.cleanLine[cPrefLen:]) > 0) &&
				cPrefEntryKnown &&
				!strings.Contains(cPref, "[REDACTED")
			if canSanitizeCPref {
				cPrefSpans := mergeDiagRedactionSpans(collectSegmentSpansWithTypedQuoteBarriers(
					cPref+"\n", nil, cPrefEntryLogfmt, preparedSecrets, redactedExporterForms,
				))
				// Passing positions=nil produces nil mapped barriers; quote/validity parity is verified directly below.
				cleanCPrefNL, _, _, _ := applyDiagRedactionMergedSpansWithTypedMeta(
					cPref+"\n", cPrefSpans, nil, 0, nil, nil, 1,
				)
				cleanCPref := strings.TrimSuffix(cleanCPrefNL, "\n")
				rawExitKnown, rawExitLogfmt := stepLogfmtQuotedSliceWithValidity(cPref, cPrefEntryLogfmt, true)
				cleanExitKnown, cleanExitLogfmt := stepLogfmtQuotedSliceWithValidity(cleanCPref, cPrefEntryLogfmt, true)
				if !rawExitKnown || !cleanExitKnown || cleanExitLogfmt != rawExitLogfmt ||
					cPrefSpansAlterLogfmtQuoteState(cPref, cPrefSpans) ||
					len(cPrefSpans) == 0 {
					canSanitizeCPref = false
				} else {
					sanitizedCPref = cleanCPref
					sanitizedPrefBarriers = nil
					cPrefExitLogfmt = cleanExitLogfmt
					cPrefCleanLen[k] = len(cleanCPref)
					effEnt.pendLogfmt = cPrefExitLogfmt
				}
			}
			cPrefUntrusted = effEnt.pendQuote != diagOpenQuoteNone ||
				(!canSanitizeCPref && effEnt.pendLogfmt) ||
				!tailBarriersAllowCPref ||
				(len(rawTailBarriers) > 0 && sanitizedCPref == "") ||
				hasUnknownPrefBarrier ||
				(hasPrefSnap && !prefSnapKnown) ||
				(!canSanitizeCPref && cPrefSingleTainted[k] && cPrefHasQuote)
			cPrefUntrustedByLine[k] = cPrefUntrusted
			dropStaleTailLeadBarrier := sanitizedCPref != "" && tailBarriersAllowCPref && mTailLeadLen > 0 &&
				len(rawTailBarriers) == 1 && rawTailBarriers[0].pos == mTailLeadLen &&
				(effEnt.overlapPreserved || len(effExtra) > 0)
			var tailBarriers []diagQuoteBarrier
			for _, br := range rawTailBarriers {
				if br.pos > 0 {
					if dropStaleTailLeadBarrier && br.pos == mTailLeadLen {
						continue
					}
					if cPrefUntrusted {
						br.enterLogfmtKnown = false
						br.enterLogfmtQuoted = false
					}
					tailBarriers = append(tailBarriers, br)
				}
			}
			effEnt.cleanLine = ent.cleanLine[cPrefLen:]
			effEnt.collapsedPrefixLen = 0
			effEnt.quoteBarriersRel = tailBarriers
			initMarkerLen := leadingRedactedMarkerLen(effEnt.cleanLine)
			hadInitRedactedPrefix = initMarkerLen > 0
			if len(effExtra) == 0 && !needCredContRebuild && (effEnt.trimmedTail || effEnt.overlapPreserved || !hadInitRedactedPrefix) {
				emptyMeta := diagPreservedTailApplyMeta{leadCleanValid: initMarkerLen > 0, leadCleanEnd: initMarkerLen}
				tailLine, tailBarriersOut := reconcilePreservedLeadingBarrier(effEnt, nil, effEnt.cleanLine, effEnt.quoteBarriersRel, emptyMeta, hadInitRedactedPrefix, false, cPrefUntrusted)
				rebuiltLines[k], rebuiltLineBarriers[k] = prependSanitizedCPref(tailLine, tailBarriersOut)
				skipToCrossUpdate = true
			}
		}
		prevSuppressedKnown := k > 0 && allLines[k-1].suppress && allLines[k-1].quoteBarrierAfter && allLines[k-1].quoteBarrierKnown && !allLines[k-1].trimmedTail && !allLines[k-1].fromRetained
		prevCollapsedTrusted := k > 0 && allLines[k-1].collapsedIntoNext && hiddenCrossChainTrusted && cPrefTainted[k] && !cPrefUntrusted
		hasUnverifiedPrevCross := (collapseFromPrev && !crossChainKnown) ||
			((!collapseFromPrev || !crossChainActive) && k > 0 && crossesNext[k-1] && !prevSuppressedKnown && !prevCollapsedTrusted)
		hiddenCrossChainTrusted = true
		if !skipToCrossUpdate {
			if len(effExtra) > 0 && effExtra[0].start == 0 && (cPrefUntrusted || hasUnverifiedPrevCross) {
				crossChainLeadKnown[k] = false
			}
			switch {
			case effEnt.trimmedTail || effEnt.overlapPreserved:
				if cPrefLen := effEnt.collapsedPrefixLen; cPrefLen > 0 && cPrefLen <= len(effEnt.cleanLine) {
					preservedCPref := effEnt.cleanLine[:cPrefLen]
					prefixBarriers, tailBarriers, _, _, _ := splitCollapsedPrefixBarriers(effEnt.quoteBarriersRel, cPrefLen)
					tailEnt := effEnt
					tailEnt.cleanLine = effEnt.cleanLine[cPrefLen:]
					tailEnt.collapsedPrefixLen = 0
					tailEnt.quoteBarriersRel = tailBarriers
					tailClean, mappedTailBarriers := applyExtraSpansToPreservedTailWithBarriers(tailEnt, effExtra)
					rebuiltLines[k] = preservedCPref + tailClean
					mergedBarriers := prefixBarriers
					for _, br := range mappedTailBarriers {
						mergedBarriers = appendDiagQuoteBarrierRelSorted(mergedBarriers, diagQuoteBarrier{
							pos:               cPrefLen + br.pos,
							enterLogfmtKnown:  br.enterLogfmtKnown,
							enterLogfmtQuoted: br.enterLogfmtQuoted,
						})
					}
					rebuiltLineBarriers[k] = mergedBarriers
				} else {
					tailClean, tailBarriers, tailMeta := applyExtraSpansToPreservedTailWithBarriersMeta(effEnt, effExtra)
					hasMappedLeadBarrier := false
					if mLen := leadingRedactedMarkerLen(tailClean); mLen > 0 {
						_, hasMappedLeadBarrier = findKnownBarrierAtPos(tailBarriers, mLen)
					}
					if cPrefTainted[k] || (len(effExtra) > 0 && hasMappedLeadBarrier) {
						initHadRedacted := hadInitRedactedPrefix
						if !cPrefTainted[k] {
							initHadRedacted = leadingRedactedMarkerLen(effEnt.cleanLine) > 0
						}
						tailClean, tailBarriers = reconcilePreservedLeadingBarrier(effEnt, effExtra, tailClean, tailBarriers, tailMeta, initHadRedacted, !cPrefTainted[k] && ent.collapsedPrefixLen == 0, cPrefUntrusted)
					}
					rebuiltLines[k], rebuiltLineBarriers[k] = prependSanitizedCPref(tailClean, tailBarriers)
				}
				if needCredContRebuild && curRebuiltCredCont.active {
					contSpans, _, _, nextCont, _ := collectStructuralCredentialSpansCoreWithCarry(
						rebuiltLines[k], false, true, false, diagSecretArrayState{}, curRebuiltCredCont, !effEnt.trimmedTail, false, nil, diagNonCredJSONState{}, false, nil,
					)
					if len(contSpans) > 0 {
						rebuiltLines[k], rebuiltLineBarriers[k] = applyDiagRedactionSpansWithTypedMappedPositions(rebuiltLines[k], mergeDiagRedactionSpans(contSpans), rebuiltLineBarriers[k])
					}
					curRebuiltCredCont = nextCont
					hasRebuiltCredCont = true
				} else {
					hasRebuiltCredCont = false
				}
				hasRebuiltNonCred = false
			case effEnt.fromRetained:
				if effEnt.pemMarkerOcc > 0 && len(effExtra) > 0 {
					oneMeta := []diagRetainedLineMeta{{
						cleanStart:   0,
						cleanEnd:     int32(len(effEnt.cleanLine)),
						pemMarkerOcc: effEnt.pemMarkerOcc,
					}}
					var outOneMeta []diagRetainedLineMeta
					rebuiltLines[k], rebuiltLineBarriers[k], outOneMeta, _ = applyDiagRedactionSpansWithTypedMeta(effEnt.cleanLine, effExtra, effEnt.quoteBarriersRel, 0, oneMeta, nil)
					if len(outOneMeta) > 0 {
						rebuiltPEMOccs[k] = outOneMeta[0].pemMarkerOcc
					}
				} else {
					rebuiltLines[k], rebuiltLineBarriers[k] = applyDiagRedactionSpansWithTypedMappedPositions(effEnt.cleanLine, effExtra, effEnt.quoteBarriersRel)
				}
				if needCredContRebuild && curRebuiltCredCont.active {
					contSpans, _, _, nextCont, _ := collectStructuralCredentialSpansCoreWithCarry(
						rebuiltLines[k], false, true, false, diagSecretArrayState{}, curRebuiltCredCont, true, false, nil, diagNonCredJSONState{}, false, nil,
					)
					if len(contSpans) > 0 {
						rebuiltLines[k], rebuiltLineBarriers[k] = applyDiagRedactionSpansWithTypedMappedPositions(rebuiltLines[k], mergeDiagRedactionSpans(contSpans), rebuiltLineBarriers[k])
					}
					curRebuiltCredCont = nextCont
					hasRebuiltCredCont = true
				} else {
					hasRebuiltCredCont = false
				}
				hasRebuiltNonCred = false
			default:
				var preservedCPref string
				var prefixBarriers []diagQuoteBarrier
				normBarriers := effEnt.quoteBarriersRel
				if !cPrefTainted[k] && effEnt.collapsedPrefixLen > 0 && effEnt.collapsedPrefixLen <= len(effEnt.cleanLine) {
					preservedCPref = effEnt.cleanLine[:effEnt.collapsedPrefixLen]
					prefixBarriers, normBarriers, _, _, _ = splitCollapsedPrefixBarriers(effEnt.quoteBarriersRel, effEnt.collapsedPrefixLen)
				}
				pendQuoteForBuild := effEnt.pendQuote
				pendAuthQuoteForBuild := effEnt.pendAuthQuote
				pendLogfmtForBuild := effEnt.pendLogfmt || effEnt.pendQuote == diagOpenQuoteEscapedLogfmt || effEnt.pendAuthQuote == diagOpenQuoteEscapedLogfmt
				pendCredContForBuild := effEnt.pendCredContainer
				if hasRebuiltCredCont {
					pendCredContForBuild = curRebuiltCredCont
				}
				pendNonCredForBuild := effEnt.pendNonCredJSON
				if hasRebuiltNonCred {
					if effEnt.pendNonCredJSON.topEffCred() && curRebuiltNonCred.active && !curRebuiltNonCred.topEffCred() {
						pendNonCredForBuild = diagNonCredJSONState{}
					} else {
						pendNonCredForBuild = curRebuiltNonCred
					}
				}
				if cPrefUntrusted {
					pendQuoteForBuild = diagOpenQuoteNone
					pendAuthQuoteForBuild = diagOpenQuoteNone
					pendLogfmtForBuild = false
					pendNonCredForBuild = diagNonCredJSONState{}
				} else if collapseFromPrev || pendCredContForBuild.active {
					pendNonCredForBuild = diagNonCredJSONState{}
				}
				if !cPrefUntrusted && crossChainActive && collapseFromPrev && !cPrefTainted[k] && len(effExtra) > 0 && effExtra[0].start == 0 {
					pendLogfmtForBuild = crossChainLogfmt
					crossChainLeadKnown[k] = crossChainKnown
				}
				appendResolvedFoldSpans := func(base []diagSpan, line string, rs, re int) []diagSpan {
					if re <= rs || rs < 0 || re > len(line) {
						return base
					}
					if strings.Contains(line[rs:re], "-----") {
						if pemSpans, _ := collectPEMLineSpans(line[rs:re]); len(pemSpans) > 0 {
							out := slices.Clone(base)
							cur := rs
							for _, pm := range pemSpans {
								pmStart := rs + pm.start
								pmEnd := rs + pm.end
								if pmStart > cur {
									gapEnd := pmStart
									for gapEnd > cur && isHorizontalOrVerticalSpace(line[gapEnd-1]) {
										gapEnd--
									}
									if gapEnd > cur {
										out = append(out, diagSpan{start: cur, end: gapEnd, kind: diagSpanCred, repl: "[REDACTED]"})
									}
								}
								if pmEnd > cur {
									cur = pmEnd
								}
							}
							if re > cur {
								gapStart := cur
								for gapStart < re && isHorizontalOrVerticalSpace(line[gapStart]) {
									gapStart++
								}
								if re > gapStart {
									out = append(out, diagSpan{start: gapStart, end: re, kind: diagSpanCred, repl: "[REDACTED]"})
								}
							}
							return out
						}
					}
					return append(slices.Clone(base), diagSpan{
						start: rs,
						end:   re,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
				callExtra := effExtra
				if !effEnt.fromRetained && ent.resolvedShortFoldEnd > ent.resolvedShortFoldStart {
					switch {
					case !effEnt.trimmedTail && effEnt.rawLine == ent.rawLine && ent.resolvedShortFoldEnd <= len(effEnt.rawLine):
						callExtra = appendResolvedFoldSpans(effExtra, effEnt.rawLine, ent.resolvedShortFoldStart, ent.resolvedShortFoldEnd)
					case effEnt.trimmedTail || effEnt.rawLine != ent.rawLine:
						trimOff := len(ent.rawLine) - len(effEnt.rawLine)
						if trimOff >= 0 && strings.HasSuffix(ent.rawLine, effEnt.rawLine) && ent.resolvedShortFoldEnd > trimOff {
							callExtra = appendResolvedFoldSpans(effExtra, effEnt.rawLine, max(0, ent.resolvedShortFoldStart-trimOff), ent.resolvedShortFoldEnd-trimOff)
						}
					}
				}
				var rebuiltPEMOcc int32
				rebuilt, _, _, rebuiltNextFold, _, rebuiltContinuedFold, rebuiltDeferFold, rebuiltResolvedFold, _, rebuiltNextAuthQuote, _, rebuiltNextCredCont, rebuiltNextNonCred, sup, leadExitLogfmt, hasLeadRedacted, leadRaw, rebuiltAuthClosed, rebuiltDeferAuthTok, _ := sanitizePEMLineDetailedWithPEMOcc(
					effEnt.rawLine,
					effEnt.inPEM,
					effEnt.pendBearer,
					effEnt.pendFold,
					effEnt.pendFoldMin,
					effEnt.pendExplicitBearer,
					effEnt.pendExplicitAuthHeaderOnly,
					effEnt.pendExplicitAuthArray,
					effEnt.pendSecretArray,
					pendCredContForBuild,
					pendNonCredForBuild,
					pendQuoteForBuild,
					pendAuthQuoteForBuild,
					pendLogfmtForBuild,
					preparedSecrets,
					redactedExporterForms,
					callExtra,
					preferExtraCredOverPEM,
					!effEnt.trimmedTail,
					true,
					true,
					&rebuiltPEMOcc,
				)
				curRebuiltCredCont = rebuiltNextCredCont
				hasRebuiltCredCont = true
				curRebuiltNonCred = rebuiltNextNonCred
				hasRebuiltNonCred = true
				if rebuiltAuthClosed && len(segAuthDefers) > 0 {
					applySegDefers(&segAuthDefers, false)
				} else if rebuiltNextAuthQuote == diagOpenQuoteNone {
					segAuthDefers = nil
				}
				if rebuiltResolvedFold && len(segDefers) > 0 {
					applySegDefers(&segDefers, true)
				} else if !rebuiltContinuedFold || !rebuiltNextFold {
					segDefers = nil
				}
				if !sup && k < retainedCount && rebuiltDeferAuthTok != "" && rebuiltNextAuthQuote != diagOpenQuoteNone {
					segAuthDefers = append(segAuthDefers, segShortFoldDefer{lineIdx: k, token: rebuiltDeferAuthTok})
				}
				if sup {
					rebuilt = ""
				} else if k < retainedCount && rebuiltDeferFold != nil && rebuiltNextFold && ent.resolvedShortFoldEnd == 0 {
					tokLen := rebuiltDeferFold.end - rebuiltDeferFold.start
					if tokLen > 0 && rebuiltDeferFold.end == len(effEnt.rawLine) && len(rebuilt) >= tokLen {
						candTok := effEnt.rawLine[rebuiltDeferFold.start:rebuiltDeferFold.end]
						if rebuilt[len(rebuilt)-tokLen:] == candTok {
							segDefers = append(segDefers, segShortFoldDefer{lineIdx: k, token: candTok})
						}
					}
				}
				rebuiltPEMOccs[k] = rebuiltPEMOcc
				switch {
				case cPrefTainted[k] && sanitizedCPref != "":
					mLen := leadingRedactedMarkerLen(rebuilt)
					if mLen > 0 && hasLeadRedacted {
						normBarriers = appendDiagQuoteBarrierRelSorted(slices.Clone(normBarriers), diagQuoteBarrier{
							pos:               mLen,
							enterLogfmtKnown:  true,
							enterLogfmtQuoted: leadExitLogfmt,
						})
					} else if mLen == 0 {
						normBarriers = appendDiagQuoteBarrierRelSorted(slices.Clone(normBarriers), diagQuoteBarrier{
							pos:               0,
							enterLogfmtKnown:  true,
							enterLogfmtQuoted: cPrefExitLogfmt,
						})
					}
					var validBarriers []diagQuoteBarrier
					for _, br := range normBarriers {
						if br.pos >= 0 && br.pos <= len(rebuilt) {
							validBarriers = appendDiagQuoteBarrierRelSorted(validBarriers, br)
						}
					}
					rebuiltLines[k], rebuiltLineBarriers[k] = prependSanitizedCPref(rebuilt, validBarriers)
				case cPrefTainted[k]:
					snapKnown, snapQuoted := !cPrefUntrusted, false
					if !cPrefUntrusted {
						effEntryLogfmt, _ := computeEffEntryLogfmtWithFreshRecordCheck(effEnt.rawLine, effEnt.inPEM, effEnt.pendQuote, effEnt.pendLogfmt, !effEnt.trimmedTail)
						switch leadingRedactedMarkerLen(rebuilt) {
						case len("[REDACTED]"), len("[REDACTED_PRIVATE_KEY]"):
							if hasLeadRedacted {
								snapQuoted = leadExitLogfmt
							} else {
								snapQuoted = effEntryLogfmt
							}
						default:
							snapQuoted = effEntryLogfmt
						}
					}
					rebuilt, normBarriers = attachTaintedPrefixAndBarrier(rebuilt, nil, true, snapKnown, snapQuoted)
					var validBarriers []diagQuoteBarrier
					for _, br := range normBarriers {
						if br.pos <= len(rebuilt) {
							validBarriers = appendDiagQuoteBarrierRelSorted(validBarriers, br)
						}
					}
					rebuiltLines[k] = rebuilt
					rebuiltLineBarriers[k] = validBarriers
				case preservedCPref != "":
					if rebuiltPEMOccs[k] > 0 {
						rebuiltPEMOccs[k] += int32(strings.Count(preservedCPref, "[REDACTED_PRIVATE_KEY]"))
					}
					rebuiltLines[k] = preservedCPref + rebuilt
					mergedBarriers := slices.Clone(prefixBarriers)
					for _, br := range normBarriers {
						if br.pos == 0 {
							mergedBarriers = appendDiagQuoteBarrierRelSorted(mergedBarriers, diagQuoteBarrier{
								pos:               len(preservedCPref),
								enterLogfmtKnown:  br.enterLogfmtKnown,
								enterLogfmtQuoted: br.enterLogfmtQuoted,
							})
						}
					}
					rebuiltLineBarriers[k] = mergedBarriers
				default:
					rebuiltLines[k] = rebuilt
					rebuiltHasLeadRaw[k] = !sup && hasLeadRedacted
					if rebuiltHasLeadRaw[k] {
						rebuiltLeadRaw[k] = leadRaw
					}
					if !sup && hasLeadRedacted && crossChainLeadKnown[k] {
						rebuiltLeadExitKnown[k] = true
						rebuiltLeadExitLogfmt[k] = leadExitLogfmt
					}
					var validBarriers []diagQuoteBarrier
					for _, br := range normBarriers {
						if br.pos == 0 && br.pos <= len(rebuilt) {
							validBarriers = appendDiagQuoteBarrierRelSorted(validBarriers, br)
						}
					}
					rebuiltLineBarriers[k] = validBarriers
				}
			}
			if (effEnt.trimmedTail || effEnt.overlapPreserved || effEnt.fromRetained) && len(effExtra) > 0 && effExtra[0].start == 0 {
				leadOff := cPrefCleanLen[k]
				leadPos := leadOff + leadingRedactedMarkerLen(rebuiltLines[k][min(len(rebuiltLines[k]), leadOff):])
				_, hasKnownLeadAtMarker := findKnownBarrierAtPos(rebuiltLineBarriers[k], leadPos)
				if !hasKnownLeadAtMarker || hasUnverifiedPrevCross || cPrefUntrusted || effEnt.fromRetained || (effEnt.trimmedTail && collapseFromPrev && leadingRedactedMarkerLen(effEnt.cleanLine) > 0) {
					crossChainLeadKnown[k] = false
				}
			}
		}

		if !collapseFromPrev {
			if crossesNext[k] {
				crossNonCredEntry = entryNonCredAtLine
				crossNonCredActive = true
				crossCollapsedLine = rebuiltLines[k]
			} else {
				crossNonCredActive = false
				crossCollapsedLine = ""
			}
		} else if crossNonCredActive {
			if strings.HasSuffix(crossCollapsedLine, "[REDACTED]") && strings.HasPrefix(rebuiltLines[k], "[REDACTED]") {
				crossCollapsedLine += rebuiltLines[k][len("[REDACTED]"):]
			} else {
				crossCollapsedLine += rebuiltLines[k]
			}
			if !crossesNext[k] {
				if !curRebuiltCredCont.active {
					_, curRebuiltNonCred = stepNonCredJSONLine(crossCollapsedLine, crossNonCredEntry, true, nil)
					hasRebuiltNonCred = true
				}
				crossNonCredActive = false
				crossCollapsedLine = ""
			}
		}

		prevVisibleCrossed = crossesNext[k]
		if !crossesNext[k] {
			crossChainActive = false
			crossChainKnown = false
			updatePrevSegLineExit(effEnt, rebuiltLines[k], rebuiltLineBarriers[k], false, cPrefUntrustedByLine[k], cPrefTainted[k] || len(effExtra) > 0)
			continue
		}
		mergedExtra := mergeSortedDiagIntervals(slices.Clone(effExtra))
		if len(mergedExtra) == 0 {
			prevVisibleCrossed = false
			crossChainActive = false
			crossChainKnown = false
			updatePrevSegLineExit(effEnt, rebuiltLines[k], rebuiltLineBarriers[k], false, cPrefUntrustedByLine[k], cPrefTainted[k] || len(effExtra) > 0)
			continue
		}
		effRawForChain, effPEMOffForChain, effPEMClosedForChain := effectiveNonPEMDiagLine(effEnt.rawLine, effEnt.inPEM)
		chainExtra := mergedExtra
		if effPEMClosedForChain && effPEMOffForChain > 0 {
			chainExtra = shiftDiagSpansByOffset(slices.Clone(mergedExtra), effPEMOffForChain)
		}
		preservedPrefixLen := 0
		if cPrefCleanLen[k] > 0 && cPrefCleanLen[k] <= len(rebuiltLines[k]) {
			preservedPrefixLen = cPrefCleanLen[k]
		} else if !cPrefTainted[k] && ent.collapsedPrefixLen > 0 && ent.collapsedPrefixLen <= len(ent.cleanLine) {
			preservedPrefixLen = ent.collapsedPrefixLen
		}
		hasUnknownRelBarrier := false
		for _, br := range ent.quoteBarriersRel {
			if !br.enterLogfmtKnown {
				hasUnknownRelBarrier = true
				break
			}
		}
		if !hasUnknownRelBarrier {
			for _, br := range effEnt.quoteBarriersRel {
				if !br.enterLogfmtKnown {
					hasUnknownRelBarrier = true
					break
				}
			}
		}
		opaqueChainFallback := effEnt.trimmedTail || effEnt.overlapPreserved || effEnt.fromRetained || cPrefTainted[k] || ent.collapsedPrefixLen > 0 || hasUnknownRelBarrier
		verifyTrimmedFullLineChainState := func(candLogfmt bool) (bool, bool) {
			if effPEMOffForChain > 0 || effEnt.overlapPreserved || effEnt.fromRetained || hasUnknownRelBarrier {
				return false, false
			}
			if cPrefUntrusted {
				return false, false
			}
			if !effEnt.trimmedTail && ent.collapsedPrefixLen > 0 && !cPrefTainted[k] {
				return false, false
			}
			mLen := leadingRedactedMarkerLen(rebuiltLines[k])
			barQuoted, barKnown := findKnownBarrierAtPos(rebuiltLineBarriers[k], mLen)
			if mLen == 0 || mLen != len(rebuiltLines[k]) || !barKnown {
				return false, false
			}
			_, _, _, _, _, supProbe, probeExit, probeHasLead, probeLeadRaw := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansLeadAndExplicitBearerOpts(
				effRawForChain,
				false,
				effEnt.pendBearer,
				effEnt.pendFold,
				effEnt.pendExplicitBearer,
				effEnt.pendExplicitAuthHeaderOnly,
				effEnt.pendExplicitAuthArray,
				effEnt.pendQuote,
				candLogfmt,
				preparedSecrets,
				redactedExporterForms,
				effExtra,
				collapseFromPrev || collapseIntoNext,
				!effEnt.trimmedTail,
			)
			if supProbe || !probeHasLead || len(probeLeadRaw) != chainExtra[0].end || probeExit != barQuoted {
				return false, false
			}
			return probeExit, true
		}
		if !crossChainActive {
			kEntryLogfmt, _ := computeEffEntryLogfmtWithFreshRecordCheck(effEnt.rawLine, effEnt.inPEM, effEnt.pendQuote, effEnt.pendLogfmt, !effEnt.trimmedTail)
			kEntryKnown := !opaqueChainFallback
			if !effPEMClosedForChain || len(chainExtra) == 0 {
				crossChainLogfmt = kEntryLogfmt
				crossChainKnown = kEntryKnown
			} else {
				trailStart := min(len(effRawForChain), chainExtra[len(chainExtra)-1].start)
				if trailStart == 0 && len(chainExtra) == 1 {
					switch {
					case !opaqueChainFallback && effPEMOffForChain == 0 && chainExtra[0].end == len(effRawForChain) &&
						rebuiltHasLeadRaw[k] && rebuiltLeadExitKnown[k] && len(rebuiltLeadRaw[k]) == chainExtra[0].end:
						crossChainLogfmt = rebuiltLeadExitLogfmt[k]
						crossChainKnown = true
					case chainExtra[0].end == len(effRawForChain):
						crossChainLogfmt, crossChainKnown = verifyTrimmedFullLineChainState(kEntryLogfmt)
					default:
						crossChainLogfmt = false
						crossChainKnown = false
					}
				} else {
					atStart := !opaqueChainFallback && effPEMOffForChain == 0 && !ent.inPEM
					crossChainLogfmt, crossChainKnown = computeChainLogfmtBeforeTrailingRedaction(
						rebuiltLines[k], rebuiltLineBarriers[k], effRawForChain, trailStart, preservedPrefixLen,
						kEntryLogfmt, kEntryKnown, atStart, opaqueChainFallback,
						rebuiltHasLeadRaw[k], rebuiltLeadRaw[k], rebuiltLeadExitKnown[k], effEnt.pendQuote,
					)
				}
			}
			crossChainActive = true
		} else if effPEMClosedForChain && len(chainExtra) > 0 {
			if chainExtra[0].start == 0 {
				switch {
				case len(chainExtra) > 1 || chainExtra[len(chainExtra)-1].end < len(effRawForChain):
					gapStart := min(len(effRawForChain), chainExtra[0].end)
					gapEnd := len(effRawForChain)
					if len(chainExtra) > 1 {
						gapEnd = min(len(effRawForChain), chainExtra[len(chainExtra)-1].start)
					}
					if gapEnd > gapStart {
						switch {
						case !crossChainKnown || opaqueChainFallback || effPEMOffForChain > 0 || len(chainExtra) > 2:
							crossChainLogfmt = false
							crossChainKnown = false
						default:
							lineClean := rebuiltLines[k]
							leadMLen := leadingRedactedMarkerLen(lineClean)
							gapCleanEnd := len(lineClean)
							trailingCleanOK := true
							if len(chainExtra) == 2 {
								trailMLen := 0
								if strings.HasSuffix(lineClean, "[REDACTED]") {
									trailMLen = len("[REDACTED]")
								} else if strings.HasSuffix(lineClean, "[REDACTED_PRIVATE_KEY]") {
									trailMLen = len("[REDACTED_PRIVATE_KEY]")
								}
								if trailMLen == 0 || len(lineClean)-trailMLen < leadMLen {
									trailingCleanOK = false
								} else {
									gapCleanEnd = len(lineClean) - trailMLen
								}
							}
							if !trailingCleanOK || leadMLen == 0 || !rebuiltHasLeadRaw[k] || !rebuiltLeadExitKnown[k] || len(rebuiltLeadRaw[k]) != chainExtra[0].end || gapCleanEnd < leadMLen {
								crossChainLogfmt = false
								crossChainKnown = false
							} else {
								curPos := leadMLen
								curQuoted := rebuiltLeadExitLogfmt[k]
								curKnown := rebuiltLeadExitKnown[k]
								for _, br := range rebuiltLineBarriers[k] {
									if br.pos > leadMLen && br.pos <= gapCleanEnd {
										if !br.enterLogfmtKnown {
											curKnown = false
											break
										}
										curPos = br.pos
										curQuoted = br.enterLogfmtQuoted
									}
								}
								rem := lineClean[curPos:gapCleanEnd]
								gapMatchesRaw := lineClean[leadMLen:gapCleanEnd] == effRawForChain[gapStart:gapEnd]
								switch {
								case !curKnown || strings.Contains(rem, "[REDACTED") || !gapMatchesRaw:
									crossChainLogfmt = false
									crossChainKnown = false
								case curPos == leadMLen:
									nextQuoted, ok := stepLogfmtAfterLeadRaw(effRawForChain, effEnt.pendQuote, crossChainLogfmt, !effEnt.trimmedTail, rebuiltLeadRaw[k], rem)
									if !ok {
										crossChainLogfmt = false
										crossChainKnown = false
									} else {
										crossChainLogfmt = nextQuoted
										crossChainKnown = true
									}
								case rem == "":
									crossChainLogfmt = curQuoted
									crossChainKnown = true
								default:
									crossChainLogfmt = stepLogfmtQuotedSlice(rem, curQuoted, false)
									crossChainKnown = true
								}
							}
						}
					} else {
						crossChainLogfmt = false
						crossChainKnown = false
					}
				case !crossChainKnown || effEnt.overlapPreserved || effEnt.fromRetained || hasUnknownRelBarrier || effPEMOffForChain > 0:
					crossChainLogfmt = false
					crossChainKnown = false
				case cPrefUntrusted:
					crossChainLogfmt = false
					crossChainKnown = false
				case !effEnt.trimmedTail && !cPrefTainted[k] && ent.collapsedPrefixLen == 0:
					if !rebuiltHasLeadRaw[k] || !rebuiltLeadExitKnown[k] || len(rebuiltLeadRaw[k]) != chainExtra[0].end {
						crossChainLogfmt = false
						crossChainKnown = false
					} else {
						crossChainLogfmt = rebuiltLeadExitLogfmt[k]
						crossChainKnown = true
					}
				default:
					crossChainLogfmt, crossChainKnown = verifyTrimmedFullLineChainState(crossChainLogfmt)
				}
			} else {
				trailStart := min(len(effRawForChain), chainExtra[len(chainExtra)-1].start)
				atStart := !opaqueChainFallback && effPEMOffForChain == 0 && !ent.inPEM
				crossChainLogfmt, crossChainKnown = computeChainLogfmtBeforeTrailingRedaction(
					rebuiltLines[k], rebuiltLineBarriers[k], effRawForChain, trailStart, preservedPrefixLen,
					crossChainLogfmt, crossChainKnown, atStart, opaqueChainFallback,
					false, "", false, effEnt.pendQuote,
				)
			}
		}
		prevSegLineExitKnown = false
		prevSegLineExitLogfmt = false
	}
	rebuiltContribs := make([]bool, retainedCount)
	rebuiltAppliedSpans := make([][]diagSpan, retainedCount)
	rebuiltAppliedCross := make([]bool, retainedCount)
	for k := range retainedCount {
		ent := allLines[k]
		rebuiltContribs[k] = ent.collapsedPrefixContrib ||
			(!ent.suppress && !ent.collapsedIntoNext && (!isPureRedactedMarker(rebuiltLines[k]) || ent.trimmedTail || ent.collapsedPrefixLen > 0))
		if !ent.collapsedIntoNext {
			if len(extraByLine[k]) > 0 {
				rebuiltAppliedSpans[k] = mergeSortedDiagIntervals(slices.Clone(extraByLine[k]))
			}
			rebuiltAppliedCross[k] = crossesNext[k]
		}
	}

	rebuiltBuf := make([]byte, 0, max(0, segEnd-segStart))
	var rebuiltBarriers []diagQuoteBarrier
	var rebuiltMeta []diagRetainedLineMeta
	rebuiltLineMetaIdx := make([]int, retainedCount)
	for i := range rebuiltLineMetaIdx {
		rebuiltLineMetaIdx[i] = -1
	}
	appendBarrier := func(br diagQuoteBarrier) {
		rebuiltBarriers = appendDiagQuoteBarrierSorted(rebuiltBarriers, br)
	}
	prevCrossed := false
	prevChainHadOpenQuote := false
	spanClosedQuote := false
	prevQuoteBarrier := false
	prevQuoteBarrierKnown := false
	prevQuoteBarrierLogfmt := false
	for k := 0; k < retainedCount; k++ {
		if allLines[k].suppress || allLines[k].collapsedIntoNext {
			if allLines[k].quoteBarrierAfter {
				prevQuoteBarrier = true
				prevQuoteBarrierKnown = allLines[k].quoteBarrierKnown
				prevQuoteBarrierLogfmt = allLines[k].quoteBarrierLogfmt
			}
			if !crossesNext[k] {
				if prevQuoteBarrier {
					appendBarrier(diagQuoteBarrier{
						pos:               len(rebuiltBuf),
						enterLogfmtKnown:  prevQuoteBarrierKnown,
						enterLogfmtQuoted: prevQuoteBarrierLogfmt,
					})
					prevQuoteBarrier = false
					prevQuoteBarrierKnown = false
					prevQuoteBarrierLogfmt = false
				}
				spanClosedQuote = false
				prevChainHadOpenQuote = false
			} else if allLines[k].exitQuote != diagOpenQuoteNone || allLines[k].pendQuote != diagOpenQuoteNone || allLines[k].pendLogfmt || allLines[k].fromRetained || allLines[k].trimmedTail || (allLines[k].overlapPreserved && !isCleanOverlapCollapsedHead(k)) {
				prevChainHadOpenQuote = true
			}
			prevCrossed = prevCrossed && crossesNext[k]
			continue
		}
		effRaw, effPEMOff, effPEMClosed := effectiveNonPEMDiagLine(allLines[k].rawLine, allLines[k].inPEM)
		effExtra := shiftDiagSpansByOffset(extraByLine[k], effPEMOff)
		extraClosedPendQuote := false
		if len(extraByLine[k]) > 0 && (allLines[k].pendQuote != diagOpenQuoteNone || ((prevCrossed || (k > 0 && crossesNext[k-1])) && prevChainHadOpenQuote)) &&
			effPEMClosed &&
			(allLines[k].trimmedTail || !isFreshDiagStructuredRecordLine(effRaw) || !isFreshDiagStructuredRecordLine(rebuiltLines[k])) {
			if len(effExtra) > 0 && allLines[k].pendQuote != diagOpenQuoteNone {
				if cs, ce, ok := pendingQuoteClosedInLine(effRaw, allLines[k].pendQuote); ok && spansCoverRange(effExtra, cs, ce) {
					spanClosedQuote = true
					extraClosedPendQuote = true
				}
			}
			if allLines[k].exitQuote == diagOpenQuoteNone {
				spanClosedQuote = true
			}
		}
		lineClean := rebuiltLines[k]
		barrierAtCollapseEnd := -1
		emittedMidCollapseBarrier := false
		emittedMidCollapseKnown := false
		unknownCollapsedLead := (prevCrossed || (k > 0 && crossesNext[k-1])) && !crossChainLeadKnown[k] && len(effExtra) > 0 && effExtra[0].start == 0
		computeLeadingRedactionBarrierState := func() (known, atLogfmt bool) {
			if unknownCollapsedLead {
				return false, false
			}
			if effPEMClosed &&
				!allLines[k].trimmedTail &&
				!allLines[k].fromRetained &&
				!allLines[k].overlapPreserved &&
				!cPrefTainted[k] &&
				allLines[k].collapsedPrefixLen == 0 &&
				(!prevQuoteBarrier || prevQuoteBarrierKnown) {
				if rebuiltLeadExitKnown[k] {
					return true, rebuiltLeadExitLogfmt[k]
				}
				if crossChainLeadKnown[k] && len(effExtra) > 0 && effExtra[0].start == 0 {
					prefixEnd := max(0, min(len(effRaw), effExtra[0].end))
					entryInLogfmt, _ := computeEffEntryLogfmt(allLines[k].rawLine, allLines[k].inPEM, allLines[k].pendQuote, allLines[k].pendLogfmt)
					return true, computeLineExitLogfmtQuoted(effRaw[:prefixEnd], entryInLogfmt)
				}
			}
			return false, false
		}
		maybeEmitMidCollapseBarrier := func(collapseEnd int) (bool, bool) {
			leadMLen := leadingRedactedMarkerLen(lineClean)
			if collapseEnd <= 0 || leadMLen == 0 || len(lineClean) <= leadMLen {
				return false, false
			}
			if !prevQuoteBarrier && (!spanClosedQuote || (!extraClosedPendQuote && crossesNext[k])) && !unknownCollapsedLead {
				return false, false
			}
			known, atLogfmt := computeLeadingRedactionBarrierState()
			appendBarrier(diagQuoteBarrier{
				pos:               collapseEnd,
				enterLogfmtKnown:  known,
				enterLogfmtQuoted: atLogfmt,
			})
			prevQuoteBarrier = false
			prevQuoteBarrierKnown = false
			prevQuoteBarrierLogfmt = false
			spanClosedQuote = false
			return true, known
		}
		canConsumeLeadingRedaction := allLines[k].collapsedPrefixLen == 0 || cPrefTainted[k]
		leadingRedactedEligible := strings.HasPrefix(lineClean, "[REDACTED]") && canConsumeLeadingRedaction
		if prevCrossed && bytes.HasSuffix(rebuiltBuf, []byte("[REDACTED]\n")) && leadingRedactedEligible {
			// Collapse consecutive full-line spans from one multiline literal across retained lines.
			rebuiltBuf = rebuiltBuf[:len(rebuiltBuf)-1]
			barrierAtCollapseEnd = len(rebuiltBuf)
			emittedMidCollapseBarrier, emittedMidCollapseKnown = maybeEmitMidCollapseBarrier(barrierAtCollapseEnd)
			rebuiltBuf = append(rebuiltBuf, lineClean[len("[REDACTED]"):]...)
			emittedFromLine := false
			emittedFromLineKnown := false
			for _, relBr := range rebuiltLineBarriers[k] {
				allowLineEndBarrier := len(lineClean) > len("[REDACTED]") || !crossesNext[k]
				if relBr.pos > len("[REDACTED]") || (allowLineEndBarrier && relBr.pos == len("[REDACTED]") &&
					((!unknownCollapsedLead && (!emittedMidCollapseBarrier || (!emittedMidCollapseKnown && relBr.enterLogfmtKnown))) ||
						(unknownCollapsedLead && !emittedMidCollapseBarrier && !relBr.enterLogfmtKnown))) {
					appendBarrier(diagQuoteBarrier{
						pos:               barrierAtCollapseEnd + (relBr.pos - len("[REDACTED]")),
						enterLogfmtKnown:  relBr.enterLogfmtKnown,
						enterLogfmtQuoted: relBr.enterLogfmtQuoted,
					})
					if relBr.pos == len("[REDACTED]") {
						emittedFromLine = true
						emittedFromLineKnown = emittedFromLineKnown || relBr.enterLogfmtKnown
					}
				}
			}
			if !crossesNext[k] && len(lineClean) == len("[REDACTED]") && emittedFromLine && emittedFromLineKnown && !emittedMidCollapseBarrier {
				emittedMidCollapseBarrier = true
				emittedMidCollapseKnown = true
				prevQuoteBarrier = false
				prevQuoteBarrierKnown = false
				prevQuoteBarrierLogfmt = false
				spanClosedQuote = false
			}
			if len(rebuiltMeta) > 0 {
				last := &rebuiltMeta[len(rebuiltMeta)-1]
				rebuiltLineMetaIdx[k] = len(rebuiltMeta) - 1
				last.cleanEnd = int32(segStart + len(rebuiltBuf) + 1)
				last.exitInPEM = allLines[k].exitInPEM
				last.exitQuote = allLines[k].exitQuote
				last.collapsedPrefixLen = int32(barrierAtCollapseEnd - len("[REDACTED]") - (int(last.cleanStart) - segStart))
				if last.pemMarkerOcc == 0 && rebuiltPEMOccs[k] > 0 {
					lastLineStart := int(last.cleanStart) - segStart
					last.pemMarkerOcc = int32(bytes.Count(rebuiltBuf[lastLineStart:barrierAtCollapseEnd], []byte("[REDACTED_PRIVATE_KEY]"))) + rebuiltPEMOccs[k]
				}
				if allLines[k].metaMinID > 0 && (last.minID == 0 || allLines[k].metaMinID < last.minID) {
					last.minID = allLines[k].metaMinID
				}
				if allLines[k].metaMaxID > last.maxID {
					last.maxID = allLines[k].metaMaxID
				}
			}
		} else {
			lineBufStart := len(rebuiltBuf)
			leadMLen := leadingRedactedMarkerLen(lineClean)
			if canConsumeLeadingRedaction && leadMLen > 0 {
				barrierAtCollapseEnd = len(rebuiltBuf) + leadMLen
				emittedMidCollapseBarrier, emittedMidCollapseKnown = maybeEmitMidCollapseBarrier(barrierAtCollapseEnd)
			}
			emittedStartBarrier := false
			emittedStartKnown := false
			if !emittedMidCollapseBarrier && (prevQuoteBarrier || spanClosedQuote) {
				if canConsumeLeadingRedaction && leadMLen > 0 {
					if len(effExtra) > 0 && effExtra[0].start == 0 {
						known, atLogfmt := computeLeadingRedactionBarrierState()
						appendBarrier(diagQuoteBarrier{
							pos:               lineBufStart + leadMLen,
							enterLogfmtKnown:  known,
							enterLogfmtQuoted: atLogfmt,
						})
						emittedStartBarrier = true
					} else if allLines[k].exitQuote != diagOpenQuoteNone {
						emittedStartKnown = prevQuoteBarrier && prevQuoteBarrierKnown
						appendBarrier(diagQuoteBarrier{
							pos:               lineBufStart,
							enterLogfmtKnown:  emittedStartKnown,
							enterLogfmtQuoted: prevQuoteBarrier && prevQuoteBarrierLogfmt,
						})
						emittedStartBarrier = true
					}
				} else {
					emittedStartKnown = prevQuoteBarrier && prevQuoteBarrierKnown
					appendBarrier(diagQuoteBarrier{
						pos:               lineBufStart,
						enterLogfmtKnown:  emittedStartKnown,
						enterLogfmtQuoted: prevQuoteBarrier && prevQuoteBarrierLogfmt,
					})
					emittedStartBarrier = true
				}
				if emittedStartBarrier {
					prevQuoteBarrier = false
					prevQuoteBarrierKnown = false
					prevQuoteBarrierLogfmt = false
					spanClosedQuote = false
				}
			}
			rebuiltBuf = append(rebuiltBuf, lineClean...)
			skipLineStartCross := k > 0 && crossesNext[k-1] && canConsumeLeadingRedaction && (strings.HasPrefix(lineClean, "[REDACTED]") || strings.HasPrefix(lineClean, "[REDACTED_PRIVATE_KEY]"))
			for _, relBr := range rebuiltLineBarriers[k] {
				if relBr.pos >= 0 && relBr.pos <= len(lineClean) {
					if relBr.pos == 0 && skipLineStartCross {
						continue
					}
					absPos := lineBufStart + relBr.pos
					if emittedMidCollapseBarrier && absPos == barrierAtCollapseEnd && (emittedMidCollapseKnown || unknownCollapsedLead || !relBr.enterLogfmtKnown) {
						continue
					}
					if unknownCollapsedLead && leadMLen > 0 && absPos == lineBufStart+leadMLen {
						relBr.enterLogfmtKnown = false
						relBr.enterLogfmtQuoted = false
					}
					if emittedStartBarrier && absPos == lineBufStart && emittedStartKnown && !relBr.enterLogfmtKnown {
						continue
					}
					appendBarrier(diagQuoteBarrier{
						pos:               absPos,
						enterLogfmtKnown:  relBr.enterLogfmtKnown,
						enterLogfmtQuoted: relBr.enterLogfmtQuoted,
					})
				}
			}
			rebuiltLineMetaIdx[k] = len(rebuiltMeta)
			metaCPrefLen := 0
			if cPrefCleanLen[k] > 0 && len(lineClean) >= cPrefCleanLen[k] {
				metaCPrefLen = cPrefCleanLen[k]
			} else if !cPrefTainted[k] &&
				allLines[k].collapsedPrefixLen > 0 &&
				len(lineClean) >= allLines[k].collapsedPrefixLen &&
				len(allLines[k].cleanLine) >= allLines[k].collapsedPrefixLen &&
				lineClean[:allLines[k].collapsedPrefixLen] == allLines[k].cleanLine[:allLines[k].collapsedPrefixLen] {
				metaCPrefLen = allLines[k].collapsedPrefixLen
			}
			rebuiltMeta = append(rebuiltMeta, diagRetainedLineMeta{
				cleanStart:         int32(segStart + lineBufStart),
				cleanEnd:           int32(segStart + len(rebuiltBuf) + 1),
				minID:              allLines[k].metaMinID,
				maxID:              allLines[k].metaMaxID,
				pemMarkerOcc:       rebuiltPEMOccs[k],
				inPEM:              allLines[k].inPEM,
				exitInPEM:          allLines[k].exitInPEM,
				pendQuote:          allLines[k].pendQuote,
				exitQuote:          allLines[k].exitQuote,
				collapsedPrefixLen: int32(metaCPrefLen),
			})
		}
		rebuiltBuf = append(rebuiltBuf, '\n')
		if !crossesNext[k] {
			switch {
			case allLines[k].quoteBarrierAfter:
				known := allLines[k].quoteBarrierKnown && !cPrefUntrustedByLine[k] && !unknownCollapsedLead
				quoted := known && allLines[k].quoteBarrierLogfmt
				appendBarrier(diagQuoteBarrier{
					pos:               len(rebuiltBuf),
					enterLogfmtKnown:  known,
					enterLogfmtQuoted: quoted,
				})
			case !emittedMidCollapseBarrier && (prevQuoteBarrier || spanClosedQuote) && allLines[k].exitQuote == diagOpenQuoteNone:
				known, atLogfmt := computeLeadingRedactionBarrierState()
				mLen := leadingRedactedMarkerLen(lineClean)
				useLeadExitBarrier := canConsumeLeadingRedaction && mLen > 0 && mLen == len(lineClean) && len(effExtra) > 0 && effExtra[0].start == 0
				if !useLeadExitBarrier {
					known = effPEMClosed &&
						!allLines[k].trimmedTail &&
						!allLines[k].fromRetained &&
						!allLines[k].overlapPreserved &&
						!cPrefTainted[k] &&
						allLines[k].collapsedPrefixLen == 0 &&
						(!prevQuoteBarrier || prevQuoteBarrierKnown) &&
						(len(effExtra) == 0 || effExtra[0].start > 0 || crossChainLeadKnown[k])
					atLogfmt = false
					if known {
						entryInLogfmt, _ := computeEffEntryLogfmtWithFreshRecordCheck(allLines[k].rawLine, allLines[k].inPEM, allLines[k].pendQuote, allLines[k].pendLogfmt, !allLines[k].trimmedTail)
						atLogfmt = computeLineExitLogfmtQuoted(effRaw, entryInLogfmt)
					}
				}
				appendBarrier(diagQuoteBarrier{
					pos:               len(rebuiltBuf),
					enterLogfmtKnown:  known,
					enterLogfmtQuoted: atLogfmt,
				})
			case !emittedMidCollapseBarrier && canConsumeLeadingRedaction && unknownCollapsedLead &&
				(prevChainHadOpenQuote || allLines[k].pendQuote != diagOpenQuoteNone || allLines[k].exitQuote != diagOpenQuoteNone || allLines[k].pendLogfmt || segEntryInLogfmt || allLines[k].fromRetained || allLines[k].trimmedTail):
				appendBarrier(diagQuoteBarrier{
					pos:               len(rebuiltBuf),
					enterLogfmtKnown:  false,
					enterLogfmtQuoted: false,
				})
			}
			prevQuoteBarrier = false
			prevQuoteBarrierKnown = false
			prevQuoteBarrierLogfmt = false
			spanClosedQuote = false
			prevChainHadOpenQuote = false
		} else {
			if allLines[k].exitQuote != diagOpenQuoteNone || allLines[k].pendQuote != diagOpenQuoteNone || allLines[k].pendLogfmt || allLines[k].fromRetained || allLines[k].trimmedTail || allLines[k].overlapPreserved {
				prevChainHadOpenQuote = true
			}
			if allLines[k].quoteBarrierAfter {
				prevQuoteBarrier = true
				prevQuoteBarrierKnown = allLines[k].quoteBarrierKnown && !cPrefUntrustedByLine[k] && !unknownCollapsedLead
				prevQuoteBarrierLogfmt = prevQuoteBarrierKnown && allLines[k].quoteBarrierLogfmt
			}
		}
		prevCrossed = crossesNext[k]
	}
	var outStr string
	var rebuiltStr string
	if len(rebuiltBuf) > 0 {
		rebuiltStr = string(rebuiltBuf)
		rebuiltBarriers = injectSingleLineQuoteSecretUnknownBarriers(rebuiltStr, rebuiltBarriers, segEntryInLogfmt, preparedSecrets, singlePreparedSecrets, redactedExporterForms)
		outStr, rebuiltBarriers, rebuiltMeta, rebuiltLineMetaIdx = sanitizeRetainedSegmentWithTypedQuoteBarriersAndMetaWithNonCred(
			rebuiltStr,
			rebuiltBarriers,
			segStart,
			rebuiltMeta,
			rebuiltLineMetaIdx,
			segEntryInLogfmt,
			segEntryNonCredJSON,
			preparedSecrets,
			redactedExporterForms,
		)
		curExitKnown := segStart == 0
		curExitQuoted := curExitKnown && segEntryInLogfmt
		rbIdx := 0
		for i := range rebuiltMeta {
			relStart := int(rebuiltMeta[i].cleanStart) - segStart
			relEnd := int(rebuiltMeta[i].cleanEnd) - segStart
			hasLineBarrier := false
			for rbIdx < len(rebuiltBarriers) && rebuiltBarriers[rbIdx].pos < relStart {
				rbIdx++
			}
			for rbIdx < len(rebuiltBarriers) && rebuiltBarriers[rbIdx].pos <= relEnd {
				hasLineBarrier = true
				rbIdx++
			}
			if curExitKnown && relStart >= 0 && relEnd <= len(outStr) && relEnd > relStart &&
				!rebuiltMeta[i].inPEM && rebuiltMeta[i].pendQuote == diagOpenQuoteNone && rebuiltMeta[i].exitQuote == diagOpenQuoteNone &&
				!hasLineBarrier {
				lineBody := strings.TrimSuffix(outStr[relStart:relEnd], "\n")
				if !strings.Contains(lineBody, "[REDACTED") {
					curExitQuoted = stepLogfmtQuotedSlice(lineBody, curExitQuoted, true)
					rebuiltMeta[i].exitLogfmtKnown = true
					rebuiltMeta[i].exitLogfmt = curExitQuoted
					continue
				}
			}
			curExitKnown = false
			curExitQuoted = false
		}
	}
	if !hasPending {
		return outStr, pendingClean, false, false, rebuiltBarriers, rebuiltMeta, lastMatchedSegIdx, rebuiltLineMetaIdx, diagPendingCollapseMeta{
			collapsedContribs:     rebuiltContribs,
			collapsedAppliedSpans: rebuiltAppliedSpans,
			collapsedAppliedCross: rebuiltAppliedCross,
			segLineAllIdx:         segLineAllIdx,
			hasExitCredContainer:  hasRebuiltCredCont,
			exitCredContainer:     curRebuiltCredCont,
		}
	}
	pendingIdx := retainedCount
	pendingOut := rebuiltLines[pendingIdx]
	crossFromRetained := prevCrossed && strings.HasSuffix(outStr, "[REDACTED]\n") && strings.HasPrefix(pendingOut, "[REDACTED]")
	pendCollapse := diagPendingCollapseMeta{
		collapsedContribs:     rebuiltContribs,
		collapsedAppliedSpans: rebuiltAppliedSpans,
		collapsedAppliedCross: rebuiltAppliedCross,
		segLineAllIdx:         segLineAllIdx,
		hasExitCredContainer:  hasRebuiltCredCont,
		exitCredContainer:     curRebuiltCredCont,
	}
	if prevQuoteBarrier || spanClosedQuote {
		pendCollapse.prevBarrier = true
		pendCollapse.prevBarrierKnown = !prevQuoteBarrier || prevQuoteBarrierKnown
		pendCollapse.prevBarrierLogfmt = prevQuoteBarrier && prevQuoteBarrierLogfmt
		pendCollapse.prevBarrierFromAfter = prevQuoteBarrier
	}
	reSanitizedPending := false
	if segEndsUnknownAtEOF(outStr, rebuiltBarriers) {
		pendCollapse.prevBarrier = true
		pendCollapse.prevBarrierKnown = false
		pendCollapse.prevBarrierLogfmt = false
		pendCollapse.prevBarrierFromAfter = false
		if !crossFromRetained && !pendingRebuiltCredCont && len(extraByLine[pendingIdx]) == 0 &&
			!allLines[pendingIdx].inPEM && !allLines[pendingIdx].suppress &&
			!allLines[pendingIdx].pendBearer && !allLines[pendingIdx].pendFold &&
			!allLines[pendingIdx].pendCredContainer.active && !allLines[pendingIdx].pendSecretArray.active() && !allLines[pendingIdx].pendSecretArray.hasTopPendingColon() &&
			allLines[pendingIdx].pendQuote == diagOpenQuoteNone && allLines[pendingIdx].pendAuthQuote == diagOpenQuoteNone {
			if sanPending, ok := reSanitizePendingAfterUnknownEOF(pendingRaw, preparedSecrets, redactedExporterForms); ok {
				pendingOut = sanPending
				reSanitizedPending = true
			}
		}
	}
	if !reSanitizedPending && !crossFromRetained && !pendingRebuiltCredCont && len(extraByLine[pendingIdx]) == 0 &&
		lastMatchedSegIdx >= 0 &&
		allLines[pendingIdx].pendNonCredJSON.active && !allLines[pendingIdx].pendNonCredJSON.topEffCred() &&
		!allLines[pendingIdx].suppress {
		rebuiltNonCred := computeSegmentExitNonCredJSON(outStr, segEntryNonCredJSON)
		pNonCred := allLines[pendingIdx].pendNonCredJSON
		if !diagNonCredJSONEqual(rebuiltNonCred, pNonCred) {
			pEnt := allLines[pendingIdx]
			pendingTrim := strings.TrimSuffix(pendingRaw, "\r")
			pendingBearerSpans := collectPendingExplicitBearerSpansWithAuthArray(
				pendingTrim, pEnt.inPEM, pEnt.pendBearer, pEnt.pendExplicitBearer, pEnt.pendExplicitAuthHeaderOnly, pEnt.pendExplicitAuthArray, pEnt.pendQuote,
			)
			sanPending, _, _, _, _, _, _, _, _, _, _, _, _, supPending, _, _, _, _, _, _ := sanitizePEMLineDetailedWithContainerArrayAuthAndNonCredOpts(
				pendingTrim,
				pEnt.inPEM, pEnt.pendBearer, pEnt.pendFold, pEnt.pendFoldMin, pEnt.pendExplicitBearer && pEnt.pendFold && pEnt.pendAuthQuote == diagOpenQuoteNone, false, pendingAuthArrayState{},
				pEnt.pendSecretArray, pEnt.pendCredContainer, rebuiltNonCred, pEnt.pendQuote, pEnt.pendAuthQuote, pEnt.pendLogfmt,
				preparedSecrets, redactedExporterForms, pendingBearerSpans,
				false, true, true, true,
			)
			if supPending {
				pendingOut = ""
			} else {
				pendingOut = sanPending
			}
		}
	}
	if len(extraByLine[pendingIdx]) > 0 {
		pendEffRaw, pendPEMOff, pendPEMClosed := effectiveNonPEMDiagLine(allLines[pendingIdx].rawLine, allLines[pendingIdx].inPEM)
		if pendPEMClosed {
			pendEffExtra := shiftDiagSpansByOffset(extraByLine[pendingIdx], pendPEMOff)
			if len(pendEffExtra) > 0 {
				if pendEffExtra[0].start == 0 {
					pendCollapse.extraStartZeroEnd = pendEffExtra[0].end + pendPEMOff
				}
				if cs, ce, ok := pendingQuoteClosedInLine(pendEffRaw, allLines[pendingIdx].pendQuote); ok && spansCoverRange(pendEffExtra, cs, ce) {
					pendCollapse.extraClosedPendQuote = true
				}
			}
		} else if extraByLine[pendingIdx][0].start == 0 {
			pendCollapse.extraStartZeroEnd = extraByLine[pendingIdx][0].end
		}
	}
	return outStr, pendingOut, true, crossFromRetained, rebuiltBarriers, rebuiltMeta, lastMatchedSegIdx, rebuiltLineMetaIdx, pendCollapse
}

func splitDiagLinesKeepNL(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.SplitAfter(s, "\n")
	if lines[len(lines)-1] == "" {
		return lines[:len(lines)-1]
	}
	return lines
}

func isPureRedactedMarker(s string) bool {
	return s == "[REDACTED]" || s == "[REDACTED_PRIVATE_KEY]"
}

func matchesCrossOmittedFirstLineOut(candOut, rawTarget, sanitTarget string) bool {
	if strings.HasSuffix(candOut, rawTarget) {
		return true
	}
	if sanitTarget != "" && sanitTarget != rawTarget && strings.HasSuffix(candOut, sanitTarget) {
		return !isPureRedactedMarker(sanitTarget) || candOut == sanitTarget || !isASCIIWordByte(candOut[len(candOut)-len(sanitTarget)-1])
	}
	return false
}

func matchesCrossOmittedLastLineOut(candOut, rawTarget, sanitTarget string) bool {
	if strings.HasPrefix(candOut, rawTarget) {
		return true
	}
	return sanitTarget != "" && sanitTarget != rawTarget && strings.HasPrefix(candOut, sanitTarget)
}

func matchesCrossOmittedExactLineOut(candOut, rawTarget, sanitTarget string) bool {
	return candOut == rawTarget || (sanitTarget != "" && sanitTarget != rawTarget && candOut == sanitTarget)
}

func appendCrossOmittedSpan(segOut string, spans []diagSpan, start, end int) []diagSpan {
	if start < 0 {
		start = 0
	}
	if end < start {
		end = start
	}
	if end > len(segOut) {
		end = len(segOut)
	}
	const marker = "[REDACTED]"
	if start >= len(marker) && segOut[start-len(marker):start] == marker {
		start -= len(marker)
	}
	if end+len(marker) <= len(segOut) && segOut[end:end+len(marker)] == marker {
		end += len(marker)
	}
	return append(spans, diagSpan{start: start, end: end, kind: diagSpanCred, repl: marker})
}

func safeCrossOmittedFirstMatchStart(
	candRaw string,
	ent diagRawLineEntry,
	hasRawEnt bool,
	pre diagPreMatchedEntry,
	firstClean, spec0, sanit0 string,
	preparedSecrets, redactedExporterForms []string,
) int {
	if spec0 == "" {
		return len(firstClean)
	}
	if strings.HasSuffix(firstClean, spec0) {
		return len(firstClean) - len(spec0)
	}
	if sanit0 != "" && sanit0 != spec0 && strings.HasSuffix(firstClean, sanit0) {
		return len(firstClean) - len(sanit0)
	}
	hasSafe := pre.hasSafePrefix
	safePrefix := pre.safeCleanPrefix
	if !hasSafe && hasRawEnt && !ent.trimmedTail && !ent.suppress && !ent.overlapPreserved && !ent.collapsedIntoNext {
		hasSafe, safePrefix = computeFirstLineSafePrefix(
			candRaw, ent.inPEM, ent.pendBearer, ent.pendFold, ent.pendQuote, ent.pendLogfmt,
			spec0, preparedSecrets, redactedExporterForms,
		)
	}
	if hasSafe && strings.HasPrefix(firstClean, safePrefix) {
		rem := firstClean[len(safePrefix):]
		switch rem {
		case "[REDACTED]", "[REDACTED_PRIVATE_KEY]":
			return len(safePrefix)
		case "":
			if strings.HasSuffix(safePrefix, "[REDACTED]") {
				return len(safePrefix) - len("[REDACTED]")
			}
			if strings.HasSuffix(safePrefix, "[REDACTED_PRIVATE_KEY]") {
				return len(safePrefix) - len("[REDACTED_PRIVATE_KEY]")
			}
		}
	}
	return 0
}

func findSegMetaIdxForTargetID(meta []diagRetainedLineMeta, targetID int32) int {
	if len(meta) == 0 || targetID <= 0 {
		return -1
	}
	lo, hi := 0, len(meta)
	for lo < hi {
		mid := lo + (hi-lo)/2
		if meta[mid].maxID >= targetID {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo
}

func applyOverlongCrossOmittedRedactions(
	segOuts []string,
	segRaws [][]diagRawLineEntry,
	segMetas [][]diagRetainedLineMeta,
	omittedMarkers []diagOmittedRange,
	hasPending bool,
	pendingRaw string,
	pendingClean string,
	curSegID int,
	specs []overlongMultilineSpec,
	preparedSecrets, redactedExporterForms []string,
) ([]string, string) {
	if len(specs) == 0 || len(omittedMarkers) == 0 {
		return segOuts, pendingClean
	}
	type segMatchEdit struct {
		segIdx          int
		lineCount       int
		partialLast     bool
		lastPrefix      string
		lastSanitPrefix string
		rawLastMatched  bool
		rawLastLine     string
	}
	type segLineSliceInfo struct {
		loaded  bool
		lines   []string
		offsets []int
	}
	segInfo := make([]segLineSliceInfo, len(segOuts))
	loadSegLines := func(s int) ([]string, []int) {
		if !segInfo[s].loaded {
			segInfo[s].loaded = true
			lines := splitDiagLinesKeepNL(segOuts[s])
			offsets := make([]int, len(lines))
			off := 0
			for idx, ln := range lines {
				offsets[idx] = off
				off += len(ln)
			}
			segInfo[s].lines = lines
			segInfo[s].offsets = offsets
		}
		return segInfo[s].lines, segInfo[s].offsets
	}
	specSanitAt := func(spec overlongMultilineSpec, idx int) string {
		if idx >= 0 && idx < len(spec.sanitLines) {
			return spec.sanitLines[idx]
		}
		return ""
	}
	diagMarkerPreMatched := func(m diagOmittedRange, specIdx, kFirst int) (diagPreMatchedEntry, bool) {
		if specIdx >= 0 && specIdx < len(m.preMatched) && kFirst >= 0 && kFirst < len(m.preMatched[specIdx]) && m.preMatched[specIdx][kFirst].matched {
			return m.preMatched[specIdx][kFirst], true
		}
		return diagPreMatchedEntry{}, false
	}
	segSpans := make([][]diagSpan, len(segOuts))
	pendingKeepFrom := -1
	pendingLine := strings.TrimSuffix(pendingRaw, "\r")
	for specListIdx, spec := range specs {
		L := len(spec.lines)
		if L < 2 {
			continue
		}
		for mStart := 0; mStart < len(omittedMarkers); mStart++ {
			for kFirst := 0; kFirst < L; kFirst++ {
				patID := spec.linePatIDs[kFirst]
				if !diagResultMatchesAt(omittedMarkers[mStart].omittedCross, kFirst, L, patID) {
					continue
				}
				// Verify all lines before kFirst back into segment mStart against original rawLines,
				// pre-omission snapshots (for evicted segRaws[mStart]), or un-mutated segOuts.
				matchedBefore := true
				segBeforeLinesToRedact := 0
				var preEntry diagPreMatchedEntry
				var hasFirstRawEnt bool
				var firstRawEnt diagRawLineEntry
				var targetFirstMetaID int32
				if kFirst > 0 {
					rawList := segRaws[mStart]
					if entPre, ok := diagMarkerPreMatched(omittedMarkers[mStart], specListIdx, kFirst); ok {
						preEntry = entPre
						targetFirstMetaID = entPre.firstMetaID
						if rIdx := len(rawList) - kFirst; rIdx >= 0 && rawList[rIdx].metaID == targetFirstMetaID {
							hasFirstRawEnt = true
							firstRawEnt = rawList[rIdx]
						}
					} else {
						for off := 1; off <= kFirst; off++ {
							specIdx := kFirst - off
							target := spec.lines[specIdx]
							sanitTarget := specSanitAt(spec, specIdx)
							rIdx := len(rawList) - off
							if rIdx >= 0 && (rIdx != 0 || !rawList[0].trimmedTail || (off == kFirst && len(rawList[0].rawLine) >= len(target))) {
								candRaw := rawList[rIdx].rawLine
								if off == kFirst {
									if !strings.HasSuffix(candRaw, target) {
										matchedBefore = false
										break
									}
									hasFirstRawEnt = true
									firstRawEnt = rawList[rIdx]
									targetFirstMetaID = rawList[rIdx].metaID
								} else if candRaw != target {
									matchedBefore = false
									break
								}
								continue
							}
							ol, _ := loadSegLines(mStart)
							oIdx := len(ol) - off
							if oIdx < 0 {
								matchedBefore = false
								break
							}
							candOut := strings.TrimSuffix(ol[oIdx], "\n")
							if off == kFirst {
								if !matchesCrossOmittedFirstLineOut(candOut, target, sanitTarget) {
									matchedBefore = false
									break
								}
							} else if !matchesCrossOmittedExactLineOut(candOut, target, sanitTarget) {
								matchedBefore = false
								break
							}
						}
					}
					if matchedBefore {
						segBeforeLinesToRedact = kFirst
					}
				}
				if !matchedBefore {
					continue
				}

				// Match lines after kFirst across subsequent omitted markers and/or un-mutated segOutputs.
				mEnd := mStart
				k := kFirst + 1
				consumedSeg := -1
				var segEdits []segMatchEdit
				tailPendingMatched := false
				for k < L {
					nextM := mEnd + 1
					mustUseMarker := spec.linePatIDs[k] >= 0 &&
						(len(spec.lines[k]) > collectorMaxPendingDiagLineBytes ||
							consumedSeg == nextM ||
							(nextM < len(omittedMarkers) && len(segRaws[nextM]) == 0 && segOuts[nextM] == ""))
					if mustUseMarker {
						if nextM >= len(omittedMarkers) {
							break
						}
						if consumedSeg != nextM && (len(segRaws[nextM]) > 0 || segOuts[nextM] != "") {
							break
						}
						pid := spec.linePatIDs[k]
						if !diagResultMatchesAt(omittedMarkers[nextM].omittedCross, k, L, pid) {
							break
						}
						mEnd = nextM
						consumedSeg = -1
						k++
						continue
					}
					nextSeg := mEnd + 1
					if consumedSeg == nextSeg || nextSeg >= len(segOuts) || len(spec.lines[k]) > collectorMaxPendingDiagLineBytes {
						break
					}
					rawList := segRaws[nextSeg]
					segStartOffset := omittedMarkers[nextSeg-1].end
					useRawList := len(rawList) > 0 && !rawList[0].trimmedTail && rawList[0].cleanStart == segStartOffset
					var outLines []string
					var lineCount int
					if useRawList {
						lineCount = len(rawList)
					} else if segOuts[nextSeg] != "" {
						outLines, _ = loadSegLines(nextSeg)
						lineCount = len(outLines)
					}
					if lineCount == 0 {
						if hasPending && nextSeg == curSegID && k == L-1 &&
							(strings.HasPrefix(pendingLine, spec.lines[k]) ||
								(pendingClean != "" && matchesCrossOmittedLastLineOut(pendingClean, spec.lines[k], specSanitAt(spec, k)))) {
							tailPendingMatched = true
							k = L
						}
						break
					}
					matchedRun := true
					partialLast := false
					rawLastMatched := false
					rawLastLine := ""
					idx := 0
					for k < L && idx < lineCount {
						if len(spec.lines[k]) > collectorMaxPendingDiagLineBytes {
							break
						}
						target := spec.lines[k]
						sanitTarget := specSanitAt(spec, k)
						if useRawList {
							candRaw := rawList[idx].rawLine
							if k == L-1 {
								if strings.HasPrefix(candRaw, target) {
									partialLast = true
									rawLastMatched = true
									rawLastLine = candRaw
									idx++
									k = L
								} else {
									matchedRun = false
								}
								break
							}
							if candRaw != target {
								matchedRun = false
								break
							}
						} else {
							candOut := strings.TrimSuffix(outLines[idx], "\n")
							if k == L-1 {
								if matchesCrossOmittedLastLineOut(candOut, target, sanitTarget) {
									partialLast = true
									idx++
									k = L
								} else {
									matchedRun = false
								}
								break
							}
							if !matchesCrossOmittedExactLineOut(candOut, target, sanitTarget) {
								matchedRun = false
								break
							}
						}
						idx++
						k++
					}
					if !matchedRun {
						break
					}
					if partialLast {
						segEdits = append(segEdits, segMatchEdit{
							segIdx:          nextSeg,
							lineCount:       idx,
							partialLast:     true,
							lastPrefix:      spec.lines[L-1],
							lastSanitPrefix: specSanitAt(spec, L-1),
							rawLastMatched:  rawLastMatched,
							rawLastLine:     rawLastLine,
						})
						break
					}
					if k == L {
						break
					}
					if spec.linePatIDs[k] >= 0 && (len(spec.lines[k]) > collectorMaxPendingDiagLineBytes || (idx == lineCount && nextSeg < len(omittedMarkers))) {
						if idx != lineCount {
							break
						}
						if idx > 0 {
							segEdits = append(segEdits, segMatchEdit{
								segIdx:    nextSeg,
								lineCount: idx,
							})
						}
						consumedSeg = nextSeg
						continue
					}
					// k < L and non-overlong: ran out of lines in nextSeg; check trailing pending line.
					if idx > 0 {
						segEdits = append(segEdits, segMatchEdit{
							segIdx:    nextSeg,
							lineCount: idx,
						})
					}
					if hasPending && nextSeg == curSegID && k == L-1 &&
						(strings.HasPrefix(pendingLine, spec.lines[k]) ||
							(pendingClean != "" && matchesCrossOmittedLastLineOut(pendingClean, spec.lines[k], specSanitAt(spec, k)))) {
						tailPendingMatched = true
						k = L
					}
					break
				}
				if k != L {
					continue
				}

				if segBeforeLinesToRedact > 1 || (segBeforeLinesToRedact == 1 && spec.lines[0] != "") {
					ol, offsets := loadSegLines(mStart)
					if len(ol) > 0 {
						firstIdx := -1
						skipFirstSafePrefix := false
						switch {
						case targetFirstMetaID > 0 && mStart < len(segMetas) && len(segMetas[mStart]) == len(ol):
							idx := findSegMetaIdxForTargetID(segMetas[mStart], targetFirstMetaID)
							if idx >= 0 && idx < len(ol) {
								firstIdx = idx
								m := segMetas[mStart][idx]
								if m.minID > targetFirstMetaID || m.maxID > targetFirstMetaID {
									skipFirstSafePrefix = true
								}
							}
						case targetFirstMetaID <= 0 || (!hasFirstRawEnt && !preEntry.matched) || mStart >= len(segMetas) || len(segMetas[mStart]) != len(ol):
							firstIdx = max(0, len(ol)-segBeforeLinesToRedact)
							skipFirstSafePrefix = true
						}
						if firstIdx >= 0 && firstIdx < len(ol) {
							lastIdx := len(ol) - 1
							firstClean := strings.TrimSuffix(ol[firstIdx], "\n")
							lastClean := strings.TrimSuffix(ol[lastIdx], "\n")
							matchStart := 0
							if !skipFirstSafePrefix {
								sanit0 := specSanitAt(spec, 0)
								candRaw := ""
								if hasFirstRawEnt {
									candRaw = firstRawEnt.rawLine
								}
								matchStart = safeCrossOmittedFirstMatchStart(
									candRaw, firstRawEnt, hasFirstRawEnt, preEntry,
									firstClean, spec.lines[0], sanit0,
									preparedSecrets, redactedExporterForms,
								)
							}
							segSpans[mStart] = appendCrossOmittedSpan(
								segOuts[mStart], segSpans[mStart],
								offsets[firstIdx]+matchStart,
								offsets[lastIdx]+len(lastClean),
							)
						}
					}
				}
				for _, edit := range segEdits {
					s := edit.segIdx
					ol, offsets := loadSegLines(s)
					if len(ol) == 0 || edit.lineCount <= 0 {
						continue
					}
					lastIdx := min(len(ol), edit.lineCount) - 1
					lastClean := strings.TrimSuffix(ol[lastIdx], "\n")
					matchEnd := len(lastClean)
					if edit.partialLast {
						switch {
						case edit.lastPrefix == "":
							matchEnd = 0
						case strings.HasPrefix(lastClean, edit.lastPrefix):
							matchEnd = len(edit.lastPrefix)
						case edit.lastSanitPrefix != "" && edit.lastSanitPrefix != edit.lastPrefix && strings.HasPrefix(lastClean, edit.lastSanitPrefix):
							matchEnd = len(edit.lastSanitPrefix)
						case edit.rawLastMatched && len(edit.rawLastLine) >= len(edit.lastPrefix) &&
							len(lastClean) == len("[REDACTED]")+(len(edit.rawLastLine)-len(edit.lastPrefix)) &&
							strings.HasPrefix(lastClean, "[REDACTED]") &&
							strings.HasSuffix(lastClean, edit.rawLastLine[len(edit.lastPrefix):]):
							matchEnd = len("[REDACTED]")
						}
					}
					segSpans[s] = appendCrossOmittedSpan(
						segOuts[s], segSpans[s],
						offsets[0],
						offsets[lastIdx]+matchEnd,
					)
				}
				if tailPendingMatched && pendingClean != "" {
					keepFrom := len(pendingClean)
					sanitLast := specSanitAt(spec, L-1)
					switch {
					case spec.lines[L-1] == "":
						keepFrom = 0
					case strings.HasPrefix(pendingClean, spec.lines[L-1]):
						keepFrom = len(spec.lines[L-1])
					case sanitLast != "" && sanitLast != spec.lines[L-1] && strings.HasPrefix(pendingClean, sanitLast):
						keepFrom = len(sanitLast)
					case strings.HasPrefix(pendingLine, spec.lines[L-1]) &&
						len(pendingClean) == len("[REDACTED]")+(len(pendingLine)-len(spec.lines[L-1])) &&
						strings.HasPrefix(pendingClean, "[REDACTED]") &&
						strings.HasSuffix(pendingClean, pendingLine[len(spec.lines[L-1]):]):
						keepFrom = len("[REDACTED]")
					}
					if keepFrom > pendingKeepFrom {
						pendingKeepFrom = keepFrom
					}
				}
			}
		}
	}
	for s, spans := range segSpans {
		if len(spans) > 0 {
			segOuts[s] = applyDiagRedactionSpans(segOuts[s], spans)
		}
	}
	if pendingKeepFrom >= 0 && pendingClean != "" {
		if pendingKeepFrom <= len(pendingClean) && strings.HasPrefix(pendingClean[pendingKeepFrom:], "[REDACTED]") {
			pendingKeepFrom += len("[REDACTED]")
		}
		pendingClean = "[REDACTED]" + pendingClean[pendingKeepFrom:]
	}
	return segOuts, pendingClean
}

type diagStderrLineMeta struct {
	pemOcc                int
	entryInPEM            bool
	exitInPEM             bool
	omitted               bool
	nonSpace              bool
	sawPEM                bool
	sawPEMEnd             bool
	bearerSepOnly         bool
	closedEntryAuthQuotes uint8
	exitCross             diagCrossStreamState
}

func (m diagStderrLineMeta) closedEntryAuthQuote(q diagOpenQuoteKind) bool {
	if q == diagOpenQuoteNone {
		return false
	}
	return (m.closedEntryAuthQuotes & (1 << uint(q-1))) != 0
}

// String returns the sanitized, bounded diagnostic output collected so far.
func (b *BoundedDiagBuffer) String() string {
	res, _, _ := b.formatStringWithLineMeta(true, false, false)
	return res
}

func (b *BoundedDiagBuffer) formatStringWithLineMeta(trim, extResolveShortFold, extResolveAuthFold bool) (string, []diagStderrLineMeta, string) {
	if b == nil {
		return "", nil, ""
	}
	b.mu.Lock()
	retainedRaw := b.retained.String()
	pendingRaw := b.pending.String()
	dropping := b.droppingLine
	droppingSawPEM := b.droppedLineSawPEM
	inPEMBlock := b.inPEMKeyBlock
	pendingBearer := b.pendingBearer
	pendingBearerFold := b.pendingBearerFold
	pendingBearerFoldMin := b.pendingBearerFoldMin
	pendingShortFold := slices.Clone(b.pendingShortFold)
	pendingAuthFold := slices.Clone(b.pendingAuthFold)
	pendingExplicitBearer := b.pendingExplicitBearer
	pendingExplicitAuthHeaderOnly := b.pendingExplicitAuthHeaderOnly
	pendingExplicitAuthArray := b.pendingExplicitAuthArray
	pendingSecretArray := b.pendingSecretArray
	pendingCredContainer := b.pendingCredContainer
	pendingNonCredJSON := b.pendingNonCredJSON
	pendingQuotedSecret := b.pendingQuotedSecret
	pendingAuthQuote := b.pendingAuthQuote
	pendingLogfmtQuoted := b.pendingLogfmtQuoted
	omittedMarkers := slices.Clone(b.omittedMarkers)
	quoteBarriers := slices.Clone(b.quoteBarriers)
	retainedMeta := slices.Clone(b.retainedMeta)
	rawLines := slices.Clone(b.rawLines)
	curSegID := b.curSegID
	truncated := b.truncated
	var overlongTrackerCopy overlongBearerTracker
	if !truncated && dropping && len(pendingShortFold) > 0 {
		overlongTrackerCopy = b.overlongTracker
	}
	var overlongQuoteTrackerCopy overlongQuotedSecretTracker
	if !truncated && dropping && len(pendingAuthFold) > 0 {
		overlongQuoteTrackerCopy = b.overlongQuoteTracker
	}
	preparedSecrets := b.preparedSecrets
	multilineSecrets := b.multilineSecrets
	multilineHasOmitted := b.multilineHasOmittedMarker
	overlongMLSpecs := b.overlongMLSpecs
	redactedExporterForms := b.redactedExporterForms
	b.mu.Unlock()

	hasPendingLine := !truncated && !dropping && pendingRaw != ""
	var pendingClean string
	var pendingSuppress bool
	var pendingNextInBlock bool
	var pendingNextFold bool
	var pendingDeferShort *diagSpan
	var pendingDeferAuthTok string
	var pendingShortTok string
	var pendingResolvedShortFold bool
	var pendingResolvedAuthFold bool
	var pendingPEMOcc int32
	if hasPendingLine {
		pendingTrim := strings.TrimSuffix(pendingRaw, "\r")
		pendingBearerSpans := collectPendingExplicitBearerSpansWithAuthArray(
			pendingTrim, inPEMBlock, pendingBearer, pendingExplicitBearer, pendingExplicitAuthHeaderOnly, pendingExplicitAuthArray, pendingQuotedSecret,
		)
		pendingClean, pendingNextInBlock, _, pendingNextFold, _, _, pendingDeferShort, pendingResolvedShortFold, _, _, _, _, _, pendingSuppress, _, _, _, pendingResolvedAuthFold, pendingDeferAuthTok, _ = sanitizePEMLineDetailedWithPEMOcc(
			pendingTrim,
			inPEMBlock, pendingBearer, pendingBearerFold, pendingBearerFoldMin, pendingExplicitBearer && pendingBearerFold && pendingAuthQuote == diagOpenQuoteNone, false, pendingAuthArrayState{},
			pendingSecretArray, pendingCredContainer, pendingNonCredJSON, pendingQuotedSecret, pendingAuthQuote, pendingLogfmtQuoted,
			preparedSecrets, redactedExporterForms, pendingBearerSpans,
			false, true, true, true, &pendingPEMOcc,
		)
		if !pendingSuppress && !pendingNextInBlock && pendingDeferShort != nil && pendingNextFold {
			tokLen := pendingDeferShort.end - pendingDeferShort.start
			cleanTrim := strings.TrimSuffix(pendingClean, "\r")
			if tokLen > 0 && pendingDeferShort.end == len(pendingTrim) && len(cleanTrim) >= tokLen {
				candTok := pendingTrim[pendingDeferShort.start:pendingDeferShort.end]
				if cleanTrim[len(cleanTrim)-tokLen:] == candTok {
					pendingShortTok = candTok
				}
			}
		}
	} else if !truncated && dropping {
		if len(pendingShortFold) > 0 {
			overlongTrackerCopy.feed(nil, true)
			if overlongTrackerCopy.startFoldCompletedEligible() {
				pendingResolvedShortFold = true
			}
		}
		if len(pendingAuthFold) > 0 {
			overlongQuoteTrackerCopy.finishLine()
			if overlongQuoteTrackerCopy.authQuoteClosed {
				pendingResolvedAuthFold = true
			}
		}
	}
	if extResolveShortFold {
		pendingResolvedShortFold = true
	}
	if extResolveAuthFold {
		pendingResolvedAuthFold = true
	}
	var activePendingFold []diagPendingShortFoldLine
	if pendingResolvedShortFold && len(pendingShortFold) > 0 {
		activePendingFold = append(activePendingFold, pendingShortFold...)
	}
	if pendingResolvedAuthFold && len(pendingAuthFold) > 0 {
		activePendingFold = append(activePendingFold, pendingAuthFold...)
	}
	if len(activePendingFold) > 1 {
		slices.SortStableFunc(activePendingFold, func(a, b diagPendingShortFoldLine) int {
			if c := cmp.Compare(a.metaID, b.metaID); c != 0 {
				return c
			}
			return cmp.Compare(len(b.token), len(a.token))
		})
		w := 0
		for _, ps := range activePendingFold {
			if w > 0 && activePendingFold[w-1].metaID == ps.metaID {
				if len(ps.token) > len(activePendingFold[w-1].token) {
					activePendingFold[w-1] = ps
				}
				continue
			}
			activePendingFold[w] = ps
			w++
		}
		activePendingFold = activePendingFold[:w]
	}
	pendingCrossed := false

	rawCursor := 0
	takeSegRawLines := func(targetSegID int) []diagRawLineEntry {
		for rawCursor < len(rawLines) && rawLines[rawCursor].segID < targetSegID {
			rawCursor++
		}
		start := rawCursor
		for rawCursor < len(rawLines) && rawLines[rawCursor].segID == targetSegID {
			rawCursor++
		}
		return rawLines[start:rawCursor]
	}

	trackLineMeta := !trim
	var lineMeta []diagStderrLineMeta
	appendSegLineMeta := func(segOut string, segMeta []diagRetainedLineMeta) {
		if !trackLineMeta || segOut == "" {
			return
		}
		if len(segMeta) > 0 {
			for _, m := range segMeta {
				lineMeta = append(lineMeta, diagStderrLineMeta{
					pemOcc:     int(m.pemMarkerOcc),
					entryInPEM: m.inPEM,
					exitInPEM:  m.exitInPEM,
				})
			}
			return
		}
		linesCount := strings.Count(segOut, "\n")
		for range linesCount {
			lineMeta = append(lineMeta, diagStderrLineMeta{})
		}
	}
	appendMarkerLineMeta := func(markerStr string, m diagOmittedRange) {
		if !trackLineMeta || markerStr == "" {
			return
		}
		occ := 0
		if strings.HasPrefix(markerStr, collectorDiagOverlongPEMOmittedMarker) {
			occ = 1
		}
		lineMeta = append(lineMeta, diagStderrLineMeta{
			pemOcc:                occ,
			entryInPEM:            m.entryInPEM,
			exitInPEM:             m.exitCross.inPEMKeyBlock,
			omitted:               true,
			nonSpace:              m.nonSpace,
			sawPEM:                m.sawPEM,
			sawPEMEnd:             m.sawPEMEnd,
			bearerSepOnly:         m.bearerSepOnly,
			closedEntryAuthQuotes: m.closedEntryAuthQuotes,
			exitCross:             m.exitCross,
		})
	}

	var out strings.Builder
	if retainedRaw != "" || (hasPendingLine && len(multilineSecrets) > 0) {
		needSegSlice := len(overlongMLSpecs) > 0 && len(omittedMarkers) > 0
		needSegMeta := needSegSlice || len(activePendingFold) > 0 || trackLineMeta
		var segOuts []string
		var segRaws [][]diagRawLineEntry
		var segMetas [][]diagRetainedLineMeta
		var markerStrs []string
		if needSegSlice {
			segOuts = make([]string, len(omittedMarkers)+1)
			segRaws = make([][]diagRawLineEntry, len(omittedMarkers)+1)
			segMetas = make([][]diagRetainedLineMeta, len(omittedMarkers)+1)
			markerStrs = make([]string, len(omittedMarkers))
		}
		pos := 0
		segID := 0
		segEntryInLogfmt := false
		var segEntryNonCredJSON diagNonCredJSONState
		for i, m := range omittedMarkers {
			segRaw := takeSegRawLines(segID)
			var segOut string
			var segMeta []diagRetainedLineMeta
			if (m.start > pos && m.start <= len(retainedRaw)) || len(segRaw) > 0 {
				if needSegMeta {
					segOut, _, _, _, _, segMeta, _, _ = sanitizeSegmentWithMultilineRecoveryDetailedWithSegNonCred(
						retainedRaw, pos, m.start, segRaw, segEntryInLogfmt, segEntryNonCredJSON,
						false, "", "", false, false, false, 0, false, false, pendingAuthArrayState{},
						diagSecretArrayState{}, diagCredContainerState{}, diagNonCredJSONState{},
						diagOpenQuoteNone, diagOpenQuoteNone, false, false,
						quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
					)
					if len(activePendingFold) > 0 && segOut != "" {
						segOut, segMeta = applyResolvedShortFoldToTailSegOut(segOut, pos, segMeta, activePendingFold)
					}
				} else {
					segOut, _, _, _, _, _, _, _ = sanitizeSegmentWithMultilineRecoveryDetailedWithSegNonCred(
						retainedRaw, pos, m.start, segRaw, segEntryInLogfmt, segEntryNonCredJSON,
						false, "", "", false, false, false, 0, false, false, pendingAuthArrayState{},
						diagSecretArrayState{}, diagCredContainerState{}, diagNonCredJSONState{},
						diagOpenQuoteNone, diagOpenQuoteNone, false, false,
						quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
					)
				}
			}
			var markerStr string
			if m.start <= m.end && m.end <= len(retainedRaw) {
				markerStr = retainedRaw[m.start:m.end]
				pos = m.end
			}
			if needSegSlice {
				segOuts[i] = segOut
				segRaws[i] = segRaw
				segMetas[i] = segMeta
				markerStrs[i] = markerStr
			} else {
				appendSegLineMeta(segOut, segMeta)
				appendMarkerLineMeta(markerStr, m)
				out.WriteString(segOut)
				out.WriteString(markerStr)
			}
			segEntryInLogfmt = m.exitLogfmt || m.exitQuote == diagOpenQuoteEscapedLogfmt
			segEntryNonCredJSON = m.exitNonCredJSON
			segID++
		}
		var tailSegOut string
		var tailSegRaw []diagRawLineEntry
		var tailSegMeta []diagRetainedLineMeta
		if pos < len(retainedRaw) || (hasPendingLine && segID == curSegID && len(multilineSecrets) > 0) {
			tailSegRaw = takeSegRawLines(segID)
			usePending := hasPendingLine && segID == curSegID
			var tailSegAuthArray pendingAuthArrayState
			var tailSegSecretArray diagSecretArrayState
			var tailSegCredContainer diagCredContainerState
			var tailSegNonCredJSON diagNonCredJSONState
			tailSegAuthQuote := diagOpenQuoteNone
			if usePending {
				tailSegAuthArray = pendingExplicitAuthArray
				tailSegSecretArray = pendingSecretArray
				tailSegCredContainer = pendingCredContainer
				tailSegNonCredJSON = pendingNonCredJSON
				tailSegAuthQuote = pendingAuthQuote
			}
			segOut, rebuiltPending, handledPending, crossed, _, segMeta, _, _ := sanitizeSegmentWithMultilineRecoveryDetailedWithSegNonCred(
				retainedRaw, pos, len(retainedRaw), tailSegRaw, segEntryInLogfmt, segEntryNonCredJSON,
				usePending, pendingRaw, pendingClean, inPEMBlock, pendingBearer, pendingBearerFold, pendingBearerFoldMin,
				pendingExplicitBearer && usePending, pendingExplicitAuthHeaderOnly && usePending, tailSegAuthArray,
				tailSegSecretArray, tailSegCredContainer, tailSegNonCredJSON,
				pendingQuotedSecret, tailSegAuthQuote, pendingLogfmtQuoted, pendingSuppress,
				quoteBarriers, retainedMeta, preparedSecrets, multilineSecrets, redactedExporterForms,
			)
			if len(activePendingFold) > 0 && segOut != "" {
				segOut, segMeta = applyResolvedShortFoldToTailSegOut(segOut, pos, segMeta, activePendingFold)
			}
			tailSegOut = segOut
			tailSegMeta = segMeta
			if handledPending {
				pendingClean = rebuiltPending
				pendingCrossed = crossed
				if pendingClean != "" {
					hasTrailingCR := strings.HasSuffix(pendingClean, "\r")
					pendingCleanTrim := strings.TrimSuffix(pendingClean, "\r")
					pendingExplicitQuote := pendingQuotedSecret
					pendingAuthArr := pendingExplicitAuthArray
					if crossed {
						pendingExplicitQuote = diagOpenQuoteNone
						pendingAuthArr = pendingAuthArrayState{}
					}
					if remSpans := collectPendingExplicitBearerSpansWithAuthArray(
						pendingCleanTrim,
						false,
						pendingBearer && !crossed,
						pendingExplicitBearer && !crossed,
						pendingExplicitAuthHeaderOnly && !crossed,
						pendingAuthArr,
						pendingExplicitQuote,
					); len(remSpans) > 0 {
						pendingClean = applyDiagRedactionSpans(pendingCleanTrim, remSpans)
						if hasTrailingCR {
							pendingClean += "\r"
						}
					}
				}
			}
		}
		if needSegSlice {
			if segID < len(segOuts) {
				segOuts[segID] = tailSegOut
				segRaws[segID] = tailSegRaw
				segMetas[segID] = tailSegMeta
			}
			segOuts, pendingClean = applyOverlongCrossOmittedRedactions(
				segOuts, segRaws, segMetas, omittedMarkers,
				hasPendingLine, pendingRaw, pendingClean, curSegID,
				overlongMLSpecs, preparedSecrets, redactedExporterForms,
			)
			for i := 0; i < len(markerStrs); i++ {
				appendSegLineMeta(segOuts[i], segMetas[i])
				appendMarkerLineMeta(markerStrs[i], omittedMarkers[i])
				out.WriteString(segOuts[i])
				out.WriteString(markerStrs[i])
			}
			if len(segOuts) > len(markerStrs) {
				appendSegLineMeta(segOuts[len(markerStrs)], segMetas[len(markerStrs)])
				out.WriteString(segOuts[len(markerStrs)])
			}
		} else {
			appendSegLineMeta(tailSegOut, tailSegMeta)
			out.WriteString(tailSegOut)
		}
	}
	if hasPendingLine && !pendingSuppress && pendingClean != "" {
		patchPendingToken := func(tok string) {
			if tok == "" {
				return
			}
			hasTrailingCR := strings.HasSuffix(pendingClean, "\r")
			noCR := strings.TrimSuffix(pendingClean, "\r")
			if ts, te, ok := matchDiagDeferTokenEnd(noCR, 0, len(noCR), tok); ok {
				noCR = noCR[:ts] + replaceDeferTokenPreservingPEM(tok) + noCR[te:]
				if hasTrailingCR {
					pendingClean = noCR + "\r"
				} else {
					pendingClean = noCR
				}
			}
		}
		if extResolveAuthFold && pendingDeferAuthTok != "" {
			patchPendingToken(pendingDeferAuthTok)
		} else if extResolveShortFold && pendingShortTok != "" {
			patchPendingToken(pendingShortTok)
		}
	}
	if out.Len() > collectorMaxDiagBytes {
		full := out.String()
		cur := full[:collectorMaxDiagBytes]
		if lastNL := strings.LastIndexByte(cur, '\n'); lastNL >= 0 {
			cur = cur[:lastNL+1]
		} else if !utf8.RuneStart(full[collectorMaxDiagBytes]) {
			i := len(cur) - 1
			for i > 0 && len(cur)-i < utf8.UTFMax && !utf8.RuneStart(cur[i]) {
				i--
			}
			if utf8.RuneStart(cur[i]) && !utf8.FullRuneInString(cur[i:]) {
				cur = cur[:i]
			}
		}
		if trackLineMeta {
			keepLines := strings.Count(cur, "\n")
			partialFirstLine := cur != "" && !strings.HasSuffix(cur, "\n")
			if partialFirstLine {
				keepLines++
			}
			if keepLines < len(lineMeta) {
				lineMeta = lineMeta[:keepLines]
			}
			if partialFirstLine && len(lineMeta) > 0 {
				last := &lineMeta[len(lineMeta)-1]
				if last.pemOcc > 0 && nthSubstringIndex(cur, "[REDACTED_PRIVATE_KEY]", last.pemOcc) < 0 {
					last.pemOcc = 0
				}
				restOfFirstLine := full[len(cur):]
				if nl := strings.IndexByte(restOfFirstLine, '\n'); nl >= 0 {
					restOfFirstLine = restOfFirstLine[:nl]
				}
				if strings.TrimSuffix(restOfFirstLine, "\r") != "" {
					last.exitInPEM = false
				}
			}
		}
		out.Reset()
		out.WriteString(cur)
		truncated = true
	}
	var trailingMarker string
	switch {
	case truncated:
		if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
			out.WriteByte('\n')
		}
		trailingMarker = collectorDiagTruncatedMarker
		out.WriteString(trailingMarker)
	case dropping:
		if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
			out.WriteByte('\n')
		}
		if droppingSawPEM {
			trailingMarker = collectorDiagOverlongPEMOmittedMarker
		} else {
			trailingMarker = collectorDiagOverlongOmittedMarker
		}
		out.WriteString(trailingMarker)
	case hasPendingLine:
		if !pendingSuppress {
			switch {
			case pendingCrossed && strings.HasSuffix(out.String(), "[REDACTED]\n") && strings.HasPrefix(pendingClean, "[REDACTED]"):
				cur := out.String()
				trimmedPrev := cur[:len(cur)-1]
				tailPending := pendingClean[len("[REDACTED]"):]
				if len(trimmedPrev)+len(tailPending) <= collectorMaxDiagBytes {
					if trackLineMeta && len(lineMeta) > 0 {
						lineMeta[len(lineMeta)-1].exitInPEM = pendingNextInBlock
						if pendingPEMOcc > 0 && lineMeta[len(lineMeta)-1].pemOcc == 0 {
							lastNL := strings.LastIndexByte(trimmedPrev, '\n')
							lastLine := trimmedPrev[lastNL+1:]
							lineMeta[len(lineMeta)-1].pemOcc = strings.Count(lastLine, "[REDACTED_PRIVATE_KEY]") + int(pendingPEMOcc)
						}
					}
					out.Reset()
					out.WriteString(trimmedPrev)
					out.WriteString(tailPending)
				} else {
					trailingMarker = collectorDiagTruncatedMarker
					out.WriteString(trailingMarker)
				}
			case out.Len()+len(pendingClean) <= collectorMaxDiagBytes:
				if trackLineMeta {
					lineMeta = append(lineMeta, diagStderrLineMeta{
						pemOcc:     int(pendingPEMOcc),
						entryInPEM: inPEMBlock,
						exitInPEM:  pendingNextInBlock,
					})
				}
				out.WriteString(pendingClean)
			default:
				if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
					out.WriteByte('\n')
				}
				trailingMarker = collectorDiagTruncatedMarker
				out.WriteString(trailingMarker)
			}
		}
	}
	res := out.String()
	if multilineHasOmitted && len(omittedMarkers) > 0 {
		var omittedSecrets []string
		for _, s := range multilineSecrets {
			if strings.Contains(s, "[overlong diagnostic line omitted]") {
				omittedSecrets = append(omittedSecrets, s)
			}
		}
		if len(omittedSecrets) > 0 {
			if omittedSpans := collectLiteralSecretSpans(res, omittedSecrets); len(omittedSpans) > 0 {
				res, lineMeta, trailingMarker = applyOmittedSecretSpansWithLineMeta(
					res, omittedSpans, lineMeta, trailingMarker, trackLineMeta,
				)
			}
		}
	}
	if trim {
		return strings.TrimSpace(res), lineMeta, trailingMarker
	}
	return res, lineMeta, trailingMarker
}
