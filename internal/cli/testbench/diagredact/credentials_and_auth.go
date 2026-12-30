// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func sanitizePEMLineWithPendingBearer(line string, inPEMBlock, pendingBearer bool, preparedSecrets, redactedExporterForms []string) (clean string, nextInBlock, nextPendingBearer, suppress bool) {
	clean, nextInBlock, nextPendingBearer, _, suppress = sanitizePEMLineWithPendingState(line, inPEMBlock, pendingBearer, false, preparedSecrets, redactedExporterForms)
	return clean, nextInBlock, nextPendingBearer, suppress
}

func sanitizePEMLineWithPendingState(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	preparedSecrets, redactedExporterForms []string,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold, suppress bool) {
	clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, _, suppress = sanitizePEMLineWithFullPendingState(
		line, inPEMBlock, pendingBearer, pendingBearerFold, diagOpenQuoteNone, preparedSecrets, redactedExporterForms,
	)
	return clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, suppress
}

func sanitizePEMLineWithFullPendingState(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	preparedSecrets, redactedExporterForms []string,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool) {
	return sanitizePEMLineWithFullPendingStateAndExtraCredSpans(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, pendingQuotedSecret,
		preparedSecrets, redactedExporterForms, nil,
	)
}

func sanitizePEMLineWithFullPendingStateAndExtraCredSpans(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool) {
	return sanitizePEMLineWithLogfmtPendingStateAndExtraCredSpans(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, pendingQuotedSecret,
		pendingQuotedSecret == diagOpenQuoteEscapedLogfmt,
		preparedSecrets, redactedExporterForms, extraCredSpans,
	)
}

func sanitizePEMLineWithLogfmtPendingStateAndExtraCredSpans(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool) {
	return sanitizePEMLineWithLogfmtAndExplicitBearer(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, false, false,
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms, extraCredSpans,
	)
}

func sanitizePEMLineWithLogfmtAndExplicitBearer(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold, entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool) {
	return sanitizePEMLineWithLogfmtAndExplicitBearerAndAuthArray(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, entryExplicitBearer, entryExplicitAuthHeaderOnly, pendingAuthArrayState{},
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms, extraCredSpans,
	)
}

func sanitizePEMLineWithLogfmtAndExplicitBearerAndAuthArray(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold, entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool) {
	clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextQuotedSecret, suppress, _, _, _ = sanitizePEMLineWithLogfmtPendingStateExtraCredSpansLeadAndExplicitBearerOpts(
		line,
		inPEMBlock,
		pendingBearer,
		pendingBearerFold,
		entryExplicitBearer,
		entryExplicitAuthHeaderOnly,
		entryExplicitAuthArray,
		pendingQuotedSecret,
		pendingLogfmtQuoted,
		preparedSecrets,
		redactedExporterForms,
		extraCredSpans,
		false,
		true,
	)
	return clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextQuotedSecret, suppress
}

func downgradePEMSpansOverlappingExtra(spans, extraCredSpans []diagSpan) {
	if len(extraCredSpans) == 0 {
		return
	}
	hasPEM := false
	for i := range spans {
		if spans[i].kind == diagSpanPEM {
			hasPEM = true
			break
		}
	}
	if !hasPEM {
		return
	}
	mergedExtra := mergeSortedDiagIntervals(slices.Clone(extraCredSpans))
	if len(mergedExtra) == 0 {
		return
	}
	for i := range spans {
		if spans[i].kind != diagSpanPEM {
			continue
		}
		spStart, spEnd := spans[i].start, spans[i].end
		idx, _ := slices.BinarySearchFunc(mergedExtra, spStart, func(ex diagSpan, target int) int {
			if ex.end <= target {
				return -1
			}
			return 1
		})
		if idx < len(mergedExtra) && mergedExtra[idx].start < spEnd && spStart < mergedExtra[idx].end {
			spans[i].kind = diagSpanCred
			spans[i].repl = "[REDACTED]"
		}
	}
}

func sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool) {
	return sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold,
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		false,
	)
}

func sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool) {
	return sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixFullOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold,
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		preferExtraCredOverPEM,
		true,
	)
}

func sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixFullOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM bool,
	allowFreshRecord bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool) {
	clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextQuotedSecret, suppress, leadExitLogfmt, hasLeadRedacted, _ = sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixAndRawOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold,
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		preferExtraCredOverPEM,
		allowFreshRecord,
	)
	return clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextQuotedSecret, suppress, leadExitLogfmt, hasLeadRedacted
}

func sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixAndRawOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM bool,
	allowFreshRecord bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool, leadRawOut string) {
	return sanitizePEMLineWithLogfmtPendingStateExtraCredSpansLeadAndExplicitBearerOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, false, false, pendingAuthArrayState{},
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		preferExtraCredOverPEM,
		allowFreshRecord,
	)
}

func sanitizePEMLineWithLogfmtPendingStateExtraCredSpansLeadAndExplicitBearerOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold, entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM bool,
	allowFreshRecord bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool, leadRawOut string) {
	var nextFold bool
	clean, nextInBlock, nextPendingBearer, nextFold, _, _, _, _, nextQuotedSecret, suppress, leadExitLogfmt, hasLeadRedacted, leadRawOut = sanitizePEMLineWithExplicitFoldMinOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, 0, entryExplicitBearer, entryExplicitAuthHeaderOnly, entryExplicitAuthArray,
		pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		preferExtraCredOverPEM, allowFreshRecord, true, true,
	)
	return clean, nextInBlock, nextPendingBearer, nextFold, nextQuotedSecret, suppress, leadExitLogfmt, hasLeadRedacted, leadRawOut
}

func sanitizePEMLineWithExplicitFoldMinOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextPendingBearerFoldMin uint8, continuedPrevFold bool, deferShortFold *diagSpan, resolvedShortFold bool, nextQuotedSecret diagOpenQuoteKind, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool, leadRawOut string) {
	clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextPendingBearerFoldMin, continuedPrevFold, deferShortFold, resolvedShortFold, nextQuotedSecret, _, _, suppress, leadExitLogfmt, hasLeadRedacted, leadRawOut = sanitizePEMLineWithContainerAndArrayOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold, pendingBearerFoldMin,
		entryExplicitBearer, entryExplicitAuthHeaderOnly, entryExplicitAuthArray,
		diagSecretArrayState{}, diagCredContainerState{}, pendingQuotedSecret, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold,
	)
	return
}

func sanitizePEMLineWithContainerAndArrayOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	entrySecretArray diagSecretArrayState,
	entryCredContainer diagCredContainerState,
	pendingQuotedSecret diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextPendingBearerFoldMin uint8, continuedPrevFold bool, deferShortFold *diagSpan, resolvedShortFold bool, nextQuotedSecret diagOpenQuoteKind, nextSecretArray diagSecretArrayState, nextCredContainer diagCredContainerState, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool, leadRawOut string) {
	clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextPendingBearerFoldMin, continuedPrevFold, deferShortFold, resolvedShortFold, nextQuotedSecret, _, nextSecretArray, nextCredContainer, suppress, leadExitLogfmt, hasLeadRedacted, leadRawOut = sanitizePEMLineWithContainerArrayAndAuthOpts(
		line, inPEMBlock, pendingBearer, pendingBearerFold, pendingBearerFoldMin,
		entryExplicitBearer, entryExplicitAuthHeaderOnly, entryExplicitAuthArray,
		entrySecretArray, entryCredContainer, pendingQuotedSecret, diagOpenQuoteNone, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms, extraCredSpans,
		preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold,
	)
	return
}

func doesLineCloseAuthQuote(rawLine string, inPEM bool, pendAuthQuote diagOpenQuoteKind, allowFreshRecord bool) bool {
	if pendAuthQuote == diagOpenQuoteNone {
		return false
	}
	line := rawLine
	if inPEM {
		if !strings.Contains(line, "-----") {
			return false
		}
		endLoc := reDiagPEMEnd.FindStringIndex(line)
		if endLoc == nil {
			return false
		}
		line = line[endLoc[1]:]
		if line == "" {
			return false
		}
	}
	if allowFreshRecord && isFreshDiagStructuredRecordLine(line) {
		return false
	}
	spans, nextIn := collectPEMLineSpans(line)
	scanEnd := len(line)
	if nextIn && len(spans) > 0 {
		scanEnd = spans[len(spans)-1].start
	}
	_, _, _, _, ok := findAuthQuoteCloseEnd(line[:scanEnd], pendAuthQuote)
	return ok
}

func doesLineResolveBearerShortFold(rawLine string, pendFoldMin uint8, explicitBearer bool) bool {
	if trimRightJSONWhitespaceEndFrom(rawLine, len(rawLine), 0, false) == 0 {
		return false
	}
	_, ok, _, _ := collectFoldedBearerContinuationSpanWithMinOpts(rawLine, pendFoldMin, explicitBearer)
	return ok
}

func findAuthQuoteCloseEnd(line string, authQuote diagOpenQuoteKind) (closeEnd, tailStart int, extraTailCreds []diagSpan, closedViaEscaped, ok bool) {
	if authQuote == diagOpenQuoteNone {
		return 0, 0, nil, false, false
	}
	if authQuote.isEscaped() {
		escRel := findClosingJSONEscapedQuote(line)
		bareRel := findEscapedQuoteOuterCloseFallback(line, authQuote == diagOpenQuoteEscapedLogfmt)
		if escRel >= 0 && (bareRel < 0 || escRel <= bareRel) {
			return escRel, escRel + 2, nil, true, true
		}
		if bareRel >= 0 {
			tailStart = bareRel + 1
			if authQuote == diagOpenQuoteEscapedLogfmt && tailStart < len(line) && line[tailStart] == ',' && isValidLogfmtTrailingSeparatorAfterComma(line, tailStart) {
				tailStart++
			}
			if authQuote == diagOpenQuoteEscapedLogfmt && tailStart < len(line) && (line[tailStart] == ' ' || line[tailStart] == '\t' || tailStart > bareRel+1) {
				lineNoCR := strings.TrimSuffix(line, "\r")
				if okTail, _, tailCreds := parseLogfmtTailAndCollectSpans(lineNoCR, tailStart, 0); okTail && len(tailCreds) > 0 {
					extraTailCreds = tailCreds
				}
			}
			return bareRel, tailStart, extraTailCreds, false, true
		}
		return 0, 0, nil, false, false
	}
	if endRel := findClosingDoubleQuoteOnLine(line); endRel >= 0 {
		return endRel, endRel + 1, nil, false, true
	}
	return 0, 0, nil, false, false
}

func hasUncoveredNonWSInPrefixOpts(prefix string, spans []diagSpan, skipRedactedTokens bool) bool {
	if prefix == "" {
		return false
	}
	var merged []diagSpan
	if len(spans) > 0 {
		merged = mergeDiagRedactionSpans(slices.Clone(spans))
	}
	sIdx := 0
	for i := 0; i < len(prefix); {
		for sIdx < len(merged) && merged[sIdx].end <= i {
			sIdx++
		}
		if sIdx < len(merged) && merged[sIdx].start <= i && i < merged[sIdx].end {
			i = merged[sIdx].end
			continue
		}
		if isHorizontalOrVerticalSpace(prefix[i]) || prefix[i] == '\r' {
			i++
			continue
		}
		if skipRedactedTokens && prefix[i] == '[' {
			if mLen, ok := matchRedactedTokenLenAt(prefix, i); ok {
				i += mLen
				continue
			}
		}
		limit := len(prefix)
		if sIdx < len(merged) && merged[sIdx].start < limit {
			limit = merged[sIdx].start
		}
		if skipRedactedTokens {
			if relBr := strings.IndexByte(prefix[i:limit], '['); relBr >= 0 {
				if relBr > 0 && trimRightJSONWhitespaceEndFrom(prefix[:i+relBr], i+relBr, i, true) > i {
					return true
				}
				if mLen, ok := matchRedactedTokenLenAt(prefix, i+relBr); ok && i+relBr+mLen <= limit {
					i = i + relBr + mLen
					continue
				}
				return true
			}
		}
		if trimRightJSONWhitespaceEndFrom(prefix[:limit], limit, i, true) > i {
			return true
		}
		i = limit
	}
	return false
}

func detectTrailingJSONAuthBearerFoldQuote(tail string, entryLogfmt bool) diagOpenQuoteKind {
	tailNoCR := strings.TrimSuffix(tail, "\r")
	if tailNoCR == "" {
		return diagOpenQuoteNone
	}
	scan := func(escaped bool) diagOpenQuoteKind {
		for cursor := 0; cursor < len(tailNoCR); {
			valStart, ok := findNextJSONQuotedKeyValStart(tailNoCR, cursor, escaped, overlongKeyMatchAuth)
			if !ok {
				break
			}
			if escaped {
				if endRel := findClosingJSONEscapedQuote(tailNoCR[valStart:]); endRel >= 0 {
					cursor = valStart + endRel + 2
					continue
				}
				if bareRel := findEscapedQuoteOuterCloseFallback(tailNoCR[valStart:], entryLogfmt); bareRel >= 0 {
					cursor = max(valStart+1, valStart+bareRel)
					continue
				}
			} else if endRel := findClosingDoubleQuoteOnLine(tailNoCR[valStart:]); endRel >= 0 {
				cursor = valStart + endRel + 1
				continue
			}
			isBearer, _, hasTok := parseJSONAuthBearerInfo(tailNoCR, valStart, len(tailNoCR), escaped)
			if isBearer && !hasTok {
				if !escaped {
					return diagOpenQuotePlain
				}
				sc := logfmtPrefixScanner{pos: 0, inQuoted: entryLogfmt}
				if sc.advanceTo(tailNoCR, valStart) {
					return diagOpenQuoteEscapedLogfmt
				}
				return diagOpenQuoteEscaped
			}
			cursor = max(valStart+1, len(tailNoCR))
		}
		return diagOpenQuoteNone
	}
	if q := scan(false); q != diagOpenQuoteNone {
		return q
	}
	return scan(true)
}

func appendRedactedAuthPrefixGapsAroundPEM(spans []diagSpan, line string, closeEnd int) []diagSpan {
	if closeEnd <= 0 {
		return spans
	}
	var pemSpans []diagSpan
	for _, sp := range spans {
		if sp.kind == diagSpanPEM && sp.start < closeEnd && sp.end > 0 {
			pemSpans = append(pemSpans, sp)
		}
	}
	if len(pemSpans) == 0 {
		return append(spans, diagSpan{start: 0, end: closeEnd, kind: diagSpanCred, repl: "[REDACTED]"})
	}
	pemSpans = mergeSortedDiagIntervals(pemSpans)
	shiftSpans := func(start, end int) []diagSpan {
		var sub []diagSpan
		for _, sp := range spans {
			if sp.end > start && sp.start < end {
				sub = append(sub, diagSpan{
					start: max(0, sp.start-start),
					end:   min(end-start, sp.end-start),
					kind:  sp.kind,
					repl:  sp.repl,
				})
			}
		}
		return sub
	}
	cur := 0
	for _, pm := range pemSpans {
		gapEnd := min(closeEnd, pm.start)
		if gapEnd > cur {
			gapTrimEnd := gapEnd
			for gapTrimEnd > cur && isHorizontalOrVerticalSpace(line[gapTrimEnd-1]) {
				gapTrimEnd--
			}
			if gapTrimEnd > cur && hasUncoveredNonWSInPrefixOpts(line[cur:gapTrimEnd], shiftSpans(cur, gapTrimEnd), true) {
				spans = append(spans, diagSpan{start: cur, end: gapTrimEnd, kind: diagSpanCred, repl: "[REDACTED]"})
			}
		}
		if pm.end > cur {
			cur = pm.end
		}
		if cur >= closeEnd {
			return spans
		}
	}
	if closeEnd > cur {
		gapStart := cur
		for gapStart < closeEnd && isHorizontalOrVerticalSpace(line[gapStart]) {
			gapStart++
		}
		if closeEnd > gapStart && hasUncoveredNonWSInPrefixOpts(line[gapStart:closeEnd], shiftSpans(gapStart, closeEnd), true) {
			spans = append(spans, diagSpan{start: gapStart, end: closeEnd, kind: diagSpanCred, repl: "[REDACTED]"})
		}
	}
	return spans
}

func sanitizePEMLineWithContainerArrayAndAuthOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	entrySecretArray diagSecretArrayState,
	entryCredContainer diagCredContainerState,
	pendingQuotedSecret diagOpenQuoteKind,
	entryAuthQuote diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextPendingBearerFoldMin uint8, continuedPrevFold bool, deferShortFold *diagSpan, resolvedShortFold bool, nextQuotedSecret diagOpenQuoteKind, nextAuthQuote diagOpenQuoteKind, nextSecretArray diagSecretArrayState, nextCredContainer diagCredContainerState, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool, leadRawOut string) {
	clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextPendingBearerFoldMin, continuedPrevFold, deferShortFold, resolvedShortFold, nextQuotedSecret, nextAuthQuote, nextSecretArray, nextCredContainer, _, suppress, leadExitLogfmt, hasLeadRedacted, leadRawOut, _, _, _ = sanitizePEMLineDetailedWithContainerArrayAuthAndNonCredOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold,
		pendingBearerFoldMin,
		entryExplicitBearer, entryExplicitAuthHeaderOnly,
		entryExplicitAuthArray,
		entrySecretArray,
		entryCredContainer,
		diagNonCredJSONState{},
		pendingQuotedSecret,
		entryAuthQuote,
		pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold,
	)
	return clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextPendingBearerFoldMin, continuedPrevFold, deferShortFold, resolvedShortFold, nextQuotedSecret, nextAuthQuote, nextSecretArray, nextCredContainer, suppress, leadExitLogfmt, hasLeadRedacted, leadRawOut
}

func sanitizePEMLineWithContainerArrayAuthAndNonCredOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	entrySecretArray diagSecretArrayState,
	entryCredContainer diagCredContainerState,
	entryNonCredJSON diagNonCredJSONState,
	pendingQuotedSecret diagOpenQuoteKind,
	entryAuthQuote diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextPendingBearerFoldMin uint8, continuedPrevFold bool, deferShortFold *diagSpan, resolvedShortFold bool, nextQuotedSecret diagOpenQuoteKind, nextAuthQuote diagOpenQuoteKind, nextSecretArray diagSecretArrayState, nextCredContainer diagCredContainerState, nextNonCredJSON diagNonCredJSONState, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool, leadRawOut string) {
	clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextPendingBearerFoldMin, continuedPrevFold, deferShortFold, resolvedShortFold, nextQuotedSecret, nextAuthQuote, nextSecretArray, nextCredContainer, nextNonCredJSON, suppress, leadExitLogfmt, hasLeadRedacted, leadRawOut, _, _, _ = sanitizePEMLineDetailedWithContainerArrayAuthAndNonCredOpts(
		line,
		inPEMBlock, pendingBearer, pendingBearerFold,
		pendingBearerFoldMin,
		entryExplicitBearer, entryExplicitAuthHeaderOnly,
		entryExplicitAuthArray,
		entrySecretArray,
		entryCredContainer,
		entryNonCredJSON,
		pendingQuotedSecret,
		entryAuthQuote,
		pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms,
		extraCredSpans,
		preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold,
	)
	return clean, nextInBlock, nextPendingBearer, nextPendingBearerFold, nextPendingBearerFoldMin, continuedPrevFold, deferShortFold, resolvedShortFold, nextQuotedSecret, nextAuthQuote, nextSecretArray, nextCredContainer, nextNonCredJSON, suppress, leadExitLogfmt, hasLeadRedacted, leadRawOut
}

func transitionNonCredJSONOnQuotedSecretClose(entry diagNonCredJSONState, pendingQuote diagOpenQuoteKind, closedInnerViaEsc, closedOuterViaBare bool) diagNonCredJSONState {
	if !entry.active || entry.depth <= 0 {
		return diagNonCredJSONState{}
	}
	if !closedOuterViaBare {
		if closedInnerViaEsc {
			return entry
		}
		if !pendingQuote.isEscaped() {
			next := entry
			if next.inString {
				next.inString = false
				next.esc = false
				next.phase = diagNonCredPhaseExpectCommaOrClose
			}
			return next
		}
		return diagNonCredJSONState{}
	}
	if pendingQuote == diagOpenQuoteEscaped {
		next := entry
		if next.inString {
			next.inString = false
			next.esc = false
			next.phase = diagNonCredPhaseExpectCommaOrClose
		}
		return next
	}
	return diagNonCredJSONState{}
}

func transitionNonCredJSONOnAuthQuoteClose(entry diagNonCredJSONState, authQuote diagOpenQuoteKind, viaEsc bool) diagNonCredJSONState {
	if !entry.active {
		return diagNonCredJSONState{}
	}
	if !viaEsc && authQuote == diagOpenQuoteEscapedLogfmt {
		return diagNonCredJSONState{}
	}
	next := entry
	if !viaEsc && next.inString {
		next.inString = false
		next.esc = false
		next.phase = diagNonCredPhaseExpectCommaOrClose
	}
	return next
}

func sanitizePEMLineDetailedWithContainerArrayAuthAndNonCredOpts(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	entrySecretArray diagSecretArrayState,
	entryCredContainer diagCredContainerState,
	entryNonCredJSON diagNonCredJSONState,
	pendingQuotedSecret diagOpenQuoteKind,
	entryAuthQuote diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold bool,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextPendingBearerFoldMin uint8, continuedPrevFold bool, deferShortFold *diagSpan, resolvedShortFold bool, nextQuotedSecret diagOpenQuoteKind, nextAuthQuote diagOpenQuoteKind, nextSecretArray diagSecretArrayState, nextCredContainer diagCredContainerState, nextNonCredJSON diagNonCredJSONState, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool, leadRawOut string, authClosed bool, deferAuthTok string, nextPendingBearerFoldExplicit bool) {
	return sanitizePEMLineDetailedWithPEMOcc(
		line, inPEMBlock, pendingBearer, pendingBearerFold, pendingBearerFoldMin,
		entryExplicitBearer, entryExplicitAuthHeaderOnly, entryExplicitAuthArray,
		entrySecretArray, entryCredContainer, entryNonCredJSON,
		pendingQuotedSecret, entryAuthQuote, pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms, extraCredSpans,
		preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold, nil,
	)
}

func sanitizePEMLineDetailedWithPEMOcc(
	line string,
	inPEMBlock, pendingBearer, pendingBearerFold bool,
	pendingBearerFoldMin uint8,
	entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	entrySecretArray diagSecretArrayState,
	entryCredContainer diagCredContainerState,
	entryNonCredJSON diagNonCredJSONState,
	pendingQuotedSecret diagOpenQuoteKind,
	entryAuthQuote diagOpenQuoteKind,
	pendingLogfmtQuoted bool,
	preparedSecrets, redactedExporterForms []string,
	extraCredSpans []diagSpan,
	preferExtraCredOverPEM, allowFreshRecord, allowSpaceOnlyContinuation, allowShortTrailingFold bool,
	outPEMOcc *int32,
) (clean string, nextInBlock, nextPendingBearer, nextPendingBearerFold bool, nextPendingBearerFoldMin uint8, continuedPrevFold bool, deferShortFold *diagSpan, resolvedShortFold bool, nextQuotedSecret diagOpenQuoteKind, nextAuthQuote diagOpenQuoteKind, nextSecretArray diagSecretArrayState, nextCredContainer diagCredContainerState, nextNonCredJSON diagNonCredJSONState, suppress bool, leadExitLogfmt bool, hasLeadRedacted bool, leadRawOut string, authClosed bool, deferAuthTok string, nextPendingBearerFoldExplicit bool) {
	if inPEMBlock {
		carryNonCred := diagNonCredJSONState{}
		if entryNonCredJSON.active && entryNonCredJSON.inString &&
			!entryCredContainer.active &&
			!entrySecretArray.isEscapedLogfmt() &&
			entryAuthQuote != diagOpenQuoteEscapedLogfmt &&
			pendingQuotedSecret != diagOpenQuoteEscapedLogfmt {
			carryNonCred = entryNonCredJSON
		}
		if !strings.Contains(line, "-----") {
			if carryNonCred.active && carryNonCred.inString && findClosingDoubleQuoteOnLine(line) >= 0 {
				carryNonCred.reset()
			}
			return "", true, false, false, 0, false, nil, false, pendingQuotedSecret, entryAuthQuote, entrySecretArray, entryCredContainer, carryNonCred, true, false, false, "", false, "", false
		}
		endLoc := reDiagPEMEnd.FindStringIndex(line)
		if endLoc == nil {
			if carryNonCred.active && carryNonCred.inString && findClosingDoubleQuoteOnLine(line) >= 0 {
				carryNonCred.reset()
			}
			return "", true, false, false, 0, false, nil, false, pendingQuotedSecret, entryAuthQuote, entrySecretArray, entryCredContainer, carryNonCred, true, false, false, "", false, "", false
		}
		if carryNonCred.active && carryNonCred.inString && findClosingDoubleQuoteOnLine(line[:endLoc[1]]) >= 0 {
			carryNonCred.reset()
		}
		rem := line[endLoc[1]:]
		if rem == "" {
			return "", false, false, false, 0, false, nil, false, pendingQuotedSecret, entryAuthQuote, entrySecretArray, entryCredContainer, carryNonCred, true, false, false, "", false, "", false
		}
		extraOverlapsEnd := false
		if preferExtraCredOverPEM {
			for _, ex := range extraCredSpans {
				if ex.start < endLoc[1] && ex.end > 0 {
					extraOverlapsEnd = true
					break
				}
			}
		}
		shiftedExtra := shiftDiagSpansByOffset(extraCredSpans, endLoc[1])
		cleanRem, nextIn, nextBearer, nextFold, nextFoldMin, _, remDefer, remResolved, nextQuote, remAuthQuote, nextArr, nextCont, nextNonCred, sup, leadExit, hasLead, subLeadRaw, remAuthClosed, remDeferAuthTok, remFoldExplicit := sanitizePEMLineDetailedWithPEMOcc(
			rem, false, false, false, 0, false, false, pendingAuthArrayState{}, entrySecretArray, entryCredContainer, carryNonCred, pendingQuotedSecret, entryAuthQuote,
			pendingLogfmtQuoted || pendingQuotedSecret == diagOpenQuoteEscapedLogfmt || entryAuthQuote == diagOpenQuoteEscapedLogfmt,
			preparedSecrets, redactedExporterForms, shiftedExtra, preferExtraCredOverPEM, false, allowSpaceOnlyContinuation, allowShortTrailingFold, outPEMOcc,
		)
		if remDefer != nil {
			shifted := diagSpan{
				start: remDefer.start + endLoc[1],
				end:   remDefer.end + endLoc[1],
				kind:  remDefer.kind,
				repl:  remDefer.repl,
			}
			remDefer = &shifted
		}
		leadRaw := ""
		if hasLead && subLeadRaw != "" {
			leadRaw = line[:endLoc[1]] + subLeadRaw
		}
		if extraOverlapsEnd && !sup && !strings.HasPrefix(cleanRem, "[REDACTED]") && !strings.HasPrefix(cleanRem, "[REDACTED_PRIVATE_KEY]") {
			cleanRem = "[REDACTED]" + cleanRem
			if !hasLead {
				hasLead = true
				leadExit = pendingLogfmtQuoted || pendingQuotedSecret == diagOpenQuoteEscapedLogfmt
				leadRaw = line[:endLoc[1]]
			}
		}
		return cleanRem, nextIn, nextBearer, nextFold, nextFoldMin, false, remDefer, remResolved, nextQuote, remAuthQuote, nextArr, nextCont, nextNonCred, sup, leadExit, hasLead, leadRaw, remAuthClosed, remDeferAuthTok, remFoldExplicit
	}
	if pendingQuotedSecret != diagOpenQuoteNone {
		inPendingLogfmt, isFreshRecord := computeEffEntryLogfmtWithFreshRecordCheck(line, false, pendingQuotedSecret, pendingLogfmtQuoted, allowFreshRecord)
		if isFreshRecord {
			pendingQuotedSecret = diagOpenQuoteNone
			entryAuthQuote = diagOpenQuoteNone
			entrySecretArray = diagSecretArrayState{}
			entryCredContainer = diagCredContainerState{}
			entryNonCredJSON = diagNonCredJSONState{}
		} else {
			if strings.TrimSpace(line) == "" {
				if len(extraCredSpans) > 0 {
					clean, leadRaw, hasLead := applyDiagRedactionSpansWithLeadMarker(line, extraCredSpans)
					return clean, false, false, false, 0, false, nil, false, pendingQuotedSecret, diagOpenQuoteNone, entrySecretArray, entryCredContainer, entryNonCredJSON, false, hasLead && inPendingLogfmt, hasLead, leadRaw, false, "", false
				}
				return line, false, false, false, 0, false, nil, false, pendingQuotedSecret, diagOpenQuoteNone, entrySecretArray, entryCredContainer, entryNonCredJSON, false, false, false, "", false, "", false
			}
			contEnd := len(line)
			tailStart := -1
			nextContQuote := pendingQuotedSecret
			closedInnerViaJSONEscapedQuote := false
			closedOuterViaBareQuote := false
			var extraTailCredSpans []diagSpan
			if pendingQuotedSecret.isEscaped() {
				escRel := findClosingJSONEscapedQuote(line)
				if escRel >= 0 && entrySecretArray.active() && entrySecretArray.topFrame() == diagJSONFrameSecretObj {
					escRel = findClosingJSONEscapedQuoteForSecretObjContinuation(line)
				}
				bareRel := findEscapedQuoteOuterCloseFallback(line, pendingQuotedSecret == diagOpenQuoteEscapedLogfmt)
				if escRel >= 0 && (bareRel < 0 || escRel <= bareRel) {
					contEnd = escRel
					tailStart = escRel + 2
					nextContQuote = diagOpenQuoteNone
					closedInnerViaJSONEscapedQuote = true
				} else if bareRel >= 0 {
					contEnd = bareRel
					tailStart = bareRel + 1
					if pendingQuotedSecret == diagOpenQuoteEscapedLogfmt && tailStart < len(line) && line[tailStart] == ',' && isValidLogfmtTrailingSeparatorAfterComma(line, tailStart) {
						tailStart++
					}
					nextContQuote = diagOpenQuoteNone
					closedOuterViaBareQuote = true
					if pendingQuotedSecret == diagOpenQuoteEscapedLogfmt && tailStart < len(line) && (line[tailStart] == ' ' || line[tailStart] == '\t' || tailStart > bareRel+1) {
						lineNoCR := strings.TrimSuffix(line, "\r")
						if okTail, _, tailCreds := parseLogfmtTailAndCollectSpans(lineNoCR, tailStart, 0); okTail && len(tailCreds) > 0 {
							extraTailCredSpans = tailCreds
						}
					}
				}
			} else if endRel := findClosingDoubleQuoteOnLine(line); endRel >= 0 {
				if entrySecretArray.active() && entrySecretArray.topFrame() == diagJSONFrameSecretObj {
					endRel = findClosingDoubleQuoteForSecretObjContinuation(line)
				}
				if endRel >= 0 {
					contEnd = endRel
					tailStart = endRel + 1
					nextContQuote = diagOpenQuoteNone
				}
			}
			pemSpans, pemNextIn := collectPEMLineSpans(line[:contEnd])
			if pemNextIn {
				var cSpans []diagSpan
				if pemSpans[0].start > 0 {
					cSpans = append(cSpans, diagSpan{start: 0, end: pemSpans[0].start, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				cSpans = append(cSpans, pemSpans...)
				for _, sp := range extraCredSpans {
					if sp.start < contEnd {
						cSpans = append(cSpans, diagSpan{
							start: sp.start,
							end:   min(contEnd, sp.end),
							kind:  sp.kind,
							repl:  sp.repl,
						})
					}
				}
				if preferExtraCredOverPEM {
					downgradePEMSpansOverlappingExtra(cSpans, extraCredSpans)
				}
				clean, leadRaw, hasLead, pemOcc := applyDiagRedactionSpansWithLeadMarkerAndPEMOcc(line[:contEnd], cSpans)
				if outPEMOcc != nil && pemOcc > 0 {
					*outPEMOcc = pemOcc
				}
				pemEntryNonCred := diagNonCredJSONState{}
				if !entryCredContainer.active && !entrySecretArray.isEscapedLogfmt() &&
					entryNonCredJSON.active && pendingQuotedSecret != diagOpenQuoteEscapedLogfmt {
					pemEntryNonCred = entryNonCredJSON
				}
				return clean, true, false, false, 0, false, nil, false, pendingQuotedSecret, diagOpenQuoteNone, entrySecretArray, entryCredContainer, pemEntryNonCred, false, hasLead && inPendingLogfmt, hasLead, leadRaw, false, "", false
			}
			var spans []diagSpan
			if contEnd > 0 {
				spans = append(spans, diagSpan{start: 0, end: contEnd, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			spans = append(spans, pemSpans...)
			// Collect registered literal secrets and exporter IDs across the full original line
			// before closing-quote tail parsing so matches crossing contEnd..tailStart stay redacted.
			spans = append(spans, collectLiteralSecretSpans(line, preparedSecrets)...)
			spans = append(spans, collectExporterIDSpans(line, redactedExporterForms)...)
			spans = append(spans, extraCredSpans...)
			spans = append(spans, extraTailCredSpans...)
			tailEntryInLogfmt := pendingQuotedSecret == diagOpenQuoteEscapedLogfmt && closedInnerViaJSONEscapedQuote
			survivingArr := entrySecretArray
			if closedOuterViaBareQuote {
				survivingArr = diagSecretArrayState{}
			} else if tailStart >= 0 && survivingArr.active() && survivingArr.topIsObjectOrBenign() {
				survivingArr.objInQuote = false
			}
			if tailStart < 0 || tailStart >= len(line) {
				if preferExtraCredOverPEM {
					downgradePEMSpansOverlappingExtra(spans, extraCredSpans)
				}
				clean, leadRaw, hasLead, pemOcc := applyDiagRedactionSpansWithLeadMarkerAndPEMOcc(line, spans)
				if outPEMOcc != nil && pemOcc > 0 {
					*outPEMOcc = pemOcc
				}
				exitLogfmt := tailEntryInLogfmt
				if tailStart < 0 {
					exitLogfmt = inPendingLogfmt
				}
				exitNonCred := diagNonCredJSONState{}
				if tailStart >= 0 {
					exitNonCred = transitionNonCredJSONOnQuotedSecretClose(
						entryNonCredJSON, pendingQuotedSecret, closedInnerViaJSONEscapedQuote, closedOuterViaBareQuote,
					)
				} else if !entryCredContainer.active && !survivingArr.isEscapedLogfmt() && pendingQuotedSecret != diagOpenQuoteEscapedLogfmt {
					exitNonCred = entryNonCredJSON
				}
				return clean, false, false, false, 0, false, nil, false, nextContQuote, diagOpenQuoteNone, survivingArr, entryCredContainer, exitNonCred, false, hasLead && exitLogfmt, hasLead, leadRaw, false, "", false
			}
			tailSlice := line[tailStart:]
			tailOffset := tailStart
			if contEnd < tailStart && !closedOuterViaBareQuote && startsWithQuotedDiagSecretPrefix(line[contEnd:], closedInnerViaJSONEscapedQuote) {
				tailSlice = line[contEnd:]
				tailOffset = contEnd
			}
			tailPEMSpans, tailNextIn := collectPEMLineSpans(tailSlice)
			for _, sp := range tailPEMSpans {
				spans = append(spans, diagSpan{
					start: sp.start + tailOffset,
					end:   sp.end + tailOffset,
					kind:  sp.kind,
					repl:  sp.repl,
				})
			}
			tailEntryNonCred := transitionNonCredJSONOnQuotedSecretClose(
				entryNonCredJSON, pendingQuotedSecret, closedInnerViaJSONEscapedQuote, closedOuterViaBareQuote,
			)
			var tailBlocked []diagSpan
			if len(spans) > 0 {
				tailBlocked = shiftAndClipSortedMasksFrom(mergeSortedDiagIntervals(slices.Clone(spans)), tailOffset)
			}
			tailCredSpans, tailQuote, tailArr, tailCont, tailNonCredExit := collectStructuralCredentialSpansCoreWithCarry(
				tailSlice, false, true, tailEntryInLogfmt, survivingArr, diagCredContainerState{}, false, false, nil, tailEntryNonCred, true, tailBlocked,
			)
			for _, sp := range tailCredSpans {
				spans = append(spans, diagSpan{
					start: sp.start + tailOffset,
					end:   sp.end + tailOffset,
					kind:  sp.kind,
					repl:  sp.repl,
				})
			}
			if preferExtraCredOverPEM {
				downgradePEMSpansOverlappingExtra(spans, extraCredSpans)
			}
			cleanLine, leadRaw, hasLead, pemOcc := applyDiagRedactionSpansWithLeadMarkerAndPEMOcc(line, spans)
			if outPEMOcc != nil && pemOcc > 0 {
				*outPEMOcc = pemOcc
			}
			// Model pending entry quote transitions at tailStart so non-logfmt prefixes before
			// the closing quote do not trigger invalid logfmt, while closed logfmt quotes keep expectSpace.
			var leadExit bool
			if hasLead {
				switch {
				case !inPendingLogfmt:
					leadExit = false
				case len(leadRaw) < tailStart:
					leadExit = true
				default:
					leadExit = stepLogfmtFromPendingQuoteCloseTail(
						leadRaw[tailStart:],
						pendingQuotedSecret,
						true,
						closedInnerViaJSONEscapedQuote,
					)
				}
			}
			if tailNextIn {
				if tailCont.active || tailArr.isEscapedLogfmt() || tailQuote == diagOpenQuoteEscapedLogfmt {
					tailNonCredExit.reset()
				}
				return cleanLine, true, false, false, 0, false, nil, false, tailQuote, diagOpenQuoteNone, tailArr, tailCont, tailNonCredExit, false, leadExit, hasLead, leadRaw, false, "", false
			}
			rawTail := rawNonPEMTail(line)
			nextTailPend := pendingBearerHeaderSurvives(rawTail, cleanLine, preparedSecrets, redactedExporterForms)
			var nextTailFold bool
			var nextTailFoldMin uint8
			var nextTailDefer *diagSpan
			var nextTailFoldExplicit bool
			if !nextTailPend {
				rawTailTail := rawNonPEMTail(line[tailStart:])
				tailTailOff := len(line) - len(rawTailTail)
				var tailSpansInTail []diagSpan
				if tailTailOff >= tailOffset {
					for _, sp := range tailCredSpans {
						absStart := sp.start + tailOffset
						absEnd := sp.end + tailOffset
						if absEnd > tailTailOff {
							tailSpansInTail = append(tailSpansInTail, diagSpan{
								start: absStart,
								end:   absEnd,
								kind:  sp.kind,
								repl:  sp.repl,
							})
						}
					}
				}
				nextTailFold, nextTailFoldMin, nextTailDefer, nextTailFoldExplicit = detectTrailingBearerFoldAtEOLWithExplicit(rawTailTail, line, tailTailOff, tailSpansInTail, false, false, 0, nil, nil, allowShortTrailingFold)
			}
			remAuthQuote := diagOpenQuoteNone
			if nextTailPend && tailQuote == diagOpenQuoteNone && !tailArr.active() && !tailCont.active {
				remAuthQuote = detectTrailingJSONAuthBearerFoldQuote(rawTail, tailEntryInLogfmt)
			}
			if tailArr.isEscapedLogfmt() || tailCont.active ||
				remAuthQuote == diagOpenQuoteEscapedLogfmt || tailQuote == diagOpenQuoteEscapedLogfmt {
				tailNonCredExit.reset()
			}
			return cleanLine, false, nextTailPend, nextTailFold, nextTailFoldMin, false, nextTailDefer, false, tailQuote, remAuthQuote, tailArr, tailCont, tailNonCredExit, false, leadExit, hasLead, leadRaw, false, "", nextTailFoldExplicit
		}
	}
	if trimRightJSONWhitespaceEndFrom(line, len(line), 0, false) == 0 {
		spans := collectLiteralSecretSpans(line, preparedSecrets)
		spans = append(spans, collectExporterIDSpans(line, redactedExporterForms)...)
		if len(extraCredSpans) > 0 {
			spans = append(spans, extraCredSpans...)
		} else {
			structSpans, _ := collectStructuralCredentialSpansWithEntryState(line, true, false)
			spans = append(spans, structSpans...)
		}
		if preferExtraCredOverPEM {
			downgradePEMSpansOverlappingExtra(spans, extraCredSpans)
		}
		var leadRaw string
		clean, leadRaw, hasLeadRedacted = applyDiagRedactionSpansWithLeadMarker(line, spans)
		return clean, false, pendingBearer, false, 0, false, nil, false, diagOpenQuoteNone, entryAuthQuote, entrySecretArray, entryCredContainer, entryNonCredJSON, false, hasLeadRedacted && stepLogfmtQuotedSlice(leadRaw, pendingLogfmtQuoted, allowFreshRecord), hasLeadRedacted, leadRaw, false, "", false
	}

	spans, nextIn := collectPEMLineSpans(line)
	pemOpenStart := len(line)
	if nextIn && len(spans) > 0 {
		pemOpenStart = spans[len(spans)-1].start
	}
	entryLogfmt, isFreshRecord := computeEffEntryLogfmtWithFreshRecordCheck(line, false, pendingQuotedSecret, pendingLogfmtQuoted, allowFreshRecord)
	if isFreshRecord {
		entryAuthQuote = diagOpenQuoteNone
		entrySecretArray = diagSecretArrayState{}
		entryCredContainer = diagCredContainerState{}
		entryNonCredJSON = diagNonCredJSONState{}
	} else if entryAuthQuote != diagOpenQuoteNone && allowFreshRecord && isFreshDiagStructuredRecordLine(line) {
		entryAuthQuote = diagOpenQuoteNone
	}
	var wrappedSpans []diagSpan
	wrappedAllowFold := false
	wrappedAllowFoldExplicit := false
	var wrappedFoldMin uint8
	var wrappedDeferFold *diagSpan
	var authHeaderSpans []diagSpan
	allowFoldCloseQuote := entryExplicitBearer && entryAuthQuote == diagOpenQuoteNone
	switch {
	case pendingBearerFold:
		if foldSpan, ok, segBytes, endsAtEOL := collectFoldedBearerContinuationSpanWithMinOpts(line, pendingBearerFoldMin, allowFoldCloseQuote); ok {
			wrappedSpans = append(wrappedSpans, foldSpan)
			wrappedAllowFold = endsAtEOL
			wrappedAllowFoldExplicit = endsAtEOL && entryExplicitBearer
			if endsAtEOL && segBytes < int(pendingBearerFoldMin) {
				wrappedFoldMin = uint8(int(pendingBearerFoldMin) - segBytes)
			} else {
				wrappedFoldMin = 0
			}
			spans = append(spans, foldSpan)
			resolvedShortFold = true
			continuedPrevFold = true
		} else if endsAtEOL && segBytes > 0 {
			wrappedAllowFold = true
			wrappedAllowFoldExplicit = entryExplicitBearer
			wrappedFoldMin = uint8(max(1, int(pendingBearerFoldMin)-segBytes))
			wrappedDeferFold = trimUncoveredBearerFoldSpan(line, foldSpan, spans)
			continuedPrevFold = true
		} else if pendingBearer {
			wrappedSpans, wrappedAllowFold, wrappedFoldMin, wrappedDeferFold = collectWrappedBearerSpansWithExplicitAndDefer(line, preparedSecrets, entryExplicitBearer)
			wrappedAllowFoldExplicit = wrappedAllowFold && entryExplicitBearer
			spans = append(spans, wrappedSpans...)
		}
	case pendingBearer:
		wrappedSpans, wrappedAllowFold, wrappedFoldMin, wrappedDeferFold = collectWrappedBearerSpansWithExplicitAndDefer(line, preparedSecrets, entryExplicitBearer)
		wrappedAllowFoldExplicit = wrappedAllowFold && entryExplicitBearer
		spans = append(spans, wrappedSpans...)
		if wrappedAllowFold {
			continuedPrevFold = true
		}
	case entryExplicitAuthHeaderOnly || entryExplicitAuthArray.active || entryExplicitAuthArray.headerMode != pendingAuthHeaderNone:
		authHeaderSpans = collectFoldedAuthHeaderBearerSpansWithMode(line, 0, entryExplicitAuthHeaderOnly, entryExplicitAuthArray)
		spans = append(spans, authHeaderSpans...)
	}
	spans = append(spans, collectLiteralSecretSpans(line, preparedSecrets)...)
	spans = append(spans, collectExporterIDSpans(line, redactedExporterForms)...)
	spans = append(spans, extraCredSpans...)

	var trailingQuoteKind diagOpenQuoteKind
	closedAuth := false
	authTailOff := 0
	authTailLogfmt := false
	authScanEnd := len(line)
	if nextIn {
		authScanEnd = pemOpenStart
	}
	if entryAuthQuote != diagOpenQuoteNone {
		if closeEnd, tailStart, extraTailCreds, viaEsc, ok := findAuthQuoteCloseEnd(line[:authScanEnd], entryAuthQuote); ok {
			closedAuth = true
			authTailOff = tailStart
			if hasUncoveredNonWSInPrefixOpts(line[:closeEnd], spans, true) {
				spans = appendRedactedAuthPrefixGapsAroundPEM(spans, line, closeEnd)
			}
			spans = append(spans, extraTailCreds...)
			if tailStart < authScanEnd {
				tailLogfmt := entryAuthQuote == diagOpenQuoteEscapedLogfmt && viaEsc
				authTailLogfmt = tailLogfmt
				tailEntryNonCred := transitionNonCredJSONOnAuthQuoteClose(entryNonCredJSON, entryAuthQuote, viaEsc)
				var tailBlocked []diagSpan
				if len(spans) > 0 {
					tailBlocked = shiftAndClipSortedMasksToRange(mergeSortedDiagIntervals(slices.Clone(spans)), tailStart, authScanEnd)
				}
				tailCreds, tQuote, tArr, tCont, tailExitNonCred := collectStructuralCredentialSpansCoreWithCarry(
					line[tailStart:authScanEnd], false, true, tailLogfmt, diagSecretArrayState{}, diagCredContainerState{}, false, false, nil, tailEntryNonCred, true, tailBlocked,
				)
				nextNonCredJSON = tailExitNonCred
				for _, sp := range tailCreds {
					spans = append(spans, diagSpan{
						start: sp.start + tailStart,
						end:   sp.end + tailStart,
						kind:  sp.kind,
						repl:  sp.repl,
					})
				}
				trailingQuoteKind = tQuote
				nextSecretArray = tArr
				nextCredContainer = tCont
			} else if entryNonCredJSON.active {
				nextNonCredJSON = transitionNonCredJSONOnAuthQuoteClose(entryNonCredJSON, entryAuthQuote, viaEsc)
			}
		}
	}
	if !closedAuth {
		var extraBlocked []diagSpan
		if len(spans) > 0 {
			extraBlocked = mergeSortedDiagIntervals(slices.Clone(spans))
		}
		stepNonCred := entryAuthQuote == diagOpenQuoteNone
		nonCredIn := diagNonCredJSONState{}
		if stepNonCred {
			nonCredIn = entryNonCredJSON
		}
		credSpans, tQuote, exitArr, exitCont, exitNonCred := collectStructuralCredentialSpansCoreWithCarry(
			line, false, true, entryLogfmt, entrySecretArray, entryCredContainer, allowFreshRecord, true, nil, nonCredIn, stepNonCred, extraBlocked,
		)
		spans = append(spans, credSpans...)
		if stepNonCred {
			trailingQuoteKind = tQuote
			nextSecretArray = exitArr
			nextCredContainer = exitCont
			nextNonCredJSON = exitNonCred
		} else {
			nextNonCredJSON = entryNonCredJSON
		}
	}

	if preferExtraCredOverPEM {
		downgradePEMSpansOverlappingExtra(spans, extraCredSpans)
	}
	var leadRaw string
	var pemOcc int32
	clean, leadRaw, hasLeadRedacted, pemOcc = applyDiagRedactionSpansWithLeadMarkerAndPEMOcc(line, spans)
	if outPEMOcc != nil && pemOcc > 0 {
		*outPEMOcc = pemOcc
	}
	if clean == "" {
		return "", nextIn, false, false, 0, false, nil, false, diagOpenQuoteNone, diagOpenQuoteNone, nextSecretArray, nextCredContainer, diagNonCredJSONState{}, true, false, false, "", closedAuth, "", false
	}
	leadExitLogfmt = hasLeadRedacted && stepLogfmtQuotedSlice(leadRaw, entryLogfmt, allowFreshRecord)
	if nextIn {
		outAuthQuote := diagOpenQuoteNone
		outDeferAuthTok := ""
		if !closedAuth {
			outAuthQuote = entryAuthQuote
			if entryAuthQuote != diagOpenQuoteNone && hasUncoveredNonWSInPrefixOpts(line[:authScanEnd], spans, true) {
				outDeferAuthTok = extractPrePEMDeferAuthToken(clean)
			}
		} else if authTailOff < authScanEnd && trailingQuoteKind == diagOpenQuoteNone && !nextSecretArray.active() && !nextCredContainer.active {
			tailSlice := line[authTailOff:authScanEnd]
			if pendingBearerHeaderSurvives(tailSlice, "", preparedSecrets, redactedExporterForms) {
				outAuthQuote = detectTrailingJSONAuthBearerFoldQuote(tailSlice, authTailLogfmt)
			}
		}
		outNonCred := nextNonCredJSON
		if !outNonCred.inString ||
			nextCredContainer.active ||
			nextSecretArray.isEscapedLogfmt() ||
			outAuthQuote == diagOpenQuoteEscapedLogfmt ||
			trailingQuoteKind == diagOpenQuoteEscapedLogfmt ||
			(entryAuthQuote == diagOpenQuoteEscapedLogfmt && !closedAuth) {
			outNonCred.reset()
		}
		return clean, true, false, false, 0, continuedPrevFold, nil, resolvedShortFold, trailingQuoteKind, outAuthQuote, nextSecretArray, nextCredContainer, outNonCred, false, leadExitLogfmt, hasLeadRedacted, leadRaw, closedAuth, outDeferAuthTok, false
	}
	tail := rawNonPEMTail(line)
	tailOffset := len(line) - len(tail)
	var tailWrappedSpans []diagSpan
	for _, sp := range wrappedSpans {
		if sp.end > tailOffset {
			tailWrappedSpans = append(tailWrappedSpans, diagSpan{
				start: max(0, sp.start-tailOffset),
				end:   sp.end - tailOffset,
				kind:  sp.kind,
				repl:  sp.repl,
			})
		}
	}
	nextPendingBearer = pendingBearerHeaderSurvives(tail, clean, preparedSecrets, redactedExporterForms, tailWrappedSpans...)
	if !nextPendingBearer && allowSpaceOnlyContinuation && pendingBearer && isBearerTrailerSpaceOnly(line) {
		nextPendingBearer = true
	}
	nextPendingBearerFold, nextPendingBearerFoldMin, deferShortFold, nextPendingBearerFoldExplicit = detectTrailingBearerFoldAtEOLWithExplicit(tail, line, tailOffset, spans, wrappedAllowFold, wrappedAllowFoldExplicit, wrappedFoldMin, wrappedDeferFold, authHeaderSpans, allowShortTrailingFold)
	if entryAuthQuote != diagOpenQuoteNone && !closedAuth {
		nextAuthQuote = entryAuthQuote
		if hasUncoveredNonWSInPrefixOpts(line, spans, true) {
			deferAuthTok = strings.TrimSuffix(clean, "\r")
		}
	} else if nextPendingBearer && trailingQuoteKind == diagOpenQuoteNone && !nextSecretArray.active() && !nextCredContainer.active {
		detectTail := tail
		detectLogfmt := entryLogfmt
		if closedAuth && authTailOff > tailOffset {
			detectTail = line[authTailOff:]
			detectLogfmt = authTailLogfmt
		}
		nextAuthQuote = detectTrailingJSONAuthBearerFoldQuote(detectTail, detectLogfmt)
	}
	if nextCredContainer.active ||
		nextSecretArray.isEscapedLogfmt() ||
		nextAuthQuote == diagOpenQuoteEscapedLogfmt ||
		trailingQuoteKind == diagOpenQuoteEscapedLogfmt ||
		(entryAuthQuote == diagOpenQuoteEscapedLogfmt && !closedAuth) {
		nextNonCredJSON.reset()
	}
	return clean, false, nextPendingBearer, nextPendingBearerFold, nextPendingBearerFoldMin, continuedPrevFold, deferShortFold, resolvedShortFold, trailingQuoteKind, nextAuthQuote, nextSecretArray, nextCredContainer, nextNonCredJSON, false, leadExitLogfmt, hasLeadRedacted, leadRaw, closedAuth, deferAuthTok, nextPendingBearerFoldExplicit
}

const diagJSONSecretKeyPattern = `(?i:(?:[a-z0-9_-]+\.)*(?:` +
	`private_key|private-key|private_key_id|private-key-id|client_secret|client-secret|client_email|client-email|client_id|client-id|` +
	`refresh_token|access_token|id_token|subject_token|actor_token|session_token|auth_token|bearer_token|api_token|oauth_token|oauth_verifier|code_verifier|pkce_verifier|oauth_signature|` +
	`refresh-token|access-token|id-token|subject-token|actor-token|session-token|auth-token|bearer-token|api-token|oauth-token|oauth-verifier|code-verifier|pkce-verifier|oauth-signature|` +
	`confirmation_code|confirmation-code|confirm_code|confirm-code|verification_code|verification-code|verify_code|verify-code|recovery_code|recovery-code|reset_code|reset-code|backup_code|backup-code|security_code|security-code|activation_code|activation-code|challenge_code|challenge-code|one_time_code|one-time-code|onetime_code|onetime-code|otp_code|otp-code|mfa_code|mfa-code|totp_code|totp-code|hotp_code|hotp-code|pin_code|pin-code|passcode|auth_code|auth-code|authorization_code|authorization-code|oauth_code|oauth-code|login_code|login-code|signin_code|signin-code|signup_code|signup-code|invite_code|invite-code|sms_code|sms-code|email_code|email-code|2fa_code|2fa-code|device_code|device-code|user_code|user-code|` +
	`token_json|token-json|credentials_json|credentials-json|credentials_file|credentials-file|credential_file|credential-file|` +
	`impersonate|impersonate_service_account|impersonate-service-account|audience|` +
	`password|passwd|passphrase|secret|secret_key|secret-key|signing_secret|hmac_secret|webhook_secret|jwt_secret|session_secret|shared_secret|api_secret|` +
	`signing-secret|hmac-secret|webhook-secret|jwt-secret|session-secret|shared-secret|api-secret|` +
	`api_key|api-key|x-api-key|x_api_key|x-goog-api-key|x_goog_api_key|` +
	`x-goog-iap-jwt-assertion|x_goog_iap_jwt_assertion|iap-jwt-assertion|iap_jwt_assertion|jwt-assertion|jwt_assertion|` +
	`x-auth-token|x_auth_token|x-api-token|x_api_token|x-csrf-token|x_csrf_token|x-xsrf-token|x_xsrf_token|x-amz-security-token|x_amz_security_token|` +
	`cookie|cookie2|set-cookie|set_cookie|set-cookie2|set_cookie2|bearer|jwt|` +
	`[a-z0-9_-]+(?:_|-)(?:password|passwd|passphrase|secret|secret_key|secret-key|api_key|api-key|auth_token|auth-token|access_token|access-token|refresh_token|refresh-token|id_token|id-token|subject_token|subject-token|actor_token|actor-token|session_token|session-token|bearer_token|bearer-token|api_token|api-token|oauth_token|oauth-token|oauth_verifier|oauth-verifier|code_verifier|code-verifier|pkce_verifier|pkce-verifier|oauth_signature|oauth-signature|confirmation_code|confirmation-code|confirm_code|confirm-code|verification_code|verification-code|verify_code|verify-code|recovery_code|recovery-code|reset_code|reset-code|backup_code|backup-code|security_code|security-code|activation_code|activation-code|challenge_code|challenge-code|one_time_code|one-time-code|otp_code|otp-code|mfa_code|mfa-code|totp_code|totp-code|hotp_code|hotp-code|pin_code|pin-code|passcode|auth_code|auth-code|authorization_code|authorization-code|oauth_code|oauth-code|login_code|login-code|signup_code|signup-code|invite_code|invite-code|sms_code|sms-code|email_code|email-code|2fa_code|2fa-code|device_code|device-code|user_code|user-code|jwt_assertion|jwt-assertion|cookie|cookie2|bearer|jwt|private_key|private-key|private_key_id|private-key-id|client_secret|client-secret|client_email|client-email|client_id|client-id|credentials_json|credentials-json|credentials_file|credentials-file|credential_file|credential-file|token_json|token-json)` +
	`)(?:\[\d+\]|\.\d+)?)`

const diagJSONAuthKeyPattern = `(?i:(?:[a-z0-9_-]+\.)*(?:authorization|proxy-authorization|proxy_authorization|[a-z0-9_-]+(?:_|-)authorization)(?:\[\d+\]|\.\d+)?)`

var (
	reDiagPEMBegin                     = regexp.MustCompile(`(?i)-----BEGIN [^\r\n-]*PRIVATE KEY-----`)
	reDiagPEMEnd                       = regexp.MustCompile(`(?i)-----END [^\r\n-]*PRIVATE KEY-----`)
	reDiagPEMBlock                     = regexp.MustCompile(`-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----`)
	reDiagPEMPrefix                    = regexp.MustCompile(`-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*`)
	diagJSONEscapedWSPattern           = `(?:[ \t\r\n]|\\[nrt])*`
	diagJSONAuthEscapedWSPattern       = `(?:[ \t]|\\[nrt])*`
	reDiagJSONSecretEscapedPrefix      = regexp.MustCompile(`(\\"` + diagJSONSecretKeyPattern + `\\"` + diagJSONEscapedWSPattern + `:` + diagJSONEscapedWSPattern + `\\")`)
	reDiagJSONSecretPlainPrefix        = regexp.MustCompile(`("` + diagJSONSecretKeyPattern + `"\s*:\s*")`)
	reDiagJSONAuthEscapedPrefix        = regexp.MustCompile(`(\\"` + diagJSONAuthKeyPattern + `\\"` + diagJSONAuthEscapedWSPattern + `:` + diagJSONAuthEscapedWSPattern + `\\")`)
	reDiagJSONAuthPlainPrefix          = regexp.MustCompile(`("` + diagJSONAuthKeyPattern + `"[ \t]*:[ \t]*")`)
	reDiagJSONSecretArrayEscapedPrefix = regexp.MustCompile(`(\\"` + diagJSONSecretKeyPattern + `\\"` + diagJSONEscapedWSPattern + `:` + diagJSONEscapedWSPattern + `\[)`)
	reDiagJSONSecretArrayPlainPrefix   = regexp.MustCompile(`("` + diagJSONSecretKeyPattern + `"\s*:\s*\[)`)
	reDiagJSONSecretKeyExact           = regexp.MustCompile(`^` + diagJSONSecretKeyPattern + `$`)
	reDiagUnsupportedTypeEscapedPrefix = regexp.MustCompile(`((?:unsupported(?:\s+credentials)?\s+type|unknown\s+credentials\s+type|has\s+unsupported\s+type)\s+)\\"`)
	reDiagUnsupportedTypePlainPrefix   = regexp.MustCompile(`((?:unsupported(?:\s+credentials)?\s+type|unknown\s+credentials\s+type|has\s+unsupported\s+type)\s+)"`)
	reDiagCredFileQuotedEscapedPrefix  = regexp.MustCompile(`((?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?\s+)\\"`)
	reDiagCredFileQuotedPlainPrefix    = regexp.MustCompile(`((?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?\s+)"`)
	reDiagOverlongOpenEscaped          = regexp.MustCompile(`(?:\\"` + diagJSONSecretKeyPattern + `\\"` + diagJSONEscapedWSPattern + `:` + diagJSONEscapedWSPattern + `|(?:unsupported(?:\s+credentials)?\s+type|unknown\s+credentials\s+type|has\s+unsupported\s+type|(?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?)\s+)\\"$`)
	reDiagOverlongOpenPlain            = regexp.MustCompile(`(?:"` + diagJSONSecretKeyPattern + `"\s*:\s*|(?:unsupported(?:\s+credentials)?\s+type|unknown\s+credentials\s+type|has\s+unsupported\s+type|(?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?)\s+)"$`)
	reDiagPathOpPrefix                 = regexp.MustCompile(`(?:open|lstat|stat|CreateFile|(?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?)\s+`)
	reDiagPendingBearerLine            = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.~+/-]|\\+[nrtfv]|\\+u000[9a-dA-D])(Bearer)(?:[ \t\v\f\r]|\\+[nrtfv]|\\+u000[9a-dA-D])*(?:\\+\r?)?$`)
)

func mayContainDiagPathOpPrefix(s string) bool {
	return len(s) >= 5 && (strings.IndexByte(s, ' ') >= 0 || strings.ContainsAny(s, "\t\n\r\f"))
}

func isDiagJSONCredentialKey(rawKey string) bool {
	if strings.IndexByte(rawKey, '\\') >= 0 {
		return true
	}
	if classifyDiagJSONKey(rawKey) != overlongKeyMatchNone {
		return true
	}
	low := strings.ToLower(rawKey)
	return strings.Contains(low, "credential")
}

const maxCredentialFileBytes = 1 << 20 // 1 MiB upper bound for credentials JSON files

var (
	errCredentialNotRegularFile = errors.New("not a regular file")
	errCredentialFileTooLarge   = errors.New("file exceeds maximum size")
)

func readBoundedCredentialRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errCredentialNotRegularFile
	}
	if info.Size() > maxBytes {
		return nil, errCredentialFileTooLarge
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fInfo.Mode().IsRegular() {
		return nil, errCredentialNotRegularFile
	}
	if fInfo.Size() > maxBytes {
		return nil, errCredentialFileTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errCredentialFileTooLarge
	}
	return data, nil
}

func collectCollectorCredentialSecrets(creds bigqueryexporter.CredentialsConfig, extraSecrets ...string) []string {
	return collectCollectorCredentialSecretsWithFiles(creds, nil, extraSecrets...)
}

// collectCollectorCredentialSecretsWithFiles is collectCollectorCredentialSecrets
// that also reads each credential file whatever its name. Extra secrets are
// read from disk only when they name a .json file.
func collectCollectorCredentialSecretsWithFiles(creds bigqueryexporter.CredentialsConfig, credentialFiles []string, extraSecrets ...string) []string {
	return collectCollectorCredentialSecretsWithFilesAndLiterals(creds, credentialFiles, extraSecrets, nil)
}

// collectCollectorCredentialSecretsWithFilesAndLiterals extends
// collectCollectorCredentialSecretsWithFiles with plainLiterals that are
// registered only via addLiteral (never inspected as JSON/PEM or read from disk).
func collectCollectorCredentialSecretsWithFilesAndLiterals(creds bigqueryexporter.CredentialsConfig, credentialFiles []string, extraSecrets []string, plainLiterals []string) []string {
	seen := make(map[string]struct{})
	addQuoted := func(v string) {
		if len(v) < 4 {
			return
		}
		if q := strconv.Quote(v); len(q) >= 2 {
			inner := q[1 : len(q)-1]
			if len(inner) >= 4 {
				seen[inner] = struct{}{}
				// Zap double-encodes newlines and quotes inside its JSON error strings.
				if q2 := strconv.Quote(inner); len(q2) >= 2 {
					inner2 := q2[1 : len(q2)-1]
					if len(inner2) >= 4 {
						seen[inner2] = struct{}{}
					}
				}
			}
		}
	}
	addVariants := func(v string) {
		if len(v) < 4 {
			return
		}
		seen[v] = struct{}{}
		addQuoted(v)
		if strings.ContainsAny(v, "\r\n") {
			lf := strings.ReplaceAll(v, "\r\n", "\n")
			if len(lf) >= 4 {
				seen[lf] = struct{}{}
				addQuoted(lf)
			}
			if strings.ContainsRune(lf, '\n') {
				crlf := strings.ReplaceAll(lf, "\n", "\r\n")
				if len(crlf) >= 4 {
					seen[crlf] = struct{}{}
					addQuoted(crlf)
				}
			}
		}
	}
	addLiteral := func(s string) {
		if len(s) < 4 {
			return
		}
		addVariants(s)
		trimmed := strings.TrimSpace(s)
		if trimmed != s {
			addVariants(trimmed)
		}
	}
	// addShortValue covers a value too short to redact on its own, such as a
	// GDCH service-account name or an STS audience under four bytes. It redacts
	// the value, together with its key, where a diagnostic writes it after one
	// of the keys, and the quoted value. A bare short value is left alone
	// because it also occurs inside unrelated words.
	addShortValue := func(v string, keys ...string) {
		if v == "" || len(v) >= 4 || strings.ContainsAny(v, "\r\n") {
			return
		}
		for _, k := range keys {
			addLiteral(k + "=" + v)
			addLiteral(k + ":" + v)
			addLiteral(k + ": " + v)
			addLiteral(k + `="` + v + `"`)
			addLiteral(`"` + k + `":"` + v + `"`)
			addLiteral(`"` + k + `": "` + v + `"`)
		}
		addLiteral(`"` + v + `"`)
		addLiteral(`'` + v + `'`)
	}
	audienceKeys := []string{"sts_audience", "audience", "aud"}

	var inspectJSONValue func(key string, val any, forceSecret bool, depth int)
	inspectJSONValue = func(key string, val any, forceSecret bool, depth int) {
		if depth > 6 {
			return
		}
		switch v := val.(type) {
		case map[string]any:
			if typ, _ := v["type"].(string); typ == "gdch_service_account" {
				proj, _ := v["project"].(string)
				saName, _ := v["name"].(string)
				if proj != "" && saName != "" {
					addLiteral(fmt.Sprintf("system:serviceaccount:%s:%s", proj, saName))
				}
				addShortValue(saName, "name")
			}
			nestedForce := forceSecret || key == "credential_source" || key == "headers" || key == "format"
			for k, child := range v {
				inspectJSONValue(strings.ToLower(strings.TrimSpace(k)), child, nestedForce, depth+1)
			}
		case []any:
			for _, item := range v {
				inspectJSONValue(key, item, forceSecret, depth+1)
			}
		case string:
			if len(v) < 4 {
				if key == "audience" {
					addShortValue(v, audienceKeys...)
				}
				return
			}
			switch key {
			case "type":
				if v != "service_account" && v != "authorized_user" && v != "external_account" && v != "gdch_service_account" {
					addLiteral(v)
				}
			case "token_uri":
				if v != "https://oauth2.googleapis.com/token" {
					addLiteral(v)
				}
			case "private_key", "private_key_id", "client_email", "client_id",
				"client_secret", "refresh_token", "access_token", "id_token",
				"audience", "subject_token_type", "service_account_impersonation_url",
				"ca_cert_path", "name", "service_identity_name", "token":
				addLiteral(v)
			default:
				if forceSecret {
					addLiteral(v)
				}
			}
		}
	}

	inspectMaybeJSON := func(raw string, allowDiskRead bool) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		if strings.HasPrefix(trimmed, "{") {
			var doc map[string]any
			if err := json.Unmarshal([]byte(trimmed), &doc); err == nil {
				inspectJSONValue("", doc, false, 0)
			}
			return
		}
		if allowDiskRead && !strings.ContainsAny(trimmed, "\"\n\r") {
			// Read regular files up to the size credential loading accepts.
			if data, err := readBoundedCredentialRegularFile(trimmed, maxCredentialFileBytes); err == nil {
				var doc map[string]any
				if err := json.Unmarshal(data, &doc); err == nil {
					inspectJSONValue("", doc, false, 0)
				}
			}
		}
	}

	if creds.File != "" {
		addLiteral(creds.File)
		inspectMaybeJSON(creds.File, true)
	}
	if len(creds.JSON) > 0 {
		jsonStr := string(creds.JSON)
		addLiteral(jsonStr)
		inspectMaybeJSON(jsonStr, false)
	}
	if creds.ImpersonateServiceAccount != "" {
		addLiteral(creds.ImpersonateServiceAccount)
	}
	if creds.QuotaProject != "" {
		addLiteral(creds.QuotaProject)
	}
	if creds.STSAudience != "" {
		addLiteral(creds.STSAudience)
		addShortValue(creds.STSAudience, audienceKeys...)
	}
	for _, del := range creds.ImpersonateDelegates {
		if del != "" {
			addLiteral(del)
		}
	}
	for _, path := range credentialFiles {
		if strings.TrimSpace(path) == "" {
			continue
		}
		addLiteral(path)
		inspectMaybeJSON(path, true)
	}
	for _, extra := range extraSecrets {
		if extra == "" {
			continue
		}
		addLiteral(extra)
		inspectMaybeJSON(extra, strings.HasSuffix(strings.ToLower(strings.TrimSpace(extra)), ".json"))
	}
	for _, lit := range plainLiterals {
		if lit == "" {
			continue
		}
		addLiteral(lit)
	}

	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b string) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	return out
}

func collectEndpointURLSecrets(ep bigqueryexporter.EndpointConfig) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string, minLen int) {
		if s == "" || len(s) < minLen {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, raw := range []string{ep.URL, ep.AdminURL, ep.StorageURL} {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		// Always preserve the full URL string alongside non-trivial components.
		add(trimmed, 1)
		u, err := url.Parse(trimmed)
		if err != nil {
			continue
		}
		if u.User != nil {
			add(u.User.String(), 4)
			add(u.User.Username(), 4)
			if pass, hasPass := u.User.Password(); hasPass {
				add(pass, 4)
			}
		}
		if u.RawQuery != "" {
			if q, qErr := url.ParseQuery(u.RawQuery); qErr == nil {
				qKeys := make([]string, 0, len(q))
				for k := range q {
					qKeys = append(qKeys, k)
				}
				slices.Sort(qKeys)
				for _, k := range qKeys {
					for _, val := range q[k] {
						add(val, 4)
					}
				}
			}
			for _, part := range strings.Split(u.RawQuery, "&") {
				if eq := strings.IndexByte(part, '='); eq >= 0 {
					add(part[eq+1:], 4)
				}
			}
		}
	}
	return out
}

func nextQuoteEscapeOrNewline(s string, stopOnNewline bool) int {
	limit := min(len(s), 64)
	for i := 0; i < limit; i++ {
		b := s[i]
		if b == '"' || b == '\\' || (stopOnNewline && b == '\n') {
			return i
		}
	}
	for off := limit; off < len(s); {
		end := min(len(s), off+4096)
		chunk := s[off:end]
		best := len(chunk)
		if bs := strings.IndexByte(chunk, '\\'); bs >= 0 {
			best = bs
		}
		if q := strings.IndexByte(chunk[:best], '"'); q >= 0 {
			best = q
		}
		if stopOnNewline {
			if nl := strings.IndexByte(chunk[:best], '\n'); nl >= 0 {
				best = nl
			}
		}
		if best < len(chunk) {
			return off + best
		}
		off = end
	}
	return -1
}

func findClosingJSONEscapedQuote(s string) int {
	for i := 0; i < len(s); {
		if s[i] == '"' || s[i] == '\n' {
			return -1
		}
		if s[i] != '\\' {
			if len(s)-i >= 16 {
				step := nextQuoteEscapeOrNewline(s[i:], true)
				if step < 0 {
					return -1
				}
				i += step
				continue
			}
			i++
			continue
		}
		if strings.HasPrefix(s[i:], `\\\\`) {
			i += 4
			continue
		}
		if strings.HasPrefix(s[i:], `\\\"`) {
			i += 4
			continue
		}
		if strings.HasPrefix(s[i:], `\"`) {
			return i
		}
		if i+1 < len(s) {
			i += 2
			continue
		}
		return -1
	}
	return -1
}

func scanUnescapedQuoteOrEOL(s string) int {
	escaped := false
	for i := 0; i < len(s); {
		ch := s[i]
		if ch == '\n' {
			return i
		}
		if escaped {
			escaped = false
			i++
			continue
		}
		if ch != '\\' && ch != '"' && len(s)-i >= 16 {
			step := nextQuoteEscapeOrNewline(s[i:], true)
			if step < 0 {
				return len(s)
			}
			i += step
			continue
		}
		if ch == '\\' {
			escaped = true
			i++
			continue
		}
		if ch == '"' {
			return i
		}
		i++
	}
	return len(s)
}

var (
	reCredProseMutuallyExclusive = regexp.MustCompile(`^(?:(?:and|or)\s+credentials\.(?:file|json|impersonate_service_account)|credentials\.(?:file|json|impersonate_service_account)\s+(?:and|or)\s+credentials\.(?:file|json|impersonate_service_account))\s+(?:are|is)\s+mutually\s+exclusive$`)
	reCredProseVerbPredicate     = regexp.MustCompile(`^(?:(?:must(?:\s+not)?|cannot|should(?:\s+not)?|may\s+not)\s+(?:be\s+(?:non-empty|empty|blank|set|specified|configured|provided|valid(?:\s+(?:json|yaml))?|a\s+(?:string|object|map|file)|mutually\s+exclusive)|specify\s+(?:credentials?|a\s+(?:file|path|value))|contain\s+(?:valid\s+)?(?:json|yaml|credentials?))|(?:(?:is|are)(?:\s+not)?\s+(?:empty|non-empty|blank|required|missing|invalid|valid|set|specified|configured|provided|readable|unreadable|mutually\s+exclusive|a\s+(?:directory|file|regular\s+file|string))|has\s+(?:no\s+(?:value|credentials?)|(?:invalid|unsupported)\s+(?:type|format|value|json|yaml))))$`)
	reCredProseInvalid           = regexp.MustCompile(`^invalid\s+(?:json|yaml|pem(?:/json)?|credentials?|config(?:uration)?|type|format|syntax|encoding|content|input|value|parameter|option|field|character|header|utf-?8)(?:\s+(?:format|type|syntax|data|value|encoding|string))?$`)
	reCredProseInvalidDetail     = regexp.MustCompile(`^unexpected\s+(?:end\s+of\s+json\s+input|eof|character(?:\s+(?:'[^'\\]'|'\\[^']{1,5}'))?(?:\s+looking\s+for\s+beginning\s+of\s+(?:value|object\s+key\s+string|string|array))?|token(?:\s+(?:true|false|null|nan|infinity|eof|string|number|object|array|boolean|[^a-z0-9_\s'"\\]{1,2}|'(?:true|false|null|[^'\\]|\\[^']{1,5})'))?)$`)
	reCredProseUnsupported       = regexp.MustCompile(`^(?:unsupported|unknown)(?:\s+credentials?)?\s+(?:type|format|config(?:uration)?|mode|encoding|source)$`)
	reCredProseFailedOrUnable    = regexp.MustCompile(`^(?:failed(?:\s+(?:unexpectedly|to\s+(?:read|open|parse|load|decode|unmarshal|validate|stat|find|locate|access|resolve)(?:\s+(?:the\s+)?(?:file|credentials|json|yaml|config|data))?))?|unable\s+to\s+(?:read|open|parse|load|decode|unmarshal|validate|stat|find|locate|access|resolve)(?:\s+(?:the\s+)?(?:file|credentials|json|yaml|config|data))?)$`)
	reCredProseMissing           = regexp.MustCompile(`^missing(?:/corrupt|\s+(?:or\s+(?:corrupt|invalid|empty)|required\s+(?:credentials?|field|value|parameter|config(?:uration)?)|credentials?|value|field|config(?:uration)?))$`)
	reCredProseCouldNotFind      = regexp.MustCompile(`^could\s+not\s+(?:find|read|open|load|parse)\s+(?:default\s+)?credentials?$`)
	reCredProseActionPrefix      = regexp.MustCompile(`^(?:(?:cannot|unable\s+to|could\s+not|failed(?:\s+to)?|error)\s+(?:open|read|parse|load|decode|stat|find|locate|access|resolve)(?:ing)?|loading|reading|parsing|opening)$`)
)

func hasWindowsDrivePrefixAnywhere(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if i > 0 && isASCIIWordByte(s[i-1]) {
			continue
		}
		b := s[i]
		if ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) &&
			s[i+1] == ':' &&
			!isHorizontalOrVerticalSpace(s[i+2]) && s[i+2] != '\r' && s[i+2] != '\n' {
			return true
		}
	}
	return false
}

func isCredentialsProseLabelToken(tok string) bool {
	switch strings.ToLower(tok) {
	case "error", "warn", "warning", "note", "reason", "hint", "status", "details", "detail", "info", "message":
		return true
	default:
		return false
	}
}

func isCredentialsProseLabelChain(lhs string) bool {
	parts := strings.Split(lhs, ":")
	if len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" || !isCredentialsProseLabelToken(trimmed) {
			return false
		}
	}
	return true
}

func isCredentialsProsePhrase(norm string) bool {
	switch norm {
	case "permission denied",
		"access denied",
		"no such file",
		"no such file or directory",
		"not found",
		"file not found",
		"does not exist",
		"already exists",
		"is a directory",
		"not a directory",
		"not a file",
		"not a regular file",
		"empty",
		"required",
		"unreadable",
		"non-empty",
		"non-empty string required",
		"open/read",
		"open/read failure",
		"open/read error",
		"pem/json":
		return true
	}
	return reCredProseMutuallyExclusive.MatchString(norm) ||
		reCredProseVerbPredicate.MatchString(norm) ||
		reCredProseInvalid.MatchString(norm) ||
		reCredProseUnsupported.MatchString(norm) ||
		reCredProseFailedOrUnable.MatchString(norm) ||
		reCredProseMissing.MatchString(norm) ||
		reCredProseCouldNotFind.MatchString(norm)
}

func isValidJSONUnmarshalKind(kind string) bool {
	switch kind {
	case "string", "number", "bool", "boolean", "array", "object", "null",
		"float", "int", "int64", "uint", "uint64", "map", "slice", "struct":
		return true
	default:
		return false
	}
}

func isDisallowedGoFieldExtension(seg string) bool {
	switch strings.ToLower(seg) {
	case "json", "yaml", "yml", "pem", "key", "p8", "p12", "pfx", "jks",
		"pub", "crt", "cer", "der", "txt", "env", "conf", "cfg", "toml",
		"ini", "bak", "tmp", "log", "xml", "csv", "tsv", "bin",
		"dat", "secret", "cred", "creds":
		return true
	default:
		return false
	}
}

func isSafeSchemaStructRoot(seg string) bool {
	switch strings.ToLower(seg) {
	case "config", "credentialsconfig", "authconfig",
		"exporter", "exporterconfig", "bigqueryconfig",
		"serviceaccountkey", "externalaccountconfig",
		"batchconfig", "queueconfig", "queuebatchconfig", "retryconfig",
		"timeoutconfig", "tableconfig", "storageconfig", "tlsconfig",
		"clientconfig", "endpointconfig", "writeconfig", "logsconfig",
		"signalconfig", "searchindexconfig", "autocreateconfig",
		"backpressureconfig", "keepaliveconfig", "limitsconfig",
		"quarantineconfig", "offloadconfig", "redactionconfig":
		return true
	default:
		return false
	}
}

func isSafeGoStructFieldPath(fieldPath string) bool {
	if fieldPath == "" {
		return false
	}
	segs := strings.Split(fieldPath, ".")
	if len(segs) < 2 || len(segs) > 6 {
		return false
	}
	for i, seg := range segs {
		if seg == "" || len(seg) > 64 {
			return false
		}
		first := seg[0]
		isLetter := (first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z')
		if !isLetter {
			return false
		}
		for j := 1; j < len(seg); j++ {
			if !isASCIIWordByte(seg[j]) {
				return false
			}
		}
		if i == 0 {
			if !isSafeSchemaStructRoot(seg) {
				return false
			}
		} else if isDisallowedGoFieldExtension(seg) {
			return false
		}
	}
	return true
}

func isSafeGoType(t string) bool {
	for range 4 {
		t = strings.TrimPrefix(t, "*")
		switch {
		case strings.HasPrefix(t, "[]"):
			t = t[2:]
		case strings.HasPrefix(t, "map[string]"):
			t = t[len("map[string]"):]
		case strings.HasPrefix(t, "map[int]"):
			t = t[len("map[int]"):]
		default:
			switch strings.ToLower(t) {
			case "string", "bool", "byte", "rune", "any", "interface{}", "interface {}",
				"int", "int8", "int16", "int32", "int64",
				"uint", "uint8", "uint16", "uint32", "uint64",
				"float32", "float64", "time.duration", "time.time":
				return true
			default:
				return false
			}
		}
	}
	return false
}

func isSafeGoUnmarshalDetail(orig string) bool {
	// Require pure ASCII so strings.ToLower preserves exact byte offsets across slices.
	for i := range len(orig) {
		if orig[i] >= 0x80 {
			return false
		}
	}
	low := strings.ToLower(orig)
	const prefix = "cannot unmarshal "
	if !strings.HasPrefix(low, prefix) {
		return false
	}
	origTail := orig[len(prefix):]
	lowTail := low[len(prefix):]
	sp := strings.IndexByte(lowTail, ' ')
	if sp < 0 {
		return isValidJSONUnmarshalKind(lowTail)
	}
	if !isValidJSONUnmarshalKind(lowTail[:sp]) {
		return false
	}
	restOrig := origTail[sp:]
	restLow := lowTail[sp:]
	const goValuePrefix = " into go value of type "
	if strings.HasPrefix(restLow, goValuePrefix) {
		return isSafeGoType(restOrig[len(goValuePrefix):])
	}
	const goStructPrefix = " into go struct field "
	if strings.HasPrefix(restLow, goStructPrefix) {
		fieldAndType := restOrig[len(goStructPrefix):]
		typeIdx := strings.Index(strings.ToLower(fieldAndType), " of type ")
		if typeIdx <= 0 {
			return false
		}
		fieldPath := fieldAndType[:typeIdx]
		goType := fieldAndType[typeIdx+len(" of type "):]
		return isSafeGoStructFieldPath(fieldPath) && isSafeGoType(goType)
	}
	return false
}

func isCredentialsProseNoLabel(origNorm, norm string) bool {
	if strings.ContainsAny(norm, `"\`) || hasWindowsDrivePrefixAnywhere(norm) {
		return false
	}
	if colon := strings.IndexByte(norm, ':'); colon >= 0 {
		lhs := strings.TrimSpace(norm[:colon])
		rest := strings.TrimSpace(norm[colon+1:])
		if (lhs != "invalid json" && lhs != "invalid yaml") || rest == "" || strings.ContainsAny(rest, `:/\"`) {
			return false
		}
		origRest := ""
		if origColon := strings.IndexByte(origNorm, ':'); origColon >= 0 {
			origRest = strings.TrimSpace(origNorm[origColon+1:])
		}
		if isSafeGoUnmarshalDetail(origRest) {
			return true
		}
		if strings.ContainsAny(rest, `._`) {
			return false
		}
		return reCredProseInvalidDetail.MatchString(rest)
	}
	return isCredentialsProsePhrase(norm)
}

func isCredentialsProseOperand(op string) bool {
	origNorm := strings.Join(strings.Fields(strings.TrimRight(op, ".;!")), " ")
	if origNorm == "" {
		return false
	}
	norm := strings.ToLower(origNorm)
	if colon := strings.IndexByte(norm, ':'); colon >= 0 {
		label := strings.TrimSpace(norm[:colon])
		rest := strings.TrimSpace(norm[colon+1:])
		origRest := ""
		if origColon := strings.IndexByte(origNorm, ':'); origColon >= 0 {
			origRest = strings.TrimSpace(origNorm[origColon+1:])
		}
		if isCredentialsProseLabelToken(label) && rest != "" && isCredentialsProseNoLabel(origRest, rest) {
			return true
		}
	}
	return isCredentialsProseNoLabel(origNorm, norm)
}

func isRecognizedOSSyscallErrno(low string) bool {
	switch low {
	case "permission denied",
		"access denied",
		"access is denied",
		"no such file",
		"no such file or directory",
		"operation not permitted",
		"the system cannot find the file specified",
		"the system cannot find the path specified",
		"the system cannot find the drive specified",
		"the filename, directory name, or volume label syntax is incorrect",
		"cannot create a file when that file already exists",
		"the file exists",
		"the directory name is invalid",
		"the process cannot access the file because it is being used by another process",
		"the network path was not found",
		"the device is not ready",
		"the handle is invalid",
		"the parameter is incorrect",
		"the data is invalid",
		"a required privilege is not held by the client",
		"the path is too long",
		"the system cannot open the file",
		"the system cannot open the device or file specified",
		"sharing violation",
		"lock violation",
		"is a directory",
		"not a directory",
		"not found",
		"file exists",
		"already exists",
		"bad file descriptor",
		"invalid argument",
		"input/output error",
		"i/o error",
		"i/o timeout",
		"interrupted system call",
		"too many open files",
		"too many levels of symbolic links",
		"file name too long",
		"read-only file system",
		"resource temporarily unavailable",
		"broken pipe",
		"connection reset by peer",
		"connection refused",
		"connection timed out",
		"connection aborted",
		"network is unreachable",
		"no route to host",
		"host is down",
		"software caused connection abort",
		"an existing connection was forcibly closed by the remote host",
		"no connection could be made because the target machine actively refused it",
		"device or resource busy",
		"no space left on device":
		return true
	default:
		return false
	}
}

func containsWordBoundaryDataURI(s string) bool {
	if !strings.ContainsRune(s, ':') {
		return false
	}
	for i := 0; i+5 < len(s); i++ {
		if (s[i] != 'd' && s[i] != 'D') ||
			(s[i+1] != 'a' && s[i+1] != 'A') ||
			(s[i+2] != 't' && s[i+2] != 'T') ||
			(s[i+3] != 'a' && s[i+3] != 'A') ||
			s[i+4] != ':' {
			continue
		}
		if i > 0 && isASCIIWordByte(s[i-1]) {
			continue
		}
		if _, ok := scanDataURIHeaderComma(s, i); ok {
			return true
		}
	}
	return false
}

func isSafeWrappedOperationalWord(low string) bool {
	switch low {
	case "exhausted", "done", "data", "none", "ok", "retry", "retrying", "retries",
		"aborted", "skipped", "ignored", "fallback", "stopped", "closed", "offline",
		"unhealthy", "degraded", "unavailable", "failed", "failure", "timeout",
		"canceled", "cancelled", "empty", "missing", "invalid", "error", "warning",
		"status", "reason", "disabled", "enabled", "unknown", "unsupported",
		"not", "no", "found", "available", "readable", "configured", "provided",
		"set", "present", "absent", "nil", "null", "false", "true":
		return true
	default:
		return false
	}
}

func isSafeWrappedAfterOSSyscallErrno(afterErrno string) bool {
	if afterErrno == "" {
		return true
	}
	if hasDisallowedCredentialFileExt(afterErrno) ||
		strings.ContainsAny(afterErrno, "\"{}'=@;<>?#$()|`") ||
		hasWindowsDrivePrefixAnywhere(afterErrno) ||
		containsWordBoundaryDataURI(afterErrno) {
		return false
	}
	trimmed := strings.TrimSpace(afterErrno)
	if trimmed == "[REDACTED]" || trimmed == "[REDACTED_PRIVATE_KEY]" {
		return true
	}
	if startsWithInnerPathOp(trimmed) && !strings.ContainsAny(trimmed, `/\`) {
		if !strings.ContainsAny(trimmed, "[]") || strings.HasSuffix(trimmed, "[REDACTED]") || strings.HasSuffix(trimmed, "[REDACTED_PRIVATE_KEY]") {
			return true
		}
		return false
	}
	if strings.ContainsAny(afterErrno, "[]") {
		return false
	}
	if isRecognizedErrnoSuffix(afterErrno) {
		return true
	}
	if strings.ContainsAny(afterErrno, `/\`) {
		return false
	}
	if isSafePrimaryCredentialsStatusProse(afterErrno) {
		return true
	}
	// Fail closed unless every token in the wrapped tail is a known benign operational status word
	// (no credential/auth words, no arbitrary bare operands like "X", no digits/underscores).
	trimmed = strings.TrimRight(trimmed, ".;!")
	if trimmed == "" || strings.ContainsAny(trimmed, ":_0123456789") {
		return false
	}
	words := strings.Fields(trimmed)
	if len(words) == 0 || len(words) > 4 {
		return false
	}
	for _, w := range words {
		w = strings.TrimRight(w, ",")
		if w == "" || len(w) > 32 {
			return false
		}
		allUpper := len(w) > 0
		var buf [32]byte
		for i := 0; i < len(w); i++ {
			b := w[i]
			switch {
			case b >= 'A' && b <= 'Z':
				buf[i] = b + ('a' - 'A')
			case (b >= 'a' && b <= 'z') || b == '-':
				allUpper = false
				buf[i] = b
			default:
				return false
			}
		}
		if allUpper && len(w) == 1 {
			return false
		}
		if !isSafeWrappedOperationalWord(string(buf[:len(w)])) {
			return false
		}
	}
	return true
}

func isRecognizedErrnoSuffix(errnoSuffix string) bool {
	errnoSuffix = strings.TrimSpace(errnoSuffix)
	if errnoSuffix == "" || strings.IndexByte(errnoSuffix, ':') >= 0 {
		return false
	}
	if (errnoSuffix[0] < 'a' || errnoSuffix[0] > 'z') && (errnoSuffix[0] < 'A' || errnoSuffix[0] > 'Z') {
		return false
	}
	orig := strings.Join(strings.Fields(strings.TrimRight(errnoSuffix, ".;!")), " ")
	low := strings.ToLower(orig)
	if isRecognizedOSSyscallErrno(low) {
		return true
	}
	switch low {
	case "eof",
		"unexpected eof",
		"unexpected end of json input",
		"context deadline exceeded",
		"context canceled",
		"context cancelled",
		"invalid json",
		"invalid yaml",
		"invalid syntax",
		"invalid format",
		"invalid configuration":
		return true
	default:
		if strings.ContainsAny(errnoSuffix, `{}"\/:`) || hasWindowsDrivePrefixAnywhere(errnoSuffix) {
			return false
		}
		if isSafeGoUnmarshalDetail(orig) {
			return true
		}
		if strings.ContainsAny(orig, `._`) {
			return false
		}
		return reCredProseInvalidDetail.MatchString(low)
	}
}

func shouldStripTrailingErrnoSuffixForOp(lhs, errnoSuffix string, isExplicitPathOp bool) bool {
	if !isRecognizedErrnoSuffix(errnoSuffix) {
		return false
	}
	lhsNorm := strings.Join(strings.Fields(strings.ToLower(strings.TrimRight(lhs, ".;!"))), " ")
	if lhsNorm != "" && reCredProseActionPrefix.MatchString(lhsNorm) {
		return false
	}
	if !isExplicitPathOp && lhsNorm != "" && (isCredentialsProseLabelChain(lhsNorm) || isCredentialsProseOperand(lhsNorm)) {
		return false
	}
	return true
}

func shouldStripTrailingErrnoSuffix(lhs, errnoSuffix string) bool {
	return shouldStripTrailingErrnoSuffixForOp(lhs, errnoSuffix, false)
}

func findFirstRecognizedErrnoColon(after string, isExplicitPathOp bool) (int, bool) {
	if !isExplicitPathOp {
		// For "credentials..." ops (e.g. "reading credentials file: ..."), only strip a
		// validated trailing ": <errno>" at the last colon so mid-message ": invalid JSON:"
		// never exposes downstream struct-field paths.
		if colonIdx := strings.LastIndex(after, ": "); colonIdx >= 0 {
			lhs := strings.TrimSpace(after[:colonIdx])
			errnoSuffix := after[colonIdx+2:]
			if shouldStripTrailingErrnoSuffixForOp(lhs, errnoSuffix, false) {
				return colonIdx, true
			}
		}
		return -1, false
	}
	firstRel := strings.Index(after, ": ")
	if firstRel < 0 {
		return -1, false
	}
	firstLHSNorm := strings.Join(strings.Fields(strings.ToLower(strings.TrimRight(after[:firstRel], ".;!"))), " ")
	if firstLHSNorm != "" && reCredProseActionPrefix.MatchString(firstLHSNorm) {
		return -1, false
	}
	var colons []int
	for off := firstRel; off < len(after); {
		rel := strings.Index(after[off:], ": ")
		if rel < 0 {
			break
		}
		colonIdx := off + rel
		colons = append(colons, colonIdx)
		off = colonIdx + 2
	}
	best := -1
	m := len(colons)
	tail := after[colons[m-1]+2:]
	if tail != "" && isRecognizedErrnoSuffix(tail) {
		best = colons[m-1]
	}
	if !isSafeWrappedAfterOSSyscallErrno(tail) {
		if best >= 0 {
			return best, true
		}
		return -1, false
	}
	for k := m - 2; k >= 0; k-- {
		seg := after[colons[k]+2 : colons[k+1]]
		if seg != "" && ((seg[0] >= 'a' && seg[0] <= 'z') || (seg[0] >= 'A' && seg[0] <= 'Z')) && strings.IndexByte(seg, ':') < 0 {
			segLow := strings.ToLower(strings.Join(strings.Fields(strings.TrimRight(seg, ".;!")), " "))
			if isRecognizedOSSyscallErrno(segLow) {
				best = colons[k]
			}
		}
		if !isSafeWrappedAfterOSSyscallErrno(seg) {
			break
		}
	}
	if best >= 0 {
		return best, true
	}
	return -1, false
}

func startsWithInnerPathOp(s string) bool {
	for _, innerOp := range []string{"open", "lstat", "stat", "CreateFile"} {
		if strings.HasPrefix(s, innerOp) && len(s) > len(innerOp)+1 && isHorizontalOrVerticalSpace(s[len(innerOp)]) {
			return true
		}
	}
	return false
}

func looksLikePathOrQuoteOperand(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '"' || s[0] == '\'' || strings.HasPrefix(s, `\"`) {
		return true
	}
	if strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, `\`) ||
		strings.HasPrefix(s, "~/") ||
		strings.HasPrefix(s, `~\`) ||
		strings.HasPrefix(s, "./") ||
		strings.HasPrefix(s, `.\`) ||
		strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, `..\`) {
		return true
	}
	if len(s) >= 3 &&
		((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) &&
		s[1] == ':' &&
		!isHorizontalOrVerticalSpace(s[2]) && s[2] != '\r' && s[2] != '\n' {
		return true
	}
	if startsWithInnerPathOp(s) {
		return false
	}
	op := strings.TrimSpace(s[:scanUnescapedQuoteOrEOL(s)])
	if op == "" {
		return false
	}
	return !isCredentialsProseOperand(op)
}

type lineJSONStringSpan struct {
	start int
	end   int
}

type lineJSONObjectContext struct {
	line             string
	objStart         int
	strSpans         []lineJSONStringSpan
	lastInnerStart   int
	lastInnerCtx     *lineJSONObjectContext
	lastInnerOffsets []int
}

func scanLogfmtKeyBeforeEq(s string, eqIdx int) (string, bool) {
	if eqIdx <= 0 || eqIdx >= len(s) || s[eqIdx] != '=' {
		return "", false
	}
	pos := eqIdx
	for {
		for pos > 0 && s[pos-1] == ']' {
			p := pos - 2
			digits := 0
			for p >= 0 && s[p] >= '0' && s[p] <= '9' {
				p--
				digits++
			}
			if digits == 0 || p < 0 || s[p] != '[' {
				return "", false
			}
			pos = p
		}
		segEnd := pos
		for pos > 0 && isLogfmtKeyByte(s[pos-1]) {
			pos--
		}
		if pos == segEnd {
			return "", false
		}
		if pos > 0 && s[pos-1] == ']' && s[pos] == '.' && pos+1 < segEnd {
			continue
		}
		break
	}
	if pos > 0 {
		switch s[pos-1] {
		case ' ', '\t', ',':
		default:
			return "", false
		}
	}
	return s[pos:eqIdx], true
}

func hasNonCredLogfmtKeyBeforeEq(s string, eqIdx int) bool {
	key, ok := scanLogfmtKeyBeforeEq(s, eqIdx)
	if !ok {
		return false
	}
	return !isCredentialBearingLogfmtKey(key) && !isHTTPAuthSchemeLogfmtKey(key, false)
}

func hasActiveCredLogfmtKeyBeforeEq(s string, eqIdx int, credContext bool) bool {
	key, ok := scanLogfmtKeyBeforeEq(s, eqIdx)
	if !ok {
		return false
	}
	return isExplicitStandaloneCredentialLogfmtKey(key) ||
		(credContext && isCredentialBearingLogfmtKey(key)) ||
		isHTTPAuthSchemeLogfmtKey(key, credContext)
}

func buildLineJSONObjectContext(line string) *lineJSONObjectContext {
	return buildLineJSONObjectContextAt(line, true)
}

func buildLineJSONObjectContextAt(line string, allowZeroStart bool) *lineJSONObjectContext {
	trimmedRight := strings.TrimRight(line, " \t\r")
	if !strings.HasSuffix(trimmedRight, "}") && !strings.HasSuffix(trimmedRight, "]") {
		return nil
	}
	wantClose := trimmedRight[len(trimmedRight)-1]
	wantOpen := byte('{')
	if wantClose == ']' {
		wantOpen = '['
	}
	objStart := -1
	attempts := 0
	for i := 0; i < len(trimmedRight) && attempts < 4; i++ {
		if trimmedRight[i] != wantOpen {
			continue
		}
		if i == 0 && !allowZeroStart {
			continue
		}
		if i > 0 {
			prev := trimmedRight[i-1]
			if prev != ' ' && prev != '\t' && (wantOpen != '{' || prev != ':') &&
				(prev != '=' || !hasNonCredLogfmtKeyBeforeEq(trimmedRight, i-1)) {
				continue
			}
		}
		attempts++
		if json.Valid([]byte(trimmedRight[i:])) {
			objStart = i
			break
		}
	}
	if objStart < 0 {
		return nil
	}
	var strSpans []lineJSONStringSpan
	inStr := false
	esc := false
	strStart := -1
	for j := objStart; j < len(trimmedRight); j++ {
		c := trimmedRight[j]
		if inStr {
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
				continue
			}
			if c == '"' {
				strSpans = append(strSpans, lineJSONStringSpan{start: strStart, end: j})
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			strStart = j
		}
	}
	return &lineJSONObjectContext{
		line:           trimmedRight,
		objStart:       objStart,
		strSpans:       strSpans,
		lastInnerStart: -1,
	}
}

func (c *lineJSONObjectContext) containingString(opStart, pathStart int) (lineJSONStringSpan, bool) {
	if c == nil || opStart < c.objStart || len(c.strSpans) == 0 {
		return lineJSONStringSpan{}, false
	}
	idx, found := slices.BinarySearchFunc(c.strSpans, opStart, func(sp lineJSONStringSpan, target int) int {
		if sp.end < target {
			return -1
		}
		if sp.start >= target {
			return 1
		}
		return 0
	})
	if !found {
		return lineJSONStringSpan{}, false
	}
	sp := c.strSpans[idx]
	if sp.start < opStart && pathStart <= sp.end {
		return sp, true
	}
	return lineJSONStringSpan{}, false
}

func parseASCII4Hex(s string) (rune, bool) {
	if len(s) < 4 {
		return 0, false
	}
	var val rune
	for i := range 4 {
		c := s[i]
		val <<= 4
		switch {
		case c >= '0' && c <= '9':
			val |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			val |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			val |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	return val, true
}

func buildJSONStringRawToDecodedOffsets(quoted string, expectedDecodedLen int) []int {
	if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
		return nil
	}
	offsets := make([]int, len(quoted))
	for i := range offsets {
		offsets[i] = -1
	}
	decPos := 0
	end := len(quoted) - 1
	for i := 1; i < end; {
		offsets[i] = decPos
		b := quoted[i]
		if b != '\\' {
			if b < utf8.RuneSelf {
				decPos++
				i++
				continue
			}
			r, width := utf8.DecodeRuneInString(quoted[i:end])
			decPos += utf8.RuneLen(r)
			i += width
			continue
		}
		if i+1 >= end {
			return nil
		}
		switch quoted[i+1] {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			decPos++
			i += 2
		case 'u':
			if i+6 > end {
				return nil
			}
			r1, ok1 := parseASCII4Hex(quoted[i+2 : i+6])
			if !ok1 {
				return nil
			}
			if utf16.IsSurrogate(r1) && r1 <= 0xDBFF && i+12 <= end && quoted[i+6] == '\\' && quoted[i+7] == 'u' {
				if r2, ok2 := parseASCII4Hex(quoted[i+8 : i+12]); ok2 && r2 >= 0xDC00 && r2 <= 0xDFFF {
					decPos += utf8.RuneLen(utf16.DecodeRune(r1, r2))
					i += 12
					continue
				}
			}
			if utf16.IsSurrogate(r1) {
				decPos += utf8.RuneLen(utf8.RuneError)
			} else {
				decPos += utf8.RuneLen(r1)
			}
			i += 6
		default:
			return nil
		}
	}
	if decPos != expectedDecodedLen {
		return nil
	}
	offsets[end] = decPos
	return offsets
}

func (c *lineJSONObjectContext) innerContext(sp lineJSONStringSpan) (*lineJSONObjectContext, []int) {
	if c == nil || sp.start < 0 || sp.end+1 > len(c.line) {
		return nil, nil
	}
	if c.lastInnerStart == sp.start {
		return c.lastInnerCtx, c.lastInnerOffsets
	}
	c.lastInnerStart = sp.start
	quoted := c.line[sp.start : sp.end+1]
	var decoded string
	if err := json.Unmarshal([]byte(quoted), &decoded); err != nil {
		c.lastInnerCtx = nil
		c.lastInnerOffsets = nil
		return nil, nil
	}
	c.lastInnerCtx = buildLineJSONObjectContext(decoded)
	if c.lastInnerCtx != nil {
		c.lastInnerOffsets = buildJSONStringRawToDecodedOffsets(quoted, len(decoded))
	} else {
		c.lastInnerOffsets = nil
	}
	return c.lastInnerCtx, c.lastInnerOffsets
}

func decodeJSONStringPrefixOffset(quotedPrefix string) (int, bool) {
	var decoded string
	if err := json.Unmarshal([]byte(quotedPrefix+`"`), &decoded); err != nil {
		return 0, false
	}
	return len(decoded), true
}

func resolveInnerJSONStringOffset(c *lineJSONObjectContext, sp lineJSONStringSpan, offsets []int, absPos int) (int, bool) {
	rel := absPos - sp.start
	if offsets != nil {
		if rel < 1 || rel >= len(offsets) || offsets[rel] < 0 {
			return 0, false
		}
		return offsets[rel], true
	}
	return decodeJSONStringPrefixOffset(c.line[sp.start:absPos])
}

type lineLogfmtContext struct {
	line            string
	strSpans        []lineJSONStringSpan
	safeStatusSpans []lineJSONStringSpan
}

func isLogfmtKeyByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
		b == '_' || b == '.' || b == '-'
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

func scanLogfmtKeyEnd(s string, pos, limit int) (kEnd int, incomplete bool) {
	kEnd = pos
	for kEnd < limit && isLogfmtKeyByte(s[kEnd]) {
		kEnd++
	}
	if kEnd == pos {
		return pos, false
	}
	if kEnd == limit {
		return kEnd, true
	}
	for kEnd < limit && s[kEnd] == '[' {
		dStart := kEnd + 1
		dEnd := dStart
		for dEnd < limit && s[dEnd] >= '0' && s[dEnd] <= '9' {
			dEnd++
		}
		if dEnd == limit {
			return dEnd, true
		}
		if dEnd == dStart || s[dEnd] != ']' {
			break
		}
		kEnd = dEnd + 1
		if kEnd == limit {
			return kEnd, true
		}
		if s[kEnd] == '.' {
			nEnd := kEnd + 1
			for nEnd < limit && isLogfmtKeyByte(s[nEnd]) {
				nEnd++
			}
			if nEnd == kEnd+1 {
				if nEnd == limit {
					return nEnd, true
				}
				break
			}
			kEnd = nEnd
			if kEnd == limit {
				return kEnd, true
			}
		}
	}
	return kEnd, false
}

func isSafeLogfmtKeyName(key string) bool {
	if isSafeNonSecretTelemetryKey(key) {
		return true
	}
	low := strings.ToLower(key)
	return !strings.Contains(low, "cred") &&
		!strings.Contains(low, "secret") &&
		!strings.Contains(low, "token") &&
		!strings.Contains(low, "key") &&
		!strings.Contains(low, "path") &&
		!strings.Contains(low, "file")
}

func isLogfmtFilenameStemChar(b byte) bool {
	return isASCIIWordByte(b) || b == '-' || b == ')' || b == ']' || b == '\'' || b == '+' || b == '~'
}

func isLogfmtFilenameStemBeforeDot(prefix string) bool {
	if prefix == "" {
		return false
	}
	last := prefix[len(prefix)-1]
	if last < utf8.RuneSelf {
		return isLogfmtFilenameStemChar(last)
	}
	r, _ := utf8.DecodeLastRuneInString(prefix)
	return r == utf8.RuneError ||
		unicode.IsLetter(r) ||
		unicode.IsNumber(r) ||
		unicode.IsMark(r) ||
		unicode.IsSymbol(r) ||
		unicode.Is(unicode.Pe, r) ||
		unicode.Is(unicode.Pf, r) ||
		unicode.Is(unicode.Pc, r) ||
		unicode.Is(unicode.Pd, r)
}

func isDisallowedDotfileCredExtension(seg string) bool {
	switch strings.ToLower(seg) {
	case "env", "pem", "key", "p8", "p12", "pfx", "jks",
		"pub", "crt", "cer", "der", "netrc", "pgpass",
		"secret", "cred", "creds":
		return true
	default:
		return false
	}
}

func hasDisallowedCredentialFileExt(val string) bool {
	for i := 0; i < len(val); i++ {
		if val[i] != '.' {
			continue
		}
		end := i + 1
		for end < len(val) && isASCIIWordByte(val[end]) {
			end++
		}
		if end == i+1 {
			continue
		}
		ext := val[i+1 : end]
		if isDisallowedDotfileCredExtension(ext) {
			return true
		}
		// Require a filename stem before generic config/doc extensions so prose like
		// "expected a .json file" does not match while ASCII and Unicode stems do.
		if i > 0 && isLogfmtFilenameStemBeforeDot(val[:i]) && isDisallowedGoFieldExtension(ext) {
			return true
		}
	}
	return false
}

func isUnsafeLoggerSegmentName(seg string) bool {
	if !isSafeLogfmtKeyName(seg) {
		return true
	}
	low := strings.ToLower(seg)
	for _, needle := range []string{"pass", "cert", "priv", "bearer", "cookie", "jwt"} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func isLoggerRotationOrCompressionSuffix(low string, allowVersionPrefix bool) bool {
	if low == "" {
		return false
	}
	switch low {
	case "gz", "gzip", "bz2", "bzip2", "xz", "zst", "zstd",
		"lz4", "lzma", "br", "zip", "tar", "tgz", "tbz2", "txz",
		"bak", "backup", "old", "orig", "tmp", "temp", "swp", "swo", "rot", "rotated", "part",
		"enc", "gpg", "asc", "age", "sig":
		return true
	}
	for _, pref := range []string{"bak", "backup", "old", "orig", "tmp", "temp", "rot", "rotated", "part"} {
		if !strings.HasPrefix(low, pref) || len(low) <= len(pref) {
			continue
		}
		rest := low[len(pref):]
		if (rest[0] == '_' || rest[0] == '-') && len(rest) > 1 {
			rest = rest[1:]
		}
		if isAllASCIIDigits(rest) {
			return true
		}
	}
	if allowVersionPrefix && len(low) >= 2 && low[0] == 'v' && isAllASCIIDigits(low[1:]) {
		return true
	}
	if low[0] < '0' || low[0] > '9' {
		return false
	}
	for i := 1; i < len(low); i++ {
		b := low[i]
		if b >= '0' && b <= '9' {
			continue
		}
		if (b == '-' || b == '_' || b == 't') && i+1 < len(low) {
			continue
		}
		if b == 'z' && i == len(low)-1 {
			continue
		}
		return false
	}
	return true
}

func isLoggerFileOrLogExtSegment(seg string) bool {
	return strings.EqualFold(seg, "log") || isDisallowedGoFieldExtension(seg) || isDisallowedDotfileCredExtension(seg)
}

func hasSafeLoggerIdentifierShape(val string) ([]string, bool) {
	if val == "" || len(val) > 512 || !strings.ContainsRune(val, '.') {
		return nil, false
	}
	segs := strings.Split(val, ".")
	if len(segs) < 2 || len(segs) > 32 {
		return nil, false
	}
	for _, seg := range segs {
		if seg == "" || len(seg) > 64 {
			return nil, false
		}
		for j := 0; j < len(seg); j++ {
			b := seg[j]
			if isASCIIWordByte(b) || b == '-' {
				continue
			}
			// Allow Java inner-class separator '$' only strictly inside a segment (never leading, trailing, or doubled).
			if b == '$' && j > 0 && j+1 < len(seg) && seg[j-1] != '$' && seg[j+1] != '$' {
				continue
			}
			return nil, false
		}
	}
	return segs, true
}

func isSafeLogfmtLoggerIdentifier(key, val string) bool {
	if !strings.EqualFold(key, "logger") {
		return false
	}
	segs, ok := hasSafeLoggerIdentifierShape(val)
	if !ok {
		return false
	}
	for i, seg := range segs {
		if isUnsafeLoggerSegmentName(seg) {
			return false
		}
		if i > 0 && isDisallowedDotfileCredExtension(seg) {
			return false
		}
		if i > 0 && i < len(segs)-1 && !strings.EqualFold(seg, "log") && isDisallowedGoFieldExtension(seg) {
			// Treat intermediate file extensions (e.g. ".json.", ".yaml.") as filenames only when followed
			// by another file/log/rotation suffix (such as ".json.log" or ".yaml.v1"), not package paths
			// like "org.apache.kafka.connect.json.JsonConverter".
			for k := i + 1; k < len(segs); k++ {
				candLow := strings.ToLower(segs[k])
				if candLow == "log" ||
					isDisallowedGoFieldExtension(candLow) ||
					isDisallowedDotfileCredExtension(candLow) ||
					isLoggerRotationOrCompressionSuffix(candLow, isLoggerFileOrLogExtSegment(segs[k-1])) {
					return false
				}
			}
		}
	}
	lastLow := strings.ToLower(segs[len(segs)-1])
	prevLow := strings.ToLower(segs[len(segs)-2])
	if isLoggerRotationOrCompressionSuffix(lastLow, isLoggerFileOrLogExtSegment(prevLow)) {
		return false
	}
	if lastLow != "log" &&
		(isDisallowedGoFieldExtension(lastLow) || isDisallowedDotfileCredExtension(lastLow)) {
		return false
	}
	return true
}

func isUnsafeStandaloneLoggerValue(key, val string) bool {
	if !strings.EqualFold(key, "logger") || val == "" || isSafeLogfmtLoggerIdentifier(key, val) {
		return false
	}
	if strings.ContainsAny(val, `/\`) || hasExplicitLogfmtPathPrefixOrDrive(val) || hasDisallowedCredentialFileExt(val) {
		return true
	}
	dot := strings.LastIndexByte(val, '.')
	if dot <= 0 || dot+1 >= len(val) {
		return false
	}
	lastLow := strings.ToLower(val[dot+1:])
	prev := val[:dot]
	if prevDot := strings.LastIndexByte(prev, '.'); prevDot >= 0 {
		prev = prev[prevDot+1:]
	}
	prevLow := strings.ToLower(prev)
	return isLoggerRotationOrCompressionSuffix(lastLow, isLoggerFileOrLogExtSegment(prevLow))
}

func isSafeLogfmtCallerSourceLocation(key, val string) bool {
	if !strings.EqualFold(key, "caller") || val == "" || hasExplicitLogfmtPathPrefixOrDrive(val) || hasDisallowedCredentialFileExt(val) {
		return false
	}
	if strings.Contains(val, "..") || strings.Contains(val, "//") || strings.ContainsAny(val, `\"{}'`) {
		return false
	}
	colon := strings.LastIndexByte(val, ':')
	if colon <= 0 || colon == len(val)-1 {
		return false
	}
	filePart := val[:colon]
	linePart := val[colon+1:]
	for i := 0; i < len(linePart); i++ {
		if linePart[i] < '0' || linePart[i] > '9' {
			return false
		}
	}
	if !strings.HasSuffix(strings.ToLower(filePart), ".go") || len(filePart) <= 3 {
		return false
	}
	for i := 0; i < len(filePart); i++ {
		b := filePart[i]
		if !isASCIIWordByte(b) && b != '/' && b != '.' && b != '-' && b != '@' {
			return false
		}
	}
	return true
}

func hasWindowsDrivePrefixAt(s string, idx int) bool {
	if idx < 0 || idx+2 >= len(s) {
		return false
	}
	b := s[idx]
	return ((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')) &&
		s[idx+1] == ':' &&
		!isHorizontalOrVerticalSpace(s[idx+2]) && s[idx+2] != '\r' && s[idx+2] != '\n'
}

func hasAnchoredLogfmtPathPrefixOrDrive(val string) bool {
	return strings.HasPrefix(val, "/") || strings.HasPrefix(val, `\`) ||
		strings.HasPrefix(val, "~/") || strings.HasPrefix(val, `~\`) ||
		strings.HasPrefix(val, "./") || strings.HasPrefix(val, `.\`) ||
		strings.HasPrefix(val, "../") || strings.HasPrefix(val, `..\`) ||
		hasWindowsDrivePrefixAt(val, 0)
}

func hasExplicitLogfmtPathPrefixOrDrive(val string) bool {
	return strings.HasPrefix(val, "/") || strings.HasPrefix(val, `\`) ||
		strings.HasPrefix(val, "~/") || strings.HasPrefix(val, `~\`) ||
		strings.HasPrefix(val, "./") || strings.HasPrefix(val, `.\`) ||
		strings.HasPrefix(val, "../") || strings.HasPrefix(val, `..\`) ||
		hasWindowsDrivePrefixAnywhere(val)
}

func isSafeCredProseFieldValue(val string) bool {
	if isCredentialsProseOperand(val) {
		return true
	}
	norm := strings.Join(strings.Fields(strings.TrimSpace(val)), " ")
	low := strings.ToLower(norm)
	for _, prefix := range []string{"credentials:", "credentials file:", "credentials.file:", "reading credentials:", "parsing credentials:", "loading credentials:"} {
		if strings.HasPrefix(low, prefix) {
			rest := strings.TrimSpace(norm[len(prefix):])
			return rest != "" && isCredentialsProseOperand(rest)
		}
	}
	return false
}

func isPrimaryStatusLogfmtKey(key string) bool {
	switch strings.ToLower(key) {
	case "msg", "message", "error", "err":
		return true
	default:
		return false
	}
}

func isCredentialsStatusPredicateWord(low string) bool {
	switch low {
	case "failed", "fail", "fails", "failure", "unable", "cannot", "could",
		"missing", "expired", "expire", "expires", "invalid", "unavailable",
		"denied", "rejected", "unauthorized", "unauthenticated", "timeout",
		"timed", "error", "empty", "blank", "non-empty", "required",
		"corrupt", "corrupted", "unsupported", "unknown", "unreadable",
		"configured", "provided", "specified", "set", "present", "available",
		"disabled", "mutually", "exclusive", "not", "no", "none", "without":
		return true
	default:
		return false
	}
}

func isSafeCredentialsStatusWord(low string) bool {
	if isCredentialsStatusPredicateWord(low) {
		return true
	}
	switch low {
	case "to", "the", "a", "an", "for", "from", "of", "in", "on", "or", "and",
		"with", "while", "when", "by", "as", "is", "are", "was", "were", "be",
		"been", "has", "have", "had", "do", "does", "did", "may", "must",
		"should", "can", "will", "would", "application", "default", "credentials",
		"credential", "auth", "authentication", "authorization", "oauth",
		"refresh", "refreshed", "refreshing", "obtain", "obtained", "obtaining",
		"acquire", "acquired", "acquiring", "load", "loaded", "loading",
		"find", "found", "finding", "read", "reading", "open", "opening",
		"parse", "parsed", "parsing", "decode", "decoded", "decoding",
		"validate", "validated", "validating", "resolve", "resolved", "resolving",
		"detect", "detected", "detecting", "fetch", "fetched", "fetching",
		"check", "checking", "setup", "init", "initialize", "initializing",
		"permission", "access", "out", "warn", "warning", "status", "reason",
		"readable", "enabled", "context", "environment", "metadata", "server",
		"workload", "identity", "adc", "gcp", "iam", "oidc", "source", "type",
		"mode", "format", "config", "configuration", "option", "parameter",
		"field", "value", "file", "data", "json", "yaml", "pem", "google",
		"default-credentials":
		return true
	default:
		return false
	}
}

func hasPathOpWithRecognizedErrno(val string) bool {
	if !strings.Contains(val, ": ") {
		return false
	}
	opLocs := reDiagPathOpPrefix.FindAllStringIndex(val, -1)
	var nonCredLocs [][2]int
	for _, loc := range opLocs {
		if loc[1]-loc[0] >= len("credentials") && strings.Contains(strings.ToLower(val[loc[0]:loc[1]]), "credentials") {
			continue
		}
		nonCredLocs = append(nonCredLocs, [2]int{loc[0], loc[1]})
	}
	for idx, loc := range nonCredLocs {
		winEnd := len(val)
		if idx+1 < len(nonCredLocs) {
			winEnd = nonCredLocs[idx+1][0]
		}
		if _, ok := findFirstRecognizedErrnoColon(val[loc[1]:winEnd], true); ok {
			return true
		}
	}
	return false
}

func isSafePrimaryCredentialsStatusProse(val string) bool {
	if val == "" || hasDisallowedCredentialFileExt(val) || hasWindowsDrivePrefixAnywhere(val) || hasPathOpWithRecognizedErrno(val) {
		return false
	}
	if strings.ContainsAny(val, `/\?#&={}[]"()<>|*$@;~`+"`"+`_+'0123456789`) {
		return false
	}
	var wordBuf [64]byte
	wordCount := 0
	sawCredentials := false
	sawPredicate := false
	for i := 0; i < len(val); {
		for i < len(val) && isHorizontalOrVerticalSpace(val[i]) {
			i++
		}
		if i >= len(val) {
			break
		}
		start := i
		for i < len(val) && !isHorizontalOrVerticalSpace(val[i]) {
			i++
		}
		end := i
		if end > start && (val[end-1] == '.' || val[end-1] == '!' || val[end-1] == ',' || val[end-1] == ':') {
			end--
		}
		if end <= start || end-start > len(wordBuf) {
			return false
		}
		for k := start; k < end; k++ {
			b := val[k]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			} else if (b < 'a' || b > 'z') && b != '-' {
				return false
			}
			wordBuf[k-start] = b
		}
		lowWord := string(wordBuf[:end-start])
		if !isSafeCredentialsStatusWord(lowWord) {
			return false
		}
		if lowWord == "credentials" || lowWord == "default-credentials" {
			sawCredentials = true
		}
		if isCredentialsStatusPredicateWord(lowWord) {
			sawPredicate = true
		}
		wordCount++
	}
	return wordCount >= 2 && sawCredentials && sawPredicate
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isRecognizedCollectorComponentType(lowType string) bool {
	switch lowType {
	case "bigquery", "bigqueryexporter", "otlp", "otlphttp", "otlpgrpc",
		"googlecloud", "googlecloudpubsub", "googlecloudstorage",
		"batch", "memory_limiter", "attributes", "resource", "resourcedetection",
		"transform", "filter", "debug", "logging", "nop",
		"health_check", "zpages", "pprof", "prometheus", "prometheusexec",
		"prometheusremotewrite", "filelog", "syslog", "tail_sampling",
		"elasticsearch", "docker_stats",
		"jaeger", "zipkin", "kafka", "hostmetrics", "kubeletstats", "k8sattributes",
		"routing", "count", "spanmetrics", "servicegraph", "loadbalancing",
		"groupbytrace", "groupbyattrs",
		"traces", "metrics", "logs", "profiles",
		"exporter", "receiver", "processor", "extension", "connector", "pipeline":
		return true
	default:
		return false
	}
}

func isSafeLogfmtComponentIdentifier(key, val string) bool {
	switch strings.ToLower(key) {
	case "component", "exporter", "receiver", "processor", "extension", "connector", "pipeline",
		"otelcol.component.id", "otelcol.pipeline.id":
	default:
		return false
	}
	slash := strings.IndexByte(val, '/')
	if slash <= 0 || slash != strings.LastIndexByte(val, '/') || slash+1 >= len(val) {
		return false
	}
	if strings.Contains(val, "..") || strings.ContainsAny(val, `\"'{}?&#=`) || hasDisallowedCredentialFileExt(val) {
		return false
	}
	for i := 0; i < len(val); i++ {
		if val[i] <= ' ' || val[i] >= utf8.RuneSelf {
			return false
		}
	}
	compType := val[:slash]
	compName := val[slash+1:]
	if len(compName) > 64 || !isRecognizedCollectorComponentType(strings.ToLower(compType)) {
		return false
	}
	if !isASCIIAlnum(compName[0]) {
		return false
	}
	for i := 0; i < len(compName); i++ {
		b := compName[i]
		if !isASCIIWordByte(b) && b != '-' && b != '.' {
			return false
		}
	}
	if isUnsafeLoggerSegmentName(compName) {
		return false
	}
	if dot := strings.LastIndexByte(compName, '.'); dot >= 0 && dot+1 < len(compName) {
		if isLoggerRotationOrCompressionSuffix(strings.ToLower(compName[dot+1:]), true) {
			return false
		}
	}
	return true
}

func isUnsafeLogfmtSiblingValue(key, val string) bool {
	if isSafeLogfmtCallerSourceLocation(key, val) ||
		isSafeLogfmtLoggerIdentifier(key, val) ||
		isSafeLogfmtComponentIdentifier(key, val) {
		return false
	}
	if strings.EqualFold(key, "logger") && strings.ContainsRune(val, '.') {
		return true
	}
	if hasDisallowedCredentialFileExt(val) || isDataURIPrefix(val) {
		return true
	}
	if strings.ContainsAny(val, `/\`) || hasWindowsDrivePrefixAnywhere(val) {
		return true
	}
	if !strings.Contains(strings.ToLower(val), "credentials") {
		return false
	}
	if isPrimaryStatusLogfmtKey(key) && isSafePrimaryCredentialsStatusProse(val) {
		return false
	}
	return !isPrimaryDiagErrorLogfmtKey(key) || !isSafeCredProseFieldValue(val)
}

func isTrailingLineCR(line string, idx int) bool {
	return idx == len(line)-1 && line[idx] == '\r'
}

func buildLineLogfmtContext(line string) *lineLogfmtContext {
	ctx, _ := buildLineLogfmtContextWithSiblingSpans(line)
	return ctx
}

func isFailClosedUnsafeLogfmtSibling(key, val string) bool {
	return strings.EqualFold(key, "caller") || strings.ContainsAny(val, "?#&=")
}

func isPrimaryDiagErrorLogfmtKey(key string) bool {
	switch strings.ToLower(key) {
	case "msg", "message", "error", "err", "op":
		return true
	default:
		return false
	}
}

func isRealLogfmtPathErrorTarget(key, val string, locs [][]int) (isTarget, safeCredProse bool) {
	if len(locs) == 0 {
		return false, false
	}
	if isPrimaryStatusLogfmtKey(key) && isSafePrimaryCredentialsStatusProse(val) {
		return false, true
	}
	sawOnlyCredProse := false
	for idx, loc := range locs {
		op := val[loc[0]:loc[1]]
		after := val[loc[1]:]
		if strings.Contains(strings.ToLower(op), "credentials") {
			if startsWithInnerPathOp(after) {
				continue
			}
			if !looksLikePathOrQuoteOperand(after) {
				sawOnlyCredProse = true
				continue
			}
			if isPrimaryDiagErrorLogfmtKey(key) ||
				hasExplicitLogfmtPathPrefixOrDrive(after) ||
				(len(after) > 0 && (after[0] == '"' || after[0] == '\'' || strings.HasPrefix(after, `\"`))) {
				return true, false
			}
			return false, false
		}
		// Bound each non-credentials op window to the next non-credentials op so repeated
		// unclosed "open a: " tokens cannot cause quadratic path or colon scanning.
		winEnd := len(val)
		for nextIdx := idx + 1; nextIdx < len(locs); nextIdx++ {
			nextOp := val[locs[nextIdx][0]:locs[nextIdx][1]]
			if !strings.Contains(strings.ToLower(nextOp), "credentials") {
				winEnd = locs[nextIdx][0]
				break
			}
		}
		afterWin := val[loc[1]:winEnd]
		if hasExplicitLogfmtPathPrefixOrDrive(afterWin) ||
			(len(afterWin) > 0 && (afterWin[0] == '"' || afterWin[0] == '\'' || strings.HasPrefix(afterWin, `\"`))) {
			return true, false
		}
		if _, ok := findFirstRecognizedErrnoColon(afterWin, true); ok {
			return true, false
		}
		if isPrimaryDiagErrorLogfmtKey(key) && !strings.ContainsAny(afterWin, " \t") {
			return true, false
		}
	}
	if sawOnlyCredProse &&
		!hasDisallowedCredentialFileExt(val) &&
		!strings.ContainsAny(val, `/\`) &&
		!hasWindowsDrivePrefixAnywhere(val) {
		return false, true
	}
	return false, false
}

type bareTokensLineContext uint8

const (
	bareTokensCtxUncomputed bareTokensLineContext = iota
	bareTokensCtxDisallow
	bareTokensCtxAllow
)

type logfmtKeyClassFlags uint16

const (
	logfmtKeyExplicitCred logfmtKeyClassFlags = 1 << iota
	logfmtKeyCredBearing
	logfmtKeyTrailingHTTPAuthBearer
	logfmtKeyBareTokensCounter
	logfmtKeySafePassMetaKey
	logfmtKeyStructuredComma
	logfmtKeyHTTPAuthScheme
	logfmtKeyLogger
	logfmtKeyResponse
)

const maxLogfmtKeyClassCacheEntries = 256

type logfmtCredEvalState struct {
	line                   string
	credContext            bool
	targetSpan             *lineJSONStringSpan
	framedSpans            []lineJSONStringSpan
	safeStatusSpans        []lineJSONStringSpan
	hardUnsafeSpans        []diagSpan
	framingOnlyUnsafeSpans []diagSpan
	failClosedCtx          bool
	bareTokensCtx          bareTokensLineContext
	authCapCtx             int8 // 0=uncomputed, 1=false, 2=true
	digestAuthCtx          int8 // 0=uncomputed, 1=false, 2=true
	semiConnRunsComputed   bool
	semiConnRuns           []anchoredSemiConnRun
	lastKeyValid           bool
	lastKey                string
	lastKeyClass           logfmtKeyClassFlags
	keyClassCache          map[string]logfmtKeyClassFlags
}

func (s *logfmtCredEvalState) hasDigestAuthContext() bool {
	if s.digestAuthCtx == 0 {
		if hasLineDigestAuthContext(s.line) {
			s.digestAuthCtx = 2
		} else {
			s.digestAuthCtx = 1
		}
	}
	return s.digestAuthCtx == 2
}

type semiConnRunMatch uint8

const (
	semiConnRunNone semiConnRunMatch = iota
	semiConnRunAnchored
	semiConnRunDisputedPostAnchor
)

func classifyPosInAnchoredSemiConnRuns(runs []anchoredSemiConnRun, pos int) semiConnRunMatch {
	if len(runs) == 0 {
		return semiConnRunNone
	}
	idx, found := slices.BinarySearchFunc(runs, pos, func(r anchoredSemiConnRun, target int) int {
		if r.end <= target {
			return -1
		}
		if r.start > target {
			return 1
		}
		return 0
	})
	if !found {
		return semiConnRunNone
	}
	r := runs[idx]
	// Anchor evidence or an earlier ';'-delimited segment before pos in the same
	// ';'-run confirms a connection string. When pos starts the run and the only
	// anchor appears after pos (in the disputed tail), allow it only on
	// standalone connection-string lines without surrounding space-separated logfmt fields.
	if r.firstAnchorStart < pos || pos > r.start || r.standalone {
		return semiConnRunAnchored
	}
	return semiConnRunDisputedPostAnchor
}

func (s *logfmtCredEvalState) inSemicolonConnStringRun(pos int) bool {
	if !s.semiConnRunsComputed {
		s.semiConnRuns = collectAnchoredSemicolonConnStringRuns(s.line)
		s.semiConnRunsComputed = true
	}
	return classifyPosInAnchoredSemiConnRuns(s.semiConnRuns, pos) == semiConnRunAnchored
}

func hasLineDigestAuthContext(line string) bool {
	hasDigest := containsASCIIFold(line, "digest")
	hasNonce := containsASCIIFold(line, "nonce")
	if !hasDigest && !hasNonce {
		return false
	}
	if hasDigest {
		// Look for Digest auth scheme cues (e.g. auth_scheme=Digest, scheme=Digest,
		// auth_type=Digest, auth=Digest, WWW-Authenticate: Digest, JSON equivalents).
		for pos := 0; pos < len(line); {
			rel := indexASCIIFold(line[pos:], "digest")
			if rel < 0 {
				break
			}
			idx := pos + rel
			pos = idx + len("digest")
			if idx > 0 && isASCIIAlnum(line[idx-1]) {
				continue
			}
			if idx+len("digest") < len(line) && isASCIIAlnum(line[idx+len("digest")]) {
				continue
			}
			p := idx
			for p > 0 && (line[p-1] == ' ' || line[p-1] == '\t' || line[p-1] == '"' || line[p-1] == '\'' || line[p-1] == '\\') {
				p--
			}
			if p > 0 && (line[p-1] == '=' || line[p-1] == ':') {
				k := strings.ToLower(extractFieldKeyBeforeAssign(line, p-1))
				if hdrLeaf, ok := stripHTTPHeaderKeyPrefix(k); ok {
					k = hdrLeaf
				}
				if dot := strings.LastIndexByte(k, '.'); dot >= 0 && dot+1 < len(k) {
					k = k[dot+1:]
				}
				k = stripHTTPHeaderLeafIndexSuffix(k)
				switch k {
				case "auth_scheme", "auth-scheme", "authscheme", "scheme",
					"http_auth_scheme", "http-auth-scheme", "httpauthscheme",
					"auth_type", "auth-type", "authtype",
					"auth", "authorization", "authorization_scheme", "authorization-scheme", "authorizationscheme",
					"proxy-authorization", "proxy_authorization", "proxyauthorization",
					"www-authenticate", "www_authenticate", "wwwauthenticate",
					"proxy-authenticate", "proxy_authenticate", "proxyauthenticate",
					"mechanism", "auth_mechanism", "auth-mechanism", "authmechanism",
					"auth_method", "auth-method", "authmethod":
					return true
				}
			}
		}
	}
	if hasNonce {
		if containsASCIIFold(line, "realm") || containsASCIIFold(line, "cnonce") || containsASCIIFold(line, "qop") {
			return true
		}
	}
	return false
}

func isDigestResponseHashValue(val string) bool {
	if len(val) < 16 || val == "[REDACTED]" || val == "[REDACTED_PRIVATE_KEY]" {
		return false
	}
	low := strings.ToLower(val)
	if isLowerHexToken(low) {
		return true
	}
	if len(val) < 24 || strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(val, "/") ||
		isHumanDelimitedServiceLabel(val, '-') || isHumanDelimitedServiceLabel(val, '_') || isTimestampLikeURLQueryValue(val) {
		return false
	}
	hasUpper, hasLower, hasDigit := false, false, false
	for i := 0; i < len(val); i++ {
		c := val[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '-' || c == '_' || c == '+' || c == '/' || c == '=':
		default:
			return false
		}
	}
	return (hasUpper && hasLower) || (hasDigit && (hasUpper || hasLower))
}

func (s *logfmtCredEvalState) classifyKey(key string) logfmtKeyClassFlags {
	if s.lastKeyValid && s.lastKey == key {
		return s.lastKeyClass
	}
	if s.keyClassCache != nil {
		if flags, ok := s.keyClassCache[key]; ok {
			s.lastKey = key
			s.lastKeyClass = flags
			s.lastKeyValid = true
			return flags
		}
	}
	var flags logfmtKeyClassFlags
	if isExplicitStandaloneCredentialLogfmtKey(key) {
		flags |= logfmtKeyExplicitCred
	}
	if s.credContext && isCredentialBearingLogfmtKey(key) {
		flags |= logfmtKeyCredBearing
	}
	if isTrailingHTTPAuthBearerKey(key, s.credContext) {
		flags |= logfmtKeyTrailingHTTPAuthBearer
	}
	if isBareTokensCounterLogfmtKey(key) {
		flags |= logfmtKeyBareTokensCounter
	}
	if isSafePasswordSuffixMetadataKeyLow(strings.ToLower(key)) {
		flags |= logfmtKeySafePassMetaKey
	}
	if isStructuredCommaUnquotedLogfmtKey(key) {
		flags |= logfmtKeyStructuredComma
	}
	if isHTTPAuthSchemeLogfmtKey(key, s.credContext) {
		flags |= logfmtKeyHTTPAuthScheme
	}
	if strings.EqualFold(key, "logger") {
		flags |= logfmtKeyLogger
	}
	if strings.EqualFold(key, "response") {
		flags |= logfmtKeyResponse
	}
	if s.keyClassCache == nil {
		s.keyClassCache = make(map[string]logfmtKeyClassFlags, 16)
	}
	if len(s.keyClassCache) < maxLogfmtKeyClassCacheEntries {
		s.keyClassCache[key] = flags
	}
	s.lastKey = key
	s.lastKeyClass = flags
	s.lastKeyValid = true
	return flags
}

func (s *logfmtCredEvalState) hasAuthOrCapabilityContext() bool {
	if s.authCapCtx == 0 {
		if s.credContext || hasLineAuthOrCapabilityContext(s.line) {
			s.authCapCtx = 2
		} else {
			s.authCapCtx = 1
		}
	}
	return s.authCapCtx == 2
}

func hasOnlyBearerSepToEOL(line string, idx int) bool {
	for i := idx; i < len(line); {
		if isHorizontalOrVerticalSpace(line[i]) || line[i] == '\r' {
			i++
			continue
		}
		if n := matchBearerEscapedSepLen(line[i:], true); n > 0 {
			i += n
			continue
		}
		if line[i] == '\\' && hasOnlyTrailingBackslashesToEOL(line, i) {
			return true
		}
		return false
	}
	return true
}

func isTrailingHTTPAuthBearerKey(key string, credContext bool) bool {
	low := stripHTTPHeaderLeafIndexSuffix(strings.ToLower(key))
	if hdrLeaf, ok := stripHTTPHeaderKeyPrefix(low); ok {
		low = stripHTTPHeaderLeafIndexSuffix(hdrLeaf)
	} else if dot := strings.LastIndexByte(low, '.'); dot >= 0 && dot+1 < len(low) {
		low = low[dot+1:]
	}
	switch low {
	case "authorization", "proxy-authorization", "proxy_authorization":
		return true
	case "auth":
		return credContext
	}
	return strings.HasSuffix(low, "_authorization") || strings.HasSuffix(low, "-authorization") ||
		classifyNormalizedDiagKeyLeaf(key, false) == overlongKeyMatchAuth
}

func isTrailingBearerKeywordToEOL(line string, valStart, valEnd int) bool {
	if valEnd-valStart < len("bearer") || !strings.EqualFold(line[valStart:valStart+len("bearer")], "bearer") {
		return false
	}
	return hasOnlyBearerSepToEOL(line, valStart+len("bearer"))
}

func hasOnlyHorizontalSpaceToEOL(line string, idx int) bool {
	for i := idx; i < len(line); i++ {
		b := line[i]
		if b != ' ' && b != '\t' && !isTrailingLineCR(line, i) {
			return false
		}
	}
	return true
}

func isStructuredCommaUnquotedLogfmtKey(key string) bool {
	low := stripHTTPHeaderLeafIndexSuffix(strings.ToLower(key))
	if hdrLeaf, ok := stripHTTPHeaderKeyPrefix(low); ok {
		low = stripHTTPHeaderLeafIndexSuffix(hdrLeaf)
	} else if dot := strings.LastIndexByte(low, '.'); dot >= 0 && dot+1 < len(low) {
		low = low[dot+1:]
	}
	switch low {
	case "cookie", "cookie2", "set-cookie", "set_cookie", "set-cookie2", "set_cookie2",
		"authorization", "proxy-authorization", "proxy_authorization":
		return true
	}
	return strings.HasSuffix(low, "_cookie") || strings.HasSuffix(low, "-cookie") ||
		strings.HasSuffix(low, "_authorization") || strings.HasSuffix(low, "-authorization")
}

func isHTTPAuthSchemeLogfmtKey(key string, credContext bool) bool {
	low := stripHTTPHeaderLeafIndexSuffix(strings.ToLower(key))
	hasHeaderPrefix := false
	if hdrLeaf, ok := stripHTTPHeaderKeyPrefix(low); ok {
		low = stripHTTPHeaderLeafIndexSuffix(hdrLeaf)
		hasHeaderPrefix = true
	} else if dot := strings.LastIndexByte(low, '.'); dot >= 0 && dot+1 < len(low) {
		low = low[dot+1:]
	}
	switch low {
	case "authorization", "proxy-authorization", "proxy_authorization":
		return true
	case "auth":
		return credContext || hasHeaderPrefix
	}
	return strings.HasSuffix(low, "_authorization") || strings.HasSuffix(low, "-authorization") ||
		classifyNormalizedDiagKeyLeaf(key, false) == overlongKeyMatchAuth
}

func isHTTPAuthSchemeToken(tok string) bool {
	switch strings.ToLower(tok) {
	case "basic", "bearer", "digest", "hoba", "mutual", "negotiate", "oauth",
		"ntlm", "kerberos", "dpop", "hawk", "mac", "vapid", "gnap", "privatetoken",
		"googlelogin", "sharedkey", "sharedkeylite", "aws",
		"scram-sha-1", "scram-sha-1-plus", "scram-sha-256", "scram-sha-256-plus",
		"aws4-hmac-sha256", "aws4-ecdsa-p256-sha256", "tc3-hmac-sha256",
		"token", "apikey", "api-key", "hmac", "signature":
		return true
	default:
		return false
	}
}

func looksLikeHTTPAuthSchemeWord(tok string) bool {
	if len(tok) == 0 || len(tok) > 32 {
		return false
	}
	first := tok[0]
	if (first < 'a' || first > 'z') && (first < 'A' || first > 'Z') {
		return false
	}
	for i := 1; i < len(tok); i++ {
		b := tok[i]
		if !isASCIIAlnum(b) && b != '-' && b != '_' {
			return false
		}
	}
	return true
}

func isNonAuthSchemeProseWord(low string) bool {
	if isSafeHTTPAuthSingleTokenProseWord(low) {
		return true
	}
	switch low {
	case "is", "was", "are", "were", "has", "had", "have", "not", "no",
		"the", "a", "an", "for", "from", "with", "without", "cannot", "could",
		"must", "should", "unable", "please", "check", "see", "use", "try",
		"get", "set", "bad", "wrong", "too", "in", "on", "at", "by", "to",
		"of", "or", "and", "will", "would", "may", "can", "do", "does", "did",
		"proxy", "client", "server", "request", "response", "service", "backend",
		"upstream", "downstream", "account", "project", "endpoint", "connection",
		"session", "network", "gateway", "access", "identity", "provider",
		"metadata", "context", "config", "configuration", "setting", "settings",
		"policy", "permission", "permissions", "role", "scope", "scopes", "user",
		"caller", "target", "source", "local", "remote", "default", "fallback",
		"primary", "secondary", "internal", "external":
		return true
	default:
		return false
	}
}

func isHTTPAuthParamListScheme(schemeLow string) bool {
	switch schemeLow {
	case "digest", "oauth", "hoba", "mutual", "hmac", "signature", "privatetoken",
		"scram-sha-1", "scram-sha-1-plus", "scram-sha-256", "scram-sha-256-plus",
		"aws4-hmac-sha256", "aws4-ecdsa-p256-sha256", "tc3-hmac-sha256",
		"hawk", "mac", "googlelogin", "vapid":
		return true
	default:
		return strings.HasPrefix(schemeLow, "hmac-") || strings.HasPrefix(schemeLow, "aws4-")
	}
}

func isLogfmtFramingOrSafeKey(schemeLow, paramLow string) bool {
	if isSafeNonSecretTelemetryKey(paramLow) {
		return true
	}
	switch paramLow {
	case "level", "lvl", "severity", "ts", "time", "timestamp",
		"msg", "message", "error", "err", "caller", "logger",
		"component", "exporter", "receiver", "processor", "extension", "connector", "pipeline",
		"status", "code", "http_status", "status_code", "method", "path", "url",
		"host", "service", "env", "region", "project", "dataset", "table",
		"trace_id", "trace-id", "traceid", "traceparent",
		"span_id", "span-id", "spanid",
		"parent_id", "parent-id", "parentid",
		"parent_span_id", "parent-span-id", "parentspanid",
		"request_id", "request-id", "requestid",
		"correlation_id", "correlation-id", "correlationid",
		"retry", "retries", "retry_count", "attempt", "attempts", "count",
		"duration", "latency", "elapsed", "timeout", "backoff",
		"bytes", "size", "limit", "offset", "port", "pid",
		"reason", "event", "action", "step", "stage", "state",
		"ok", "tail", "after", "visible", "note", "info":
		return true
	case "data":
		return !strings.HasPrefix(schemeLow, "scram-")
	default:
		return strings.HasSuffix(paramLow, "_count") ||
			strings.HasSuffix(paramLow, "_retries") ||
			strings.HasSuffix(paramLow, "_attempts") ||
			strings.HasSuffix(paramLow, "_ms") ||
			strings.HasSuffix(paramLow, "_ns") ||
			strings.HasSuffix(paramLow, "_bytes")
	}
}

func isValidOffListHTTPAuthParamKey(schemeLow, paramLow string) bool {
	// Support RFC 5987 / 8187 extended parameter keys ending in '*' (e.g. username*).
	base := strings.TrimSuffix(paramLow, "*")
	if len(base) == 0 || len(paramLow) > 48 {
		return false
	}
	if base[0] < 'a' || base[0] > 'z' {
		return false
	}
	for i := 1; i < len(base); i++ {
		b := base[i]
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '_' && b != '-' {
			return false
		}
	}
	return !isLogfmtFramingOrSafeKey(schemeLow, base)
}

func isHTTPStatusCodeValue(val string) bool {
	val, _ = unwrapHTTPAuthQuoteToken(val)
	return len(val) == 3 && val[0] >= '1' && val[0] <= '5' &&
		val[1] >= '0' && val[1] <= '9' && val[2] >= '0' && val[2] <= '9'
}

func isCommaListHTTPAuthParamKey(paramLow string) bool {
	switch paramLow {
	case "ts", "timestamp", "service", "region", "host", "method", "path", "url":
		return true
	default:
		return false
	}
}

// isBridgeableTelemetryAuthParamKey reports whether paramLow is a telemetry or
// retry/timing key (e.g. retry_count, duration_ms, attempt) that must NOT be
// swallowed when trailing an auth header, but may be bridged across when a
// genuine HTTP auth/credential parameter follows within the bounded lookahead.
func isBridgeableTelemetryAuthParamKey(schemeLow, paramLow string) bool {
	if isCommaListHTTPAuthParamKey(paramLow) {
		return true
	}
	if !isLogfmtFramingOrSafeKey(schemeLow, paramLow) {
		return false
	}
	switch paramLow {
	case "level", "lvl", "severity",
		"msg", "message", "error", "err", "caller", "logger",
		"component", "exporter", "receiver", "processor", "extension", "connector", "pipeline",
		"trace_id", "trace-id", "traceid", "traceparent",
		"span_id", "span-id", "spanid",
		"parent_id", "parent-id", "parentid",
		"parent_span_id", "parent-span-id", "parentspanid",
		"request_id", "request-id", "requestid",
		"correlation_id", "correlation-id", "correlationid",
		"ok", "tail", "after", "visible", "note", "info":
		return false
	default:
		return true
	}
}

func isGenuineNonFramingHTTPAuthParamKey(schemeLow, paramLow, paramVal string, sepWasComma bool) bool {
	if schemeLow == "basic" || schemeLow == "bearer" || isNonAuthSchemeProseWord(schemeLow) {
		return false
	}
	if paramLow == "response" {
		if schemeLow == "digest" {
			return true
		}
		return !isHTTPStatusCodeValue(paramVal)
	}
	if isHTTPAuthParamNameForScheme(schemeLow, paramLow) {
		return true
	}
	return sepWasComma && isValidOffListHTTPAuthParamKey(schemeLow, paramLow)
}

// isFramingAuthParamFollowedByRealAuthParam looks ahead at most 4 space- or
// comma-separated k=v tokens after a framing- or telemetry-named candidate
// parameter (ts/service/host/retry_count/duration_ms/attempt/etc.) inside an
// auth header or logfmt authorization= payload and reports whether a genuine
// non-framing auth parameter follows within that bounded chain.
func isFramingAuthParamFollowedByRealAuthParam(line string, startAfterVal int, schemeLow string) bool {
	if schemeLow == "basic" || schemeLow == "bearer" || isNonAuthSchemeProseWord(schemeLow) {
		return false
	}
	eol := stripSingleTrailingCR(line, len(line))
	pos := startAfterVal
	const maxLookahead = 4
	for range maxLookahead {
		wsStart := pos
		for pos < eol && (line[pos] == ' ' || line[pos] == '\t') {
			pos++
		}
		sepWasComma := false
		if pos < eol && line[pos] == ',' {
			sepWasComma = true
			pos++
			for pos < eol && (line[pos] == ' ' || line[pos] == '\t') {
				pos++
			}
		} else if pos == wsStart {
			return false
		}
		if pos >= eol {
			return false
		}
		kStart := pos
		for pos < eol {
			b := line[pos]
			if !isASCIIAlnum(b) && b != '_' && b != '-' && b != '*' {
				break
			}
			pos++
		}
		if pos <= kStart || pos >= eol || line[pos] != '=' || isTrailingBase64PaddingEqAt(line, pos) {
			return false
		}
		kLow := strings.ToLower(line[kStart:pos])
		valStart := pos + 1
		if valStart >= eol {
			return false
		}
		var valEnd int
		switch line[valStart] {
		case '"', '\'':
			nextAfter, ok := findQuotedHTTPAuthParamValueEnd(line, valStart, line[valStart], 0)
			if !ok {
				return false
			}
			valEnd = nextAfter
		case '\\':
			bs := 0
			for valStart+bs < eol && line[valStart+bs] == '\\' {
				bs++
			}
			if bs%2 != 1 || valStart+bs >= eol || line[valStart+bs] != '"' {
				return false
			}
			nextAfter, ok := findQuotedHTTPAuthParamValueEnd(line, valStart, '"', bs)
			if !ok {
				return false
			}
			valEnd = nextAfter
		default:
			for valEnd = valStart; valEnd < eol; valEnd++ {
				c := line[valEnd]
				if c == ' ' || c == '\t' || c == ',' || c == ';' || c == '"' || c == '\'' || c == '\\' || c == ')' || c == '}' || c == ']' {
					break
				}
			}
			if valEnd == valStart {
				return false
			}
		}
		if isGenuineNonFramingHTTPAuthParamKey(schemeLow, kLow, line[valStart:valEnd], sepWasComma) {
			return true
		}
		if !isBridgeableTelemetryAuthParamKey(schemeLow, kLow) {
			return false
		}
		pos = valEnd
	}
	return false
}

func isAcceptedHTTPAuthParamForContext(schemeLow, paramLow, paramVal string, sawAuthParam, afterComma bool, tokenCount int, followedByComma, followedByAuthParam, explicitColonHeader bool) bool {
	if schemeLow == "basic" || schemeLow == "bearer" {
		return false
	}
	if paramLow == "ts" && (schemeLow == "hawk" || schemeLow == "mac") && (afterComma || tokenCount == 0) {
		return true
	}
	if paramLow == "response" {
		if schemeLow == "digest" {
			return true
		}
		return !isHTTPStatusCodeValue(paramVal)
	}
	if isHTTPAuthParamNameForScheme(schemeLow, paramLow) {
		return true
	}
	if !isNonAuthSchemeProseWord(schemeLow) && isBridgeableTelemetryAuthParamKey(schemeLow, paramLow) {
		if (tokenCount == 0 || sawAuthParam) && followedByAuthParam {
			return true
		}
		if explicitColonHeader && isCommaListHTTPAuthParamKey(paramLow) && sawAuthParam && afterComma {
			return true
		}
	}
	if !isValidOffListHTTPAuthParamKey(schemeLow, paramLow) {
		return false
	}
	if sawAuthParam && afterComma {
		return true
	}
	if tokenCount == 0 && (isHTTPAuthParamListScheme(schemeLow) || ((followedByComma || explicitColonHeader) && !isNonAuthSchemeProseWord(schemeLow))) {
		return true
	}
	return false
}

// findQuotedHTTPAuthParamValueEnd returns the byte offset immediately after the
// closing quote of a quoted parameter value starting at openQuoteIdx (plain
// `"` / `'` when quoteBS == 0, or escaped `\"` / `\\\"` with quoteBS backslashes).
func findQuotedHTTPAuthParamValueEnd(line string, openQuoteIdx int, quoteByte byte, quoteBS int) (int, bool) {
	eol := stripSingleTrailingCR(line, len(line))
	switch {
	case quoteBS > 0:
		valStart := openQuoteIdx + quoteBS + 1
		if valStart >= eol {
			return -1, false
		}
		rel := findClosingJSONEscapedQuoteWithBS(line[valStart:eol], quoteBS)
		if rel < 0 {
			return -1, false
		}
		afterClose := valStart + rel
		for afterClose < eol && line[afterClose] == '\\' {
			afterClose++
		}
		if afterClose >= eol || line[afterClose] != '"' {
			return -1, false
		}
		return afterClose + 1, true
	case quoteByte == '"':
		valStart := openQuoteIdx + 1
		if valStart >= eol {
			return -1, false
		}
		rel := findClosingDoubleQuoteOnLine(line[valStart:eol])
		if rel < 0 {
			return -1, false
		}
		return valStart + rel + 1, true
	default:
		valStart := openQuoteIdx + 1
		if valStart >= eol {
			return -1, false
		}
		rel := strings.IndexByte(line[valStart:eol], quoteByte)
		if rel < 0 {
			return -1, false
		}
		return valStart + rel + 1, true
	}
}

// findQuotedHTTPAuthParamTrailingComma locates the `,` immediately following a
// closed quoted parameter value starting at openQuoteIdx (plain `"` / `'` when
// quoteBS == 0, or escaped `\"` / `\\\"` with quoteBS backslashes), indicating a
// comma-separated HTTP auth parameter list such as
// `CustomScheme username="alice", response="deadbeef"` or
// `ApiKey realm="prod", key="secret_value"`.
func findQuotedHTTPAuthParamTrailingComma(line string, openQuoteIdx int, quoteByte byte, quoteBS int) (int, bool) {
	eol := stripSingleTrailingCR(line, len(line))
	afterClose, ok := findQuotedHTTPAuthParamValueEnd(line, openQuoteIdx, quoteByte, quoteBS)
	if !ok {
		return -1, false
	}
	for afterClose < eol && (line[afterClose] == ' ' || line[afterClose] == '\t') {
		afterClose++
	}
	if afterClose < eol && line[afterClose] == ',' {
		return afterClose, true
	}
	return -1, false
}

func isClosingEnclosingStringQuoteAt(line string, openQuoteIdx int, quoteByte byte, quoteBS int) bool {
	afterQ := openQuoteIdx + quoteBS + 1
	p := afterQ
	for p < len(line) && (line[p] == ' ' || line[p] == '\t') {
		p++
	}
	if p >= len(line) || isTrailingLineCR(line, p) {
		return true
	}
	nextB := line[p]
	if nextB == '}' || nextB == ']' || nextB == ')' {
		if p == afterQ || p+1 >= len(line) || line[p+1] != quoteByte {
			return true
		}
	}
	if nextB == ',' {
		q := p + 1
		for q < len(line) && (line[q] == ' ' || line[q] == '\t') {
			q++
		}
		if q >= len(line) || isTrailingLineCR(line, q) || looksLikeJSONObjectKeyAt(line, q) || looksLikeFollowingLogfmtKV(line, q) ||
			(quoteBS == 0 && quoteByte == '"' && line[q] == '"') {
			return true
		}
	}
	if p > afterQ && looksLikeFollowingLogfmtKV(line, p) {
		return true
	}
	if quoteBS == 0 && quoteByte == '"' && nextB == ':' {
		return true
	}
	return false
}

func looksLikeBase64PaddedCredBeforeEq(paramRaw string) bool {
	if len(paramRaw) < 12 {
		return false
	}
	hasUpper, hasLower := false, false
	for i := 0; i < len(paramRaw); i++ {
		c := paramRaw[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		}
	}
	return hasUpper && hasLower
}

func canOpenHTTPAuthParamQuoteAt(line string, openQuoteIdx int, quoteByte byte, quoteBS int, schemeLow, paramRaw string, sawAuthParam, afterComma bool, tokenCount int, explicitColonHeader bool) bool {
	// Never treat a closing JSON/logfmt string quote immediately following
	// single-'=' Base64 padding (e.g. `{"msg":"Authorization: ApiKey MDEy...ZWY=","component":"bq"}`)
	// as opening a quoted auth-parameter value.
	if isClosingEnclosingStringQuoteAt(line, openQuoteIdx, quoteByte, quoteBS) {
		return false
	}
	if canOpenHTTPAuthParamQuote(schemeLow, paramRaw, sawAuthParam, afterComma, tokenCount) {
		return true
	}
	if schemeLow == "basic" || schemeLow == "bearer" || paramRaw == "" || isNonAuthSchemeProseWord(schemeLow) {
		return false
	}
	paramLow := strings.ToLower(paramRaw)
	if isBridgeableTelemetryAuthParamKey(schemeLow, paramLow) {
		if explicitColonHeader && isCommaListHTTPAuthParamKey(paramLow) && sawAuthParam && afterComma {
			return true
		}
		if tokenCount == 0 || sawAuthParam {
			if afterClose, ok := findQuotedHTTPAuthParamValueEnd(line, openQuoteIdx, quoteByte, quoteBS); ok {
				return isFramingAuthParamFollowedByRealAuthParam(line, afterClose, schemeLow)
			}
		}
		return false
	}
	if !isValidOffListHTTPAuthParamKey(schemeLow, paramLow) || looksLikeBase64PaddedCredBeforeEq(paramRaw) {
		return false
	}
	if explicitColonHeader && tokenCount == 0 {
		return true
	}
	if tokenCount != 0 {
		return false
	}
	_, ok := findQuotedHTTPAuthParamTrailingComma(line, openQuoteIdx, quoteByte, quoteBS)
	return ok
}

func canOpenHTTPAuthParamQuote(schemeLow, paramRaw string, sawAuthParam, afterComma bool, tokenCount int) bool {
	if schemeLow == "basic" || schemeLow == "bearer" || paramRaw == "" {
		return false
	}
	paramLow := strings.ToLower(paramRaw)
	if paramLow == "ts" && (schemeLow == "hawk" || schemeLow == "mac") && (afterComma || tokenCount == 0) {
		return true
	}
	if paramLow == "response" {
		return true
	}
	if isHTTPAuthParamNameForScheme(schemeLow, paramLow) {
		return true
	}
	if !isValidOffListHTTPAuthParamKey(schemeLow, paramLow) {
		return false
	}
	return (sawAuthParam && afterComma) || (tokenCount == 0 && isHTTPAuthParamListScheme(schemeLow))
}

func hasNonPaddingEqInCand(s string) bool {
	eq := strings.IndexByte(s, '=')
	return eq > 0 && eq+1 < len(s) && s[eq+1] != '='
}

func isHTTPAuthParamNameForScheme(schemeLow, paramLow string) bool {
	if schemeLow == "basic" || schemeLow == "bearer" {
		return false
	}
	switch paramLow {
	case "credential", "credentials", "token", "key", "apikey", "api-key", "api_key",
		"secret", "password", "passwd", "sig", "signature":
		return true
	case "signedheaders", "username", "username*", "realm",
		"nonce", "uri", "qop", "nc", "cnonce", "opaque", "algorithm",
		"charset", "domain", "userhash", "stale", "nextnonce", "rspauth",
		"keyid", "mac", "bodyhash":
		return !isNonAuthSchemeProseWord(schemeLow)
	case "headers", "created", "expires":
		return schemeLow == "signature" || schemeLow == "hmac" || strings.HasPrefix(schemeLow, "hmac-")
	case "sid", "data":
		return schemeLow == "scram-sha-1" || schemeLow == "scram-sha-1-plus" ||
			schemeLow == "scram-sha-256" || schemeLow == "scram-sha-256-plus"
	case "result":
		return schemeLow == "hoba"
	case "id", "ext", "hash", "dlg", "app", "alg":
		return schemeLow == "hawk" || schemeLow == "mac"
	case "auth":
		return schemeLow == "googlelogin"
	case "t", "k":
		return schemeLow == "vapid"
	default:
		return strings.HasPrefix(paramLow, "oauth_") && len(paramLow) > len("oauth_")
	}
}

func unwrapHTTPAuthQuoteToken(tok string) (inner string, quoted bool) {
	if len(tok) >= 2 && ((tok[0] == '"' && tok[len(tok)-1] == '"') || (tok[0] == '\'' && tok[len(tok)-1] == '\'')) {
		return tok[1 : len(tok)-1], true
	}
	bs := 0
	for bs < len(tok) && tok[bs] == '\\' {
		bs++
	}
	if bs > 0 && bs%2 == 1 && bs < len(tok) && tok[bs] == '"' {
		qLen := bs + 1
		if len(tok) >= 2*qLen && tok[len(tok)-1] == '"' {
			trailEnd := len(tok) - 1
			trailStart := trailEnd
			for trailStart > qLen && tok[trailStart-1] == '\\' {
				trailStart--
			}
			trailBS := trailEnd - trailStart
			if trailBS == bs || (isJSONEscapedQuoteBS(bs) && classifyJSONEscapedQuoteBS(trailBS, bs) == jsonEscapedQuoteClose) {
				return tok[qLen : len(tok)-qLen], true
			}
		}
	}
	return tok, false
}

func looksLikeBase64AuthPayloadTokenForContext(schemeLow, cand string, sawAuthParam, afterComma bool, tokenCount int, followedByComma, followedByAuthParam, explicitColonHeader bool) bool {
	cand, _ = unwrapHTTPAuthQuoteToken(cand)
	eq := strings.IndexByte(cand, '=')
	if eq < 0 {
		return true
	}
	if eq == 0 {
		return false
	}
	// Preserve non-benign HTTP(S) URLs (e.g. webhook capability URLs or query/fragment/userinfo
	// credentials) as a single token so they fail closed instead of breaking at '='.
	if tokenCount == 0 && !sawAuthParam {
		lowCand := strings.ToLower(cand)
		if (strings.HasPrefix(lowCand, "http://") || strings.HasPrefix(lowCand, "https://")) &&
			!isBenignSingleHTTPURLToken(cand) {
			return true
		}
	}
	// Base64 padding ends in `=` / `==` or has empty value, unlike `component=bq`.
	afterEq := cand[eq+1:]
	if afterEq == "" || afterEq[0] == '=' {
		colons := 0
		for i := 0; i < eq; i++ {
			b := cand[i]
			if b == ':' {
				if i == 0 || i+1 == eq || colons > 0 {
					return false
				}
				colons++
				continue
			}
			if !isASCIIAlnum(b) && b != '+' && b != '/' && b != '-' && b != '_' && b != '.' {
				return false
			}
		}
		for i := eq; i < len(cand); i++ {
			if cand[i] != '=' {
				return false
			}
		}
		return true
	}
	return isAcceptedHTTPAuthParamForContext(schemeLow, strings.ToLower(cand[:eq]), afterEq, sawAuthParam, afterComma, tokenCount, followedByComma, followedByAuthParam, explicitColonHeader)
}

func isDataURIMetaByte(b byte) bool {
	return isASCIIAlnum(b) ||
		b == '/' || b == ';' || b == '=' || b == '+' || b == '-' || b == '.' || b == '_' || b == '!' || b == '#' || b == '$' || b == '&' || b == '^'
}

func isDataURIMIMEToken(s string) bool {
	if s == "" || !isASCIIAlnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		b := s[i]
		if !isASCIIAlnum(b) && b != '+' && b != '-' && b != '.' && b != '_' && b != '!' && b != '#' && b != '$' && b != '&' && b != '^' {
			return false
		}
	}
	return true
}

func isBareDataURICharsetToken(seg string) bool {
	switch strings.ToLower(seg) {
	case "utf8", "utf-8", "us-ascii", "ascii", "iso-8859-1":
		return true
	default:
		return false
	}
}

func isValidDataURIParams(params string) (valid, hasBase64 bool) {
	// params starts with ';' (e.g. ";charset=UTF-8", ";utf8", ";base64", ";charset=UTF-8;base64").
	if len(params) < 2 || params[0] != ';' {
		return false, false
	}
	rest := params[1:]
	for rest != "" {
		var seg string
		if semi := strings.IndexByte(rest, ';'); semi >= 0 {
			seg = rest[:semi]
			rest = rest[semi+1:]
			if rest == "" {
				return false, false
			}
		} else {
			seg = rest
			rest = ""
		}
		if seg == "" {
			return false, false
		}
		if strings.EqualFold(seg, "base64") {
			hasBase64 = true
			continue
		}
		if isBareDataURICharsetToken(seg) {
			continue
		}
		eq := strings.IndexByte(seg, '=')
		if eq <= 0 {
			return false, false
		}
		if !isDataURIMIMEToken(seg[:eq]) {
			return false, false
		}
		val := seg[eq+1:]
		for i := 0; i < len(val); i++ {
			if !isDataURIMetaByte(val[i]) || val[i] == ';' || val[i] == '=' {
				return false, false
			}
		}
	}
	return true, hasBase64
}

func scanDataURIHeaderComma(s string, start int) (int, bool) {
	if len(s)-start < 6 {
		return -1, false
	}
	if (s[start] != 'd' && s[start] != 'D') ||
		(s[start+1] != 'a' && s[start+1] != 'A') ||
		(s[start+2] != 't' && s[start+2] != 'T') ||
		(s[start+3] != 'a' && s[start+3] != 'A') ||
		s[start+4] != ':' {
		return -1, false
	}
	pos := start + 5
	for i := pos; i < len(s); i++ {
		b := s[i]
		if b == ',' {
			meta := s[pos:i]
			if meta == "" {
				return i, true
			}
			mediaType := meta
			params := ""
			if semi := strings.IndexByte(meta, ';'); semi >= 0 {
				mediaType = meta[:semi]
				params = meta[semi:]
			}
			hasBase64 := false
			if params != "" {
				var okParams bool
				okParams, hasBase64 = isValidDataURIParams(params)
				if !okParams {
					return -1, false
				}
			}
			if mediaType == "" {
				return i, params != ""
			}
			if slash := strings.IndexByte(mediaType, '/'); slash >= 0 {
				// RFC 2397 media type requires non-empty <type>/<subtype> with exactly one slash,
				// rejecting volume mounts like data:/var/lib/otelcol,ro.
				if slash == 0 || slash+1 >= len(mediaType) || strings.IndexByte(mediaType[slash+1:], '/') >= 0 {
					return -1, false
				}
				if !isDataURIMIMEToken(mediaType[:slash]) || !isDataURIMIMEToken(mediaType[slash+1:]) {
					return -1, false
				}
				return i, true
			}
			// Also accept malformed non-slash media type with explicit ;base64 (e.g. data:application;base64,...).
			if hasBase64 && isDataURIMIMEToken(mediaType) {
				return i, true
			}
			return -1, false
		}
		if !isDataURIMetaByte(b) {
			return -1, false
		}
	}
	return -1, false
}

func isDataURIPrefix(s string) bool {
	_, ok := scanDataURIHeaderComma(s, 0)
	return ok
}

func scanDataURITokenEnd(line string, start int) (vEnd, nextIdx int, commaConsumed bool) {
	commaIdx, ok := scanDataURIHeaderComma(line, start)
	if !ok {
		return start, start, false
	}
	j := commaIdx + 1
	for j < len(line) && line[j] != ' ' && line[j] != '\t' && !isTrailingLineCR(line, j) {
		if line[j] == ',' && hasValidLogfmtKeyAfterComma(line, j) {
			return j, j + 1, true
		}
		j++
	}
	if j > commaIdx+1 && line[j-1] == ',' {
		return j - 1, j, true
	}
	return j, j, false
}

func scanHTTPAuthSchemePayloadEndWithMeta(line string, tokStart, firstTokEnd int) (vEnd, nextIdx int, commaConsumed, sawAuthParam bool, tokenCount int, endedInQuote bool) {
	return scanHTTPAuthSchemePayloadEndWithMetaMode(line, tokStart, firstTokEnd, false)
}

func scanHTTPAuthSchemePayloadEndWithMetaMode(line string, tokStart, firstTokEnd int, explicitColonHeader bool) (vEnd, nextIdx int, commaConsumed, sawAuthParam bool, tokenCount int, endedInQuote bool) {
	payloadEnd := firstTokEnd
	afterComma := false
	scanPos := firstTokEnd
	commaPos := -1
	if payloadEnd > tokStart && line[payloadEnd-1] == ',' {
		commaPos = payloadEnd - 1
		payloadEnd--
		afterComma = true
	}
	schemeLow := strings.ToLower(line[tokStart:payloadEnd])
	for scanPos < len(line) {
		candStart := scanPos
		for candStart < len(line) && (line[candStart] == ' ' || line[candStart] == '\t') {
			candStart++
		}
		if !afterComma {
			if candStart < len(line) && line[candStart] == ',' && sawAuthParam {
				commaPos = candStart
				scanPos = candStart + 1
				afterComma = true
				continue
			}
			if candStart == scanPos || candStart >= len(line) || isTrailingLineCR(line, candStart) {
				break
			}
		} else if candStart >= len(line) || isTrailingLineCR(line, candStart) {
			return payloadEnd, commaPos + 1, true, sawAuthParam, tokenCount, false
		}
		spoofedRedactedPrefix := false
		var quoteChar byte
		quoteBS := 0
		abortedNextLogfmtKeyQuote := false
		openBracketScanPos := candStart
		foundOpenBracket := false
		isHTTPPrefix := (len(line)-candStart >= 7 && strings.EqualFold(line[candStart:candStart+7], "http://")) ||
			(len(line)-candStart >= 8 && strings.EqualFold(line[candStart:candStart+8], "https://"))
		j := candStart
		if line[candStart] == '[' {
			mLen, genuine, spoofed := classifyRedactedPrefixAt(line, candStart)
			if genuine {
				if afterComma {
					return payloadEnd, commaPos + 1, true, sawAuthParam, tokenCount, false
				}
				break
			}
			if spoofed {
				spoofedRedactedPrefix = true
				j = candStart + mLen
			}
		}
		for j < len(line) {
			b := line[j]
			if quoteChar != 0 {
				if quoteChar == '"' && b == '\\' && j+1 < len(line) {
					j += 2
					continue
				}
				if b == quoteChar {
					quoteChar = 0
				}
				j++
				continue
			}
			if quoteBS > 0 {
				if b == '\\' {
					k := j
					for k < len(line) && line[k] == '\\' {
						k++
					}
					bsCount := k - j
					if k < len(line) && line[k] == '"' {
						if bsCount >= quoteBS && bsCount%2 == 1 {
							step := quoteBS + 1
							closes := bsCount == quoteBS || ((step&(step-1)) == 0 && (bsCount-quoteBS)%step == 0 && ((bsCount-quoteBS)/step)%2 == 0)
							j = k + 1
							if closes {
								quoteBS = 0
							}
							continue
						}
						break
					}
					if bsCount == 1 && k < len(line) && (line[k] == 'n' || line[k] == 'r') {
						break
					}
					j = k
					if j < len(line) {
						j++
					}
					continue
				}
				if b == '"' || isTrailingLineCR(line, j) {
					break
				}
				j++
				continue
			}
			if b == '"' || b == '\'' {
				if j == candStart {
					quoteChar = b
					j++
					continue
				}
				// Allow up to two interior single quotes in RFC 5987 / 8187 extended parameter values
				// such as Digest username*=UTF-8''alice or username*=UTF-8'en'alice.
				if b == '\'' && j+1 < len(line) && !isTrailingLineCR(line, j+1) &&
					line[j+1] != ' ' && line[j+1] != '\t' && line[j+1] != ',' {
					if eqStar := strings.Index(line[candStart:j], "*="); eqStar > 0 && strings.Count(line[candStart+eqStar+2:j], "'") < 2 {
						j++
						continue
					}
				}
				if j-1 > candStart && line[j-1] == '=' && line[j-2] != '=' {
					if canOpenHTTPAuthParamQuoteAt(line, j, b, 0, schemeLow, line[candStart:j-1], sawAuthParam, afterComma, tokenCount, explicitColonHeader) {
						quoteChar = b
						j++
						continue
					}
					// Distinguish a closing outer quote after single-`=` Base64 padding
					// (e.g. `msg="Authorization: Basic Zm9vYg="`) from an opening quote of a
					// subsequent logfmt field (e.g. `proxy_authorization=pauth cookie="sid=abc"`).
					if j+1 < len(line) {
						nextB := line[j+1]
						isOuterCloseDelim := nextB == ' ' || nextB == '\t' || nextB == ',' || nextB == ';' ||
							nextB == '}' || nextB == ']' || nextB == ')' || nextB == ':' || nextB == '.' ||
							isTrailingLineCR(line, j+1)
						if !isOuterCloseDelim {
							abortedNextLogfmtKeyQuote = true
						}
					}
				}
				break
			}
			if b == '\\' {
				if spoofedRedactedPrefix {
					stopIdx, stop, nextIdx := scanBackslashRunInSpoofedSuffix(line, j, false)
					if stop {
						j = stopIdx
						break
					}
					j = nextIdx
					continue
				}
				k := j
				for k < len(line) && line[k] == '\\' {
					k++
				}
				bsCount := k - j
				if bsCount%2 == 1 && k < len(line) && line[k] == '"' {
					if j == candStart {
						quoteBS = bsCount
						j = k + 1
						continue
					}
					if j-1 > candStart && line[j-1] == '=' && line[j-2] != '=' {
						if canOpenHTTPAuthParamQuoteAt(line, j, '"', bsCount, schemeLow, line[candStart:j-1], sawAuthParam, afterComma, tokenCount, explicitColonHeader) {
							quoteBS = bsCount
							j = k + 1
							continue
						}
						if k+1 < len(line) {
							nextB := line[k+1]
							isOuterCloseDelim := nextB == ' ' || nextB == '\t' || nextB == ',' || nextB == ';' ||
								nextB == '}' || nextB == ']' || nextB == ')' || nextB == ':' || nextB == '.' ||
								nextB == '\\' || nextB == '"' || isTrailingLineCR(line, k+1)
							if !isOuterCloseDelim {
								abortedNextLogfmtKeyQuote = true
							}
						}
					}
				}
				break
			}
			if b == ']' && j+1 < len(line) && line[j+1] == '=' {
				abortedNextLogfmtKeyQuote = true
				break
			}
			if b == ']' {
				if (isHTTPPrefix && hasOpenBracketInHTTPAuthURL(line, candStart, j, &openBracketScanPos, &foundOpenBracket)) ||
					isBracketedIPv6PrefixAtCloseBracket(line, candStart, j) {
					j++
					continue
				}
				break
			}
			if b == ' ' || b == '\t' || b == ',' || b == ')' || b == '}' || isTrailingLineCR(line, j) {
				break
			}
			if b == ';' {
				// Preserve interior semicolons inside unquoted k=v params (e.g. SignedHeaders=host;x-amz-date),
				// while breaking after Base64 padding `=` or at trailing/non-param semicolons.
				if (j > candStart && line[j-1] == '=') || !hasNonPaddingEqInCand(line[candStart:j]) {
					break
				}
				if j+1 >= len(line) || line[j+1] == ' ' || line[j+1] == '\t' || line[j+1] == ',' ||
					line[j+1] == '"' || line[j+1] == '\'' || line[j+1] == ')' || line[j+1] == '}' || line[j+1] == ']' ||
					isTrailingLineCR(line, j+1) {
					break
				}
			}
			if (b == ':' || b == '.') && j > candStart && line[j-1] == '=' {
				break
			}
			j++
		}
		if quoteChar != 0 || quoteBS > 0 {
			endedInQuote = true
		}
		if abortedNextLogfmtKeyQuote {
			if afterComma && hasValidLogfmtKeyAfterComma(line, commaPos) {
				return payloadEnd, commaPos + 1, true, sawAuthParam, tokenCount, endedInQuote
			}
			break
		}
		if j > candStart && line[candStart] != '"' && line[candStart] != '\'' && line[candStart] != '\\' && !hasNonPaddingEqInCand(line[candStart:j]) {
			for j > candStart && (line[j-1] == '.' || line[j-1] == ':' || line[j-1] == ';') {
				j--
			}
		}
		if j == candStart {
			if afterComma {
				return payloadEnd, commaPos + 1, true, sawAuthParam, tokenCount, endedInQuote
			}
			break
		}
		cand := line[candStart:j]
		commaCheck := j
		for commaCheck < len(line) && (line[commaCheck] == ' ' || line[commaCheck] == '\t') {
			commaCheck++
		}
		followedByComma := commaCheck < len(line) && line[commaCheck] == ','
		followedByAuthParam := isFramingAuthParamFollowedByRealAuthParam(line, j, schemeLow)
		if !spoofedRedactedPrefix && !looksLikeBase64AuthPayloadTokenForContext(schemeLow, cand, sawAuthParam, afterComma, tokenCount, followedByComma, followedByAuthParam, explicitColonHeader) {
			if afterComma && hasValidLogfmtKeyAfterComma(line, commaPos) {
				return payloadEnd, commaPos + 1, true, sawAuthParam, tokenCount, endedInQuote
			}
			break
		}
		candUnwrapped, _ := unwrapHTTPAuthQuoteToken(cand)
		eq := strings.IndexByte(candUnwrapped, '=')
		candIsParam := !spoofedRedactedPrefix && eq > 0 && eq+1 < len(candUnwrapped) && candUnwrapped[eq+1] != '=' &&
			isAcceptedHTTPAuthParamForContext(schemeLow, strings.ToLower(candUnwrapped[:eq]), candUnwrapped[eq+1:], sawAuthParam, afterComma, tokenCount, followedByComma, followedByAuthParam, explicitColonHeader)
		if tokenCount > 0 && (!candIsParam || !sawAuthParam) {
			if afterComma && hasValidLogfmtKeyAfterComma(line, commaPos) {
				return payloadEnd, commaPos + 1, true, sawAuthParam, tokenCount, endedInQuote
			}
			break
		}
		tokenCount++
		if candIsParam {
			sawAuthParam = true
		}
		payloadEnd = j
		if !candIsParam {
			if j < len(line) && line[j] == ',' && hasValidLogfmtKeyAfterComma(line, j) {
				return payloadEnd, j + 1, true, sawAuthParam, tokenCount, endedInQuote
			}
			break
		}
		if j < len(line) && line[j] == ',' {
			commaPos = j
			scanPos = j + 1
			afterComma = true
			continue
		}
		commaPos = -1
		scanPos = j
		afterComma = false
	}
	return payloadEnd, payloadEnd, false, sawAuthParam, tokenCount, endedInQuote
}

func scanHTTPAuthSchemePayloadEnd(line string, tokStart, firstTokEnd int) (vEnd, nextIdx int, commaConsumed bool) {
	vEnd, nextIdx, commaConsumed, _, _, _ = scanHTTPAuthSchemePayloadEndWithMeta(line, tokStart, firstTokEnd)
	return vEnd, nextIdx, commaConsumed
}

func isSafeHTTPAuthSingleTokenProseWord(low string) bool {
	switch low {
	case "unauthorized", "mismatch", "rejected", "refused", "expired", "failed", "failure", "invalid", "missing",
		"denied", "forbidden", "required", "unknown", "unsupported", "accepted", "verified", "disabled",
		"enabled", "expected", "unexpected", "configured", "unconfigured", "misconfigured",
		"unrecognized", "unspecified", "unimplemented", "disconnected", "terminated", "interrupted",
		"exhausted", "overloaded", "throttled", "blocked", "dropped", "skipped", "ignored",
		"retrying", "resolved", "authenticated", "unauthenticated", "authentication",
		"authorized", "succeeded", "completed", "pending", "processing", "validated", "unverified", "malformed",
		"corrupted", "revoked", "unavailable", "unreachable", "timeout", "timedout", "canceled", "cancelled",
		"provided", "supplied", "received", "returned", "detected", "present", "absent", "empty", "redacted",
		"challenged", "challenge", "credentials", "credential", "authorization", "certificate", "parameter",
		"parameters", "deprecated", "incorrect", "header", "headers", "scheme", "schemes", "method", "methods",
		"warning", "warnings", "error", "errors", "status", "none", "null", "true", "false",
		"allowed", "granted", "ok", "permissiondenied":
		return true
	default:
		return false
	}
}

func isSafeUnknownSchemeStatusOrProseToken(low string) bool {
	if isSafeHTTPAuthSingleTokenProseWord(low) {
		return true
	}
	switch low {
	case "rbac", "abac", "acl", "opa", "ext_authz", "http", "https", "http2", "grpc", "tls", "mtls", "ssl",
		"basic", "digest", "bearer", "oauth", "oauth2", "kerberos", "ntlm", "negotiate",
		"invalidargument", "failedprecondition", "notfound", "alreadyexists",
		"resourceexhausted", "deadlineexceeded", "aborted", "outofrange", "internal", "dataloss":
		return true
	default:
		return false
	}
}

func looksLikeFollowingLogfmtKV(line string, start int) bool {
	if start >= len(line) {
		return false
	}
	kEnd, incomplete := scanLogfmtKeyEnd(line, start, len(line))
	if incomplete || kEnd <= start || kEnd >= len(line) || line[kEnd] != '=' {
		return false
	}
	if kEnd+1 >= len(line) || line[kEnd+1] == ' ' || line[kEnd+1] == '\t' || line[kEnd+1] == ',' || line[kEnd+1] == ';' || isTrailingLineCR(line, kEnd+1) {
		return false
	}
	return !isTrailingBase64PaddingEqAt(line, kEnd)
}

func isVersionedAPIServiceRest(rest string) bool {
	// Match short lowercase versioned service suffixes like v1, server-v2, gateway-v10.
	parts := strings.Split(rest, "-")
	last := parts[len(parts)-1]
	if len(last) < 2 || len(last) > 3 || last[0] != 'v' {
		return false
	}
	for i := 1; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			return false
		}
	}
	for _, seg := range parts[:len(parts)-1] {
		if len(seg) < 2 {
			return false
		}
		for i := 0; i < len(seg); i++ {
			if seg[i] < 'a' || seg[i] > 'z' {
				return false
			}
		}
	}
	return true
}

func isOpaqueAPIPrefixRest(rest string) bool {
	if len(rest) == 0 {
		return false
	}
	if strings.HasPrefix(rest, "key_") || strings.HasPrefix(rest, "key-") ||
		strings.HasPrefix(rest, "sec_") || strings.HasPrefix(rest, "sec-") ||
		strings.HasPrefix(rest, "tok_") || strings.HasPrefix(rest, "tok-") ||
		strings.HasPrefix(rest, "live_") || strings.HasPrefix(rest, "test_") {
		return true
	}
	hasDigit := false
	for i := 0; i < len(rest); i++ {
		if rest[i] >= '0' && rest[i] <= '9' {
			hasDigit = true
			break
		}
	}
	if hasDigit {
		return !isVersionedAPIServiceRest(rest) && !isHumanDelimitedServiceLabel("api-"+rest, '-')
	}
	return len(rest) >= 16 && strings.IndexByte(rest, '-') < 0
}

func hasSecretTokenPrefix(low string) bool {
	if strings.HasPrefix(low, "api_") || strings.HasPrefix(low, "api-") {
		return isOpaqueAPIPrefixRest(low[4:])
	}
	for _, p := range []string{
		"sk_", "sk-", "rk_live_", "rk_test_", "pk_", "pk-", "ak_", "ak-",
		"tok_", "tok-", "key_", "key-",
		"sec_", "sec-", "pat_", "pat-", "ghp_", "gho_",
		"ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "whsec_", "pypi-",
		"xoxb-", "xoxp-", "xoxa-",
		"aiza", "ya29.", "eyj",
	} {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

// isVersionedServiceIdentifier reports whether tok is a lowercase hyphenated
// service/component name ending in a short version tag (e.g. otel-collector-v2,
// auth-proxy-v1) without uppercase letters, underscores, secret prefixes, or
// digits outside the final `-v<1-2 digits>` suffix.
func isVersionedServiceIdentifier(tok string) bool {
	if len(tok) < 5 || len(tok) > 64 || strings.IndexByte(tok, '-') < 0 ||
		strings.ContainsAny(tok, "_.=+/\\:?#@") || hasSecretTokenPrefix(tok) {
		return false
	}
	parts := strings.Split(tok, "-")
	if len(parts) < 2 {
		return false
	}
	last := parts[len(parts)-1]
	if len(last) < 2 || len(last) > 3 || last[0] != 'v' {
		return false
	}
	for i := 1; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			return false
		}
	}
	hasWord := false
	for _, seg := range parts[:len(parts)-1] {
		if len(seg) < 2 {
			return false
		}
		for i := 0; i < len(seg); i++ {
			if seg[i] < 'a' || seg[i] > 'z' {
				return false
			}
		}
		if len(seg) >= 3 {
			hasWord = true
		}
	}
	return hasWord
}

// testHTTPAuthCloseBracketScanStepsHook is an optional test-only hook invoked
// with the actual byte count scanned while searching for an opener '[' before
// ']' in hasOpenBracketInHTTPAuthURL. Nil in production.
var testHTTPAuthCloseBracketScanStepsHook func(int)

func hasOpenBracketInHTTPAuthURL(line string, candStart, closeIdx int, scanPos *int, found *bool) bool {
	if *found {
		return true
	}
	start := max(candStart, *scanPos)
	if start >= closeIdx {
		return false
	}
	scanned := 0
	for p := start; p < closeIdx; p++ {
		scanned++
		if line[p] == '[' {
			*found = true
			*scanPos = p + 1
			if testHTTPAuthCloseBracketScanStepsHook != nil {
				testHTTPAuthCloseBracketScanStepsHook(scanned)
			}
			return true
		}
	}
	*scanPos = closeIdx
	if testHTTPAuthCloseBracketScanStepsHook != nil {
		testHTTPAuthCloseBracketScanStepsHook(scanned)
	}
	return false
}

// isBracketedIPv6PrefixAtCloseBracket reports whether s[tokStart:closeBracketIdx+1]
// is a bracketed IPv6 literal (e.g. [::1] or [2001:db8::1]).
func isBracketedIPv6PrefixAtCloseBracket(s string, tokStart, closeBracketIdx int) bool {
	if tokStart < 0 || closeBracketIdx <= tokStart+2 || closeBracketIdx-tokStart > 64 || s[tokStart] != '[' || s[closeBracketIdx] != ']' {
		return false
	}
	addr, err := netip.ParseAddr(s[tokStart+1 : closeBracketIdx])
	return err == nil && addr.Is6()
}

func isWellKnownDiagnosticServiceHost(host string) bool {
	switch host {
	case "localhost", "collector", "otelcol", "otel", "server", "proxy",
		"backend", "upstream", "gateway", "agent", "exporter", "receiver", "ingress",
		"envoy", "nginx", "redis", "postgres", "bigquery", "metrics",
		"jaeger", "prometheus", "grafana":
		return true
	default:
		return false
	}
}

func isStandardDiagnosticServicePort(port int) bool {
	switch port {
	case 80, 443, 2379, 3000, 3306, 4317, 4318, 5432, 5672, 6379, 6443,
		8080, 8443, 9090, 9092, 9200, 11211, 27017:
		return true
	default:
		return false
	}
}

// isDiagnosticHostnamePort reports whether tok is a strict lowercase RFC-1123
// hostname/service endpoint with a valid TCP/UDP port (e.g. localhost:4317,
// collector:4317, otel-collector:4317, otel-collector-v2:4317,
// collector.internal:4317), rejecting hex tokens, secret prefixes, uppercase,
// underscores, bare username:pin pairs (alice:12345), and mixed alphanumeric
// credential shapes.
func isDiagnosticHostnamePort(tok string) bool {
	colon := strings.LastIndexByte(tok, ':')
	if colon <= 0 || colon+1 >= len(tok) || strings.IndexByte(tok[:colon], ':') >= 0 {
		return false
	}
	host := tok[:colon]
	portStr := tok[colon+1:]
	if len(portStr) == 0 || len(portStr) > 5 || portStr[0] == '0' {
		return false
	}
	port := 0
	for i := 0; i < len(portStr); i++ {
		c := portStr[i]
		if c < '0' || c > '9' {
			return false
		}
		port = port*10 + int(c-'0')
	}
	if port < 1 || port > 65535 {
		return false
	}
	if len(host) < 3 || len(host) > 128 || hasSecretTokenPrefix(host) || isLowerHexToken(host) {
		return false
	}
	// For single-label hosts (no '-' or '.'), require localhost or BOTH a
	// well-known infra service host AND a standard service/OTLP port so bare
	// username:port / host:non-standard-pin pairs (alice:8080, admin:3000,
	// alice:4317, postgres:12345, agent:12345) fail closed.
	if strings.IndexByte(host, '-') < 0 && strings.IndexByte(host, '.') < 0 {
		if host != "localhost" && (!isWellKnownDiagnosticServiceHost(host) || !isStandardDiagnosticServicePort(port)) {
			return false
		}
	}
	hasWordLabel := false
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for seg := range strings.SplitSeq(label, "-") {
			if len(seg) == 0 {
				return false
			}
			allLowerAlpha := true
			for i := 0; i < len(seg); i++ {
				c := seg[i]
				if c >= 'a' && c <= 'z' {
					continue
				}
				allLowerAlpha = false
				if c < '0' || c > '9' {
					return false
				}
			}
			if !allLowerAlpha {
				isShortReplica := len(seg) <= 2 && isAllASCIIDigits(seg)
				isShortVersion := len(seg) >= 2 && len(seg) <= 3 && seg[0] == 'v' && isAllASCIIDigits(seg[1:])
				if !isShortReplica && !isShortVersion {
					return false
				}
			} else if len(seg) >= 3 {
				hasWordLabel = true
			}
		}
	}
	return hasWordLabel
}

// isDiagnosticIPOrAddrPort reports whether tok is a literal diagnostic IPv4/IPv6
// address or addr:port (e.g. 10.0.0.5:4317, 192.168.1.20, [::1],
// [2001:db8::1]:4317) rather than a hostname or opaque credential token.
func isDiagnosticIPOrAddrPort(tok string) bool {
	if ap, err := netip.ParseAddrPort(tok); err == nil {
		return ap.Addr().Is4() || strings.HasPrefix(tok, "[")
	}
	if len(tok) >= 4 && tok[0] == '[' && tok[len(tok)-1] == ']' {
		inner := tok[1 : len(tok)-1]
		if addr, err := netip.ParseAddr(inner); err == nil {
			return addr.Is6() && strings.Contains(inner, "::")
		}
		return false
	}
	if addr, err := netip.ParseAddr(tok); err == nil {
		return addr.Is4() || strings.Contains(tok, "::")
	}
	return false
}

// isDiagnosticEndpointOrAddrPort reports whether tok is a diagnostic IPv4/IPv6
// address, addr:port, or strict lowercase hostname:port endpoint (e.g.
// 10.0.0.5:4317, 192.168.1.20, [::1], [2001:db8::1]:4317, localhost:4317,
// otel-collector:4317) rather than an opaque credential token.
func isDiagnosticEndpointOrAddrPort(tok string) bool {
	return isDiagnosticIPOrAddrPort(tok) || isDiagnosticHostnamePort(tok)
}

// isLowerHexToken reports whether low is a pure lowercase hexadecimal token of
// at least 8 characters (e.g. deadbeefcafebabe, deadbeef).
func isLowerHexToken(low string) bool {
	if len(low) < 8 {
		return false
	}
	for i := 0; i < len(low); i++ {
		c := low[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isBenignDiagnosticURLPathToken(tok string) bool {
	if len(tok) < 2 || tok[0] != '/' || strings.ContainsAny(tok, "?#=@%;\\[]\"' \t") {
		return false
	}
	if _, _, isWebhook := secretWebhookPathRedactSpan("", tok); isWebhook {
		return false
	}
	segCount := 0
	for i := 1; i < len(tok); {
		j := i
		for j < len(tok) && tok[j] != '/' {
			j++
		}
		if j > i {
			seg := tok[i:j]
			if _, _, isTG := matchTelegramBotTokenSegment(seg); isTG || isOpaquePathCapabilitySegment(seg, true) {
				return false
			}
			low := strings.ToLower(seg)
			allLowerAlpha := true
			for k := 0; k < len(seg); k++ {
				if seg[k] < 'a' || seg[k] > 'z' {
					allLowerAlpha = false
					break
				}
			}
			isShortVer := len(seg) >= 2 && len(seg) <= 10 && seg[0] == 'v' && seg[1] >= '0' && seg[1] <= '9' && func() bool {
				for k := 1; k < len(seg); k++ {
					if (seg[k] < '0' || seg[k] > '9') && (seg[k] < 'a' || seg[k] > 'z') {
						return false
					}
				}
				return true
			}()
			isShortNum := len(seg) <= 6 && isAllASCIIDigitsStr(seg)
			if !allLowerAlpha && !isShortVer && !isShortNum && !isHumanDelimitedServiceLabel(low, '-') && !isHumanDelimitedServiceLabel(low, '_') {
				return false
			}
			segCount++
		}
		i = j + 1
	}
	return segCount > 0
}

func looksLikeStrongProseSchemeCredentialToken(tok string) bool {
	if inner, quoted := unwrapHTTPAuthQuoteToken(tok); quoted {
		tok = inner
	}
	trimmed := strings.TrimRight(tok, ".,;!?")
	if len(trimmed) < 6 {
		return false
	}
	low := strings.ToLower(trimmed)
	if isBenignSingleHTTPURLToken(trimmed) || isBenignDiagnosticURLPathToken(trimmed) ||
		isSafeUnknownSchemeStatusOrProseToken(low) || isNonAuthSchemeProseWord(low) ||
		isVersionedServiceIdentifier(trimmed) || isDiagnosticEndpointOrAddrPort(trimmed) {
		return false
	}
	if hasSecretTokenPrefix(low) {
		return true
	}
	if len(trimmed) < 8 {
		return false
	}
	if isLowerHexToken(low) {
		return true
	}
	// Non-benign HTTP(S) URL (capability path, query, fragment, or userinfo credentials).
	if (strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")) &&
		!isBenignSingleHTTPURLToken(trimmed) {
		return true
	}
	// JWT (three dot-separated base64url segments starting with eyJ).
	if strings.Count(trimmed, ".") == 2 && strings.HasPrefix(trimmed, "eyJ") {
		return true
	}
	hasUpper := false
	hasLower := false
	hasDigit := false
	hasBase64Sym := false
	hasUnderscore := false
	hasHyphen := false
	hasDotInside := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '=' || c == '+' || c == '/':
			hasBase64Sym = true
		case c == '_':
			hasUnderscore = true
		case c == '-':
			hasHyphen = true
		case c == '.' && i > 0 && i+1 < len(trimmed):
			hasDotInside = true
		}
	}
	// Any non-allowlisted underscore token >= 8 chars (e.g. sk_live_abc, custom_tok_val).
	if hasUnderscore {
		return true
	}
	// Alphanumeric / hyphenated / hex tokens containing digits (e.g. deadbeef1234, tok-1234abcd).
	if hasDigit && (hasLower || hasUpper) {
		return true
	}
	// Strong base64 / high-entropy / structured credential token shapes.
	if hasBase64Sym && (hasDigit || hasUpper || len(trimmed) >= 12) {
		return true
	}
	if hasUpper && hasLower && len(trimmed) >= 12 {
		return true
	}
	if hasDotInside && (hasDigit || hasUpper) && len(trimmed) >= 12 {
		return true
	}
	return len(trimmed) >= 20 && (hasUpper || hasDigit || hasBase64Sym || hasHyphen)
}

// matchBenignParenthesizedAuthProseKV matches short parenthesized diagnostic
// status/telemetry annotations in authorization refusal prose (e.g.
// "(status=403)", "(code=403, reason=denied)") while failing closed on
// credential-bearing keys or secret-shaped values such as "(access_token=...)".
func matchBenignParenthesizedAuthProseKV(s string, openParenIdx int) (int, bool) {
	if openParenIdx >= len(s) || s[openParenIdx] != '(' {
		return 0, false
	}
	const maxParenLen = 64
	limit := min(len(s), openParenIdx+maxParenLen)
	closeIdx := -1
	for i := openParenIdx + 1; i < limit; i++ {
		c := s[i]
		if c == ')' {
			closeIdx = i
			break
		}
		if c == '(' || c == '"' || c == '\'' || c == '\\' || c == '\n' || c == '\r' {
			return 0, false
		}
	}
	if closeIdx <= openParenIdx+1 {
		return 0, false
	}
	inner := strings.TrimSpace(s[openParenIdx+1 : closeIdx])
	if inner == "" {
		return 0, false
	}
	sawItem := false
	for part := range strings.FieldsFuncSeq(inner, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == ';'
	}) {
		sawItem = true
		if eq := strings.IndexByte(part, '='); eq > 0 && eq+1 < len(part) && part[eq+1] != '=' {
			k := part[:eq]
			v := part[eq+1:]
			kLow := strings.ToLower(k)
			safeStatusCode := kLow == "code" && (isHTTPStatusCodeValue(v) || isSafeUnknownSchemeStatusOrProseToken(strings.ToLower(v)))
			if !isLogfmtFramingOrSafeKey("", kLow) || isCredentialBearingLogfmtKey(k) || (!safeStatusCode && isSensitiveURLQueryParamKey(k)) {
				return 0, false
			}
			if looksLikeStrongProseSchemeCredentialToken(v) {
				return 0, false
			}
			continue
		}
		pLow := strings.ToLower(strings.TrimRight(part, ".,;!?"))
		if !isSafeUnknownSchemeStatusOrProseToken(pLow) && !isNonAuthSchemeProseWord(pLow) {
			return 0, false
		}
	}
	if !sawItem {
		return 0, false
	}
	return closeIdx + 1, true
}

// matchCredentialParenthesizedAuthProse checks whether a parenthesized group
// in authorization refusal prose encloses any credential key or secret-shaped
// token (e.g. "(status=403, token=xyz123)" or "(access_token=secret_123)"),
// returning the offset past the closing ')' so the entire group is redacted
// rather than stopping at an interior comma and leaking later fields.
func matchCredentialParenthesizedAuthProse(s string, openParenIdx int) (int, bool) {
	if openParenIdx >= len(s) || s[openParenIdx] != '(' {
		return 0, false
	}
	const maxParenBytes = 512
	limit := min(len(s), openParenIdx+maxParenBytes)
	closeIdx := -1
	for i := openParenIdx + 1; i < limit; i++ {
		c := s[i]
		if c == ')' {
			closeIdx = i
			break
		}
		if c == '\n' || c == '\r' {
			return 0, false
		}
	}
	if closeIdx <= openParenIdx+1 {
		return 0, false
	}
	inner := strings.TrimSpace(s[openParenIdx+1 : closeIdx])
	if inner == "" {
		return 0, false
	}
	for part := range strings.FieldsFuncSeq(inner, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ',' || r == ';'
	}) {
		if eq := strings.IndexByte(part, '='); eq > 0 && eq+1 < len(part) && part[eq+1] != '=' {
			k := part[:eq]
			v := part[eq+1:]
			kLow := strings.ToLower(k)
			safeStatusCode := kLow == "code" && (isHTTPStatusCodeValue(v) || isSafeUnknownSchemeStatusOrProseToken(strings.ToLower(v)))
			if isCredentialBearingLogfmtKey(k) || (!safeStatusCode && isSensitiveURLQueryParamKey(k)) || looksLikeStrongProseSchemeCredentialToken(v) {
				return closeIdx + 1, true
			}
			continue
		}
		if looksLikeStrongProseSchemeCredentialToken(part) {
			return closeIdx + 1, true
		}
	}
	return 0, false
}

func prevWordLowBefore(s string, pos int) string {
	end := min(pos, len(s))
	for end > 0 && (s[end-1] == '.' || s[end-1] == ',' || s[end-1] == ';' || s[end-1] == '!' || s[end-1] == '?') {
		end--
	}
	start := end
	for start > 0 && ((s[start-1] >= 'a' && s[start-1] <= 'z') || (s[start-1] >= 'A' && s[start-1] <= 'Z')) {
		start--
	}
	if start == end {
		return ""
	}
	if start > 0 {
		prev := s[start-1]
		if prev != ' ' && prev != '\t' && prev != '=' && prev != ':' && prev != ',' && prev != '(' && prev != '"' && prev != '\'' {
			return ""
		}
	}
	return strings.ToLower(s[start:end])
}

func scanTrailingCredentialAfterSafeAuthToken(s string, startPos int, allowDenialResourceID bool) (int, bool) {
	const (
		maxInterveningProseWords = 8
		maxPrefixScanBytes       = 512
	)
	proseWords := 0
	pos := startPos
	prevWordLow := ""
	if allowDenialResourceID {
		prevWordLow = prevWordLowBefore(s, startPos)
	}
	prefixLimit := min(len(s), startPos+maxPrefixScanBytes)
	for pos < len(s) {
		for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
			pos++
		}
		if pos >= len(s) || isTrailingLineCR(s, pos) {
			break
		}
		b := s[pos]
		if b == '"' || b == '\'' || b == '\\' || b == ')' || b == '}' || b == ']' || b == ';' || b == ',' {
			break
		}
		if b == '(' {
			if nextPos, ok := matchBenignParenthesizedAuthProseKV(s, pos); ok {
				proseWords++
				if proseWords >= maxInterveningProseWords {
					break
				}
				prevWordLow = ""
				pos = nextPos
				continue
			}
			if credEnd, ok := matchCredentialParenthesizedAuthProse(s, pos); ok {
				return credEnd, true
			}
		}
		if looksLikeFollowingLogfmtKV(s, pos) {
			break
		}
		tokStart := pos
		if b == '[' {
			mLen, genuine, spoofed := classifyRedactedPrefixAt(s, pos)
			if genuine {
				break
			}
			if spoofed {
				j := pos + mLen
				for j < len(s) {
					c := s[j]
					if isHardIAPTokenDelim(c) || isTrailingLineCR(s, j) {
						break
					}
					if c == '\\' {
						stopIdx, stop, nextIdx := scanBackslashRunInSpoofedSuffix(s, j, false)
						if stop {
							j = stopIdx
							break
						}
						j = nextIdx
						continue
					}
					j++
				}
				for j > pos+mLen && (s[j-1] == '.' || s[j-1] == ':') {
					j--
				}
				return j, true
			}
		}
		j := tokStart
		for j < len(s) {
			c := s[j]
			if c == ']' && isBracketedIPv6PrefixAtCloseBracket(s, tokStart, j) {
				j++
				continue
			}
			if c == ' ' || c == '\t' || c == ',' || c == ';' || c == '"' || c == '\'' || c == '\\' ||
				c == ')' || c == '}' || c == ']' || isTrailingLineCR(s, j) {
				break
			}
			j++
		}
		if j <= tokStart {
			break
		}
		// Stop before a subsequent HTTP header label (e.g. "User-Agent: otelcol").
		if s[j-1] == ':' {
			break
		}
		tokEnd := j
		for tokEnd > tokStart && (s[tokEnd-1] == '.' || s[tokEnd-1] == ':') {
			tokEnd--
		}
		if tokEnd <= tokStart {
			break
		}
		tok := s[tokStart:tokEnd]
		tokTrimmed := strings.TrimRight(tok, ".,;!?")
		tokLow := strings.ToLower(tokTrimmed)
		isSafeResourceID := allowDenialResourceID && isAuthDenialResourceNounLow(prevWordLow) && isSafeAuthDenialResourceID(tokTrimmed)
		if !isSafeResourceID && looksLikeStrongProseSchemeCredentialToken(tok) {
			return tokEnd, true
		}
		if j > prefixLimit {
			break
		}
		isProse := isSafeResourceID || isSafeUnknownSchemeStatusOrProseToken(tokLow) || isNonAuthSchemeProseWord(tokLow) ||
			isVersionedServiceIdentifier(tokTrimmed) || isDiagnosticEndpointOrAddrPort(tokTrimmed) ||
			isBenignDiagnosticURLPathToken(tokTrimmed)
		if !isProse && len(tokLow) > 0 && len(tokLow) <= 20 {
			allLower := true
			for k := 0; k < len(tokLow); k++ {
				if tokLow[k] < 'a' || tokLow[k] > 'z' {
					allLower = false
					break
				}
			}
			isProse = allLower
		}
		if !isProse {
			break
		}
		proseWords++
		if proseWords >= maxInterveningProseWords {
			break
		}
		prevWordLow = tokLow
		pos = j
	}
	return 0, false
}

func shouldRedactColonHTTPAuthPayloadForScheme(line, schemeLow string, schemeEnd, vEnd int, isKnownScheme, sawAuthParam bool, tokenCount int) bool {
	if sawAuthParam {
		return true
	}
	if !shouldRedactColonHTTPAuthPayload(line, schemeEnd, vEnd, isKnownScheme, sawAuthParam, tokenCount) {
		return false
	}
	if !isKnownScheme && isNonAuthSchemeProseWord(schemeLow) {
		tokOnly := strings.TrimSpace(strings.TrimLeft(line[schemeEnd:vEnd], " \t,"))
		return looksLikeStrongProseSchemeCredentialToken(tokOnly)
	}
	return true
}

func shouldRedactColonHTTPAuthPayload(line string, schemeEnd, vEnd int, isKnownScheme, sawAuthParam bool, tokenCount int) bool {
	if sawAuthParam {
		return true
	}
	if tokenCount != 1 || !looksLikeColonHTTPAuthSingleTokenPayload(line, schemeEnd, vEnd, isKnownScheme) {
		return false
	}
	if !isKnownScheme {
		tokOnly := strings.TrimSpace(strings.TrimLeft(line[schemeEnd:vEnd], " \t,"))
		if len(tokOnly) == 3 && isAllASCIIDigits(tokOnly) {
			return false
		}
		if isBenignSingleHTTPURLToken(tokOnly) {
			return false
		}
	}
	return true
}

func looksLikeColonHTTPAuthSingleTokenPayload(line string, schemeEnd, vEnd int, isKnownScheme bool) bool {
	i := schemeEnd
	for i < vEnd && (line[i] == ' ' || line[i] == '\t' || line[i] == ',') {
		i++
	}
	if i >= vEnd {
		return false
	}
	tok := line[i:vEnd]
	if inner, quoted := unwrapHTTPAuthQuoteToken(tok); quoted {
		return len(inner) > 0
	}
	trimmed := strings.TrimRight(tok, ".,;!?")
	if trimmed == "" {
		return false
	}
	trimmedLow := strings.ToLower(trimmed)
	if !isKnownScheme && (isSafeUnknownSchemeStatusOrProseToken(trimmedLow) || isDiagnosticIPOrAddrPort(trimmed)) {
		return false
	}
	if isLowerHexToken(trimmedLow) {
		return true
	}
	if len(trimmed) >= 20 {
		return true
	}
	hasUpper := false
	hasDigit := false
	hasTokSym := false
	hasDotInside := false
	allLowerASCII := true
	for k := 0; k < len(trimmed); k++ {
		c := trimmed[k]
		if c < 'a' || c > 'z' {
			allLowerASCII = false
		}
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '=' || c == '+' || c == '/' || c == '_' || c == '-' || c == ':':
			hasTokSym = true
		case c == '.' && k > 0 && k+1 < len(trimmed):
			hasDotInside = true
		}
	}
	if hasDigit || hasTokSym || hasDotInside {
		return true
	}
	if hasUpper {
		return true
	}
	if isKnownScheme && len(trimmed) >= 8 && allLowerASCII {
		return !isSafeHTTPAuthSingleTokenProseWord(trimmed)
	}
	return false
}

func isDirectColonClosingOuterQuoteDelim(line string, afterIdx int, quoteByte byte, escaped bool) bool {
	if afterIdx >= len(line) || isTrailingLineCR(line, afterIdx) {
		return true
	}
	b := line[afterIdx]
	if b == ' ' || b == '\t' || b == '\r' || b == ',' || b == '}' || b == ']' || b == ')' || b == ';' || b == ':' {
		return true
	}
	if escaped {
		return b == '"' || b == '\\'
	}
	if quoteByte == '\'' && (b == '"' || isEscapedJSONIAPDelim(line, afterIdx)) {
		return true
	}
	return b == quoteByte
}

func endsWithLogfmtKeyEq(s string) bool {
	if len(s) < 2 || s[len(s)-1] != '=' {
		return false
	}
	tokStart := len(s) - 1
	for tokStart > 0 && s[tokStart-1] != ' ' && s[tokStart-1] != '\t' && s[tokStart-1] != ',' && s[tokStart-1] != ';' {
		tokStart--
	}
	kEnd, inc := scanLogfmtKeyEnd(s, tokStart, len(s))
	return !inc && kEnd > tokStart && kEnd == len(s)-1
}

const (
	safeEscapedLogfmtStateUnknown    uint8 = 0
	safeEscapedLogfmtStateFraming    uint8 = 1
	safeEscapedLogfmtStateBenignOnly uint8 = 2
	safeEscapedLogfmtStateUnsafe     uint8 = 3
)

func isDirectColonEscapedQuoteStart(line string, pos, eol int) bool {
	if pos >= eol || line[pos] != '\\' {
		return false
	}
	k := pos
	for k < eol && line[k] == '\\' {
		k++
	}
	bs := k - pos
	return bs > 0 && bs%2 == 1 && k < eol && line[k] == '"' && isJSONEscapedQuoteBS(bs)
}

func isShallowerClosingEscapedOuterQuoteAt(line string, idx, baseBS int, jsonState *colonJSONContainerScanState) bool {
	if idx >= len(line) || line[idx] != '\\' {
		return false
	}
	m := idx
	for m < len(line) && line[m] == '\\' {
		m++
	}
	bs := m - idx
	if m >= len(line) || line[m] != '"' || bs%2 != 1 {
		return false
	}
	candBaseBS := ((bs + 1) & -(bs + 1)) - 1
	return isJSONEscapedQuoteBS(candBaseBS) && candBaseBS < baseBS &&
		isClosingEscapedOuterQuoteOrControlAtWithState(line, idx, candBaseBS, jsonState)
}

func isValidDirectColonQuotedCloseDelim(line string, endIdx, eol int) bool {
	if endIdx >= eol {
		return true
	}
	b := line[endIdx]
	if isHardIAPTokenDelim(b) || isEscapedJSONIAPDelim(line, endIdx) {
		return true
	}
	if b == '.' || b == ':' {
		return endIdx+1 >= eol ||
			isHardIAPTokenDelim(line[endIdx+1]) ||
			isEscapedJSONIAPDelim(line, endIdx+1)
	}
	return false
}

func isSafeFollowingEscapedLogfmtKVChain(line string, start, eol, baseBS int, jsonState *colonJSONContainerScanState) bool {
	type safeLogfmtStep struct {
		key       uint64
		isFraming bool
	}
	useMemo := jsonState != nil && isJSONEscapedQuoteBS(baseBS)
	var visited []safeLogfmtStep
	storeResult := func(tailState uint8) bool {
		if useMemo && len(visited) > 0 {
			if jsonState.safeLogfmtChain == nil {
				jsonState.safeLogfmtChain = make(map[uint64]uint8)
			}
		}
		curState := tailState
		for i := len(visited) - 1; i >= 0; i-- {
			if curState == safeEscapedLogfmtStateUnsafe {
				if useMemo {
					jsonState.safeLogfmtChain[visited[i].key] = safeEscapedLogfmtStateUnsafe
				}
				continue
			}
			if visited[i].isFraming || curState == safeEscapedLogfmtStateFraming {
				curState = safeEscapedLogfmtStateFraming
			} else {
				curState = safeEscapedLogfmtStateBenignOnly
			}
			if useMemo {
				jsonState.safeLogfmtChain[visited[i].key] = curState
			}
		}
		return curState == safeEscapedLogfmtStateFraming
	}
	failAt := func(key uint64, hasKey bool) bool {
		if useMemo && hasKey {
			if jsonState.safeLogfmtChain == nil {
				jsonState.safeLogfmtChain = make(map[uint64]uint8)
			}
			jsonState.safeLogfmtChain[key] = safeEscapedLogfmtStateUnsafe
		}
		return storeResult(safeEscapedLogfmtStateUnsafe)
	}

	p := start
	for p < eol {
		p, _ = skipEscapedJSONWhitespace(line[:eol], p, baseBS)
		if p >= eol || line[p] == '"' || isShallowerClosingEscapedOuterQuoteAt(line[:eol], p, baseBS, jsonState) {
			if len(visited) == 0 {
				return false
			}
			return storeResult(safeEscapedLogfmtStateBenignOnly)
		}
		var memoKey uint64
		if useMemo {
			memoKey = escapedJSONContainerKey(p, baseBS)
			if jsonState.safeLogfmtChain != nil {
				if cached := jsonState.safeLogfmtChain[memoKey]; cached != safeEscapedLogfmtStateUnknown {
					return storeResult(cached)
				}
			}
		}
		if line[p] == '\\' {
			return failAt(memoKey, true)
		}
		kEnd, inc := scanLogfmtKeyEnd(line[:eol], p, eol)
		if inc || kEnd <= p || kEnd >= eol || line[kEnd] != '=' || isTrailingBase64PaddingEqAt(line, kEnd) {
			return failAt(memoKey, true)
		}
		keyPart := line[p:kEnd]
		isFramingKey := isLogfmtFramingOrSafeKey("", strings.ToLower(keyPart))
		isBenignTagKey := !isFramingKey && isBenignSingleSpaceDirectColonLogfmtKey(keyPart)
		if !isFramingKey && !isBenignTagKey {
			return failAt(memoKey, true)
		}
		valStart := kEnd + 1
		if valStart >= eol {
			return failAt(memoKey, true)
		}
		var valStr string
		var nextPos int
		switch line[valStart] {
		case '\\':
			endPos, ok := scanEscapedJSONStringEnd(line, valStart, baseBS, eol)
			if !ok {
				return failAt(memoKey, true)
			}
			openEnd := valStart + baseBS + 1
			closeStart := endPos - 1 - baseBS
			if closeStart < openEnd {
				return failAt(memoKey, true)
			}
			valStr = line[openEnd:closeStart]
			nextPos = endPos
		case '\'':
			closePos := -1
			for q := valStart + 1; q < eol; q++ {
				if line[q] == '\\' || line[q] == '"' {
					return failAt(memoKey, true)
				}
				if line[q] == '\'' {
					closePos = q
					break
				}
			}
			if closePos < 0 {
				return failAt(memoKey, true)
			}
			valStr = line[valStart+1 : closePos]
			nextPos = closePos + 1
		case '"':
			return failAt(memoKey, true)
		default:
			valEnd := valStart
			for valEnd < eol && line[valEnd] != ' ' && line[valEnd] != '\t' &&
				line[valEnd] != ',' && line[valEnd] != ';' && line[valEnd] != '"' &&
				line[valEnd] != '\'' && line[valEnd] != '\\' &&
				line[valEnd] != ')' && line[valEnd] != '}' && line[valEnd] != ']' {
				valEnd++
			}
			if valEnd == valStart {
				return failAt(memoKey, true)
			}
			valStr = line[valStart:valEnd]
			nextPos = valEnd
		}
		if isFramingKey {
			if !isSafeDirectColonTrailingLogfmtValue(keyPart, valStr, false) {
				return failAt(memoKey, true)
			}
		} else if !isBenignSingleSpaceDirectColonLogfmtValue(valStr) {
			return failAt(memoKey, true)
		}
		if nextPos < eol {
			afterSep, _ := skipEscapedJSONWhitespace(line[:eol], nextPos, baseBS)
			if afterSep == nextPos && line[nextPos] != '"' && line[nextPos] != '\\' {
				return failAt(memoKey, true)
			}
		}
		visited = append(visited, safeLogfmtStep{key: memoKey, isFraming: isFramingKey})
		p = nextPos
	}
	if len(visited) == 0 {
		return false
	}
	return storeResult(safeEscapedLogfmtStateBenignOnly)
}

func isBareEscapedJSONSeparatorBeforeValue(line string, start, quotePos, endIdx, eol, baseBS int, allowWhitespaceOnly bool, jsonState *colonJSONContainerScanState) bool {
	if baseBS <= 0 {
		return false
	}
	if !isEscapedJSONSeparatorBetween(line, start, quotePos, baseBS) &&
		(!allowWhitespaceOnly || !isEscapedJSONWhitespaceOnlyBetween(line, start, quotePos, baseBS)) {
		return false
	}
	next, _ := skipEscapedJSONWhitespace(line[:eol], endIdx, baseBS)
	if next > endIdx && next < eol && isSafeFollowingEscapedLogfmtKVChain(line, next, eol, baseBS, jsonState) {
		return false
	}
	if _, ok := scanEscapedJSONStringEnd(line, quotePos, baseBS, eol); ok {
		return true
	}
	return next < eol && line[next] != '"' && !isShallowerClosingEscapedOuterQuoteAt(line[:eol], next, baseBS, jsonState)
}

func matchDirectColonQuotedValueEnd(line string, afterIdx int, quoteByte byte, escBS int, inOuterDoubleQuote bool) (int, bool) {
	return matchDirectColonQuotedValueEndWithState(line, afterIdx, quoteByte, escBS, inOuterDoubleQuote, 0, nil)
}

func matchDirectColonQuotedValueEndWithState(line string, afterIdx int, quoteByte byte, escBS int, inOuterDoubleQuote bool, outerEscBS int, jsonState *colonJSONContainerScanState) (int, bool) {
	eol := stripSingleTrailingCR(line, len(line))
	if afterIdx >= eol {
		return 0, false
	}
	var rel int
	var closeLen int
	switch {
	case escBS > 0:
		rel = findClosingJSONEscapedQuoteWithBS(line[afterIdx:eol], escBS)
		if rel >= 0 {
			qEnd := afterIdx + rel
			for qEnd < eol && line[qEnd] == '\\' {
				qEnd++
			}
			if qEnd < eol && line[qEnd] == '"' {
				closeLen = qEnd + 1 - (afterIdx + rel)
			} else {
				rel = -1
			}
		}
	case quoteByte == '"':
		rel = findClosingDoubleQuoteOnLine(line[afterIdx:eol])
		closeLen = 1
	default:
		if inOuterDoubleQuote {
			rel = -1
			for p := afterIdx; p < eol; {
				if line[p] == '\\' {
					m := p
					for m < eol && line[m] == '\\' {
						m++
					}
					candBS := m - p
					if m < eol && line[m] == '"' {
						if candBS%2 == 0 {
							break
						}
						if outerEscBS > 0 && isClosingEscapedOuterQuoteOrControlAtWithState(line[:eol], p, outerEscBS, jsonState) {
							break
						}
						p = m + 1
						continue
					}
					if candBS%2 == 1 && m < eol {
						p = m + 1
					} else {
						p = m
					}
					continue
				}
				if line[p] == '"' {
					break
				}
				if line[p] == quoteByte {
					rel = p - afterIdx
					break
				}
				p++
			}
		} else {
			rel = strings.IndexByte(line[afterIdx:eol], quoteByte)
		}
		closeLen = 1
	}
	if rel < 0 {
		return 0, false
	}
	innerTrim := strings.TrimSpace(line[afterIdx : afterIdx+rel])
	if innerTrim == "" {
		return 0, false
	}
	endIdx := afterIdx + rel + closeLen
	if escBS > 0 {
		escBaseBS := ((escBS + 1) & -(escBS + 1)) - 1
		if isEscapedJSONWhitespaceOnlyBetween(line, afterIdx, afterIdx+rel, escBaseBS) {
			return 0, false
		}
		if isBareEscapedJSONSeparatorBeforeValue(line, afterIdx, afterIdx+rel, endIdx, eol, escBaseBS, false, jsonState) {
			return 0, false
		}
	}
	if !isValidDirectColonQuotedCloseDelim(line, endIdx, eol) {
		return 0, false
	}
	if looksLikeFollowingLogfmtKV(innerTrim, 0) || endsWithLogfmtKeyEq(innerTrim) {
		return 0, false
	}
	return endIdx, true
}

func scanDirectColonAuthHeaderTokenEndWithOuterQuote(line string, valStart int, inOuterDoubleQuote bool, outerEscBS int) int {
	return scanDirectColonAuthHeaderTokenEndWithOuterQuoteState(line, valStart, inOuterDoubleQuote, outerEscBS, nil)
}

func scanDirectColonAuthHeaderTokenEndWithOuterQuoteState(line string, valStart int, inOuterDoubleQuote bool, outerEscBS int, jsonState *colonJSONContainerScanState) int {
	if valStart >= len(line) || isTrailingLineCR(line, valStart) {
		return valStart
	}
	if line[valStart] == '"' || line[valStart] == '\'' {
		eol := stripSingleTrailingCR(line, len(line))
		q := line[valStart]
		if isDirectColonClosingOuterQuoteDelim(line, valStart+1, q, false) {
			if q == '"' && inOuterDoubleQuote {
				if outerEscBS == 0 {
					if endIdx, ok := matchRawDepth0BridgedQuoteEnd(line, valStart, eol, jsonState); ok {
						return endIdx
					}
				}
				return valStart
			}
			if q == '\'' && inOuterDoubleQuote && valStart+1 < eol && line[valStart+1] == '"' {
				return valStart
			}
			if valStart+1 < eol && (line[valStart+1] == ' ' || line[valStart+1] == '\t' || line[valStart+1] == ':' || line[valStart+1] == ',' ||
				(q == '\'' && (line[valStart+1] == '"' || isEscapedJSONIAPDelim(line, valStart+1)))) {
				if endIdx, ok := matchDirectColonQuotedValueEndWithState(line, valStart+1, q, 0, inOuterDoubleQuote, outerEscBS, jsonState); ok {
					return endIdx
				}
			}
			return valStart
		}
		j := valStart + 1
		for j < eol {
			if q == '"' && line[j] == '\\' && j+1 < eol {
				j += 2
				continue
			}
			if q == '\'' && inOuterDoubleQuote && line[j] == '\\' {
				m := j
				for m < eol && line[m] == '\\' {
					m++
				}
				candBS := m - j
				if m < eol && line[m] == '"' {
					if candBS%2 == 0 {
						return m
					}
					if outerEscBS > 0 && isClosingEscapedOuterQuoteOrControlAtWithState(line[:eol], j, outerEscBS, jsonState) {
						return j
					}
					j = m + 1
					continue
				}
				if candBS%2 == 1 && m < eol {
					j = m + 1
				} else {
					j = m
				}
				continue
			}
			if q == '\'' && inOuterDoubleQuote && line[j] == '"' {
				return j
			}
			if line[j] == q {
				return j + 1
			}
			j++
		}
		return j
	}
	if line[valStart] == '\\' {
		k := valStart
		for k < len(line) && line[k] == '\\' {
			k++
		}
		bsCount := k - valStart
		if bsCount%2 == 1 && k < len(line) && line[k] == '"' {
			eol := stripSingleTrailingCR(line, len(line))
			bsBaseBS := ((bsCount + 1) & -(bsCount + 1)) - 1
			valStartClosesOuter := inOuterDoubleQuote && outerEscBS > 0 && bsBaseBS <= outerEscBS
			if isDirectColonClosingOuterQuoteDelim(line, k+1, '"', true) {
				if inOuterDoubleQuote && isClosingEscapedOuterQuoteOrControlAtWithState(line[:eol], valStart, outerEscBS, jsonState) {
					return valStart
				}
				if (!inOuterDoubleQuote || outerEscBS <= 0) &&
					k+1 < eol && (line[k+1] == ' ' || line[k+1] == '\t' || line[k+1] == ':' || line[k+1] == ',' || line[k+1] == '\\') {
					if endIdx, ok := matchDirectColonQuotedValueEndWithState(line, k+1, '"', bsCount, inOuterDoubleQuote, outerEscBS, jsonState); ok {
						return endIdx
					}
				}
				if !inOuterDoubleQuote || k+1 >= eol || line[k+1] == '"' {
					return valStart
				}
				afterWS, _ := skipEscapedJSONWhitespace(line[:eol], k+1, bsBaseBS)
				if afterWS >= eol || line[afterWS] == '"' ||
					(valStartClosesOuter && isShallowerClosingEscapedOuterQuoteAt(line[:eol], afterWS, bsBaseBS, jsonState)) {
					return valStart
				}
				if valStartClosesOuter && afterWS > k+1 &&
					isSafeFollowingEscapedLogfmtKVChain(line, afterWS, eol, bsBaseBS, jsonState) {
					return valStart
				}
			}
			var openInnerMask uint32
			insideSameDepth := !valStartClosesOuter
			bridgedQuote := valStartClosesOuter
			lastSameDepthEnd := k + 1
			j := k + 1
			for j < eol {
				if line[j] == '\\' {
					m := j
					for m < eol && line[m] == '\\' {
						m++
					}
					if m < eol && line[m] == '"' {
						candBS := m - j
						if candBS%2 == 0 && inOuterDoubleQuote {
							return m
						}
						isSameLevelClose := candBS == bsCount ||
							(isJSONEscapedQuoteBS(bsBaseBS) && classifyJSONEscapedQuoteBS(candBS, bsBaseBS) == jsonEscapedQuoteClose)
						if isSameLevelClose {
							endIdx := m + 1
							if !insideSameDepth {
								insideSameDepth = true
								lastSameDepthEnd = endIdx
								j = endIdx
								continue
							}
							if isValidDirectColonQuotedCloseDelim(line, endIdx, eol) {
								switch {
								case isBareEscapedJSONSeparatorBeforeValue(line, lastSameDepthEnd, j, endIdx, eol, bsBaseBS, true, jsonState):
									bridgedQuote = true
								case valStartClosesOuter:
									next, _ := skipEscapedJSONWhitespace(line[:eol], endIdx, bsBaseBS)
									if next >= eol || line[next] == '"' ||
										isShallowerClosingEscapedOuterQuoteAt(line[:eol], next, bsBaseBS, jsonState) {
										return endIdx
									}
									if next > endIdx &&
										isSafeFollowingEscapedLogfmtKVChain(line, next, eol, bsBaseBS, jsonState) {
										return endIdx
									}
								default:
									unsafeFollowKV := false
									if bridgedQuote {
										next, _ := skipEscapedJSONWhitespace(line[:eol], endIdx, bsBaseBS)
										if next > endIdx && next < eol &&
											looksLikeFollowingLogfmtKV(line[:eol], next) &&
											!isSafeFollowingEscapedLogfmtKVChain(line, next, eol, bsBaseBS, jsonState) {
											unsafeFollowKV = true
										}
									}
									if !unsafeFollowKV {
										return endIdx
									}
								}
							}
							insideSameDepth = false
							lastSameDepthEnd = endIdx
							j = endIdx
							continue
						}
						if candBS%2 == 1 {
							candBaseBS := ((candBS + 1) & -(candBS + 1)) - 1
							if isJSONEscapedQuoteBS(candBaseBS) && candBaseBS < bsBaseBS {
								bitPos := bits.TrailingZeros(uint(candBaseBS + 1))
								var bit uint32
								if bitPos < 32 {
									bit = uint32(1) << bitPos
								}
								if bit != 0 && (openInnerMask&bit) != 0 {
									openInnerMask &^= bit
									j = m + 1
									continue
								}
								if inOuterDoubleQuote && candBaseBS <= outerEscBS && isClosingEscapedOuterQuoteOrControlAtWithState(line[:eol], j, outerEscBS, jsonState) {
									return j
								}
								if bit != 0 {
									openInnerMask |= bit
								}
							}
						}
						j = m + 1
						continue
					}
					j = m
					if j < eol {
						j++
					}
					continue
				}
				if line[j] == '"' {
					return j
				}
				j++
			}
			return j
		}
		return valStart
	}
	j := valStart
	for j < len(line) {
		b := line[j]
		if b == ' ' || b == '\t' || b == ',' || b == '"' || b == '\'' || b == '\\' ||
			b == ')' || b == '}' || b == ']' || b == ';' || isTrailingLineCR(line, j) {
			break
		}
		j++
	}
	for j > valStart && (line[j-1] == '.' || line[j-1] == ':') {
		j--
	}
	return j
}

func collectStandaloneDataURISpansInLine(line string, lineOffset int, enclosingMasks []diagSpan) []diagSpan {
	if strings.IndexByte(line, ':') < 0 || (strings.IndexByte(line, 'd') < 0 && strings.IndexByte(line, 'D') < 0) {
		return nil
	}
	var spans []diagSpan
	for i := 0; i+5 < len(line); {
		rel := indexASCIIFold(line[i:], "data:")
		if rel < 0 || i+rel+5 >= len(line) {
			break
		}
		i += rel
		if i > 0 && isASCIIWordByte(line[i-1]) {
			i++
			continue
		}
		commaIdx, ok := scanDataURIHeaderComma(line, i)
		if !ok {
			i += 5
			continue
		}
		if isPosCoveredBySortedMasks(lineOffset+i, enclosingMasks) {
			i = commaIdx + 1
			continue
		}
		j := commaIdx + 1
		for j < len(line) {
			b := line[j]
			if b == ' ' || b == '\t' || b == '"' || b == '\'' || b == '\\' ||
				b == ')' || b == '}' || b == ']' || b == ';' || b == '>' || isTrailingLineCR(line, j) {
				break
			}
			if b == ',' && hasValidLogfmtKeyAfterComma(line, j) {
				break
			}
			j++
		}
		if j > commaIdx+1 && line[j-1] == ',' {
			j--
		}
		if j > commaIdx+1 {
			spans = append(spans, diagSpan{
				start: lineOffset + i,
				end:   lineOffset + j,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
			i = j
			continue
		}
		i = commaIdx + 1
	}
	return spans
}

func isHardIAPTokenDelim(b byte) bool {
	return b == ' ' || b == '\t' || b == ',' || b == ';' || b == ')' || b == '}' || b == ']' || b == '"' || b == '\''
}

// testSpoofedBackslashScanBytesHook is an optional test-only hook invoked
// with the number of backslash bytes scanned by scanBackslashRunInSpoofedSuffix.
// Nil in production.
var testSpoofedBackslashScanBytesHook func(int)

func scanBackslashRunInSpoofedSuffix(s string, j int, escapedJSON bool) (stopIdx int, stop bool, nextIdx int) {
	k := j
	for k < len(s) && s[k] == '\\' {
		k++
	}
	bs := k - j
	if testSpoofedBackslashScanBytesHook != nil && bs > 0 {
		testSpoofedBackslashScanBytesHook(bs)
	}
	if k < len(s) {
		next := s[k]
		if next == '"' {
			if bs%2 == 1 {
				if !escapedJSON && bs >= 3 {
					// Leading even pairs are literal backslashes; final \" is the escaped quote delimiter.
					return k - 1, true, k - 1
				}
				return j, true, j
			}
			// Even backslashes before '"' are literal escaped backslashes; stop at the unescaped '"'.
			return k, true, k
		}
		if next == 'n' || next == 'r' || next == 't' {
			if escapedJSON && bs == 2 {
				return j, true, j
			}
			if bs%2 == 1 {
				// Leading even pairs are literal backslashes; final \n/\r/\t is the JSON escape delimiter.
				return k - 1, true, k - 1
			}
		}
	}
	return k, false, k
}

func isEscapedJSONIAPDelim(line string, idx int) bool {
	if idx+1 >= len(line) || line[idx] != '\\' {
		return false
	}
	if line[idx+1] == '"' || line[idx+1] == 'n' || line[idx+1] == 'r' || line[idx+1] == 't' {
		return true
	}
	if line[idx+1] == '\\' {
		k := idx
		for k < len(line) && line[k] == '\\' {
			k++
		}
		bs := k - idx
		if k >= len(line) {
			return false
		}
		if line[k] == '"' && bs%2 == 1 {
			return true
		}
		if (line[k] == 'n' || line[k] == 'r' || line[k] == 't') && bs > 0 && (bs&(bs-1)) == 0 {
			return true
		}
	}
	return false
}

func classifyRedactedPrefixAt(line string, start int) (markerLen int, genuine, spoofed bool) {
	if start >= len(line) || line[start] != '[' {
		return 0, false, false
	}
	for _, marker := range []string{"[REDACTED_PRIVATE_KEY]", "[REDACTED]"} {
		if strings.HasPrefix(line[start:], marker) {
			end := start + len(marker)
			isValidEnd := end >= len(line) ||
				isTrailingLineCR(line, end) ||
				isHardIAPTokenDelim(line[end]) ||
				isEscapedJSONIAPDelim(line, end) ||
				((line[end] == '.' || line[end] == ':') &&
					(end+1 >= len(line) || isTrailingLineCR(line, end+1) || isHardIAPTokenDelim(line[end+1]) || isEscapedJSONIAPDelim(line, end+1)))
			if isValidEnd {
				return len(marker), true, false
			}
			return len(marker), false, true
		}
	}
	return 0, false, false
}

func scanDirectColonBracketElems(line string, lineOffset, openBracketIdx int) ([]diagSpan, int) {
	eol := stripSingleTrailingCR(line, len(line))
	pos := openBracketIdx + 1
	for pos < eol && (line[pos] == ' ' || line[pos] == '\t') {
		pos++
	}
	if pos >= eol {
		return nil, eol
	}
	if line[pos] == ']' {
		return nil, pos + 1
	}
	// Quoted array elements (e.g. Slice(["eyJ..."]) or Slice([\"eyJ...\"])).
	if line[pos] == '"' || line[pos] == '\\' {
		var spans []diagSpan
		for pos < eol {
			for pos < eol && (line[pos] == ' ' || line[pos] == '\t' || line[pos] == ',') {
				pos++
			}
			if pos >= eol || line[pos] == ']' {
				if pos < eol && line[pos] == ']' {
					pos++
				}
				break
			}
			bs := 0
			for pos+bs < eol && line[pos+bs] == '\\' {
				bs++
			}
			if pos+bs >= eol || line[pos+bs] != '"' || (bs > 0 && !isJSONEscapedQuoteBS(bs)) {
				break
			}
			valStart := pos + bs + 1
			valEnd := -1
			nextPos := eol
			if bs == 0 {
				if rel := findClosingDoubleQuoteOnLine(line[valStart:eol]); rel >= 0 {
					valEnd = valStart + rel
					nextPos = valEnd + 1
				}
			} else {
				if rel := findClosingJSONEscapedQuoteWithBS(line[valStart:eol], bs); rel >= 0 {
					valEnd = valStart + rel
					nextPos = valEnd + bs + 1
				}
			}
			if valEnd < 0 {
				if eol > valStart {
					inner := line[valStart:eol]
					if inner != "[REDACTED]" && inner != "[REDACTED_PRIVATE_KEY]" {
						spans = append(spans, diagSpan{
							start: lineOffset + valStart,
							end:   lineOffset + eol,
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						})
					}
				}
				return spans, eol
			}
			if valEnd > valStart {
				inner := line[valStart:valEnd]
				if inner != "[REDACTED]" && inner != "[REDACTED_PRIVATE_KEY]" {
					spans = append(spans, diagSpan{
						start: lineOffset + valStart,
						end:   lineOffset + valEnd,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
			}
			pos = nextPos
		}
		return spans, pos
	}
	// Unquoted Go slice elements (e.g. map[x-api-key:[sk_1 sk_2]]).
	closeBracket := pos
	for closeBracket < eol {
		if line[closeBracket] == '[' {
			if strings.HasPrefix(line[closeBracket:eol], "[REDACTED_PRIVATE_KEY]") {
				closeBracket += len("[REDACTED_PRIVATE_KEY]")
				continue
			}
			if strings.HasPrefix(line[closeBracket:eol], "[REDACTED]") {
				closeBracket += len("[REDACTED]")
				continue
			}
		}
		if line[closeBracket] == ']' {
			break
		}
		closeBracket++
	}
	inner := strings.TrimSpace(line[pos:closeBracket])
	nextPos := closeBracket
	if closeBracket < eol && line[closeBracket] == ']' {
		nextPos = closeBracket + 1
	}
	if inner == "" || inner == "[REDACTED]" || inner == "[REDACTED_PRIVATE_KEY]" || isSafeHTTPAuthSingleTokenProseWord(strings.ToLower(inner)) {
		return nil, nextPos
	}
	return []diagSpan{{
		start: lineOffset + pos,
		end:   lineOffset + closeBracket,
		kind:  diagSpanCred,
		repl:  "[REDACTED]",
	}}, nextPos
}

// testColonHTTPAuthCloseParenScanBytesHook is an optional test-only hook invoked
// with the number of bytes scanned by each forward ')' search in
// collectColonHTTPAuthSchemeSpansInLine. Nil in production.
var testColonHTTPAuthCloseParenScanBytesHook func(int)

func findNextCloseParenCached(line string, start, eol int, nextCloseParen *int) int {
	if start >= eol {
		return -1
	}
	if nextCloseParen != nil && (*nextCloseParen == -1 || *nextCloseParen >= start) {
		return *nextCloseParen
	}
	rel := strings.IndexByte(line[start:eol], ')')
	if testColonHTTPAuthCloseParenScanBytesHook != nil {
		if rel < 0 {
			testColonHTTPAuthCloseParenScanBytesHook(eol - start)
		} else {
			testColonHTTPAuthCloseParenScanBytesHook(rel + 1)
		}
	}
	res := -1
	if rel >= 0 {
		res = start + rel
	}
	if nextCloseParen != nil {
		*nextCloseParen = res
	}
	return res
}

func hasFollowingKnownLogfmtFramingKV(line string, afterPos, eol int) bool {
	p := skipDirectColonTrailingLogfmtSep(line, afterPos, eol)
	if p == afterPos || p >= eol {
		return false
	}
	kEnd, inc := scanLogfmtKeyEnd(line, p, eol)
	if inc || kEnd <= p || kEnd >= eol || line[kEnd] != '=' || isTrailingBase64PaddingEqAt(line, kEnd) {
		return false
	}
	return isLogfmtFramingOrSafeKey("", strings.ToLower(line[p:kEnd]))
}

// isBenignSingleSpaceDirectColonLogfmtKey reports whether key is a non-version,
// non-credential lowercase logfmt tag key (e.g. "custom_tag") safe to leave
// unredacted after a single space following an empty direct-colon header when
// followed by a known logfmt framing field, rejecting short/digit-bearing keys
// such as "v1" or "k1".
func isBenignSingleSpaceDirectColonLogfmtKey(key string) bool {
	if len(key) < 3 {
		return false
	}
	if key[0] < 'a' || key[0] > 'z' {
		return false
	}
	for i := 1; i < len(key); i++ {
		b := key[i]
		if (b < 'a' || b > 'z') && b != '_' && b != '-' && b != '.' {
			return false
		}
	}
	return !isCredentialBearingLogfmtKey(key) && !isSensitiveURLQueryParamKey(key)
}

// isBenignSingleSpaceDirectColonLogfmtValue reports whether val consists solely
// of short benign tag words or short numbers (e.g. "foo", "foo bar", "prod",
// "42") rather than credential-like hex, mixed alpha+digit, secret-prefixed, or
// high-entropy strings (e.g. "sec123", "sk_live_12345", "AbCdEfGhIjKlMnOp1234",
// "9f8e7d6c5b4a392817263544").
func isBenignSingleSpaceDirectColonLogfmtValue(val string) bool {
	if val == "" {
		return true
	}
	for word := range strings.FieldsSeq(val) {
		low := strings.ToLower(word)
		if hasSecretTokenPrefix(low) || isLowerHexToken(low) || looksLikeStrongProseSchemeCredentialToken(word) {
			return false
		}
		hasAlpha := false
		hasDigit := false
		hasUpper := false
		hasLower := false
		for i := 0; i < len(word); i++ {
			c := word[i]
			switch {
			case c >= 'a' && c <= 'z':
				hasAlpha = true
				hasLower = true
			case c >= 'A' && c <= 'Z':
				hasAlpha = true
				hasUpper = true
			case c >= '0' && c <= '9':
				hasDigit = true
			case c == '-' || c == '_' || c == '.':
			default:
				return false
			}
		}
		if hasAlpha && hasDigit {
			return false
		}
		if hasDigit && len(word) >= 6 {
			return false
		}
		if hasUpper && hasLower && len(word) >= 8 {
			return false
		}
		if len(word) >= 20 {
			return false
		}
	}
	return true
}

func isSafeTraceCorrelationIDKeyLow(kLow string) bool {
	switch kLow {
	case "trace_id", "trace-id", "traceid", "traceparent",
		"span_id", "span-id", "spanid",
		"parent_id", "parent-id", "parentid",
		"parent_span_id", "parent-span-id", "parentspanid",
		"request_id", "request-id", "requestid",
		"correlation_id", "correlation-id", "correlationid":
		return true
	default:
		return false
	}
}

func containsUnescapedDoubleQuoteOrEq(word string) bool {
	bs := 0
	for i := 0; i < len(word); i++ {
		switch word[i] {
		case '=':
			return true
		case '\\':
			bs++
		case '"':
			if bs%2 == 0 {
				return true
			}
			bs = 0
		default:
			bs = 0
		}
	}
	return false
}

func isSafeDirectColonTrailingLogfmtValue(keyPart, val string, multiSpaceAfterColon bool) bool {
	if val == "" || val == "[REDACTED]" || val == "[REDACTED_PRIVATE_KEY]" {
		return true
	}
	kLow := strings.ToLower(keyPart)
	if kLow == "caller" && isSafeLogfmtCallerSourceLocation(keyPart, val) {
		return true
	}
	if (kLow == "ts" || kLow == "time" || kLow == "timestamp") && len(val) >= 19 &&
		val[4] == '-' && val[7] == '-' && (val[10] == 'T' || val[10] == ' ') {
		return true
	}
	if isSafeTraceCorrelationIDKeyLow(kLow) {
		isJWT := strings.Count(val, ".") == 2 && strings.HasPrefix(val, "eyJ")
		if !hasSecretTokenPrefix(strings.ToLower(val)) && !isJWT && !strings.ContainsAny(val, "=+/@") {
			return true
		}
	}
	if !multiSpaceAfterColon && !isBenignSingleSpaceDirectColonLogfmtValue(val) {
		return false
	}
	for word := range strings.FieldsSeq(val) {
		if containsUnescapedDoubleQuoteOrEq(word) {
			return false
		}
		trimmed := strings.TrimRight(word, ".,;!?\\")
		if innerWord, ok := unwrapHTTPAuthQuoteToken(trimmed); ok {
			trimmed = strings.TrimRight(innerWord, ".,;!?\\")
		}
		if trimmed == "" {
			continue
		}
		low := strings.ToLower(trimmed)
		if hasSecretTokenPrefix(low) || (strings.Count(trimmed, ".") == 2 && strings.HasPrefix(trimmed, "eyJ")) ||
			isLowerHexToken(low) || looksLikeStrongProseSchemeCredentialToken(trimmed) {
			return false
		}
	}
	return true
}

// collectUnsafeTrailingLogfmtSpansAfterEmptyDirectColon scans subsequent
// logfmt key=value pairs on the same line after an empty direct-colon header
// broke out on a benign first tag (e.g. `X-Api-Key: custom_tag=foo note=<jwt>
// component=bq`), redacting any trailing value that looks like a JWT/hex/secret
// while preserving genuinely benign framing and tag fields.
func collectUnsafeTrailingLogfmtSpansAfterEmptyDirectColon(line string, lineOffset, startPos, eol int, enclosingMasks []diagSpan, inOuterDoubleQuote bool, outerEscBS int, jsonState *colonJSONContainerScanState) []diagSpan {
	var out []diagSpan
	for p := startPos; p < eol; {
		p = skipDirectColonTrailingLogfmtSep(line, p, eol)
		if p >= eol || isPosCoveredBySortedMasks(lineOffset+p, enclosingMasks) {
			break
		}
		kEnd, inc := scanLogfmtKeyEnd(line, p, eol)
		if inc || kEnd <= p || kEnd >= eol || line[kEnd] != '=' || isTrailingBase64PaddingEqAt(line, kEnd) {
			break
		}
		keyPart := line[p:kEnd]
		valStart := kEnd + 1
		if valStart >= eol {
			break
		}
		var valEnd, redactStart, redactEnd int
		var valStr string
		valClosed := true
		switch {
		case line[valStart] == '"' || line[valStart] == '\'' || isDirectColonEscapedQuoteStart(line, valStart, eol):
			qEnd := scanDirectColonQuotedLogfmtValueEnd(line, valStart, eol, inOuterDoubleQuote, outerEscBS, jsonState)
			if qEnd <= valStart {
				return out
			}
			valEnd = qEnd
			valStr, redactStart, redactEnd, valClosed = unwrapDirectColonQuotedLogfmtValue(line, valStart, qEnd, eol)
		default:
			valEnd = valStart
			for valEnd < eol && line[valEnd] != ' ' && line[valEnd] != '\t' && line[valEnd] != ',' &&
				line[valEnd] != '"' && line[valEnd] != '\'' && line[valEnd] != ')' && line[valEnd] != '}' && line[valEnd] != ']' {
				if line[valEnd] == '\\' && (isEscapedJSONIAPDelim(line[:eol], valEnd) ||
					(inOuterDoubleQuote && isClosingEscapedOuterQuoteOrControlAtWithState(line[:eol], valEnd, outerEscBS, jsonState))) {
					break
				}
				valEnd++
			}
			redactStart = valStart
			redactEnd = valEnd
			valStr = line[valStart:valEnd]
		}
		if redactEnd > redactStart && valStr != "[REDACTED]" && valStr != "[REDACTED_PRIVATE_KEY]" &&
			!isExplicitStandaloneCredentialLogfmtKey(keyPart) &&
			(!valClosed || !isSafeDirectColonTrailingLogfmtValue(keyPart, valStr, true)) {
			out = append(out, diagSpan{
				start: lineOffset + redactStart,
				end:   lineOffset + redactEnd,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
		if valEnd <= p {
			break
		}
		p = valEnd
	}
	return out
}

func isDirectColonTrailingLogfmtKey(key string, allowNonFramingLogfmt bool) bool {
	if isLogfmtFramingOrSafeKey("", strings.ToLower(key)) {
		return true
	}
	if !allowNonFramingLogfmt || len(key) < 2 {
		return false
	}
	first := key[0]
	if (first < 'a' || first > 'z') && (first < 'A' || first > 'Z') {
		return false
	}
	for i := 1; i < len(key); i++ {
		b := key[i]
		if !isASCIIAlnum(b) && b != '_' && b != '-' && b != '.' {
			return false
		}
	}
	return !isCredentialBearingLogfmtKey(key) && !isSensitiveURLQueryParamKey(key)
}

func collectDirectColonAuthTokenSpansAt(line string, lineOffset, schemeStart int, enclosingMasks []diagSpan) []diagSpan {
	return collectDirectColonAuthTokenSpansAtWithState(line, lineOffset, schemeStart, enclosingMasks, nil, false, false)
}

func looksLikeJSONObjectKeyAt(line string, start int) bool {
	eol := stripSingleTrailingCR(line, len(line))
	if start >= eol {
		return false
	}
	var afterClose int
	switch line[start] {
	case '"':
		rel := findClosingDoubleQuoteOnLine(line[start+1 : eol])
		if rel < 0 {
			return false
		}
		afterClose = start + 1 + rel + 1
	case '\\':
		bs := 0
		for start+bs < eol && line[start+bs] == '\\' {
			bs++
		}
		if bs%2 != 1 || start+bs >= eol || line[start+bs] != '"' {
			return false
		}
		rel := findClosingJSONEscapedQuoteWithBS(line[start+bs+1:eol], bs)
		if rel < 0 {
			return false
		}
		afterClose = start + bs + 1 + rel
		for afterClose < eol && line[afterClose] == '\\' {
			afterClose++
		}
		if afterClose >= eol || line[afterClose] != '"' {
			return false
		}
		afterClose++
	default:
		return false
	}
	for afterClose < eol && (line[afterClose] == ' ' || line[afterClose] == '\t') {
		afterClose++
	}
	return afterClose < eol && line[afterClose] == ':'
}

func matchEmptyQuotedDirectColonTokenLen(line string, start, eol int, inOuterDoubleQuote bool, outerEscBS int, jsonState *colonJSONContainerScanState) int {
	if start >= eol {
		return 0
	}
	switch line[start] {
	case '"':
		if !inOuterDoubleQuote && start+1 < eol && line[start+1] == '"' {
			return 2
		}
	case '\'':
		if start+1 < eol && line[start+1] == '\'' {
			return 2
		}
	case '\\':
		bs := 0
		for start+bs < eol && line[start+bs] == '\\' {
			bs++
		}
		if bs%2 == 1 && start+bs < eol && line[start+bs] == '"' {
			baseBS := ((bs + 1) & -(bs + 1)) - 1
			if inOuterDoubleQuote && outerEscBS > 0 && baseBS <= outerEscBS {
				return 0
			}
			qLen := bs + 1
			if start+2*qLen <= eol && line[start:start+qLen] == line[start+qLen:start+2*qLen] {
				endIdx := start + 2*qLen
				if endIdx < eol {
					_, opensSameDepth := scanEscapedJSONStringEnd(line, start+qLen, baseBS, eol)
					if (opensSameDepth || (line[endIdx] != ',' && line[endIdx] != '"' && line[endIdx] != '}' && line[endIdx] != ']' && line[endIdx] != ')' && line[endIdx] != ';')) &&
						isBareEscapedJSONSeparatorBeforeValue(line, start+qLen, start+qLen, endIdx, eol, baseBS, true, jsonState) {
						return 0
					}
				}
				return 2 * qLen
			}
		}
	}
	return 0
}

const (
	colonJSONContainerMinFailBudget  = 8192
	colonJSONContainerInQuoteMaxScan = 4096
	colonJSONContainerPostBudgetCap  = 256
	colonJSONContainerMaxDepth       = 10000
)

// testColonHTTPAuthJSONScanBytesHook is an optional test-only hook invoked with
// the number of bytes scanned by lazy closing-delimiter lookups and JSON
// container scans in matchSameLineValidJSONContainerEndWithState. Nil in
// production.
var testColonHTTPAuthJSONScanBytesHook func(int)

type colonJSONContainerScanState struct {
	lastCloseBrace    int // -2 = unchecked, -1 = none, >= 0 = last '}' index
	lastCloseBracket  int // -2 = unchecked, -1 = none, >= 0 = last ']' index
	plainFailBudget   int
	inQuoteFailBudget int
	tailScan          escapedJSONTailScanState
	safeLogfmtChain   map[uint64]uint8
}

func newColonJSONContainerScanState(eol int) colonJSONContainerScanState {
	budget := max(colonJSONContainerMinFailBudget, 4*eol)
	return colonJSONContainerScanState{
		lastCloseBrace:    -2,
		lastCloseBracket:  -2,
		plainFailBudget:   budget,
		inQuoteFailBudget: budget,
		tailScan:          newEscapedJSONTailScanState(eol),
	}
}

func (st *colonJSONContainerScanState) lastCloseFor(s string, openB byte) int {
	if openB == '{' {
		if st.lastCloseBrace == -2 {
			st.lastCloseBrace = strings.LastIndexByte(s, '}')
			if testColonHTTPAuthJSONScanBytesHook != nil {
				testColonHTTPAuthJSONScanBytesHook(len(s))
			}
		}
		return st.lastCloseBrace
	}
	if st.lastCloseBracket == -2 {
		st.lastCloseBracket = strings.LastIndexByte(s, ']')
		if testColonHTTPAuthJSONScanBytesHook != nil {
			testColonHTTPAuthJSONScanBytesHook(len(s))
		}
	}
	return st.lastCloseBracket
}

func (st *colonJSONContainerScanState) deductFail(inOuterDoubleQuote bool, scanned int) {
	if st == nil || scanned <= 0 {
		return
	}
	if inOuterDoubleQuote {
		st.inQuoteFailBudget = max(0, st.inQuoteFailBudget-scanned)
		return
	}
	st.plainFailBudget = max(0, st.plainFailBudget-scanned)
}

func isASCIIHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isJSONWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// scanJSONPlainStringEnd scans an RFC 8259 plain JSON string starting at
// s[pos] == '"' within s[:limit]. On success it returns the index after the
// closing '"' and true; on failure it returns the furthest index examined.
func scanJSONPlainStringEnd(s string, pos, limit int) (int, bool) {
	i := pos + 1
	for i < limit {
		c := s[i]
		if c < 0x20 {
			return i + 1, false
		}
		if c == '"' {
			return i + 1, true
		}
		if c == '\\' {
			if i+1 >= limit {
				return limit, false
			}
			switch s[i+1] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i += 2
			case 'u':
				if i+5 >= limit {
					return limit, false
				}
				for k := 2; k <= 5; k++ {
					if !isASCIIHexDigit(s[i+k]) {
						return i + k + 1, false
					}
				}
				i += 6
			default:
				return i + 2, false
			}
			continue
		}
		i++
	}
	return limit, false
}

// scanJSONEscapedStringEnd scans a 1-escaped JSON string starting at
// s[pos:pos+2] == `\"` within s[:limit], matching
// unescapeJSONMsgContainerWithMap + json.Valid semantics. A raw unescaped '"'
// terminates the enclosing outer double-quoted string and aborts immediately.
func scanJSONEscapedStringEnd(s string, pos, limit int) (int, bool) {
	i := pos + 2
	for i < limit {
		c := s[i]
		if c < 0x20 || c == '"' {
			return i + 1, false
		}
		if c == '\\' {
			if i+1 >= limit {
				return limit, false
			}
			next := s[i+1]
			if next == '"' {
				return i + 2, true
			}
			if next == '\\' {
				if i+2 >= limit {
					return limit, false
				}
				switch s[i+2] {
				case '"', '/', 'b', 'f', 'n', 'r', 't':
					i += 3
				case '\\':
					if i+3 < limit && (s[i+3] == '"' || s[i+3] == '\\') {
						i += 4
					} else {
						i += 3
					}
				case 'u':
					if i+6 >= limit {
						return limit, false
					}
					for k := 3; k <= 6; k++ {
						if !isASCIIHexDigit(s[i+k]) {
							return i + k + 1, false
						}
					}
					i += 7
				default:
					return i + 3, false
				}
				continue
			}
			switch next {
			case '/', 'b', 'f', 'n', 'r', 't':
				i += 2
			case 'u':
				if i+5 >= limit {
					return limit, false
				}
				for k := 2; k <= 5; k++ {
					if !isASCIIHexDigit(s[i+k]) {
						return i + k + 1, false
					}
				}
				i += 6
			default:
				return i + 2, false
			}
			continue
		}
		i++
	}
	return limit, false
}

// scanJSONNumberEnd scans an RFC 8259 JSON number starting at s[pos] within s[:limit].
func scanJSONNumberEnd(s string, pos, limit int) (int, bool) {
	i := pos
	if i < limit && s[i] == '-' {
		i++
	}
	if i >= limit {
		return limit, false
	}
	switch {
	case s[i] == '0':
		i++
	case s[i] >= '1' && s[i] <= '9':
		i++
		for i < limit && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	default:
		return i + 1, false
	}
	if i < limit && s[i] == '.' {
		i++
		if i >= limit || s[i] < '0' || s[i] > '9' {
			return min(limit, i+1), false
		}
		for i < limit && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	if i < limit && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < limit && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i >= limit || s[i] < '0' || s[i] > '9' {
			return min(limit, i+1), false
		}
		for i < limit && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	return i, true
}

type colonJSONScanExpect uint8

const (
	colonJSONExpectValue colonJSONScanExpect = iota
	colonJSONExpectArrValOrEnd
	colonJSONExpectObjKeyOrEnd
	colonJSONExpectObjKey
	colonJSONExpectObjColon
	colonJSONExpectCommaOrEnd
)

// scanDirectColonJSONContainerEnd incrementally validates an RFC 8259 JSON
// container starting at s[start] within s[:limit], aborting immediately on the
// first lexical or structural violation so malformed prefixes never cross into
// later containers on the same line.
func scanDirectColonJSONContainerEnd(s string, start, limit int, allowEscapedQuotes bool) (int, int, bool) {
	if limit > len(s) {
		limit = len(s)
	}
	if start >= limit || (s[start] != '{' && s[start] != '[') {
		return 0, 0, false
	}
	var stackBuf [64]byte
	stack := stackBuf[:0]
	stack = append(stack, s[start])
	expect := colonJSONExpectObjKeyOrEnd
	if s[start] == '[' {
		expect = colonJSONExpectArrValOrEnd
	}
	i := start + 1
	for i < limit {
		for i < limit && isJSONWhitespace(s[i]) {
			i++
		}
		if i >= limit {
			return 0, limit - start, false
		}
		c := s[i]
		switch expect {
		case colonJSONExpectObjKeyOrEnd:
			if c == '}' {
				stack = stack[:len(stack)-1]
				i++
				if len(stack) == 0 {
					return i, i - start, true
				}
				expect = colonJSONExpectCommaOrEnd
				continue
			}
			expect = colonJSONExpectObjKey
			fallthrough
		case colonJSONExpectObjKey:
			var (
				next int
				ok   bool
			)
			switch {
			case c == '"':
				next, ok = scanJSONPlainStringEnd(s, i, limit)
			case allowEscapedQuotes && c == '\\' && i+1 < limit && s[i+1] == '"':
				next, ok = scanJSONEscapedStringEnd(s, i, limit)
			default:
				return 0, i + 1 - start, false
			}
			if !ok {
				return 0, next - start, false
			}
			i = next
			expect = colonJSONExpectObjColon
		case colonJSONExpectObjColon:
			if c != ':' {
				return 0, i + 1 - start, false
			}
			i++
			expect = colonJSONExpectValue
		case colonJSONExpectArrValOrEnd:
			if c == ']' {
				stack = stack[:len(stack)-1]
				i++
				if len(stack) == 0 {
					return i, i - start, true
				}
				expect = colonJSONExpectCommaOrEnd
				continue
			}
			expect = colonJSONExpectValue
			fallthrough
		case colonJSONExpectValue:
			switch c {
			case '{':
				if len(stack) >= colonJSONContainerMaxDepth {
					return 0, i + 1 - start, false
				}
				stack = append(stack, '{')
				i++
				expect = colonJSONExpectObjKeyOrEnd
			case '[':
				if len(stack) >= colonJSONContainerMaxDepth {
					return 0, i + 1 - start, false
				}
				stack = append(stack, '[')
				i++
				expect = colonJSONExpectArrValOrEnd
			case '"':
				next, ok := scanJSONPlainStringEnd(s, i, limit)
				if !ok {
					return 0, next - start, false
				}
				i = next
				expect = colonJSONExpectCommaOrEnd
			case '\\':
				if !allowEscapedQuotes || i+1 >= limit || s[i+1] != '"' {
					return 0, min(limit, i+1) - start, false
				}
				next, ok := scanJSONEscapedStringEnd(s, i, limit)
				if !ok {
					return 0, next - start, false
				}
				i = next
				expect = colonJSONExpectCommaOrEnd
			case 't':
				if i+4 > limit || s[i:i+4] != "true" {
					return 0, min(limit, i+4) - start, false
				}
				i += 4
				expect = colonJSONExpectCommaOrEnd
			case 'f':
				if i+5 > limit || s[i:i+5] != "false" {
					return 0, min(limit, i+5) - start, false
				}
				i += 5
				expect = colonJSONExpectCommaOrEnd
			case 'n':
				if i+4 > limit || s[i:i+4] != "null" {
					return 0, min(limit, i+4) - start, false
				}
				i += 4
				expect = colonJSONExpectCommaOrEnd
			case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
				next, ok := scanJSONNumberEnd(s, i, limit)
				if !ok {
					return 0, next - start, false
				}
				i = next
				expect = colonJSONExpectCommaOrEnd
			default:
				return 0, i + 1 - start, false
			}
		case colonJSONExpectCommaOrEnd:
			top := stack[len(stack)-1]
			switch {
			case c == ',':
				i++
				if top == '{' {
					expect = colonJSONExpectObjKey
				} else {
					expect = colonJSONExpectValue
				}
			case (c == '}' && top == '{') || (c == ']' && top == '['):
				stack = stack[:len(stack)-1]
				i++
				if len(stack) == 0 {
					return i, i - start, true
				}
			default:
				return 0, i + 1 - start, false
			}
		}
	}
	return 0, limit - start, false
}

func findBalancedPlainJSONContainerEnd(s string, start int) (int, bool) {
	end, _, ok := scanDirectColonJSONContainerEnd(s, start, len(s), false)
	return end, ok
}

func isSingleJSONNumberArray(s string) bool {
	if len(s) < 3 || s[0] != '[' || s[len(s)-1] != ']' {
		return false
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	return inner != "" && strings.IndexByte(inner, ',') < 0 && isJSONNumberToken(inner)
}

func unescapeJSONMsgContainerWithMap(sub string) (string, []int) {
	buf := make([]byte, 0, len(sub))
	idxMap := make([]int, 0, len(sub)+1)
	for i := 0; i < len(sub); {
		if sub[i] == '\\' && i+1 < len(sub) && (sub[i+1] == '"' || sub[i+1] == '\\') {
			buf = append(buf, sub[i+1])
			idxMap = append(idxMap, i)
			i += 2
			continue
		}
		buf = append(buf, sub[i])
		idxMap = append(idxMap, i)
		i++
	}
	idxMap = append(idxMap, len(sub))
	return string(buf), idxMap
}

func matchSameLineValidJSONContainerEnd(s string, start int, inOuterDoubleQuote bool) (end int, unesc string, idxMap []int, ok bool) {
	return matchSameLineValidJSONContainerEndWithState(s, start, inOuterDoubleQuote, nil)
}

func matchSameLineValidJSONContainerEndWithState(s string, start int, inOuterDoubleQuote bool, state *colonJSONContainerScanState) (end int, unesc string, idxMap []int, ok bool) {
	if start >= len(s) || (s[start] != '{' && s[start] != '[') {
		return 0, "", nil, false
	}
	if s[start] == '{' {
		// RFC 8259: after '{' and optional JSON whitespace, a valid JSON object
		// must begin with '"' (key) or '}' (empty object). Inside an outer
		// double-quoted JSON message string, an escaped key begins with '\"'.
		ws := start + 1
		for ws < len(s) && isJSONWhitespace(s[ws]) {
			ws++
		}
		if ws >= len(s) {
			return 0, "", nil, false
		}
		next := s[ws]
		if !inOuterDoubleQuote {
			if next != '"' && next != '}' {
				return 0, "", nil, false
			}
		} else if next != '"' && next != '}' && next != '\\' {
			return 0, "", nil, false
		}
	}
	maxEnd := len(s)
	if state != nil {
		lastClose := state.lastCloseFor(s, s[start])
		if lastClose <= start {
			return 0, "", nil, false
		}
		if lastClose+1 < maxEnd {
			maxEnd = lastClose + 1
		}
	}
	limit := maxEnd
	if inOuterDoubleQuote {
		perCallCap := colonJSONContainerInQuoteMaxScan
		if state != nil {
			perCallCap = max(min(state.inQuoteFailBudget, perCallCap), colonJSONContainerPostBudgetCap)
		}
		if perCallCap < maxEnd-start {
			limit = start + perCallCap
		}
	} else if state != nil {
		capBytes := max(state.plainFailBudget, colonJSONContainerPostBudgetCap)
		if capBytes < maxEnd-start {
			limit = start + capBytes
		}
	}
	cEnd, scanned, found := scanDirectColonJSONContainerEnd(s, start, limit, inOuterDoubleQuote)
	if testColonHTTPAuthJSONScanBytesHook != nil && scanned > 0 {
		testColonHTTPAuthJSONScanBytesHook(scanned)
	}
	if !found || cEnd <= start+1 {
		state.deductFail(inOuterDoubleQuote, scanned)
		return 0, "", nil, false
	}
	sub := s[start:cEnd]
	if inOuterDoubleQuote && strings.Contains(sub, `\"`) {
		dec, m := unescapeJSONMsgContainerWithMap(sub)
		if !json.Valid([]byte(dec)) || isSingleJSONNumberArray(dec) {
			state.deductFail(true, scanned)
			return 0, "", nil, false
		}
		return cEnd, dec, m, true
	}
	if !json.Valid([]byte(sub)) || isSingleJSONNumberArray(sub) {
		state.deductFail(inOuterDoubleQuote, scanned)
		return 0, "", nil, false
	}
	return cEnd, "", nil, true
}

func isDirectColonJSONWrapperKey(key string) bool {
	switch strings.ToLower(key) {
	case "value", "val", "key", "raw":
		return true
	default:
		return false
	}
}

func collectDirectColonJSONContainerInnerSpans(line string, lineOffset, start, end, depth int, enclosingMasks []diagSpan) []diagSpan {
	return collectDirectColonJSONContainerInnerSpansWithMode(line, lineOffset, start, end, depth, true, enclosingMasks)
}

func collectDirectColonJSONContainerInnerSpansWithMode(line string, lineOffset, start, end, depth int, redactArrayStrings bool, enclosingMasks []diagSpan) []diagSpan {
	if depth > 8 || end <= start+2 || end > len(line) {
		return nil
	}
	var out []diagSpan
	appendInner := func(s, e int) {
		if e <= s {
			return
		}
		val := line[s:e]
		if val == "[REDACTED]" || val == "[REDACTED_PRIVATE_KEY]" || isPosCoveredBySortedMasks(lineOffset+s, enclosingMasks) {
			return
		}
		out = append(out, diagSpan{
			start: lineOffset + s,
			end:   lineOffset + e,
			kind:  diagSpanCred,
			repl:  "[REDACTED]",
		})
	}
	switch line[start] {
	case '[':
		// Redact raw string elements (and nested string arrays) only when
		// redactArrayStrings is true (top-level arrays directly under
		// X-Api-Key: or arrays under wrapper keys "value"/"val"/"key"/"raw").
		// Always traverse nested arrays and objects so credential wrapper keys
		// nested under object keys are redacted while benign diagnostic arrays
		// (e.g. "tags":["prod-us"]) and number/bool/null elements remain intact.
		p := start + 1
		for p < end-1 {
			for p < end-1 && (isJSONWhitespace(line[p]) || line[p] == ',') {
				p++
			}
			if p >= end-1 {
				break
			}
			switch line[p] {
			case '"':
				rel := findClosingDoubleQuoteOnLine(line[p+1 : end-1])
				if rel < 0 {
					return out
				}
				if redactArrayStrings {
					appendInner(p+1, p+1+rel)
				}
				p = p + 1 + rel + 1
			case '[':
				subEnd, ok := findBalancedPlainJSONContainerEnd(line[:end-1], p)
				if !ok || subEnd <= p {
					return out
				}
				out = append(out, collectDirectColonJSONContainerInnerSpansWithMode(line, lineOffset, p, subEnd, depth+1, redactArrayStrings, enclosingMasks)...)
				p = subEnd
			case '{':
				subEnd, ok := findBalancedPlainJSONContainerEnd(line[:end-1], p)
				if !ok || subEnd <= p {
					return out
				}
				out = append(out, collectDirectColonJSONContainerInnerSpansWithMode(line, lineOffset, p, subEnd, depth+1, false, enclosingMasks)...)
				p = subEnd
			default:
				for p < end-1 && line[p] != ',' {
					p++
				}
			}
		}
	case '{':
		// Redact string values and string arrays under generic single-value
		// wrapper keys ("value", "val", "key", "raw"), and recurse into nested
		// objects and arrays so wrappers nested under object keys (e.g.
		// {"keys":[{"value":"..."}]}) are redacted without over-redacting
		// benign diagnostic fields or non-wrapper string arrays.
		p := start + 1
		for p < end-1 {
			for p < end-1 && (isJSONWhitespace(line[p]) || line[p] == ',') {
				p++
			}
			if p >= end-1 || line[p] != '"' {
				break
			}
			kRel := findClosingDoubleQuoteOnLine(line[p+1 : end-1])
			if kRel < 0 {
				break
			}
			keyStr := line[p+1 : p+1+kRel]
			p = p + 1 + kRel + 1
			for p < end-1 && isJSONWhitespace(line[p]) {
				p++
			}
			if p >= end-1 || line[p] != ':' {
				break
			}
			p++
			for p < end-1 && isJSONWhitespace(line[p]) {
				p++
			}
			if p >= end-1 {
				break
			}
			switch line[p] {
			case '"':
				vRel := findClosingDoubleQuoteOnLine(line[p+1 : end-1])
				if vRel < 0 {
					return out
				}
				if isDirectColonJSONWrapperKey(keyStr) {
					appendInner(p+1, p+1+vRel)
				}
				p = p + 1 + vRel + 1
			case '{':
				subEnd, ok := findBalancedPlainJSONContainerEnd(line[:end-1], p)
				if !ok || subEnd <= p {
					return out
				}
				out = append(out, collectDirectColonJSONContainerInnerSpansWithMode(line, lineOffset, p, subEnd, depth+1, false, enclosingMasks)...)
				p = subEnd
			case '[':
				subEnd, ok := findBalancedPlainJSONContainerEnd(line[:end-1], p)
				if !ok || subEnd <= p {
					return out
				}
				out = append(out, collectDirectColonJSONContainerInnerSpansWithMode(line, lineOffset, p, subEnd, depth+1, isDirectColonJSONWrapperKey(keyStr), enclosingMasks)...)
				p = subEnd
			default:
				for p < end-1 && line[p] != ',' {
					p++
				}
			}
		}
	}
	return out
}

func collectDirectColonAuthTokenSpansAtWithState(line string, lineOffset, schemeStart int, enclosingMasks []diagSpan, nextCloseParen *int, inOuterDoubleQuote, multiSpaceAfterColon bool) []diagSpan {
	return collectDirectColonAuthTokenSpansAtWithJSONState(line, lineOffset, schemeStart, enclosingMasks, nextCloseParen, nil, inOuterDoubleQuote, multiSpaceAfterColon)
}

func collectDirectColonAuthTokenSpansAtWithJSONState(line string, lineOffset, schemeStart int, enclosingMasks []diagSpan, nextCloseParen *int, jsonState *colonJSONContainerScanState, inOuterDoubleQuote, multiSpaceAfterColon bool) []diagSpan {
	spans, _ := collectDirectColonAuthTokenSpansAtWithJSONStateMeta(line, lineOffset, schemeStart, enclosingMasks, nextCloseParen, jsonState, inOuterDoubleQuote, 0, multiSpaceAfterColon)
	return spans
}

func collectDirectColonAuthTokenSpansAtWithJSONStateMeta(line string, lineOffset, schemeStart int, enclosingMasks []diagSpan, nextCloseParen *int, jsonState *colonJSONContainerScanState, inOuterDoubleQuote bool, outerEscBS int, multiSpaceAfterColon bool) ([]diagSpan, bool) {
	if schemeStart >= len(line) || isTrailingLineCR(line, schemeStart) {
		return nil, false
	}
	if isPosCoveredBySortedMasks(lineOffset+schemeStart, enclosingMasks) {
		return nil, false
	}
	eol := stripSingleTrailingCR(line, len(line))
	// Debug exporter Str(...) wrapper (e.g. "x-goog-iap-jwt-assertion: Str(eyJ...)").
	if strings.HasPrefix(line[schemeStart:], "Str(") {
		valStart := schemeStart + len("Str(")
		valEnd := eol
		if closeParen := findNextCloseParenCached(line, valStart, eol, nextCloseParen); closeParen >= 0 {
			valEnd = closeParen
			if valStart < valEnd && (line[valStart] == '"' || line[valStart] == '\'' || line[valStart] == '\\') {
				qEnd := scanDirectColonAuthHeaderTokenEndWithOuterQuoteState(line[:eol], valStart, inOuterDoubleQuote, outerEscBS, jsonState)
				if qEnd > valEnd {
					if nextCP := findNextCloseParenCached(line, qEnd, eol, nextCloseParen); nextCP >= 0 {
						valEnd = nextCP
					} else {
						valEnd = eol
					}
				}
			}
		}
		inner := strings.TrimSpace(line[valStart:valEnd])
		if inner == "" || inner == "[REDACTED]" || inner == "[REDACTED_PRIVATE_KEY]" || isSafeHTTPAuthSingleTokenProseWord(strings.ToLower(inner)) {
			return nil, false
		}
		return []diagSpan{{
			start: lineOffset + valStart,
			end:   lineOffset + valEnd,
			kind:  diagSpanCred,
			repl:  "[REDACTED]",
		}}, false
	}
	// Debug exporter Slice([...]) wrapper (e.g. "x-goog-iap-jwt-assertion: Slice([\"eyJ...\"])").
	if strings.HasPrefix(line[schemeStart:], "Slice([") {
		spans, _ := scanDirectColonBracketElems(line, lineOffset, schemeStart+len("Slice("))
		return spans, false
	}
	var out []diagSpan
	cur := schemeStart
	matchedJSONContainer := false
	var (
		cEnd   int
		unesc  string
		idxMap []int
		ok     bool
	)
	if jsonState != nil {
		cEnd, unesc, idxMap, ok = matchSameLineValidJSONContainerEndWithState(line[:eol], schemeStart, inOuterDoubleQuote, jsonState)
	} else {
		cEnd, unesc, idxMap, ok = matchSameLineValidJSONContainerEnd(line[:eol], schemeStart, inOuterDoubleQuote)
	}
	if ok {
		matchedJSONContainer = true
		if idxMap != nil {
			for _, sp := range collectDirectColonJSONContainerInnerSpans(unesc, 0, 0, len(unesc), 0, nil) {
				if sp.start >= 0 && sp.end > sp.start && sp.end <= len(unesc) {
					origStart := schemeStart + idxMap[sp.start]
					origEnd := schemeStart + idxMap[sp.end]
					if origEnd > origStart && !isPosCoveredBySortedMasks(lineOffset+origStart, enclosingMasks) {
						out = append(out, diagSpan{
							start: lineOffset + origStart,
							end:   lineOffset + origEnd,
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						})
					}
				}
			}
		} else {
			out = append(out, collectDirectColonJSONContainerInnerSpans(line[:eol], lineOffset, schemeStart, cEnd, 0, enclosingMasks)...)
		}
		after := cEnd
		for after < eol && (line[after] == ' ' || line[after] == '\t' || line[after] == '\r') {
			after++
		}
		if after >= eol || (inOuterDoubleQuote && ((line[after] == '"' && isDirectColonClosingOuterQuoteDelim(line[:eol], after+1, '"', false)) || isClosingEscapedOuterQuoteAfterContainerWithState(line[:eol], after, outerEscBS, jsonState))) {
			return out, true
		}
		cur = after
	} else if line[schemeStart] == '[' {
		if _, genuine, spoofed := classifyRedactedPrefixAt(line, schemeStart); !genuine && !spoofed {
			spans, _ := scanDirectColonBracketElems(line, lineOffset, schemeStart)
			return spans, false
		}
	}
	for cur < eol {
		for cur < eol && (line[cur] == ' ' || line[cur] == '\t') {
			cur++
		}
		if cur >= eol {
			break
		}
		if inOuterDoubleQuote {
			if line[cur] == '"' && isDirectColonClosingOuterQuoteDelim(line[:eol], cur+1, '"', false) {
				if outerEscBS > 0 {
					break
				}
				if _, ok := matchRawDepth0BridgedQuoteEnd(line, cur, eol, jsonState); !ok {
					break
				}
			} else if isClosingEscapedOuterQuoteOrControlAtWithState(line[:eol], cur, outerEscBS, jsonState) {
				break
			}
		}
		if isPosCoveredBySortedMasks(lineOffset+cur, enclosingMasks) {
			break
		}
		advanceToNextComma := func(afterPos int) (int, bool) {
			p := afterPos
			for p < eol && (line[p] == ' ' || line[p] == '\t') {
				p++
			}
			if p >= eol || line[p] != ',' {
				return 0, false
			}
			if hasDirectColonLogfmtKeyAfterComma(line, p, eol) {
				return 0, false
			}
			next := p + 1
			for next < eol && (line[next] == ' ' || line[next] == '\t') {
				next++
			}
			if next >= eol || looksLikeJSONObjectKeyAt(line[:eol], next) || looksLikeHTTPHeaderPrefixAfterNewline(line[next:eol]) {
				return 0, false
			}
			return next, true
		}
		if line[cur] == ',' {
			next, ok := advanceToNextComma(cur)
			if !ok {
				break
			}
			cur = next
			continue
		}
		if emptyQLen := matchEmptyQuotedDirectColonTokenLen(line, cur, eol, inOuterDoubleQuote, outerEscBS, jsonState); emptyQLen > 0 {
			next, ok := advanceToNextComma(cur + emptyQLen)
			if !ok {
				break
			}
			cur = next
			continue
		}
		spoofMarkerEnd := -1
		if mLen, genuine, spoofed := classifyRedactedPrefixAt(line, cur); genuine {
			next, ok := advanceToNextComma(cur + mLen)
			if !ok {
				break
			}
			cur = next
			continue
		} else if spoofed {
			spoofMarkerEnd = cur + mLen
		}
		var vEnd int
		switch {
		case spoofMarkerEnd > cur:
			j := spoofMarkerEnd
			for j < eol {
				b := line[j]
				if isHardIAPTokenDelim(b) {
					break
				}
				if b == '\\' {
					stopIdx, stop, nextIdx := scanBackslashRunInSpoofedSuffix(line, j, false)
					if stop {
						j = stopIdx
						break
					}
					j = nextIdx
					continue
				}
				j++
			}
			for j > spoofMarkerEnd && (line[j-1] == '.' || line[j-1] == ':') {
				j--
			}
			vEnd = j
		case line[cur] == '{' && cur+1 < eol && line[cur+1] == '"' && !inOuterDoubleQuote:
			// Malformed or unclosed braced non-JSON secret (e.g. `X-Api-Key: {"a":my_unquoted_secret_123`
			// or `X-Api-Key: {"not_a_kv_secret"}`): consume the whole non-whitespace token up to '}'.
			j := cur + 1
			inInnerQ := false
			for j < eol {
				c := line[j]
				if inInnerQ {
					if c == '\\' && j+1 < eol {
						j += 2
						continue
					}
					if c == '"' {
						inInnerQ = false
					}
					j++
					continue
				}
				if c == '"' {
					inInnerQ = true
					j++
					continue
				}
				if c == ' ' || c == '\t' || c == '}' {
					break
				}
				j++
			}
			vEnd = j
		default:
			vEnd = scanDirectColonAuthHeaderTokenEndWithOuterQuoteState(line[:eol], cur, inOuterDoubleQuote, outerEscBS, jsonState)
		}
		if vEnd <= cur {
			break
		}
		tok := line[cur:vEnd]
		inner, quoted := unwrapHTTPAuthQuoteToken(tok)
		if inner == "" || inner == "[REDACTED]" || inner == "[REDACTED_PRIVATE_KEY]" {
			next, ok := advanceToNextComma(vEnd)
			if !ok {
				break
			}
			cur = next
			continue
		}
		matchedFirstLogfmtKV := false
		if !quoted {
			if isSafeHTTPAuthSingleTokenProseWord(strings.ToLower(inner)) {
				break
			}
			// Do not swallow a subsequent logfmt framing/safe field after an empty header
			// (e.g. "X-Goog-Iap-Jwt-Assertion:  component=bq", "X-Api-Key:  duration_ms=18",
			// or "X-Api-Key: custom_tag=foo component=bq"), while failing closed on
			// quoted or unquoted secrets like `X-Api-Key: v1="9f8e..." component=bq`.
			if vEnd < eol && (line[vEnd] == '"' || line[vEnd] == '\'' || isDirectColonEscapedQuoteStart(line, vEnd, eol)) && len(tok) > 1 && tok[len(tok)-1] == '=' {
				if kEnd, inc := scanLogfmtKeyEnd(tok, 0, len(tok)); !inc && kEnd == len(tok)-1 {
					matchedFirstLogfmtKV = true
					qEnd := scanDirectColonQuotedLogfmtValueEnd(line, vEnd, eol, inOuterDoubleQuote, outerEscBS, jsonState)
					keyPart := tok[:kEnd]
					quotedInner, _, _, quotedClosed := unwrapDirectColonQuotedLogfmtValue(line, vEnd, qEnd, eol)
					allowBySingleSpace := quotedClosed &&
						hasFollowingKnownLogfmtFramingKV(line, qEnd, eol) &&
						isBenignSingleSpaceDirectColonLogfmtKey(keyPart) &&
						isBenignSingleSpaceDirectColonLogfmtValue(quotedInner)
					if quotedClosed && ((isDirectColonTrailingLogfmtKey(keyPart, multiSpaceAfterColon) && isSafeDirectColonTrailingLogfmtValue(keyPart, quotedInner, multiSpaceAfterColon)) || allowBySingleSpace) {
						afterFirst := max(vEnd, qEnd)
						out = append(out, collectUnsafeTrailingLogfmtSpansAfterEmptyDirectColon(line, lineOffset, afterFirst, eol, enclosingMasks, inOuterDoubleQuote, outerEscBS, jsonState)...)
						break
					}
					if qEnd > vEnd {
						vEnd = qEnd
					}
				}
			}
			if !matchedFirstLogfmtKV {
				if kEnd, inc := scanLogfmtKeyEnd(tok, 0, len(tok)); !inc && kEnd > 0 && kEnd < len(tok) && tok[kEnd] == '=' && kEnd+1 < len(tok) && tok[kEnd+1] != '=' {
					matchedFirstLogfmtKV = true
					keyPart := tok[:kEnd]
					valPart := tok[kEnd+1:]
					allowBySingleSpace := hasFollowingKnownLogfmtFramingKV(line, vEnd, eol) &&
						isBenignSingleSpaceDirectColonLogfmtKey(keyPart) &&
						isBenignSingleSpaceDirectColonLogfmtValue(valPart)
					if (isDirectColonTrailingLogfmtKey(keyPart, multiSpaceAfterColon) && isSafeDirectColonTrailingLogfmtValue(keyPart, valPart, multiSpaceAfterColon)) || allowBySingleSpace {
						out = append(out, collectUnsafeTrailingLogfmtSpansAfterEmptyDirectColon(line, lineOffset, vEnd, eol, enclosingMasks, inOuterDoubleQuote, outerEscBS, jsonState)...)
						break
					}
				}
			}
		}
		out = append(out, diagSpan{
			start: lineOffset + cur,
			end:   lineOffset + vEnd,
			kind:  diagSpanCred,
			repl:  "[REDACTED]",
		})
		next, ok := advanceToNextComma(vEnd)
		if !ok {
			if matchedFirstLogfmtKV && skipDirectColonTrailingLogfmtSep(line, vEnd, eol) > vEnd {
				out = append(out, collectUnsafeTrailingLogfmtSpansAfterEmptyDirectColon(line, lineOffset, vEnd, eol, enclosingMasks, inOuterDoubleQuote, outerEscBS, jsonState)...)
			}
			break
		}
		cur = next
	}
	return out, matchedJSONContainer
}

func collectHTTPAuthSchemeSpanInSubSlice(sub string, baseOff int) (diagSpan, bool) {
	sp, ok, _ := collectHTTPAuthSchemeSpanInSubSliceWithMeta(sub, baseOff, false)
	return sp, ok
}
