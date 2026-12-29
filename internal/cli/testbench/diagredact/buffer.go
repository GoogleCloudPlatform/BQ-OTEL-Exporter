// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"bytes"
	"cmp"
	"slices"
	"strings"
	"sync"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

// BoundedDiagBuffer buffers and redacts streaming collector diagnostic output
// within bounded memory and single-line caps.
type BoundedDiagBuffer struct {
	mu                            sync.Mutex
	retained                      bytes.Buffer
	pending                       bytes.Buffer
	droppingLine                  bool
	droppingSawNonSpace           bool
	droppedLineSawPEM             bool
	droppedLineSawPEMEnd          bool
	droppedPEMTail                string
	droppedPEMEndTail             string
	droppedTail                   string
	inPEMKeyBlock                 bool
	pendingBearer                 bool
	pendingBearerFold             bool
	pendingBearerFoldMin          uint8
	pendingShortFold              []diagPendingShortFoldLine
	pendingAuthFold               []diagPendingShortFoldLine
	pendingQuotedSecret           diagOpenQuoteKind
	pendingAuthQuote              diagOpenQuoteKind
	pendingSecretArray            diagSecretArrayState
	pendingCredContainer          diagCredContainerState
	pendingNonCredJSON            diagNonCredJSONState
	pendingLogfmtQuoted           bool
	pendingExplicitBearer         bool
	pendingExplicitAuthHeaderOnly bool
	pendingExplicitAuthArray      pendingAuthArrayState
	overlongTracker               overlongBearerTracker
	overlongSpaceTracker          overlongSpaceOnlyTracker
	overlongQuoteTracker          overlongQuotedSecretTracker
	overlongLineMatcher           overlongLineMatcherState
	overlongNonCredBlockPats      []overlongNonCredBlockPat
	overlongNonCredBlockKMP       []int
	overlongMatchedNonCredBlock   bool
	omittedMarkers                []diagOmittedRange
	quoteBarriers                 []diagQuoteBarrier
	retainedMeta                  []diagRetainedLineMeta
	nextRetainedMetaID            int32
	rawLines                      []diagRawLineEntry
	rawLinesBacking               []diagRawLineEntry
	rawBytes                      int
	curSegID                      int
	truncated                     bool
	droppedOverlong               bool
	preparedSecrets               []string
	multilineSecrets              []string
	maxMultilineSecretLen         int
	multilineHasRedactedMarker    bool
	multilineHasOmittedMarker     bool
	multilineMatchesBlankLine     bool
	overlongLinePats              []overlongLinePat
	overlongMLSpecs               []overlongMultilineSpec
	overlongSegTrackers           []overlongPreSpecTracker
	evictMatchDirty               bool
	evictSafeBytes                int
	redactedExporterForms         []string
	droppingStartedInBlock        bool
	crossStreamOnly               bool
	noPostTrunc                   bool
	sawRealPEMRedaction           bool
	postTrunc                     *BoundedDiagBuffer
}

type diagCrossStreamState struct {
	inPEMKeyBlock                 bool
	pendingBearer                 bool
	pendingBearerFold             bool
	pendingBearerFoldMin          uint8
	pendingExplicitBearer         bool
	pendingExplicitAuthHeaderOnly bool
	pendingExplicitAuthArray      pendingAuthArrayState
	pendingSecretArray            diagSecretArrayState
	pendingCredContainer          diagCredContainerState
	pendingNonCredJSON            diagNonCredJSONState
	pendingQuotedSecret           diagOpenQuoteKind
	pendingAuthQuote              diagOpenQuoteKind
	pendingLogfmtQuoted           bool
}

type diagLineStep struct {
	line         string
	clean        string
	eolBytes     int
	foldExplicit bool
	suppress     bool
	exit         diagCrossStreamState
}

func (s diagCrossStreamState) active() bool {
	return s.inPEMKeyBlock ||
		s.pendingBearer ||
		s.pendingBearerFold ||
		s.pendingExplicitBearer ||
		s.pendingExplicitAuthHeaderOnly ||
		s.pendingExplicitAuthArray.active ||
		s.pendingExplicitAuthArray.headerMode != pendingAuthHeaderNone ||
		s.pendingSecretArray.active() ||
		s.pendingSecretArray.hasTopPendingColon() ||
		s.pendingCredContainer.active ||
		s.pendingNonCredJSON.active ||
		s.pendingQuotedSecret != diagOpenQuoteNone ||
		s.pendingAuthQuote != diagOpenQuoteNone
}

func (b *BoundedDiagBuffer) currentCrossStreamStateLocked() diagCrossStreamState {
	return diagCrossStreamState{
		inPEMKeyBlock:                 b.inPEMKeyBlock,
		pendingBearer:                 b.pendingBearer,
		pendingBearerFold:             b.pendingBearerFold,
		pendingBearerFoldMin:          b.pendingBearerFoldMin,
		pendingExplicitBearer:         b.pendingExplicitBearer,
		pendingExplicitAuthHeaderOnly: b.pendingExplicitAuthHeaderOnly,
		pendingExplicitAuthArray:      b.pendingExplicitAuthArray,
		pendingSecretArray:            b.pendingSecretArray,
		pendingCredContainer:          b.pendingCredContainer,
		pendingNonCredJSON:            b.pendingNonCredJSON,
		pendingQuotedSecret:           b.pendingQuotedSecret,
		pendingAuthQuote:              b.pendingAuthQuote,
		pendingLogfmtQuoted:           b.pendingLogfmtQuoted,
	}
}

func (b *BoundedDiagBuffer) applyCrossStreamStateLocked(s diagCrossStreamState) {
	b.inPEMKeyBlock = s.inPEMKeyBlock
	b.pendingBearer = s.pendingBearer
	b.pendingBearerFold = s.pendingBearerFold
	b.pendingBearerFoldMin = s.pendingBearerFoldMin
	b.pendingExplicitBearer = s.pendingExplicitBearer
	b.pendingExplicitAuthHeaderOnly = s.pendingExplicitAuthHeaderOnly
	b.pendingExplicitAuthArray = s.pendingExplicitAuthArray
	b.pendingSecretArray = s.pendingSecretArray
	b.pendingCredContainer = s.pendingCredContainer
	b.pendingNonCredJSON = s.pendingNonCredJSON
	b.pendingQuotedSecret = s.pendingQuotedSecret
	b.pendingAuthQuote = s.pendingAuthQuote
	b.pendingLogfmtQuoted = s.pendingLogfmtQuoted
}

func stepDiagCrossStreamState(entry diagCrossStreamState, step diagLineStep) diagCrossStreamState {
	line := step.line
	clean := step.clean
	eolBytes := step.eolBytes
	entryLogfmt, _ := computeEffEntryLogfmtWithFreshRecordCheck(
		line, false, entry.pendingQuotedSecret, entry.pendingLogfmtQuoted, true,
	)
	entryExplicitAuthHeaderOnly := entry.pendingExplicitAuthHeaderOnly
	entryExplicitAuthArray := entry.pendingExplicitAuthArray
	next := step.exit
	rawTail := rawNonPEMTail(line)
	switch {
	case next.inPEMKeyBlock:
		next.pendingExplicitBearer = false
		next.pendingExplicitAuthHeaderOnly = false
		next.pendingExplicitAuthArray = pendingAuthArrayState{}
	case next.pendingBearer:
		next.pendingExplicitAuthHeaderOnly = false
		next.pendingExplicitAuthArray = pendingAuthArrayState{}
		if isBearerTrailerSpaceOnly(line) {
			next.pendingExplicitBearer = entry.pendingExplicitBearer
		} else {
			next.pendingExplicitBearer = isPendingExplicitBearerHeaderLine(rawTail, clean) ||
				isFoldedBearerContinuationIntroLine(line, rawTail, clean, entryExplicitAuthHeaderOnly, entryExplicitAuthArray)
		}
	case next.pendingBearerFold && step.foldExplicit:
		next.pendingExplicitBearer = true
		next.pendingExplicitAuthHeaderOnly = false
		next.pendingExplicitAuthArray = pendingAuthArrayState{}
	default:
		next.pendingExplicitBearer = false
		switch {
		case next.pendingQuotedSecret != diagOpenQuoteNone || next.pendingBearerFold || next.pendingSecretArray.active() || next.pendingCredContainer.active:
			next.pendingExplicitAuthHeaderOnly = false
			next.pendingExplicitAuthArray = pendingAuthArrayState{}
		case trimRightJSONWhitespaceEndFrom(line, len(line), 0, false) == 0:
			isEmptyBlankLine := stripSingleTrailingCR(line, len(line)) == 0
			switch {
			case entryExplicitAuthArray.active:
				next.pendingExplicitAuthArray = entryExplicitAuthArray
				next.pendingExplicitAuthArray.distToEOL = uint16(min(int(entryExplicitAuthArray.distToEOL)+len(line)+eolBytes, maxJSONAuthArrayLookbackBytes))
			case isEmptyBlankLine && (entryExplicitAuthArray.headerMode == pendingAuthHeaderDirectToken || entryExplicitAuthArray.headerMode == pendingAuthHeaderDirectTokenArray):
				next.pendingExplicitAuthArray = pendingAuthArrayState{}
			case isEmptyBlankLine && entryExplicitAuthHeaderOnly:
				next.pendingExplicitAuthHeaderOnly = false
				next.pendingExplicitAuthArray = pendingAuthArrayState{headerMode: pendingAuthHeaderAfterBlank}
			default:
				next.pendingExplicitAuthHeaderOnly = entryExplicitAuthHeaderOnly
				next.pendingExplicitAuthArray = entryExplicitAuthArray
			}
		case trimRightJSONWhitespaceEndFrom(line, len(line), 0, true) == 0:
			switch {
			case entryExplicitAuthArray.active && entryExplicitAuthArray.quoteBS != 0:
				next.pendingExplicitAuthArray = entryExplicitAuthArray
				if next.pendingExplicitAuthArray.quoteBS == -1 {
					next.pendingExplicitAuthArray.quoteBS = -2
				}
				next.pendingExplicitAuthArray.distToEOL = uint16(min(int(entryExplicitAuthArray.distToEOL)+len(line)+eolBytes, maxJSONAuthArrayLookbackBytes))
			case entryExplicitAuthHeaderOnly ||
				entryExplicitAuthArray.headerMode == pendingAuthHeaderAfterBlank ||
				entryExplicitAuthArray.headerMode == pendingAuthHeaderQuotedOnly ||
				entryExplicitAuthArray.headerMode == pendingAuthHeaderEscapedOnly:
				next.pendingExplicitAuthHeaderOnly = false
				next.pendingExplicitAuthArray = pendingAuthArrayState{headerMode: pendingAuthHeaderEscapedOnly}
			default:
				next.pendingExplicitAuthHeaderOnly = false
				next.pendingExplicitAuthArray = pendingAuthArrayState{}
			}
		default:
			headerOnly, nextArr := detectPendingExplicitAuthHeaderAndArrayState(rawTail, clean, eolBytes)
			if !headerOnly && !nextArr.active && nextArr.headerMode == pendingAuthHeaderNone {
				switch {
				case entryExplicitAuthArray.headerMode == pendingAuthHeaderDirectToken && isStandaloneOpenBracketLine(line):
					nextArr = pendingAuthArrayState{headerMode: pendingAuthHeaderDirectTokenArray}
				case entryExplicitAuthArray.headerMode == pendingAuthHeaderDirectTokenArray:
					if _, stayActive := collectDirectTokenJSONArrayElemSpans(line, 0); stayActive {
						nextArr = pendingAuthArrayState{headerMode: pendingAuthHeaderDirectTokenArray}
					}
				case entryExplicitAuthHeaderOnly || entryExplicitAuthArray.headerMode != pendingAuthHeaderNone:
					contTail := rawTail
					if rawTail != line {
						contTail = clean
					}
					if contArr, ok := detectContinuationAuthArrayFromPendingHeader(contTail, clean, eolBytes, entryExplicitAuthHeaderOnly, entryExplicitAuthArray.headerMode); ok {
						nextArr = contArr
					}
				case entryExplicitAuthArray.active:
					elemTail := rawTail
					if rawTail != line {
						elemTail = clean
					}
					if commaEnd, matchedCand, latchedQuoteBS, ok := matchPendingExplicitAuthArrayElementLine(elemTail, clean, int(entryExplicitAuthArray.quoteBS)); ok {
						nextDistToDelim := int(entryExplicitAuthArray.distToEOL) + commaEnd
						if nextDistToDelim < maxJSONAuthArrayLookbackBytes {
							nextArr = pendingAuthArrayState{
								active:          true,
								distToLastDelim: uint16(nextDistToDelim),
								distToEOL:       uint16(min(int(entryExplicitAuthArray.distToEOL)+len(matchedCand)+eolBytes, maxJSONAuthArrayLookbackBytes)),
								quoteBS:         int32(latchedQuoteBS),
							}
						}
					}
				}
			}
			next.pendingExplicitAuthHeaderOnly = headerOnly
			next.pendingExplicitAuthArray = nextArr
		}
	}
	switch {
	case next.inPEMKeyBlock:
		next.pendingLogfmtQuoted = false
	case next.pendingQuotedSecret == diagOpenQuoteEscapedLogfmt:
		next.pendingLogfmtQuoted = true
	case step.suppress:
		next.pendingLogfmtQuoted = false
	default:
		next.pendingLogfmtQuoted = computeLineExitLogfmtQuoted(line, entryLogfmt || entry.pendingQuotedSecret == diagOpenQuoteEscapedLogfmt)
	}
	return next
}

type diagCrossStreamLineResult struct {
	clean             string
	next              diagCrossStreamState
	suppress          bool
	continuedPrevFold bool
	deferShortTok     string
	resolvedShortFold bool
	authClosed        bool
	deferAuthTok      string
}

func sanitizeCrossStreamLineDetailed(
	entry diagCrossStreamState,
	line string,
	eolBytes int,
	preparedSecrets, redactedExporterForms []string,
) diagCrossStreamLineResult {
	clean, nextInBlock, nextPendingBearer, nextPendingFold, nextPendingFoldMin, continuedPrevFold, deferShortFold, resolvedShortFold, nextQuotedSecret, nextAuthQuote, nextSecretArray, nextCredContainer, nextNonCredJSON, suppress, _, _, _, authClosed, deferAuthTok, nextFoldExplicit := sanitizePEMLineDetailedWithContainerArrayAuthAndNonCredOpts(
		line,
		entry.inPEMKeyBlock, entry.pendingBearer, entry.pendingBearerFold, entry.pendingBearerFoldMin,
		entry.pendingExplicitBearer, entry.pendingExplicitAuthHeaderOnly, entry.pendingExplicitAuthArray,
		entry.pendingSecretArray, entry.pendingCredContainer, entry.pendingNonCredJSON,
		entry.pendingQuotedSecret, entry.pendingAuthQuote, entry.pendingLogfmtQuoted,
		preparedSecrets, redactedExporterForms, nil,
		false, true, true, true,
	)
	next := stepDiagCrossStreamState(entry, diagLineStep{
		line:         line,
		clean:        clean,
		eolBytes:     eolBytes,
		foldExplicit: nextFoldExplicit,
		suppress:     suppress,
		exit: diagCrossStreamState{
			inPEMKeyBlock:        nextInBlock,
			pendingBearer:        nextPendingBearer,
			pendingBearerFold:    nextPendingFold,
			pendingBearerFoldMin: nextPendingFoldMin,
			pendingQuotedSecret:  nextQuotedSecret,
			pendingAuthQuote:     nextAuthQuote,
			pendingSecretArray:   nextSecretArray,
			pendingCredContainer: nextCredContainer,
			pendingNonCredJSON:   nextNonCredJSON,
		},
	})
	var deferShortTok string
	if !suppress && !nextInBlock && deferShortFold != nil && next.pendingBearerFold {
		tokLen := deferShortFold.end - deferShortFold.start
		if tokLen > 0 && deferShortFold.end == len(line) && len(clean) >= tokLen {
			candTok := line[deferShortFold.start:deferShortFold.end]
			if clean[len(clean)-tokLen:] == candTok {
				deferShortTok = candTok
			}
		}
	}
	return diagCrossStreamLineResult{
		clean:             clean,
		next:              next,
		suppress:          suppress,
		continuedPrevFold: continuedPrevFold,
		deferShortTok:     deferShortTok,
		resolvedShortFold: resolvedShortFold,
		authClosed:        authClosed,
		deferAuthTok:      deferAuthTok,
	}
}

func sanitizeCrossStreamLine(entry diagCrossStreamState, line string, eolBytes int, preparedSecrets, redactedExporterForms []string) (clean string, next diagCrossStreamState, suppress bool) {
	r := sanitizeCrossStreamLineDetailed(entry, line, eolBytes, preparedSecrets, redactedExporterForms)
	return r.clean, r.next, r.suppress
}

func extractSingleLinePreparedSecrets(prepared []string) []string {
	var single []string
	for _, p := range prepared {
		if !strings.ContainsRune(p, '\n') {
			single = append(single, p)
		}
	}
	return single
}

func buildOverlongSpecSanitLines(lines, singlePrepared, redactedExporterForms []string) []string {
	var sanit []string
	for idx, ln := range lines {
		if ln == "" || len(ln) > collectorMaxPendingDiagLineBytes {
			continue
		}
		clean, _, _ := sanitizePEMLineWithExporterID(ln, false, singlePrepared, redactedExporterForms)
		if clean == ln {
			continue
		}
		if sanit == nil {
			sanit = make([]string, len(lines))
		}
		sanit[idx] = clean
	}
	return sanit
}

func isOverlongPatJSONStringNeutral(pat string) bool {
	if pat == "" {
		return false
	}
	if strings.IndexByte(pat, '"') < 0 && strings.IndexByte(pat, '\\') < 0 {
		return true
	}
	if pat[0] == '\\' || pat[0] == '"' {
		return false
	}
	esc := false
	for i := 0; i < len(pat); i++ {
		if esc {
			esc = false
			continue
		}
		switch pat[i] {
		case '\\':
			esc = true
		case '"':
			return false
		}
	}
	return !esc
}

func buildOverlongNonCredBlockPats(preparedSecrets, redactedExporterForms []string) []overlongNonCredBlockPat {
	var pats []overlongNonCredBlockPat
	var seen map[string]struct{}
	add := func(s string) {
		if s == "" || strings.ContainsAny(s, "\r\n") || (!strings.ContainsAny(s, "{[}]\",:") && !strings.HasSuffix(s, `\`)) {
			return
		}
		if seen == nil {
			seen = make(map[string]struct{}, 8)
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		pats = append(pats, overlongNonCredBlockPat{
			pat:           s,
			kmp:           buildStringKMPTable(s),
			stringNeutral: isOverlongPatJSONStringNeutral(s),
		})
	}
	for _, s := range preparedSecrets {
		add(s)
	}
	for _, s := range redactedExporterForms {
		add(s)
	}
	return pats
}

// SetExporterIDRedaction configures literal and encoded forms of exporterID to redact.
func (b *BoundedDiagBuffer) SetExporterIDRedaction(exporterID string) {
	forms := buildExporterIDRedactionForms(exporterID)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.redactedExporterForms = forms
	b.overlongNonCredBlockPats = buildOverlongNonCredBlockPats(b.preparedSecrets, forms)
	b.overlongNonCredBlockKMP = nil
	if len(b.overlongMLSpecs) > 0 {
		singlePrepared := extractSingleLinePreparedSecrets(b.preparedSecrets)
		for i := range b.overlongMLSpecs {
			b.overlongMLSpecs[i].sanitLines = buildOverlongSpecSanitLines(b.overlongMLSpecs[i].lines, singlePrepared, forms)
		}
	}
	if b.postTrunc != nil {
		b.postTrunc.mu.Lock()
		b.postTrunc.redactedExporterForms = forms
		b.postTrunc.overlongNonCredBlockPats = b.overlongNonCredBlockPats
		b.postTrunc.overlongNonCredBlockKMP = nil
		b.postTrunc.mu.Unlock()
	}
}

func buildStringKMPTable(pat string) []int {
	if len(pat) == 0 {
		return nil
	}
	lps := make([]int, len(pat))
	j := 0
	for i := 1; i < len(pat); i++ {
		for j > 0 && pat[i] != pat[j] {
			j = lps[j-1]
		}
		if pat[i] == pat[j] {
			j++
		}
		lps[i] = j
	}
	return lps
}

// SetCredentialRedactions configures credential secrets and extra literals to redact.
func (b *BoundedDiagBuffer) SetCredentialRedactions(creds bigqueryexporter.CredentialsConfig, extraSecrets ...string) {
	b.SetCredentialRedactionsWithFiles(creds, nil, extraSecrets...)
}

// SetCredentialRedactionsWithFiles configures credential secrets, extra
// literals, and credential files (such as an inherited application default
// credentials file, whatever its name) to redact.
func (b *BoundedDiagBuffer) SetCredentialRedactionsWithFiles(creds bigqueryexporter.CredentialsConfig, credentialFiles []string, extraSecrets ...string) {
	b.SetCredentialRedactionsWithFilesAndLiterals(creds, credentialFiles, extraSecrets, nil)
}

// SetCredentialRedactionsWithFilesAndLiterals configures credential secrets,
// credential files, extra secrets (which may be inspected as JSON/PEM or read
// from disk when ending in .json), and plain literals (registered verbatim for
// literal scrubbing without filesystem reads or JSON/PEM parsing).
func (b *BoundedDiagBuffer) SetCredentialRedactionsWithFilesAndLiterals(creds bigqueryexporter.CredentialsConfig, credentialFiles []string, extraSecrets []string, plainLiterals []string) {
	prepared := collectCollectorCredentialSecretsWithFilesAndLiterals(creds, credentialFiles, extraSecrets, plainLiterals)
	singlePrepared := extractSingleLinePreparedSecrets(prepared)
	b.mu.Lock()
	expForms := slices.Clone(b.redactedExporterForms)
	b.mu.Unlock()

	var multiline []string
	maxMLLen := 0
	hasRedactedMarker := false
	hasOmittedMarker := false
	matchesBlankLine := false
	patIDByStr := make(map[string]int)
	var linePats []overlongLinePat
	needKMP := make(map[int]bool)
	var mlSpecs []overlongMultilineSpec

	for _, s := range prepared {
		if strings.ContainsRune(s, '\n') && !strings.Contains(s, "\r\n") {
			multiline = append(multiline, s)
			if len(s) > maxMLLen {
				maxMLLen = len(s)
			}
			if strings.Contains(s, "[REDACTED") || strings.Contains(s, interpolatedExporterPlaceholder) {
				hasRedactedMarker = true
			}
			if strings.Contains(s, "[overlong diagnostic line omitted]") {
				hasOmittedMarker = true
			}
			lastNL := strings.LastIndexByte(s, '\n')
			if s[lastNL+1:] == "" {
				prevNL := strings.LastIndexByte(s[:lastNL], '\n')
				if s[prevNL+1:lastNL] == "" {
					matchesBlankLine = true
				}
			}
			lines := strings.Split(s, "\n")
			if len(lines) >= 2 {
				patIDs := make([]int, len(lines))
				for idx, ln := range lines {
					isOverlongLine := len(ln) > collectorMaxPendingDiagLineBytes
					isEdge := ln != "" && (idx == 0 || idx == len(lines)-1)
					if isOverlongLine || isEdge {
						id, ok := patIDByStr[ln]
						if !ok {
							id = len(linePats)
							patIDByStr[ln] = id
							linePats = append(linePats, overlongLinePat{pat: ln})
						}
						if isOverlongLine || idx == len(lines)-1 {
							linePats[id].wantPrefix = true
						}
						if isOverlongLine || idx == 0 {
							linePats[id].wantSuffix = true
							if len(ln) > maxDroppedPEMTailBytes {
								needKMP[id] = true
							}
						}
						patIDs[idx] = id
					} else {
						patIDs[idx] = -1
					}
				}
				prefixBlock := make([]bool, len(lines))
				seenBlock := false
				for idx, ln := range lines {
					if !seenBlock && (strings.ContainsAny(ln, "{[}]\",:") || strings.HasSuffix(ln, `\`)) {
						seenBlock = true
					}
					prefixBlock[idx] = seenBlock
				}
				mlSpecs = append(mlSpecs, overlongMultilineSpec{
					lines:                 lines,
					sanitLines:            buildOverlongSpecSanitLines(lines, singlePrepared, expForms),
					linePatIDs:            patIDs,
					prefixHasNonCredBlock: prefixBlock,
				})
			}
		}
	}
	for id := range needKMP {
		linePats[id].kmp = buildStringKMPTable(linePats[id].pat)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !slices.Equal(b.redactedExporterForms, expForms) {
		for i := range mlSpecs {
			mlSpecs[i].sanitLines = buildOverlongSpecSanitLines(mlSpecs[i].lines, singlePrepared, b.redactedExporterForms)
		}
	}
	b.preparedSecrets = prepared
	b.multilineSecrets = multiline
	b.maxMultilineSecretLen = maxMLLen
	b.multilineHasRedactedMarker = hasRedactedMarker
	b.multilineHasOmittedMarker = hasOmittedMarker
	b.multilineMatchesBlankLine = matchesBlankLine
	b.overlongLinePats = linePats
	b.overlongLineMatcher = overlongLineMatcherState{}
	b.overlongMLSpecs = mlSpecs
	b.overlongNonCredBlockPats = buildOverlongNonCredBlockPats(prepared, b.redactedExporterForms)
	b.overlongNonCredBlockKMP = nil
	for i := range b.omittedMarkers {
		b.omittedMarkers[i].omittedCross = nil
		b.omittedMarkers[i].preMatched = nil
	}
	b.seedOverlongSegTrackersLocked()
	b.evictMatchDirty = len(multiline) > 0 && len(b.rawLines) > 0
	b.evictSafeBytes = 0
	if b.postTrunc != nil {
		b.postTrunc.mu.Lock()
		b.postTrunc.preparedSecrets = prepared
		b.postTrunc.overlongLinePats = linePats
		b.postTrunc.overlongLineMatcher = overlongLineMatcherState{}
		b.postTrunc.overlongMLSpecs = mlSpecs
		b.postTrunc.overlongNonCredBlockPats = b.overlongNonCredBlockPats
		b.postTrunc.overlongNonCredBlockKMP = nil
		b.postTrunc.mu.Unlock()
	}
}

func (b *BoundedDiagBuffer) canLineCompleteMultilineSecretLocked(rawLine string) bool {
	if len(b.multilineSecrets) == 0 {
		return false
	}
	if b.multilineHasRedactedMarker || b.multilineHasOmittedMarker || b.multilineMatchesBlankLine {
		return true
	}
	if len(b.overlongMLSpecs) != len(b.overlongSegTrackers) {
		return true
	}
	for sIdx, spec := range b.overlongMLSpecs {
		tr := &b.overlongSegTrackers[sIdx]
		L := len(spec.lines)
		if L < 2 || len(tr.valid) != L {
			return true
		}
		last := spec.lines[L-1]
		if last != "" {
			if tr.valid[L-1] && strings.HasPrefix(rawLine, last) {
				return true
			}
			continue
		}
		if L == 2 {
			if strings.HasSuffix(rawLine, spec.lines[0]) {
				return true
			}
		} else if tr.valid[L-2] && rawLine == spec.lines[L-2] {
			return true
		}
	}
	return false
}

func (b *BoundedDiagBuffer) markTruncatedLocked() {
	if !b.truncated && !b.crossStreamOnly && !b.noPostTrunc {
		pt := &BoundedDiagBuffer{
			crossStreamOnly:          true,
			preparedSecrets:          b.preparedSecrets,
			redactedExporterForms:    b.redactedExporterForms,
			overlongNonCredBlockPats: b.overlongNonCredBlockPats,
			overlongLinePats:         b.overlongLinePats,
			overlongMLSpecs:          b.overlongMLSpecs,
		}
		pt.applyCrossStreamStateLocked(b.currentCrossStreamStateLocked())
		b.postTrunc = pt
	}
	b.truncated = true
	b.pending.Reset()
	b.droppingStartedInBlock = false
	b.pendingBearer = false
	b.pendingBearerFold = false
	b.pendingBearerFoldMin = 0
	b.pendingShortFold = nil
	b.pendingAuthFold = nil
	b.pendingExplicitBearer = false
	b.pendingExplicitAuthHeaderOnly = false
	b.pendingExplicitAuthArray = pendingAuthArrayState{}
	b.pendingQuotedSecret = diagOpenQuoteNone
	b.pendingAuthQuote = diagOpenQuoteNone
	b.pendingSecretArray = diagSecretArrayState{}
	b.pendingCredContainer = diagCredContainerState{}
	b.pendingNonCredJSON = diagNonCredJSONState{}
	b.pendingLogfmtQuoted = false
	b.overlongTracker = overlongBearerTracker{}
	b.overlongSpaceTracker = overlongSpaceOnlyTracker{}
	b.overlongQuoteTracker = overlongQuotedSecretTracker{}
	b.overlongNonCredBlockKMP = nil
	b.overlongMatchedNonCredBlock = false
	b.overlongSegTrackers = nil
}

func (b *BoundedDiagBuffer) appendRetainedLineLocked(cleanLine string) bool {
	if b.truncated {
		return false
	}
	if b.retained.Len()+len(cleanLine)+1 > collectorMaxDiagBytes {
		b.markTruncatedLocked()
		b.truncateRetainedOverflowLocked()
		return false
	}
	b.retained.WriteString(cleanLine)
	b.retained.WriteByte('\n')
	return true
}

func (b *BoundedDiagBuffer) appendRawLineLocked(ent diagRawLineEntry) {
	if len(b.rawLines) < cap(b.rawLines) {
		b.rawLines = append(b.rawLines, ent)
		return
	}
	if cap(b.rawLines) > 0 && cap(b.rawLinesBacking) > len(b.rawLines) {
		headOffset := cap(b.rawLinesBacking) - cap(b.rawLines)
		if headOffset > 0 && headOffset <= len(b.rawLinesBacking) {
			n := len(b.rawLines)
			copy(b.rawLinesBacking, b.rawLines)
			clear(b.rawLinesBacking[n:])
			b.rawLines = b.rawLinesBacking[:n]
			b.rawLines = append(b.rawLines, ent)
			return
		}
	}
	b.rawLines = append(b.rawLines, ent)
	b.rawLinesBacking = b.rawLines[:cap(b.rawLines)]
}

func computeFirstLineSafePrefix(
	rawLine string,
	inPEM, pendBearer, pendFold bool,
	pendQuote diagOpenQuoteKind,
	pendLogfmt bool,
	spec0 string,
	preparedSecrets, redactedExporterForms []string,
) (bool, string) {
	if spec0 == "" || len(rawLine) < len(spec0) || !strings.HasSuffix(rawLine, spec0) {
		return false, ""
	}
	rawPrefix := rawLine[:len(rawLine)-len(spec0)]
	if rawPrefix == "" {
		return true, ""
	}
	cleanPrefix, _, _, _, _, _ := sanitizePEMLineWithLogfmtPendingStateAndExtraCredSpans(
		rawPrefix, inPEM, pendBearer, pendFold, pendQuote,
		pendLogfmt || pendQuote == diagOpenQuoteEscapedLogfmt,
		preparedSecrets, redactedExporterForms, nil,
	)
	return true, cleanPrefix
}

func (b *BoundedDiagBuffer) resetOverlongSegTrackersLocked() {
	if b.truncated || len(b.overlongMLSpecs) == 0 {
		b.overlongSegTrackers = nil
		return
	}
	if len(b.overlongSegTrackers) != len(b.overlongMLSpecs) {
		b.overlongSegTrackers = make([]overlongPreSpecTracker, len(b.overlongMLSpecs))
	}
	for i, spec := range b.overlongMLSpecs {
		needLen := len(spec.lines)
		if cap(b.overlongSegTrackers[i].valid) < needLen {
			b.overlongSegTrackers[i].valid = make([]bool, needLen)
			b.overlongSegTrackers[i].active = make([]overlongPreSpecMatch, needLen)
		} else {
			b.overlongSegTrackers[i].valid = b.overlongSegTrackers[i].valid[:needLen]
			b.overlongSegTrackers[i].active = b.overlongSegTrackers[i].active[:needLen]
			clear(b.overlongSegTrackers[i].valid)
			clear(b.overlongSegTrackers[i].active)
		}
	}
}

func (b *BoundedDiagBuffer) advanceOverlongSegTrackersLocked(rawLine string, metaID int32, canCapturePrefix bool) {
	if b.truncated || len(b.overlongMLSpecs) == 0 {
		return
	}
	if len(b.overlongSegTrackers) != len(b.overlongMLSpecs) {
		b.resetOverlongSegTrackersLocked()
	}
	for sIdx, spec := range b.overlongMLSpecs {
		tr := &b.overlongSegTrackers[sIdx]
		L := len(spec.lines)
		if len(tr.valid) != L {
			continue
		}
		for k := L - 1; k >= 2; k-- {
			if tr.valid[k-1] && rawLine == spec.lines[k-1] {
				tr.valid[k] = true
				tr.active[k] = tr.active[k-1]
			} else {
				tr.valid[k] = false
				tr.active[k] = overlongPreSpecMatch{}
			}
		}
		if strings.HasSuffix(rawLine, spec.lines[0]) {
			tr.valid[1] = true
			tr.active[1] = overlongPreSpecMatch{
				firstMetaID:      metaID,
				canCapturePrefix: canCapturePrefix && spec.lines[0] != "",
			}
		} else {
			tr.valid[1] = false
			tr.active[1] = overlongPreSpecMatch{}
		}
	}
}

func (b *BoundedDiagBuffer) captureSafePrefixesBeforeRawDropLocked(entries []diagRawLineEntry) {
	if len(b.overlongSegTrackers) == 0 || len(entries) == 0 {
		return
	}
	for _, ent := range entries {
		if ent.segID != b.curSegID || ent.trimmedTail || ent.suppress || ent.overlapPreserved || ent.collapsedIntoNext || ent.metaID == 0 {
			continue
		}
		for sIdx, spec := range b.overlongMLSpecs {
			if sIdx >= len(b.overlongSegTrackers) {
				break
			}
			tr := &b.overlongSegTrackers[sIdx]
			for k := 1; k < len(tr.valid); k++ {
				if tr.valid[k] && tr.active[k].firstMetaID == ent.metaID && tr.active[k].canCapturePrefix && !tr.active[k].hasSafePrefix {
					hasSafe, safePrefix := computeFirstLineSafePrefix(
						ent.rawLine, ent.inPEM, ent.pendBearer, ent.pendFold, ent.pendQuote, ent.pendLogfmt,
						spec.lines[0], b.preparedSecrets, b.redactedExporterForms,
					)
					tr.active[k].hasSafePrefix = hasSafe
					tr.active[k].safeCleanPrefix = safePrefix
				}
			}
		}
	}
}

func (b *BoundedDiagBuffer) seedOverlongSegTrackersLocked() {
	b.resetOverlongSegTrackersLocked()
	if b.truncated || len(b.overlongMLSpecs) == 0 {
		return
	}
	segStart := 0
	if b.curSegID > 0 && b.curSegID-1 < len(b.omittedMarkers) {
		segStart = b.omittedMarkers[b.curSegID-1].end
	}
	curStart := len(b.rawLines)
	for curStart > 0 && b.rawLines[curStart-1].segID == b.curSegID {
		curStart--
	}
	firstRawStart := b.retained.Len()
	if curStart < len(b.rawLines) && b.rawLines[curStart].cleanStart >= segStart && b.rawLines[curStart].cleanStart <= firstRawStart {
		firstRawStart = b.rawLines[curStart].cleanStart
	}
	if firstRawStart > segStart {
		retainedStr := b.retained.String()
		for _, m := range b.retainedMeta {
			sOff := int(m.cleanStart)
			eOff := int(m.cleanEnd)
			if sOff < segStart {
				continue
			}
			if sOff >= firstRawStart {
				break
			}
			eOff = min(eOff, firstRawStart)
			line := strings.TrimSuffix(retainedStr[sOff:eOff], "\n")
			b.advanceOverlongSegTrackersLocked(line, m.minID, false)
		}
	}
	for i := curStart; i < len(b.rawLines); i++ {
		ent := b.rawLines[i]
		b.advanceOverlongSegTrackersLocked(ent.rawLine, ent.metaID, !ent.trimmedTail && !ent.suppress)
	}
}

func diagResultMatchesAt(cross []overlongLineMatchResult, kFirst, specLen, patID int) bool {
	if patID < 0 {
		return false
	}
	for _, res := range cross {
		switch kFirst {
		case 0:
			if patID < len(res.suffixMask) && res.suffixMask[patID] {
				return true
			}
		case specLen - 1:
			if patID < len(res.prefixMask) && res.prefixMask[patID] {
				return true
			}
		default:
			if patID < len(res.exactMask) && res.exactMask[patID] {
				return true
			}
		}
	}
	return false
}

func computePreMatchedOverlongSpecs(
	rawLines []diagRawLineEntry,
	curSegID int,
	specs []overlongMultilineSpec,
	trackers []overlongPreSpecTracker,
	cross []overlongLineMatchResult,
	preparedSecrets, redactedExporterForms []string,
) [][]diagPreMatchedEntry {
	if len(specs) == 0 || len(cross) == 0 {
		return nil
	}
	curStart := len(rawLines)
	for curStart > 0 && rawLines[curStart-1].segID == curSegID {
		curStart--
	}
	segRaw := rawLines[curStart:]
	var out [][]diagPreMatchedEntry
	for specIdx, spec := range specs {
		L := len(spec.lines)
		var tr *overlongPreSpecTracker
		if specIdx < len(trackers) {
			tr = &trackers[specIdx]
		}
		for kFirst := 1; kFirst < L; kFirst++ {
			if !diagResultMatchesAt(cross, kFirst, L, spec.linePatIDs[kFirst]) {
				continue
			}
			if tr == nil || kFirst >= len(tr.valid) || !tr.valid[kFirst] {
				continue
			}
			act := tr.active[kFirst]
			hasSafe := act.hasSafePrefix
			safePrefix := act.safeCleanPrefix
			if !hasSafe && act.canCapturePrefix && kFirst <= len(segRaw) {
				ent := segRaw[len(segRaw)-kFirst]
				if !ent.trimmedTail && !ent.suppress && !ent.overlapPreserved && !ent.collapsedIntoNext && ent.metaID == act.firstMetaID {
					hasSafe, safePrefix = computeFirstLineSafePrefix(
						ent.rawLine, ent.inPEM, ent.pendBearer, ent.pendFold, ent.pendQuote, ent.pendLogfmt,
						spec.lines[0], preparedSecrets, redactedExporterForms,
					)
				}
			}
			if out == nil {
				out = make([][]diagPreMatchedEntry, len(specs))
			}
			if out[specIdx] == nil {
				out[specIdx] = make([]diagPreMatchedEntry, L)
			}
			out[specIdx][kFirst] = diagPreMatchedEntry{
				matched:         true,
				firstMetaID:     act.firstMetaID,
				hasSafePrefix:   hasSafe,
				safeCleanPrefix: safePrefix,
			}
		}
	}
	return out
}

func (b *BoundedDiagBuffer) appendOmittedMarkerLineLocked(marker string, cross []overlongLineMatchResult, meta diagOmittedRange) {
	preMatched := computePreMatchedOverlongSpecs(
		b.rawLines, b.curSegID, b.overlongMLSpecs, b.overlongSegTrackers, cross,
		b.preparedSecrets, b.redactedExporterForms,
	)
	b.resetOverlongSegTrackersLocked()
	start := b.retained.Len()
	if b.appendRetainedLineLocked(marker) {
		meta.start = start
		meta.end = b.retained.Len()
		meta.exitQuote = b.pendingQuotedSecret
		meta.exitLogfmt = b.pendingLogfmtQuoted
		meta.exitNonCredJSON = b.pendingNonCredJSON
		meta.omittedCross = cross
		meta.preMatched = preMatched
		b.omittedMarkers = append(b.omittedMarkers, meta)
		b.curSegID++
	}
}

func (b *BoundedDiagBuffer) resetOverlongLineMatcherLocked() {
	if len(b.overlongLinePats) == 0 {
		b.overlongLineMatcher = overlongLineMatcherState{}
		return
	}
	n := len(b.overlongLinePats)
	prefixPos := make([]int, n)
	for idx, patInfo := range b.overlongLinePats {
		if !patInfo.wantPrefix {
			prefixPos[idx] = -1
		}
	}
	var nonCredBlockPrefix []bool
	if len(b.overlongSegTrackers) == len(b.overlongMLSpecs) {
		for sIdx, spec := range b.overlongMLSpecs {
			L := len(spec.lines)
			if L < 2 {
				continue
			}
			lastIdx := L - 1
			patID := spec.linePatIDs[lastIdx]
			if patID < 0 || patID >= n || !spec.prefixHasNonCredBlock[lastIdx] {
				continue
			}
			tr := &b.overlongSegTrackers[sIdx]
			if lastIdx < len(tr.valid) && tr.valid[lastIdx] {
				if nonCredBlockPrefix == nil {
					nonCredBlockPrefix = make([]bool, n)
				}
				nonCredBlockPrefix[patID] = true
			}
		}
	}
	b.overlongLineMatcher = overlongLineMatcherState{
		prefixPos:          prefixPos,
		sawExtraAfter:      make([]bool, n),
		kmpPos:             make([]int, n),
		nonCredBlockPrefix: nonCredBlockPrefix,
	}
}

func (b *BoundedDiagBuffer) feedOverlongLineMatcherLocked(data []byte, atEOF bool) int {
	if len(b.overlongLinePats) == 0 {
		return -1
	}
	st := &b.overlongLineMatcher
	if len(st.prefixPos) != len(b.overlongLinePats) {
		b.resetOverlongLineMatcherLocked()
		st = &b.overlongLineMatcher
	}
	mlBlockSplit := -1
	feedChunk := func(chunk []byte, isPendingCR bool) {
		for idx, patInfo := range b.overlongLinePats {
			pat := patInfo.pat
			pos := st.prefixPos[idx]
			if pos >= 0 && !st.sawExtraAfter[idx] {
				remPat := pat[pos:]
				switch {
				case len(remPat) == 0:
					if len(chunk) > 0 {
						st.sawExtraAfter[idx] = true
					}
				case len(chunk) <= len(remPat):
					if string(chunk) == remPat[:len(chunk)] {
						st.prefixPos[idx] = pos + len(chunk)
						if st.prefixPos[idx] == len(pat) && idx < len(st.nonCredBlockPrefix) && st.nonCredBlockPrefix[idx] {
							st.nonCredBlockPrefix[idx] = false
							splitPos := len(chunk)
							if isPendingCR {
								splitPos = 0
							}
							if mlBlockSplit < 0 || splitPos < mlBlockSplit {
								mlBlockSplit = splitPos
							}
						}
					} else {
						st.prefixPos[idx] = -1
					}
				case string(chunk[:len(remPat)]) == remPat:
					st.prefixPos[idx] = len(pat)
					st.sawExtraAfter[idx] = true
					if idx < len(st.nonCredBlockPrefix) && st.nonCredBlockPrefix[idx] {
						st.nonCredBlockPrefix[idx] = false
						splitPos := len(remPat)
						if isPendingCR {
							splitPos = 0
						}
						if mlBlockSplit < 0 || splitPos < mlBlockSplit {
							mlBlockSplit = splitPos
						}
					}
				default:
					st.prefixPos[idx] = -1
				}
			}
			if patInfo.kmp != nil {
				j := st.kmpPos[idx]
				for i := 0; i < len(chunk); {
					if j == 0 {
						rel := bytes.IndexByte(chunk[i:], pat[0])
						if rel < 0 {
							break
						}
						i += rel
					}
					if j < len(pat) && chunk[i] == pat[j] {
						rem := min(len(chunk)-i, len(pat)-j)
						if rem >= 16 && string(chunk[i:i+rem]) == pat[j:j+rem] {
							j += rem
							i += rem
							continue
						}
						if rem >= 16 && chunk[i+1] == chunk[i] && pat[j+1] == pat[j] {
							step := min(repeatedByteRunLen(chunk[i:i+rem]), repeatedStringByteRunLen(pat[j:j+rem]))
							if step > 1 {
								j += step
								i += step
								continue
							}
						}
					}
					ch := chunk[i]
					i++
					if j == len(pat) {
						j = patInfo.kmp[j-1]
					}
					for j > 0 && ch != pat[j] {
						j = patInfo.kmp[j-1]
					}
					if ch == pat[j] {
						j++
					}
				}
				st.kmpPos[idx] = j
			}
		}
	}
	if st.hasPendingCR && len(data) > 0 {
		st.hasPendingCR = false
		feedChunk([]byte{'\r'}, true)
	}
	if !atEOF && len(data) > 0 && data[len(data)-1] == '\r' {
		st.hasPendingCR = true
		data = data[:len(data)-1]
	} else if atEOF && len(data) > 0 && data[len(data)-1] == '\r' {
		data = data[:len(data)-1]
	}
	if len(data) > 0 {
		feedChunk(data, false)
	}
	return mlBlockSplit
}

func (b *BoundedDiagBuffer) finishOverlongLineMatcherLocked(tailStr string) []overlongLineMatchResult {
	if len(b.overlongLinePats) == 0 {
		return nil
	}
	n := len(b.overlongLinePats)
	res := overlongLineMatchResult{
		exactMask:  make([]bool, n),
		prefixMask: make([]bool, n),
		suffixMask: make([]bool, n),
	}
	anyHit := false
	st := &b.overlongLineMatcher
	for idx, patInfo := range b.overlongLinePats {
		exactHit := false
		if patInfo.wantPrefix && idx < len(st.prefixPos) && st.prefixPos[idx] == len(patInfo.pat) {
			res.prefixMask[idx] = true
			anyHit = true
			if !st.sawExtraAfter[idx] {
				res.exactMask[idx] = true
				exactHit = true
			}
		}
		if patInfo.wantSuffix {
			switch {
			case exactHit:
				res.suffixMask[idx] = true
				anyHit = true
			case patInfo.kmp != nil:
				if idx < len(st.kmpPos) && st.kmpPos[idx] == len(patInfo.pat) {
					res.suffixMask[idx] = true
					anyHit = true
				}
			case len(patInfo.pat) <= len(tailStr) && strings.HasSuffix(tailStr, patInfo.pat):
				res.suffixMask[idx] = true
				anyHit = true
			}
		}
	}
	b.overlongLineMatcher = overlongLineMatcherState{}
	if !anyHit {
		return nil
	}
	return []overlongLineMatchResult{res}
}

func (b *BoundedDiagBuffer) initOverlongQuoteTrackerLocked(pendingBytes, chunk []byte) {
	b.overlongQuoteTracker = overlongQuotedSecretTracker{}
	startQuote := b.pendingQuotedSecret
	startAuthQuote := b.pendingAuthQuote
	startSecretArray := b.pendingSecretArray
	startLogfmt := b.pendingLogfmtQuoted || startQuote == diagOpenQuoteEscapedLogfmt || startAuthQuote == diagOpenQuoteEscapedLogfmt || startSecretArray.kind == diagOpenQuoteEscapedLogfmt
	startCredContainer := b.pendingCredContainer
	startNonCredJSON := b.pendingNonCredJSON
	if !b.inPEMKeyBlock {
		headLen := min(len(pendingBytes)+len(chunk), overlongFreshPrefixBytes)
		headBuf := make([]byte, 0, headLen)
		takePending := min(len(pendingBytes), headLen)
		headBuf = append(headBuf, pendingBytes[:takePending]...)
		if takeChunk := headLen - takePending; takeChunk > 0 {
			headBuf = append(headBuf, chunk[:takeChunk]...)
		}
		if isFreshOverlongDiagRecordPrefix(string(headBuf)) {
			startQuote = diagOpenQuoteNone
			startAuthQuote = diagOpenQuoteNone
			startLogfmt = false
			startSecretArray = diagSecretArrayState{}
			startCredContainer = diagCredContainerState{}
			startNonCredJSON = diagNonCredJSONState{}
			b.pendingAuthFold = nil
		}
	}
	b.overlongQuoteTracker.resetWithContainerAndNonCredJSONState(startQuote, startLogfmt, startSecretArray, startCredContainer, startNonCredJSON)
	b.overlongQuoteTracker.passivePlainAuthOpen = true
	b.overlongQuoteTracker.passiveEscAuthOpen = true
	b.overlongQuoteTracker.authOpenQuote = startAuthQuote
	if startQuote == diagOpenQuoteNone && !startCredContainer.active && startAuthQuote.active() {
		if startAuthQuote == diagOpenQuoteEscapedLogfmt {
			b.overlongQuoteTracker.logfmtPhase = logfmtOuterPendingCloseQuote
		} else {
			b.overlongQuoteTracker.logfmtPhase = logfmtOuterInvalid
		}
	}
	if (startQuote == diagOpenQuotePlain || startAuthQuote == diagOpenQuotePlain) &&
		b.overlongQuoteTracker.nonCredJSON.active && !b.overlongQuoteTracker.nonCredJSON.inString {
		b.overlongQuoteTracker.nonCredJSON.inString = true
		b.overlongQuoteTracker.nonCredJSON.esc = false
		b.overlongQuoteTracker.nonCredStrOpenPos = -2
		if b.overlongQuoteTracker.nonCredJSON.phase == diagNonCredPhaseExpectKeyOrClose ||
			b.overlongQuoteTracker.nonCredJSON.phase == diagNonCredPhaseExpectKey {
			b.overlongQuoteTracker.nonCredKeySawEsc = true
		}
		if startQuote == diagOpenQuotePlain && !startCredContainer.active &&
			startSecretArray.active() && !startSecretArray.isEscaped() && startSecretArray.topFrame() == diagJSONFrameSecretObj &&
			b.overlongQuoteTracker.nonCredJSON.topEffCred() && b.overlongQuoteTracker.logfmtPhase == logfmtOuterInvalid {
			b.overlongQuoteTracker.logfmtQuoteInvalid = true
			b.overlongQuoteTracker.logfmtPhase = logfmtOuterExpectSpaceOrKey
		}
	}
}

func appendRollingDiagTail(prev string, data []byte, maxBytes int) string {
	if len(data) >= maxBytes {
		return string(data[len(data)-maxBytes:])
	}
	if len(prev)+len(data) <= maxBytes {
		return prev + string(data)
	}
	keepPrev := maxBytes - len(data)
	return prev[len(prev)-keepPrev:] + string(data)
}

func containsNonSpaceDiagByte(data []byte) bool {
	for _, c := range data {
		if !isHorizontalOrVerticalSpace(c) && c != '\r' {
			return true
		}
	}
	return false
}

func hasPEMDashRun(priorTail string, data []byte) bool {
	if strings.Contains(priorTail, "-----") || bytes.Contains(data, []byte("-----")) {
		return true
	}
	trail := 0
	for i := len(priorTail) - 1; i >= 0 && trail < 4 && priorTail[i] == '-'; i-- {
		trail++
	}
	if trail == 0 {
		return false
	}
	lead := 0
	for i := 0; i < len(data) && lead < 4 && data[i] == '-'; i++ {
		lead++
	}
	return trail+lead >= 5
}

func updatePEMStateForDroppedBytes(curInBlock bool, priorTail string, data []byte) (nextInBlock bool, sawPEM bool, nextTail string) {
	if !hasPEMDashRun(priorTail, data) {
		return curInBlock, false, appendRollingDiagTail(priorTail, data, maxDroppedPEMTailBytes)
	}
	scan := priorTail + string(data)
	pos := 0
	for pos < len(scan) {
		if curInBlock {
			endLoc := reDiagPEMEnd.FindStringIndex(scan[pos:])
			if endLoc == nil {
				break
			}
			pos += endLoc[1]
			curInBlock = false
			sawPEM = true
			continue
		}
		beginLoc := reDiagPEMBegin.FindStringIndex(scan[pos:])
		if beginLoc == nil {
			break
		}
		pos += beginLoc[1]
		curInBlock = true
		sawPEM = true
	}
	rem := scan[pos:]
	if len(rem) > maxDroppedPEMTailBytes {
		rem = rem[len(rem)-maxDroppedPEMTailBytes:]
	}
	return curInBlock, sawPEM, rem
}

func collectPEMLineSpans(line string) (spans []diagSpan, nextInBlock bool) {
	if !strings.Contains(line, "-----") {
		return nil, false
	}
	pos := 0
	for pos < len(line) {
		beginLoc := reDiagPEMBegin.FindStringIndex(line[pos:])
		if beginLoc == nil {
			break
		}
		beginIdx := pos + beginLoc[0]
		afterBegin := pos + beginLoc[1]
		endLoc := reDiagPEMEnd.FindStringIndex(line[afterBegin:])
		if endLoc == nil {
			spans = append(spans, diagSpan{start: beginIdx, end: len(line), kind: diagSpanPEM, repl: "[REDACTED_PRIVATE_KEY]"})
			return spans, true
		}
		endIdx := afterBegin + endLoc[1]
		spans = append(spans, diagSpan{start: beginIdx, end: endIdx, kind: diagSpanPEM, repl: "[REDACTED_PRIVATE_KEY]"})
		pos = endIdx
	}
	return spans, false
}

func sanitizePEMLineWithExporterID(
	line string,
	inBlock bool,
	secrets []string,
	redactedExporterForms []string,
) (clean string, nextInBlock bool, suppress bool) {
	clean, nextInBlock, _, _, suppress = sanitizePEMLineWithPendingState(line, inBlock, false, false, secrets, redactedExporterForms)
	return clean, nextInBlock, suppress
}

func (b *BoundedDiagBuffer) resetOverlongNonCredBlockMatcherLocked() {
	if len(b.overlongNonCredBlockPats) == 0 {
		b.overlongNonCredBlockKMP = nil
		return
	}
	if cap(b.overlongNonCredBlockKMP) >= len(b.overlongNonCredBlockPats) {
		b.overlongNonCredBlockKMP = b.overlongNonCredBlockKMP[:len(b.overlongNonCredBlockPats)]
		clear(b.overlongNonCredBlockKMP)
	} else {
		b.overlongNonCredBlockKMP = make([]int, len(b.overlongNonCredBlockPats))
	}
}

func (b *BoundedDiagBuffer) advanceOverlongNonCredBlockKMPLocked(data []byte) {
	if len(data) == 0 {
		return
	}
	basePos := b.overlongQuoteTracker.lineBytePos
	b.overlongQuoteTracker.lineBytePos = basePos + int64(len(data))
	if len(b.overlongNonCredBlockPats) == 0 {
		return
	}
	if len(b.overlongNonCredBlockKMP) != len(b.overlongNonCredBlockPats) {
		b.resetOverlongNonCredBlockMatcherLocked()
	}
	for idx, patInfo := range b.overlongNonCredBlockPats {
		pat := patInfo.pat
		j := b.overlongNonCredBlockKMP[idx]
		for i := 0; i < len(data); {
			if j == 0 {
				rel := bytes.IndexByte(data[i:], pat[0])
				if rel < 0 {
					break
				}
				i += rel
			}
			ch := data[i]
			for j > 0 && ch != pat[j] {
				j = patInfo.kmp[j-1]
			}
			if ch == pat[j] {
				j++
				if j == len(pat) {
					matchStartPos := basePos + int64(i+1) - int64(len(pat))
					if !patInfo.stringNeutral || !b.overlongQuoteTracker.isStrictlyInsideNonCredString(matchStartPos) {
						b.overlongMatchedNonCredBlock = true
						b.overlongQuoteTracker.disableNonCredJSONMidLine()
					}
					j = patInfo.kmp[j-1]
				}
			}
			i++
		}
		b.overlongNonCredBlockKMP[idx] = j
	}
}

func (b *BoundedDiagBuffer) feedOverlongQuoteTrackerWithNonCredBlockLocked(data []byte) {
	if len(data) == 0 {
		return
	}
	if len(b.overlongNonCredBlockPats) == 0 {
		b.overlongQuoteTracker.feed(data)
		return
	}
	if len(b.overlongNonCredBlockKMP) != len(b.overlongNonCredBlockPats) {
		b.resetOverlongNonCredBlockMatcherLocked()
	}
	fed := 0
	pats := b.overlongNonCredBlockPats
	kmpState := b.overlongNonCredBlockKMP
	for i := 0; i < len(data); {
		allZero := true
		for idx := range kmpState {
			if kmpState[idx] != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			nearest := -1
			for idx := range pats {
				if rel := bytes.IndexByte(data[i:], pats[idx].pat[0]); rel >= 0 && (nearest < 0 || rel < nearest) {
					nearest = rel
					if nearest == 0 {
						break
					}
				}
			}
			if nearest < 0 {
				break
			}
			i += nearest
		}
		ch := data[i]
		for idx := range pats {
			pat := pats[idx].pat
			j := kmpState[idx]
			for j > 0 && ch != pat[j] {
				j = pats[idx].kmp[j-1]
			}
			if ch == pat[j] {
				j++
				if j == len(pat) {
					if i+1 > fed {
						b.overlongQuoteTracker.feed(data[fed : i+1])
						fed = i + 1
					}
					matchStartPos := b.overlongQuoteTracker.lineBytePos - int64(len(pat))
					if !pats[idx].stringNeutral || !b.overlongQuoteTracker.isStrictlyInsideNonCredString(matchStartPos) {
						b.overlongMatchedNonCredBlock = true
						b.overlongQuoteTracker.disableNonCredJSONMidLine()
					}
					j = pats[idx].kmp[j-1]
				}
			}
			kmpState[idx] = j
		}
		i++
	}
	if fed < len(data) {
		b.overlongQuoteTracker.feed(data[fed:])
	}
}

func (b *BoundedDiagBuffer) feedDroppedTrackersLocked(data []byte, atEOF bool) (sawPEM bool) {
	mlBlockSplit := b.feedOverlongLineMatcherLocked(data, atEOF)
	b.overlongSpaceTracker.feed(data)
	if mlBlockSplit >= 0 {
		var sawA, sawB bool
		if mlBlockSplit > 0 {
			sawA = b.feedDroppedPEMAndQuoteTrackersLocked(data[:mlBlockSplit], false)
		}
		b.overlongMatchedNonCredBlock = true
		b.overlongQuoteTracker.disableNonCredJSONMidLine()
		if mlBlockSplit < len(data) || atEOF {
			sawB = b.feedDroppedPEMAndQuoteTrackersLocked(data[mlBlockSplit:], atEOF)
		}
		return sawA || sawB
	}
	return b.feedDroppedPEMAndQuoteTrackersLocked(data, atEOF)
}

func updatePEMEndSawForDroppedBytes(priorTail string, data []byte) (sawEnd bool, nextTail string) {
	if !hasPEMDashRun(priorTail, data) {
		return false, appendRollingDiagTail(priorTail, data, maxDroppedPEMTailBytes)
	}
	scan := priorTail + string(data)
	if reDiagPEMEnd.MatchString(scan) {
		sawEnd = true
	}
	if len(scan) > maxDroppedPEMTailBytes {
		scan = scan[len(scan)-maxDroppedPEMTailBytes:]
	}
	return sawEnd, scan
}

func (b *BoundedDiagBuffer) feedDroppedPEMAndQuoteTrackersLocked(data []byte, atEOF bool) (sawPEM bool) {
	priorInBlock := b.inPEMKeyBlock
	priorPEMTail := b.droppedPEMTail
	nextInBlock, saw, nextPEMTail := updatePEMStateForDroppedBytes(priorInBlock, priorPEMTail, data)
	b.inPEMKeyBlock = nextInBlock
	b.droppedPEMTail = nextPEMTail
	if !b.crossStreamOnly && !priorInBlock {
		sawEnd, nextEndTail := updatePEMEndSawForDroppedBytes(b.droppedPEMEndTail, data)
		b.droppedPEMEndTail = nextEndTail
		b.droppedLineSawPEMEnd = b.droppedLineSawPEMEnd || sawEnd
	}
	if !priorInBlock && !saw {
		b.feedOverlongQuoteTrackerWithNonCredBlockLocked(data)
		b.overlongTracker.feed(data, atEOF)
		return false
	}
	scan := priorPEMTail + string(data)
	pos := 0
	curIn := priorInBlock
	lastPost := 0
	kmpFed := 0
	didResetBearer := false
	for pos < len(scan) {
		if curIn {
			endLoc := reDiagPEMEnd.FindStringIndex(scan[pos:])
			if endLoc == nil {
				break
			}
			pos += endLoc[1]
			curIn = false
			b.overlongTracker.resetAfterMidLinePEM()
			didResetBearer = true
			lastPost = max(0, pos-len(priorPEMTail))
			if lastPost > kmpFed {
				b.overlongQuoteTracker.scanSkippedPEMBytesForNonCredQuote(data[kmpFed:lastPost])
				b.advanceOverlongNonCredBlockKMPLocked(data[kmpFed:lastPost])
				kmpFed = lastPost
			}
			b.overlongQuoteTracker.hasPrevByte = true
			b.overlongQuoteTracker.prevByte = '-'
			continue
		}
		beginLoc := reDiagPEMBegin.FindStringIndex(scan[pos:])
		if beginLoc == nil {
			break
		}
		segEndInScan := pos + beginLoc[0]
		rawStart := max(0, pos-len(priorPEMTail))
		rawEnd := max(0, segEndInScan-len(priorPEMTail))
		if rawEnd > kmpFed {
			b.feedOverlongQuoteTrackerWithNonCredBlockLocked(data[kmpFed:rawEnd])
			kmpFed = rawEnd
		}
		if rawEnd > rawStart {
			b.overlongTracker.feedBeforeMidLinePEM(data[rawStart:rawEnd])
		} else {
			b.overlongTracker.feedBeforeMidLinePEM(nil)
		}
		pos += beginLoc[1]
		curIn = true
		b.overlongQuoteTracker.invalidateLogfmt()
	}
	if !curIn {
		if !didResetBearer {
			b.overlongTracker.resetAfterMidLinePEM()
		}
		if lastPost > kmpFed {
			b.advanceOverlongNonCredBlockKMPLocked(data[kmpFed:lastPost])
			kmpFed = lastPost
		}
		if lastPost < len(data) {
			if kmpFed < len(data) {
				b.feedOverlongQuoteTrackerWithNonCredBlockLocked(data[kmpFed:])
			}
			b.overlongTracker.feed(data[lastPost:], atEOF)
		} else if atEOF {
			b.overlongTracker.feed(nil, true)
		}
	} else {
		if kmpFed < len(data) {
			b.overlongQuoteTracker.scanSkippedPEMBytesForNonCredQuote(data[kmpFed:])
			b.advanceOverlongNonCredBlockKMPLocked(data[kmpFed:])
		}
		b.overlongTracker.resetAfterMidLinePEM()
	}
	return saw
}

func pendingBearerDisarmedByLiteralOrExporter(rawTail string, preparedSecrets, redactedExporterForms []string) bool {
	if !containsASCIIFold(rawTail, "bearer") {
		return false
	}
	m := reDiagPendingBearerLine.FindStringSubmatchIndex(rawTail)
	if len(m) < 4 {
		return false
	}
	bStart, bEnd := m[2], m[3]
	for _, sp := range collectLiteralSecretSpans(rawTail, preparedSecrets) {
		if overlappingSpanDisarmsPendingBearer(rawTail, bStart, bEnd, sp) {
			return true
		}
	}
	for _, sp := range collectExporterIDSpans(rawTail, redactedExporterForms) {
		if overlappingSpanDisarmsPendingBearer(rawTail, bStart, bEnd, sp) {
			return true
		}
	}
	return false
}

type overlongLineExitInput struct {
	entry                   diagCrossStreamState
	omitLineStartedInBlock  bool
	nonSpace                bool
	sawPEM                  bool
	tailStr                 string
	overlongTracker         overlongBearerTracker
	spaceTracker            overlongSpaceOnlyTracker
	quoteTracker            overlongQuotedSecretTracker
	nonCredBlockedByLiteral bool
	preparedSecrets         []string
	redactedExporterForms   []string
}

type overlongLineExitOutput struct {
	next                  diagCrossStreamState
	resolveShortFold      bool
	keepShortFold         bool
	authClosed            bool
	closedEntryAuthQuotes uint8
}

func computeOverlongLineExitState(in overlongLineExitInput) overlongLineExitOutput {
	overlongHTTPAuthActive := in.quoteTracker.httpAuthPhase == overlongHTTPAuthActive
	in.quoteTracker.finishLine()
	if in.nonCredBlockedByLiteral {
		in.quoteTracker.nonCredJSON.reset()
	}
	entry := in.entry
	entryExplicitBearer := entry.pendingExplicitBearer
	entryExplicitAuthHeaderOnly := entry.pendingExplicitAuthHeaderOnly
	entryExplicitAuthArray := entry.pendingExplicitAuthArray
	bearerSepOnly, jsonEscWSOnly := in.spaceTracker.status()
	foldOK := in.overlongTracker.foldEligible()
	foldExplicit := in.overlongTracker.foldExplicit()
	startFoldCompleted := in.overlongTracker.startFoldCompletedEligible()
	activeStartFold, startFoldRemMin := in.overlongTracker.activeShortStartFoldRemaining()
	trailingShortBearer, trailingShortBearerMin := in.overlongTracker.activeTrailingShortBearerMin()
	trailingShortExplicit := in.overlongTracker.activeTrailingShortBearerExplicit()
	streamPendingOK := in.overlongTracker.pendingBearerEligible()
	explicitPendingOK := in.overlongTracker.explicitPendingBearerEligible()
	explicitAuthHeaderOnlyOK := in.overlongTracker.explicitAuthHeaderOnlyEligible()
	survivingQuote := in.quoteTracker.quote()
	survivingAuthQuote := in.quoteTracker.authOpenQuote
	survivingAuthClosed := in.quoteTracker.authQuoteClosed
	closedEntryAuthQuotes := in.quoteTracker.closedEntryAuthQuotes
	survivingSecretArray := in.quoteTracker.secretArray()
	survivingCredContainer := in.quoteTracker.credContainer
	survivingNonCredJSON := in.quoteTracker.nonCredJSON
	closedByLogfmtTail := in.quoteTracker.closedByLogfmtTail
	overlongExitLogfmt := in.quoteTracker.exitLogfmtQuoted

	next := entry
	applyOverlongQuoteExit := func(nextQuote diagOpenQuoteKind) {
		switch {
		case survivingCredContainer.active:
			next.pendingQuotedSecret = diagOpenQuoteNone
			next.pendingLogfmtQuoted = false
		case survivingQuote != diagOpenQuoteNone:
			next.pendingQuotedSecret = survivingQuote
			next.pendingLogfmtQuoted = survivingQuote == diagOpenQuoteEscapedLogfmt || overlongExitLogfmt
		case closedByLogfmtTail:
			next.pendingQuotedSecret = diagOpenQuoteNone
			next.pendingLogfmtQuoted = false
		default:
			next.pendingQuotedSecret = nextQuote
			next.pendingLogfmtQuoted = overlongExitLogfmt || nextQuote == diagOpenQuoteEscapedLogfmt
		}
	}

	resolveShortFold := false
	keepShortFold := false
	switch {
	case next.inPEMKeyBlock:
		resolveShortFold = startFoldCompleted
		next.pendingBearer = false
		next.pendingBearerFold = false
		next.pendingBearerFoldMin = 0
		next.pendingExplicitBearer = false
		next.pendingExplicitAuthHeaderOnly = false
		next.pendingExplicitAuthArray = pendingAuthArrayState{}
		next.pendingCredContainer = survivingCredContainer
		if survivingNonCredJSON.active && survivingNonCredJSON.inString &&
			!survivingCredContainer.active &&
			!survivingSecretArray.isEscapedLogfmt() &&
			survivingQuote != diagOpenQuoteEscapedLogfmt &&
			survivingAuthQuote != diagOpenQuoteEscapedLogfmt &&
			!closedByLogfmtTail {
			next.pendingNonCredJSON = survivingNonCredJSON
		} else {
			next.pendingNonCredJSON = diagNonCredJSONState{}
		}
		if survivingCredContainer.active {
			next.pendingSecretArray = diagSecretArrayState{}
			next.pendingQuotedSecret = diagOpenQuoteNone
			next.pendingAuthQuote = diagOpenQuoteNone
			next.pendingLogfmtQuoted = false
		} else {
			next.pendingSecretArray = survivingSecretArray
			next.pendingQuotedSecret = survivingQuote
			next.pendingAuthQuote = survivingAuthQuote
			next.pendingLogfmtQuoted = survivingQuote == diagOpenQuoteEscapedLogfmt || survivingAuthQuote == diagOpenQuoteEscapedLogfmt
		}
	case !in.nonSpace && !in.sawPEM:
		next.pendingBearerFold = false
		next.pendingBearerFoldMin = 0
		if next.pendingExplicitAuthArray.active {
			next.pendingExplicitAuthArray.distToEOL = maxJSONAuthArrayLookbackBytes
		}
	case !in.sawPEM && survivingQuote == diagOpenQuoteNone && !survivingCredContainer.active && !closedByLogfmtTail && (bearerSepOnly || jsonEscWSOnly):
		next.pendingBearerFold = false
		next.pendingBearerFoldMin = 0
		next.pendingSecretArray = survivingSecretArray
		next.pendingCredContainer = diagCredContainerState{}
		next.pendingAuthQuote = survivingAuthQuote
		if !next.pendingSecretArray.isEscapedLogfmt() &&
			next.pendingAuthQuote != diagOpenQuoteEscapedLogfmt {
			next.pendingNonCredJSON = survivingNonCredJSON
		} else {
			next.pendingNonCredJSON = diagNonCredJSONState{}
		}
		if next.pendingBearer && bearerSepOnly {
			next.pendingExplicitAuthHeaderOnly = false
			next.pendingExplicitAuthArray = pendingAuthArrayState{}
		} else {
			next.pendingBearer = false
			next.pendingExplicitBearer = false
			if jsonEscWSOnly {
				switch {
				case next.pendingExplicitAuthArray.active && next.pendingExplicitAuthArray.quoteBS != 0:
					if next.pendingExplicitAuthArray.quoteBS == -1 {
						next.pendingExplicitAuthArray.quoteBS = -2
					}
					next.pendingExplicitAuthArray.distToEOL = maxJSONAuthArrayLookbackBytes
				case next.pendingExplicitAuthHeaderOnly ||
					next.pendingExplicitAuthArray.headerMode == pendingAuthHeaderAfterBlank ||
					next.pendingExplicitAuthArray.headerMode == pendingAuthHeaderQuotedOnly ||
					next.pendingExplicitAuthArray.headerMode == pendingAuthHeaderEscapedOnly:
					next.pendingExplicitAuthHeaderOnly = false
					next.pendingExplicitAuthArray = pendingAuthArrayState{headerMode: pendingAuthHeaderEscapedOnly}
				default:
					next.pendingExplicitAuthHeaderOnly = false
					next.pendingExplicitAuthArray = pendingAuthArrayState{}
				}
			} else {
				next.pendingExplicitAuthHeaderOnly = false
				next.pendingExplicitAuthArray = pendingAuthArrayState{}
			}
		}
	case foldOK:
		resolveShortFold = startFoldCompleted
		next.pendingBearer = false
		next.pendingBearerFold = true
		next.pendingBearerFoldMin = 0
		next.pendingExplicitBearer = foldExplicit
		next.pendingExplicitAuthHeaderOnly = false
		next.pendingExplicitAuthArray = pendingAuthArrayState{}
		if survivingCredContainer.active {
			next.pendingSecretArray = diagSecretArrayState{}
		} else {
			next.pendingSecretArray = survivingSecretArray
		}
		next.pendingCredContainer = survivingCredContainer
		nextQuote := diagOpenQuoteNone
		nextAuthQuote := diagOpenQuoteNone
		var nextSecretArray diagSecretArrayState
		var nextCredContainer diagCredContainerState
		var nextNonCredJSON diagNonCredJSONState
		var nonPEMTailFold string
		pemExitedFold := false
		if survivingQuote == diagOpenQuoteNone && !survivingSecretArray.active() && !survivingCredContainer.active && !closedByLogfmtTail {
			nonPEMTailFold = rawNonPEMTail(in.tailStr)
			pemExitedFold = in.sawPEM && len(nonPEMTailFold) < len(in.tailStr)
			_, _, _, _, _, _, _, _, nextQuote, nextAuthQuote, nextSecretArray, nextCredContainer, nextNonCredJSON, _, _, _, _ = sanitizePEMLineWithContainerArrayAuthAndNonCredOpts(
				nonPEMTailFold, false, false, false, 0, false, false, pendingAuthArrayState{},
				diagSecretArrayState{}, diagCredContainerState{}, diagNonCredJSONState{},
				diagOpenQuoteNone, diagOpenQuoteNone, false,
				in.preparedSecrets, in.redactedExporterForms, nil,
				false, pemExitedFold, false, false,
			)
			if pemExitedFold {
				if nextSecretArray.active() || nextSecretArray.hasTopPendingColon() {
					next.pendingSecretArray = nextSecretArray
				}
				if nextCredContainer.active {
					next.pendingCredContainer = nextCredContainer
				}
			}
		}
		if next.pendingCredContainer.active {
			next.pendingQuotedSecret = diagOpenQuoteNone
			next.pendingAuthQuote = diagOpenQuoteNone
			next.pendingNonCredJSON = diagNonCredJSONState{}
			next.pendingLogfmtQuoted = false
		} else {
			applyOverlongQuoteExit(nextQuote)
			if next.pendingQuotedSecret == diagOpenQuoteNone && !next.pendingSecretArray.active() && !closedByLogfmtTail {
				if nextAuthQuote != diagOpenQuoteNone {
					next.pendingAuthQuote = nextAuthQuote
				} else {
					next.pendingAuthQuote = survivingAuthQuote
				}
			} else {
				next.pendingAuthQuote = diagOpenQuoteNone
			}
			switch {
			case next.pendingSecretArray.isEscapedLogfmt() ||
				next.pendingAuthQuote == diagOpenQuoteEscapedLogfmt ||
				closedByLogfmtTail:
				next.pendingNonCredJSON = diagNonCredJSONState{}
			case survivingNonCredJSON.active:
				next.pendingNonCredJSON = survivingNonCredJSON
			case in.omitLineStartedInBlock && pemExitedFold && survivingQuote == diagOpenQuoteNone &&
				(len(nonPEMTailFold) == 0 || (nonPEMTailFold[0] != '{' && nonPEMTailFold[0] != '[')):
				next.pendingNonCredJSON = nextNonCredJSON
			default:
				next.pendingNonCredJSON = diagNonCredJSONState{}
			}
		}
	default:
		switch {
		case startFoldCompleted:
			resolveShortFold = true
		case activeStartFold && survivingQuote == diagOpenQuoteNone:
			keepShortFold = true
		}
		nonPEMTail := rawNonPEMTail(in.tailStr)
		pemExitedOnLine := in.sawPEM && len(nonPEMTail) < len(in.tailStr)
		_, _, nextPending, nextFold, nextFoldMin, _, _, _, nextQuote, nextAuthQuote, nextSecretArray, nextCredContainer, nextNonCredJSON, _, _, _, _, _, _, tailFoldExplicit := sanitizePEMLineDetailedWithContainerArrayAuthAndNonCredOpts(
			nonPEMTail, false, false, false, 0, false, false, pendingAuthArrayState{},
			diagSecretArrayState{}, diagCredContainerState{}, diagNonCredJSONState{},
			diagOpenQuoteNone, diagOpenQuoteNone, false,
			in.preparedSecrets, in.redactedExporterForms, nil,
			false, pemExitedOnLine, false, survivingQuote == diagOpenQuoteNone,
		)
		if !streamPendingOK {
			nextPending = false
		} else if !nextPending && !nextFold {
			if !strings.Contains(strings.ToLower(nonPEMTail), "bearer") ||
				(survivingQuote == diagOpenQuoteNone && !survivingSecretArray.active() && !survivingCredContainer.active &&
					!overlongHTTPAuthActive && !pendingBearerDisarmedByLiteralOrExporter(nonPEMTail, in.preparedSecrets, in.redactedExporterForms)) {
				nextPending = true
			}
		}
		switch {
		case activeStartFold && survivingQuote == diagOpenQuoteNone:
			nextFold = true
			nextFoldMin = startFoldRemMin
		case survivingQuote == diagOpenQuoteNone && trailingShortBearer:
			if !nextFold || trailingShortBearerMin < nextFoldMin {
				nextFoldMin = trailingShortBearerMin
			}
			nextFold = true
		default:
			nextFold = false
			nextFoldMin = 0
		}
		next.pendingBearer = nextPending
		next.pendingBearerFold = nextFold
		next.pendingBearerFoldMin = nextFoldMin
		next.pendingExplicitBearer = (nextPending && (explicitPendingOK || isPendingExplicitBearerHeaderLine(nonPEMTail, nonPEMTail))) ||
			(nextFold && ((activeStartFold && survivingQuote == diagOpenQuoteNone && entryExplicitBearer) ||
				(survivingQuote == diagOpenQuoteNone && ((trailingShortBearer && trailingShortExplicit) || tailFoldExplicit))))
		if survivingCredContainer.active {
			next.pendingSecretArray = diagSecretArrayState{}
		} else {
			next.pendingSecretArray = survivingSecretArray
		}
		next.pendingCredContainer = survivingCredContainer
		if pemExitedOnLine && survivingQuote == diagOpenQuoteNone && !survivingSecretArray.active() && !survivingCredContainer.active && !closedByLogfmtTail {
			if nextSecretArray.active() || nextSecretArray.hasTopPendingColon() {
				next.pendingSecretArray = nextSecretArray
			}
			if nextCredContainer.active {
				next.pendingCredContainer = nextCredContainer
			}
		}
		if !nextPending && !nextFold && nextQuote == diagOpenQuoteNone && !next.pendingSecretArray.active() && !next.pendingCredContainer.active {
			headerOnly, nextArr := detectPendingExplicitAuthHeaderAndArrayState(nonPEMTail, nonPEMTail, 1)
			if !explicitAuthHeaderOnlyOK && !headerOnly && !nextArr.active && nextArr.headerMode == pendingAuthHeaderNone {
				if contArr, ok := in.spaceTracker.authArrayContinuation(in.tailStr, in.sawPEM, entryExplicitAuthHeaderOnly, entryExplicitAuthArray.headerMode); ok {
					nextArr = contArr
				}
			}
			next.pendingExplicitAuthHeaderOnly = explicitAuthHeaderOnlyOK || headerOnly
			if !next.pendingExplicitAuthHeaderOnly {
				next.pendingExplicitAuthArray = nextArr
			} else {
				next.pendingExplicitAuthArray = pendingAuthArrayState{}
			}
		} else {
			next.pendingExplicitAuthHeaderOnly = false
			next.pendingExplicitAuthArray = pendingAuthArrayState{}
		}
		applyOverlongQuoteExit(nextQuote)
		if !next.pendingCredContainer.active && next.pendingQuotedSecret == diagOpenQuoteNone && !next.pendingSecretArray.active() && !closedByLogfmtTail {
			switch {
			case survivingAuthQuote != diagOpenQuoteNone:
				next.pendingAuthQuote = survivingAuthQuote
				if survivingAuthQuote == diagOpenQuoteEscapedLogfmt {
					next.pendingLogfmtQuoted = true
				}
			case (next.pendingBearer || next.pendingBearerFold) && nextAuthQuote != diagOpenQuoteNone:
				next.pendingAuthQuote = nextAuthQuote
				if nextAuthQuote == diagOpenQuoteEscapedLogfmt {
					next.pendingLogfmtQuoted = true
				}
			default:
				next.pendingAuthQuote = diagOpenQuoteNone
			}
		} else {
			next.pendingAuthQuote = diagOpenQuoteNone
		}
		switch {
		case next.pendingCredContainer.active ||
			next.pendingSecretArray.isEscapedLogfmt() ||
			next.pendingAuthQuote == diagOpenQuoteEscapedLogfmt ||
			closedByLogfmtTail:
			next.pendingNonCredJSON = diagNonCredJSONState{}
		case survivingNonCredJSON.active:
			next.pendingNonCredJSON = survivingNonCredJSON
		case in.omitLineStartedInBlock && pemExitedOnLine && survivingQuote == diagOpenQuoteNone &&
			(len(nonPEMTail) == 0 || (nonPEMTail[0] != '{' && nonPEMTail[0] != '[')):
			next.pendingNonCredJSON = nextNonCredJSON
		default:
			next.pendingNonCredJSON = diagNonCredJSONState{}
		}
	}
	return overlongLineExitOutput{
		next:                  next,
		resolveShortFold:      resolveShortFold,
		keepShortFold:         keepShortFold,
		authClosed:            survivingAuthClosed,
		closedEntryAuthQuotes: closedEntryAuthQuotes,
	}
}

func (b *BoundedDiagBuffer) overlongNonCredBlockedLocked(crossMatches []overlongLineMatchResult) bool {
	if b.overlongMatchedNonCredBlock {
		return true
	}
	if len(crossMatches) == 0 {
		return false
	}
	cm := crossMatches[0]
	for idx, patInfo := range b.overlongLinePats {
		if (idx < len(cm.exactMask) && cm.exactMask[idx]) ||
			(idx < len(cm.prefixMask) && cm.prefixMask[idx]) ||
			(idx < len(cm.suffixMask) && cm.suffixMask[idx]) {
			if strings.ContainsAny(patInfo.pat, "{[}]\",:") || strings.HasSuffix(patInfo.pat, `\`) {
				return true
			}
		}
	}
	if len(b.overlongSegTrackers) == len(b.overlongMLSpecs) {
		for sIdx, spec := range b.overlongMLSpecs {
			tr := &b.overlongSegTrackers[sIdx]
			L := len(spec.lines)
			for kFirst := 1; kFirst < L; kFirst++ {
				if kFirst < len(spec.prefixHasNonCredBlock) && spec.prefixHasNonCredBlock[kFirst] &&
					kFirst < len(tr.valid) && tr.valid[kFirst] &&
					diagResultMatchesAt(crossMatches, kFirst, L, spec.linePatIDs[kFirst]) {
					return true
				}
			}
		}
	}
	return false
}

func (b *BoundedDiagBuffer) finishOverlongLineLocked(omitLineStartedInBlock, nonSpace, sawPEM bool, tailStr string) {
	crossMatches := b.finishOverlongLineMatcherLocked(tailStr)
	nonCredBlockedByLiteral := b.overlongNonCredBlockedLocked(crossMatches)
	out := computeOverlongLineExitState(overlongLineExitInput{
		entry:                   b.currentCrossStreamStateLocked(),
		omitLineStartedInBlock:  omitLineStartedInBlock,
		nonSpace:                nonSpace,
		sawPEM:                  sawPEM,
		tailStr:                 tailStr,
		overlongTracker:         b.overlongTracker,
		spaceTracker:            b.overlongSpaceTracker,
		quoteTracker:            b.overlongQuoteTracker,
		nonCredBlockedByLiteral: nonCredBlockedByLiteral,
		preparedSecrets:         b.preparedSecrets,
		redactedExporterForms:   b.redactedExporterForms,
	})
	sawPEMEnd := b.droppedLineSawPEMEnd
	entryInPEM := omitLineStartedInBlock
	if b.droppingLine {
		entryInPEM = b.droppingStartedInBlock
	}
	bearerSepOnly, _ := b.overlongSpaceTracker.status()
	b.droppingLine = false
	b.droppingStartedInBlock = false
	b.droppingSawNonSpace = false
	b.droppedLineSawPEM = false
	b.droppedLineSawPEMEnd = false
	b.droppedPEMTail = ""
	b.droppedPEMEndTail = ""
	b.droppedTail = ""
	b.overlongTracker = overlongBearerTracker{}
	b.overlongQuoteTracker = overlongQuotedSecretTracker{}
	b.overlongSpaceTracker = overlongSpaceOnlyTracker{}
	b.overlongMatchedNonCredBlock = false
	b.overlongNonCredBlockKMP = nil
	b.applyCrossStreamStateLocked(out.next)

	if b.crossStreamOnly {
		return
	}
	if out.authClosed {
		b.resolvePendingAuthFoldLocked()
	} else if out.next.pendingAuthQuote == diagOpenQuoteNone {
		b.pendingAuthFold = nil
	}
	switch {
	case out.resolveShortFold && len(b.pendingShortFold) > 0:
		b.resolvePendingShortFoldLocked()
	case out.keepShortFold:
		// Keep pendingShortFold across short continuations.
	default:
		b.pendingShortFold = nil
	}
	if b.retained.Len() > collectorMaxDiagBytes {
		b.truncateRetainedOverflowLocked()
	}
	if sawPEM || sawPEMEnd {
		b.sawRealPEMRedaction = true
	}
	omitMeta := diagOmittedRange{
		entryInPEM:            entryInPEM,
		nonSpace:              nonSpace,
		sawPEM:                sawPEM,
		sawPEMEnd:             sawPEMEnd,
		bearerSepOnly:         bearerSepOnly,
		closedEntryAuthQuotes: out.closedEntryAuthQuotes,
		exitCross:             out.next,
	}
	switch {
	case sawPEM:
		b.appendOmittedMarkerLineLocked("[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]", crossMatches, omitMeta)
	case !omitLineStartedInBlock:
		b.appendOmittedMarkerLineLocked("[overlong diagnostic line omitted]", crossMatches, omitMeta)
	}
}

// Write ingests a chunk of collector diagnostic bytes while enforcing bounded retention.
func (b *BoundedDiagBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.truncated {
		if b.postTrunc != nil {
			_, _ = b.postTrunc.Write(p)
		}
		return len(p), nil
	}
	const evictWriteBatchHysteresis = 4096
	rem := p
	for len(rem) > 0 && !b.truncated {
		if b.droppingLine {
			nl := bytes.IndexByte(rem, '\n')
			if nl < 0 {
				saw := b.feedDroppedTrackersLocked(rem, false)
				b.droppedTail = appendRollingDiagTail(b.droppedTail, rem, maxDroppedPEMTailBytes)
				b.droppedLineSawPEM = b.droppedLineSawPEM || saw
				if !b.droppingSawNonSpace {
					b.droppingSawNonSpace = containsNonSpaceDiagByte(rem)
				}
				break
			}
			seg := rem[:nl]
			saw := b.feedDroppedTrackersLocked(seg, true)
			b.droppedTail = appendRollingDiagTail(b.droppedTail, seg, maxDroppedPEMTailBytes)
			sawPEM := b.droppedLineSawPEM || saw
			nonSpace := b.droppingSawNonSpace || containsNonSpaceDiagByte(seg)
			tailStr := strings.TrimSuffix(b.droppedTail, "\r")
			b.finishOverlongLineLocked(b.inPEMKeyBlock, nonSpace, sawPEM, tailStr)
			rem = rem[nl+1:]
			continue
		}
		nl := bytes.IndexByte(rem, '\n')
		var chunk []byte
		hasNewline := nl >= 0
		if hasNewline {
			chunk = rem[:nl]
			rem = rem[nl+1:]
		} else {
			chunk = rem
			rem = nil
		}
		if b.pending.Len()+len(chunk) > collectorMaxPendingDiagLineBytes {
			pendingBytes := append([]byte(nil), b.pending.Bytes()...)
			if !b.crossStreamOnly {
				b.evictOverflowRawLinesLocked()
				b.materializeCurrentSegMultilineBeforeOverlongLocked()
				if b.truncated {
					b.pending.Reset()
					if b.postTrunc != nil {
						_, _ = b.postTrunc.Write(pendingBytes)
						_, _ = b.postTrunc.Write(chunk)
						if hasNewline {
							_, _ = b.postTrunc.Write([]byte{'\n'})
						}
					}
					continue
				}
			}
			startedInBlock := b.inPEMKeyBlock
			b.droppedPEMTail = ""
			b.droppedPEMEndTail = ""
			b.droppedLineSawPEMEnd = false
			b.overlongTracker.reset(b.pendingBearer, b.pendingBearerFold, b.pendingBearerFoldMin, b.pendingExplicitBearer, b.pendingExplicitAuthHeaderOnly)
			b.overlongSpaceTracker = overlongSpaceOnlyTracker{}
			b.resetOverlongLineMatcherLocked()
			b.overlongMatchedNonCredBlock = false
			b.resetOverlongNonCredBlockMatcherLocked()
			b.initOverlongQuoteTrackerLocked(pendingBytes, chunk)
			saw1 := b.feedDroppedTrackersLocked(pendingBytes, false)
			saw2 := b.feedDroppedTrackersLocked(chunk, hasNewline)
			tail := appendRollingDiagTail("", pendingBytes, maxDroppedPEMTailBytes)
			tail = appendRollingDiagTail(tail, chunk, maxDroppedPEMTailBytes)
			nonSpace := containsNonSpaceDiagByte(pendingBytes) || containsNonSpaceDiagByte(chunk)
			b.pending.Reset()
			if !b.crossStreamOnly {
				b.droppedOverlong = true
			}
			sawPEM := saw1 || saw2
			if hasNewline {
				b.finishOverlongLineLocked(startedInBlock, nonSpace, sawPEM, strings.TrimSuffix(tail, "\r"))
			} else {
				b.droppingLine = true
				b.droppingStartedInBlock = startedInBlock
				b.droppedLineSawPEM = sawPEM
				b.droppingSawNonSpace = nonSpace
				b.droppedTail = tail
			}
			continue
		}
		if len(chunk) > 0 {
			_, _ = b.pending.Write(chunk)
		}
		if hasNewline {
			rawPending := b.pending.String()
			line := strings.TrimSuffix(rawPending, "\r")
			b.pending.Reset()
			entryInPEM := b.inPEMKeyBlock
			entryBearer := b.pendingBearer
			entryFold := b.pendingBearerFold
			entryFoldMin := b.pendingBearerFoldMin
			entryExplicitBearer := b.pendingExplicitBearer
			entryExplicitAuthHeaderOnly := b.pendingExplicitAuthHeaderOnly
			entryExplicitAuthArray := b.pendingExplicitAuthArray
			entrySecretArray := b.pendingSecretArray
			entryCredContainer := b.pendingCredContainer
			entryNonCredJSON := b.pendingNonCredJSON
			entryQuote := b.pendingQuotedSecret
			entryAuthQuote := b.pendingAuthQuote
			entryLogfmt := b.pendingLogfmtQuoted
			entryState := b.currentCrossStreamStateLocked()
			var linePEMOcc int32
			clean, nextInBlock, nextPendingBearer, nextPendingFold, nextPendingFoldMin, continuedPrevFold, deferShortFold, resolvedShortFold, nextQuotedSecret, nextAuthQuote, nextSecretArray, nextCredContainer, nextNonCredJSON, suppress, _, _, _, authClosedLine, deferAuthTok, nextFoldExplicit := sanitizePEMLineDetailedWithPEMOcc(
				line, entryInPEM, entryBearer, entryFold, entryFoldMin, entryExplicitBearer, entryExplicitAuthHeaderOnly, entryExplicitAuthArray, entrySecretArray, entryCredContainer, entryNonCredJSON, entryQuote, entryAuthQuote, entryLogfmt,
				b.preparedSecrets, b.redactedExporterForms, nil, false, true, true, true, &linePEMOcc,
			)
			eolBytes := len(rawPending) + 1 - len(line)
			b.applyCrossStreamStateLocked(stepDiagCrossStreamState(entryState, diagLineStep{
				line:         line,
				clean:        clean,
				eolBytes:     eolBytes,
				foldExplicit: nextFoldExplicit,
				suppress:     suppress,
				exit: diagCrossStreamState{
					inPEMKeyBlock:        nextInBlock,
					pendingBearer:        nextPendingBearer,
					pendingBearerFold:    nextPendingFold,
					pendingBearerFoldMin: nextPendingFoldMin,
					pendingQuotedSecret:  nextQuotedSecret,
					pendingAuthQuote:     nextAuthQuote,
					pendingSecretArray:   nextSecretArray,
					pendingCredContainer: nextCredContainer,
					pendingNonCredJSON:   nextNonCredJSON,
				},
			}))
			if b.crossStreamOnly {
				continue
			}
			if b.nextRetainedMetaID == 0 {
				b.nextRetainedMetaID = 1
			}
			curLineMetaID := b.nextRetainedMetaID
			if linePEMOcc > 0 {
				b.sawRealPEMRedaction = true
			}
			if authClosedLine {
				b.resolvePendingAuthFoldLocked()
			} else if nextAuthQuote == diagOpenQuoteNone {
				b.pendingAuthFold = nil
			}
			if resolvedShortFold {
				b.resolvePendingShortFoldLocked()
			} else if !continuedPrevFold || !nextPendingFold {
				b.pendingShortFold = nil
			}
			deferTok := ""
			if !b.truncated && !suppress && !nextInBlock && deferShortFold != nil && nextPendingFold {
				tokLen := deferShortFold.end - deferShortFold.start
				if tokLen > 0 && deferShortFold.end == len(line) && len(clean) >= tokLen {
					candTok := line[deferShortFold.start:deferShortFold.end]
					if clean[len(clean)-tokLen:] == candTok {
						deferTok = candTok
					}
				}
			}
			b.nextRetainedMetaID++
			handledOverflow := false
			effDeferAuthTok := ""
			appended := false
			if !suppress && b.retained.Len()+len(clean)+1 > collectorMaxDiagBytes {
				handledOverflow, effDeferAuthTok = b.tryMaterializeCompletedLineLockedWithNonCred(
					line, rawPending, clean, curLineMetaID, linePEMOcc,
					entryInPEM, entryBearer, entryFold, entryFoldMin, entryExplicitBearer, entryExplicitAuthHeaderOnly, entryExplicitAuthArray,
					entrySecretArray, entryCredContainer, entryNonCredJSON,
					entryQuote, entryAuthQuote, entryLogfmt, nextQuotedSecret, nextPendingFold, continuedPrevFold, deferTok, deferAuthTok,
					evictWriteBatchHysteresis,
				)
				if handledOverflow && !b.truncated && effDeferAuthTok != "" && b.retained.Len() <= collectorMaxDiagBytes {
					b.pendingAuthFold = append(b.pendingAuthFold, diagPendingShortFoldLine{
						metaID: curLineMetaID,
						token:  effDeferAuthTok,
					})
				}
			}
			if !handledOverflow {
				cleanStart := b.retained.Len()
				appended = !suppress && b.appendRetainedLineLocked(clean)
				cleanEnd := b.retained.Len()
				if !b.truncated && appended && deferTok != "" {
					b.pendingShortFold = append(b.pendingShortFold, diagPendingShortFoldLine{
						metaID: curLineMetaID,
						token:  deferTok,
					})
				}
				if !b.truncated && appended && deferAuthTok != "" {
					b.pendingAuthFold = append(b.pendingAuthFold, diagPendingShortFoldLine{
						metaID: curLineMetaID,
						token:  deferAuthTok,
					})
				}
				if !b.truncated && appended {
					lineSegStart := 0
					if b.curSegID > 0 && b.curSegID-1 < len(b.omittedMarkers) {
						lineSegStart = b.omittedMarkers[b.curSegID-1].end
					}
					prevKnown, prevQuoted := false, false
					if cleanStart == lineSegStart {
						if b.curSegID == 0 {
							prevKnown = true
						}
					} else if len(b.retainedMeta) > 0 {
						pm := b.retainedMeta[len(b.retainedMeta)-1]
						if int(pm.cleanEnd) == cleanStart && (len(b.quoteBarriers) == 0 || b.quoteBarriers[len(b.quoteBarriers)-1].pos < cleanStart) {
							prevKnown = pm.exitLogfmtKnown
							prevQuoted = pm.exitLogfmt
						}
					}
					lineExitKnown, lineExitLogfmt := false, false
					if prevKnown && !entryInPEM && !nextInBlock &&
						entryQuote == diagOpenQuoteNone && nextQuotedSecret == diagOpenQuoteNone &&
						clean == line && !strings.Contains(clean, "[REDACTED") &&
						(len(b.quoteBarriers) == 0 || b.quoteBarriers[len(b.quoteBarriers)-1].pos < cleanStart) {
						lineExitKnown = true
						lineExitLogfmt = stepLogfmtQuotedSlice(clean, prevQuoted, true)
					}
					b.retainedMeta = append(b.retainedMeta, diagRetainedLineMeta{
						cleanStart:      int32(cleanStart),
						cleanEnd:        int32(cleanEnd),
						minID:           curLineMetaID,
						maxID:           curLineMetaID,
						pemMarkerOcc:    linePEMOcc,
						inPEM:           entryInPEM,
						exitInPEM:       nextInBlock,
						pendQuote:       entryQuote,
						exitQuote:       nextQuotedSecret,
						exitLogfmtKnown: lineExitKnown,
						exitLogfmt:      lineExitLogfmt,
					})
				}
				barrierAfter := false
				barrierEnterLogfmt := false
				effLine, _, _ := effectiveNonPEMDiagLine(line, entryInPEM)
				if appended && entryQuote != diagOpenQuoteNone && nextQuotedSecret == diagOpenQuoteNone && !nextInBlock && !isFreshDiagStructuredRecordLine(effLine) {
					closedInClean := false
					if entryQuote.isEscaped() {
						closedInClean = findClosingJSONEscapedQuote(clean) >= 0 || findEscapedQuoteOuterCloseFallback(clean, entryQuote == diagOpenQuoteEscapedLogfmt) >= 0
					} else {
						closedInClean = findClosingDoubleQuoteOnLine(clean) >= 0
					}
					if !closedInClean {
						// If a cross-boundary literal consumed this line's closing delimiter, record a
						// quote-state barrier so String()'s open-quote scanner stops at this boundary
						// without splitting multi-line literal/PEM redaction across adjacent retained lines.
						barrierEnterLogfmt = computeLineExitLogfmtQuoted(effLine, entryLogfmt || entryQuote == diagOpenQuoteEscapedLogfmt)
						b.quoteBarriers = append(b.quoteBarriers, diagQuoteBarrier{
							pos:               cleanEnd,
							enterLogfmtKnown:  true,
							enterLogfmtQuoted: barrierEnterLogfmt,
						})
						barrierAfter = true
					}
				}
				if !b.truncated && len(b.multilineSecrets) > 0 && (appended || suppress) {
					entryRawWithNL := rawPending + "\n"
					cEnd := cleanStart
					if appended {
						cEnd = cleanEnd
					}
					b.appendRawLineLocked(diagRawLineEntry{
						rawLine:                    line,
						rawWithNL:                  entryRawWithNL,
						cleanLine:                  clean,
						cleanStart:                 cleanStart,
						cleanEnd:                   cEnd,
						metaID:                     curLineMetaID,
						metaMinID:                  curLineMetaID,
						metaMaxID:                  curLineMetaID,
						pemMarkerOcc:               linePEMOcc,
						inPEM:                      entryInPEM,
						exitInPEM:                  nextInBlock,
						pendBearer:                 entryBearer,
						pendFold:                   entryFold,
						pendFoldMin:                entryFoldMin,
						continuedShortFold:         continuedPrevFold,
						deferShortFoldTok:          deferTok,
						deferAuthFoldTok:           deferAuthTok,
						pendExplicitBearer:         entryExplicitBearer,
						pendExplicitAuthHeaderOnly: entryExplicitAuthHeaderOnly,
						pendExplicitAuthArray:      entryExplicitAuthArray,
						pendSecretArray:            entrySecretArray,
						pendCredContainer:          entryCredContainer,
						pendNonCredJSON:            entryNonCredJSON,
						pendQuote:                  entryQuote,
						pendAuthQuote:              entryAuthQuote,
						pendLogfmt:                 entryLogfmt,
						exitQuote:                  nextQuotedSecret,
						suppress:                   suppress,
						quoteBarrierAfter:          barrierAfter,
						quoteBarrierKnown:          barrierAfter,
						quoteBarrierLogfmt:         barrierEnterLogfmt,
						segID:                      b.curSegID,
					})
					b.rawBytes += len(entryRawWithNL)
					canCompleteML := !b.evictMatchDirty && b.canLineCompleteMultilineSecretLocked(line)
					b.advanceOverlongSegTrackersLocked(line, curLineMetaID, !suppress)
					if canCompleteML {
						b.evictMatchDirty = true
					}
					if b.rawBytes > collectorMaxDiagBytes+evictWriteBatchHysteresis {
						b.evictOverflowRawLinesLocked()
					}
				}
			} else if !b.truncated && len(b.overlongMLSpecs) > 0 {
				b.advanceOverlongSegTrackersLocked(line, curLineMetaID, true)
			}
			if b.retained.Len() > collectorMaxDiagBytes {
				b.truncateRetainedOverflowLocked()
			}
		}
	}
	if b.truncated && len(rem) > 0 && b.postTrunc != nil {
		_, _ = b.postTrunc.Write(rem)
	}
	if !b.truncated && !b.crossStreamOnly && b.rawBytes > collectorMaxDiagBytes {
		b.evictOverflowRawLinesLocked()
	}
	return len(p), nil
}

func extractRelativeDiagQuoteBarriers(barriers []diagQuoteBarrier, segStart, segEnd int) []diagQuoteBarrier {
	if len(barriers) == 0 || segEnd <= segStart {
		return nil
	}
	var out []diagQuoteBarrier
	last := 0
	for _, b := range barriers {
		if b.pos <= segStart || b.pos >= segEnd {
			continue
		}
		rel := b.pos - segStart
		if rel > last {
			out = append(out, diagQuoteBarrier{
				pos:               rel,
				enterLogfmtKnown:  b.enterLogfmtKnown,
				enterLogfmtQuoted: b.enterLogfmtQuoted,
			})
			last = rel
		} else if rel == last && len(out) > 0 {
			out[len(out)-1].enterLogfmtKnown = b.enterLogfmtKnown
			out[len(out)-1].enterLogfmtQuoted = b.enterLogfmtQuoted
		}
	}
	return out
}

func mergeSortedDiagIntervals(spans []diagSpan) []diagSpan {
	if len(spans) <= 1 {
		return spans
	}
	slices.SortFunc(spans, func(a, b diagSpan) int {
		if a.start != b.start {
			return cmp.Compare(a.start, b.start)
		}
		return cmp.Compare(b.end, a.end)
	})
	merged := make([]diagSpan, 0, len(spans))
	cur := spans[0]
	for _, sp := range spans[1:] {
		if sp.start <= cur.end {
			if sp.end > cur.end {
				cur.end = sp.end
			}
			continue
		}
		merged = append(merged, cur)
		cur = sp
	}
	return append(merged, cur)
}

func (b *BoundedDiagBuffer) evictWindowScanMultilineLocked(targetSegID, minScanBytes int) (matched bool, safeBytes int, scannedAll bool) {
	if len(b.rawLines) == 0 || len(b.multilineSecrets) == 0 {
		return false, 0, true
	}
	segStart := 0
	if targetSegID > 0 && targetSegID-1 < len(b.omittedMarkers) {
		segStart = b.omittedMarkers[targetSegID-1].end
	}
	retainedBytes := b.retained.Bytes()
	firstCleanStart := clampDiagOffset(b.rawLines[0].cleanStart, segStart, len(retainedBytes))
	prefixLen := 0
	prefixStart := firstCleanStart
	if firstCleanStart > segStart && b.maxMultilineSecretLen > 0 {
		prefixStart = max(segStart, firstCleanStart-b.maxMultilineSecretLen)
		prefixLen = firstCleanStart - prefixStart
	}
	totalRaw := 0
	normTotal := 0
	j := 0
	firstNormLen := len(b.rawLines[0].rawLine) + 1
	scanTarget := max(firstNormLen, minScanBytes) + b.maxMultilineSecretLen
	for ; j < len(b.rawLines) && b.rawLines[j].segID == targetSegID; j++ {
		if j > 0 && normTotal >= scanTarget {
			break
		}
		normTotal += len(b.rawLines[j].rawLine) + 1
		totalRaw += len(b.rawLines[j].rawWithNL)
	}
	var win strings.Builder
	win.Grow(prefixLen + normTotal)
	if prefixLen > 0 {
		win.Write(retainedBytes[prefixStart:firstCleanStart])
	}
	for k := range j {
		win.WriteString(b.rawLines[k].rawLine)
		win.WriteByte('\n')
	}
	if len(collectLiteralSecretSpans(win.String(), b.multilineSecrets)) > 0 {
		return true, 0, false
	}
	if j < len(b.rawLines) && b.rawLines[j].segID != targetSegID {
		return false, totalRaw, false
	}
	scannedAll = j == len(b.rawLines)
	if normTotal > b.maxMultilineSecretLen {
		remNorm := normTotal - b.maxMultilineSecretLen
		safePhys := 0
		for k := 0; k < j && remNorm > 0; k++ {
			ent := b.rawLines[k]
			nLen := len(ent.rawLine) + 1
			if remNorm >= nLen {
				safePhys += len(ent.rawWithNL)
				remNorm -= nLen
			} else {
				safePhys += min(remNorm, len(ent.rawLine))
				remNorm = 0
			}
		}
		return false, safePhys, scannedAll
	}
	return false, 0, scannedAll
}

func clampDiagOffset(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func matchCleanRedactionMarkerAt(s string, pos int) (int, bool) {
	const prefix = "[REDACTED"
	if !strings.HasPrefix(s[pos:], prefix) {
		return 0, false
	}
	maxCheck := min(len(s), pos+40)
	for i := pos + len(prefix); i < maxCheck; i++ {
		c := s[i]
		if c == ']' {
			return i + 1, true
		}
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return 0, false
		}
	}
	return 0, false
}

func applyExtraSpansToPreservedTail(ent diagRawLineEntry, extraSpans []diagSpan) string {
	out, _ := applyExtraSpansToPreservedTailWithBarriers(ent, extraSpans)
	return out
}

type diagPreservedTailApplyMeta struct {
	usedFailClosed   bool
	failClosedRawEnd int
	leadCleanValid   bool
	leadCleanEnd     int
}

func applyExtraSpansToPreservedTailWithBarriers(ent diagRawLineEntry, extraSpans []diagSpan) (string, []diagQuoteBarrier) {
	out, mapped, _ := applyExtraSpansToPreservedTailWithBarriersMeta(ent, extraSpans)
	return out, mapped
}

func applyExtraSpansToPreservedTailWithBarriersMeta(ent diagRawLineEntry, extraSpans []diagSpan) (string, []diagQuoteBarrier, diagPreservedTailApplyMeta) {
	if ent.suppress {
		return "", nil, diagPreservedTailApplyMeta{}
	}
	if len(extraSpans) == 0 {
		var meta diagPreservedTailApplyMeta
		if mLen := leadingRedactedMarkerLen(ent.cleanLine); mLen > 0 {
			meta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mLen}
		}
		return ent.cleanLine, ent.quoteBarriersRel, meta
	}
	if ent.collapsedPrefixLen > 0 && ent.collapsedPrefixLen <= len(ent.cleanLine) {
		cPref := ent.cleanLine[:ent.collapsedPrefixLen]
		var prefBarriers, tailBarriers []diagQuoteBarrier
		for _, br := range ent.quoteBarriersRel {
			if br.pos <= ent.collapsedPrefixLen {
				prefBarriers = append(prefBarriers, br)
			} else {
				tailBarriers = append(tailBarriers, diagQuoteBarrier{
					pos:               br.pos - ent.collapsedPrefixLen,
					enterLogfmtKnown:  br.enterLogfmtKnown,
					enterLogfmtQuoted: br.enterLogfmtQuoted,
				})
			}
		}
		tailEnt := ent
		tailEnt.cleanLine = ent.cleanLine[ent.collapsedPrefixLen:]
		tailEnt.collapsedPrefixLen = 0
		tailEnt.quoteBarriersRel = tailBarriers
		tailOut, mappedTailBarriers, _ := applyExtraSpansToPreservedTailWithBarriersMeta(tailEnt, extraSpans)
		for _, br := range mappedTailBarriers {
			prefBarriers = appendDiagQuoteBarrierRelSorted(prefBarriers, diagQuoteBarrier{
				pos:               ent.collapsedPrefixLen + br.pos,
				enterLogfmtKnown:  br.enterLogfmtKnown,
				enterLogfmtQuoted: br.enterLogfmtQuoted,
			})
		}
		var meta diagPreservedTailApplyMeta
		if mPref := leadingRedactedMarkerLen(cPref); mPref > 0 {
			meta = diagPreservedTailApplyMeta{
				leadCleanValid: true,
				leadCleanEnd:   mPref,
			}
		}
		return cPref + tailOut, prefBarriers, meta
	}
	merged := mergeSortedDiagIntervals(extraSpans)
	earliest := merged[0].start
	if earliest < 0 {
		earliest = 0
	}
	if earliest < len(ent.rawLine) {
		rawTail := ent.rawLine[earliest:]
		if len(ent.cleanLine) >= len(rawTail) && ent.cleanLine[len(ent.cleanLine)-len(rawTail):] == rawTail {
			shifted := make([]diagSpan, 0, len(merged))
			for _, sp := range merged {
				s := max(0, sp.start-earliest)
				e := min(len(rawTail), sp.end-earliest)
				if e > s {
					shifted = append(shifted, diagSpan{
						start: s,
						end:   e,
						kind:  sp.kind,
						repl:  sp.repl,
					})
				}
			}
			prefixLen := len(ent.cleanLine) - len(rawTail)
			mergedShifted := mergeDiagRedactionSpans(shifted)
			var meta diagPreservedTailApplyMeta
			if prefixLen == 0 {
				if len(mergedShifted) > 0 && mergedShifted[0].start == 0 {
					meta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mergedShifted[0].end}
				}
			} else if mLen := leadingRedactedMarkerLen(ent.cleanLine); mLen > 0 && mLen <= prefixLen {
				// ent.cleanLine[:prefixLen] is prepended verbatim ahead of newTail, so the
				// leading marker in out corresponds only to ent.cleanLine[:mLen].
				meta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mLen}
			}
			if len(ent.quoteBarriersRel) == 0 {
				newTail, _, _, _ := applyDiagRedactionMergedSpansWithTypedMeta(rawTail, mergedShifted, nil, 0, nil, nil, 1)
				return ent.cleanLine[:prefixLen] + newTail, nil, meta
			}
			var outBarriers, tailBarriers []diagQuoteBarrier
			for _, br := range ent.quoteBarriersRel {
				if br.pos <= prefixLen {
					outBarriers = append(outBarriers, br)
				} else {
					tailBarriers = append(tailBarriers, diagQuoteBarrier{
						pos:               br.pos - prefixLen,
						enterLogfmtKnown:  br.enterLogfmtKnown,
						enterLogfmtQuoted: br.enterLogfmtQuoted,
					})
				}
			}
			newTail, mappedTail, _, _ := applyDiagRedactionMergedSpansWithTypedMeta(rawTail, mergedShifted, tailBarriers, 0, nil, nil, 1)
			for _, br := range mappedTail {
				outBarriers = appendDiagQuoteBarrierRelSorted(outBarriers, diagQuoteBarrier{
					pos:               prefixLen + br.pos,
					enterLogfmtKnown:  br.enterLogfmtKnown,
					enterLogfmtQuoted: br.enterLogfmtQuoted,
				})
			}
			return ent.cleanLine[:prefixLen] + newTail, outBarriers, meta
		}
	}

	type diagCleanSeg struct {
		isMarker bool
		cStart   int
		cEnd     int
		rStart   int
		rEnd     int
		hasRaw   bool
	}
	clean := ent.cleanLine
	raw := ent.rawLine
	var segs []diagCleanSeg
	litStart := 0
	for pos := 0; pos < len(clean); {
		rel := strings.Index(clean[pos:], "[REDACTED")
		if rel < 0 {
			break
		}
		mStart := pos + rel
		if mEnd, ok := matchCleanRedactionMarkerAt(clean, mStart); ok {
			segs = append(segs, diagCleanSeg{cStart: litStart, cEnd: mStart})
			segs = append(segs, diagCleanSeg{isMarker: true, cStart: mStart, cEnd: mEnd})
			litStart = mEnd
			pos = mEnd
			continue
		}
		pos = mStart + len("[REDACTED")
	}
	segs = append(segs, diagCleanSeg{cStart: litStart, cEnd: len(clean)})
	numMarkers := (len(segs) - 1) / 2

	lastEnd := min(len(raw), merged[len(merged)-1].end)
	failClosedPreserved := func() (string, []diagQuoteBarrier, diagPreservedTailApplyMeta) {
		prefix := ""
		if !ent.trimmedTail && earliest <= len(raw) && strings.HasPrefix(clean, raw[:earliest]) {
			prefix = raw[:earliest]
		}
		suffix := ""
		if lastEnd <= len(raw) && strings.HasSuffix(clean, raw[lastEnd:]) {
			suffix = raw[lastEnd:]
		}
		outStr := prefix + "[REDACTED]" + suffix
		var failMeta diagPreservedTailApplyMeta
		if prefix == "" {
			rawEnd := len(raw)
			if suffix != "" {
				rawEnd = lastEnd
			}
			failMeta = diagPreservedTailApplyMeta{
				usedFailClosed:   true,
				failClosedRawEnd: rawEnd,
				leadCleanValid:   true,
				leadCleanEnd:     len(clean) - len(suffix),
			}
		} else if mLen := leadingRedactedMarkerLen(prefix); mLen > 0 {
			failMeta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mLen}
		}
		if len(ent.quoteBarriersRel) == 0 {
			return outStr, nil, failMeta
		}
		suffixCleanStart := len(clean) - len(suffix)
		newSuffixStart := len(prefix) + len("[REDACTED]")
		var mapped []diagQuoteBarrier
		hasSnapped := false
		snappedFalse := false
		snappedEmitted := false
		flushSnapped := func() {
			if hasSnapped && !snappedEmitted {
				mapped = appendDiagQuoteBarrierRelSorted(mapped, diagQuoteBarrier{
					pos:              newSuffixStart,
					enterLogfmtKnown: snappedFalse,
				})
				snappedEmitted = true
			}
		}
		for _, br := range ent.quoteBarriersRel {
			switch {
			case br.pos <= len(prefix):
				mapped = appendDiagQuoteBarrierRelSorted(mapped, br)
			case suffix != "" && br.pos >= suffixCleanStart:
				flushSnapped()
				mapped = appendDiagQuoteBarrierRelSorted(mapped, diagQuoteBarrier{
					pos:               newSuffixStart + (br.pos - suffixCleanStart),
					enterLogfmtKnown:  br.enterLogfmtKnown,
					enterLogfmtQuoted: br.enterLogfmtQuoted,
				})
			default:
				hasSnapped = true
				snappedFalse = br.enterLogfmtKnown && !br.enterLogfmtQuoted
			}
		}
		flushSnapped()
		return outStr, mapped, failMeta
	}

	if numMarkers == 0 {
		return failClosedPreserved()
	}

	tailIdx := 2 * numMarkers
	tailLit := clean[segs[tailIdx].cStart:segs[tailIdx].cEnd]
	if !strings.HasSuffix(raw, tailLit) {
		return failClosedPreserved()
	}
	rawRight := len(raw) - len(tailLit)
	segs[tailIdx].rStart = rawRight
	segs[tailIdx].rEnd = len(raw)
	segs[tailIdx].hasRaw = true

	unalignedRawRight := -1
	for i := numMarkers - 1; i >= 0; i-- {
		groupEnd := i
		for i > 0 && segs[2*i].cStart == segs[2*i].cEnd {
			i--
		}
		litIdx := 2 * i
		litStr := clean[segs[litIdx].cStart:segs[litIdx].cEnd]
		if litStr == "" {
			rLo := -1
			if !ent.trimmedTail {
				rLo = 0
				segs[litIdx].rStart = 0
				segs[litIdx].rEnd = 0
				segs[litIdx].hasRaw = true
			}
			for m := i; m <= groupEnd; m++ {
				mIdx := 2*m + 1
				segs[mIdx].rStart = rLo
				segs[mIdx].rEnd = rawRight
				segs[mIdx].hasRaw = true
			}
			break
		}
		matchedLit := false
		matchedStart := -1
		if rawRight >= 1 {
			if !ent.trimmedTail && i == 0 {
				if len(litStr) <= rawRight-1 && strings.HasPrefix(raw, litStr) {
					matchedStart = 0
					matchedLit = true
				}
			} else if idx := strings.LastIndex(raw[:rawRight-1], litStr); idx >= 0 {
				if strings.Index(raw[:rawRight-1], litStr) != idx {
					return failClosedPreserved()
				}
				matchedStart = idx
				matchedLit = true
			}
		}
		if !matchedLit {
			unalignedRawRight = rawRight
			for m := i; m <= groupEnd; m++ {
				mIdx := 2*m + 1
				segs[mIdx].rStart = -1
				segs[mIdx].rEnd = rawRight
				segs[mIdx].hasRaw = true
			}
			break
		}
		segs[litIdx].rStart = matchedStart
		segs[litIdx].rEnd = matchedStart + len(litStr)
		segs[litIdx].hasRaw = true
		for m := i; m <= groupEnd; m++ {
			mIdx := 2*m + 1
			segs[mIdx].rStart = matchedStart + len(litStr)
			segs[mIdx].rEnd = rawRight
			segs[mIdx].hasRaw = true
		}
		rawRight = matchedStart
	}

	var cleanSpans []diagSpan
	for _, sp := range merged {
		if unalignedRawRight >= 0 && sp.start < unalignedRawRight {
			return failClosedPreserved()
		}
		cMin := len(clean) + 1
		cMax := -1
		for _, seg := range segs {
			if !seg.hasRaw {
				continue
			}
			if !seg.isMarker {
				if sp.end > seg.rStart && sp.start < seg.rEnd {
					sOff := max(0, sp.start-seg.rStart)
					eOff := min(seg.rEnd-seg.rStart, sp.end-seg.rStart)
					cMin = min(cMin, seg.cStart+sOff)
					cMax = max(cMax, seg.cStart+eOff)
				}
				continue
			}
			if sp.start < seg.rEnd && sp.end > seg.rStart {
				cMin = min(cMin, seg.cStart)
				cMax = max(cMax, seg.cEnd)
			}
		}
		if cMax <= cMin || cMin < 0 || cMax > len(clean) {
			return failClosedPreserved()
		}
		for _, seg := range segs {
			if !seg.isMarker || clean[seg.cStart:seg.cEnd] != sp.repl {
				continue
			}
			if seg.cEnd == cMin {
				cMin = seg.cStart
			} else if seg.cStart == cMax {
				cMax = seg.cEnd
			}
		}
		cleanSpans = append(cleanSpans, diagSpan{
			start: cMin,
			end:   cMax,
			kind:  sp.kind,
			repl:  sp.repl,
		})
	}
	mergedClean := mergeDiagRedactionSpans(cleanSpans)
	out, mapped, _, _ := applyDiagRedactionMergedSpansWithTypedMeta(clean, mergedClean, ent.quoteBarriersRel, 0, nil, nil, 1)
	var meta diagPreservedTailApplyMeta
	if len(mergedClean) > 0 && mergedClean[0].start == 0 {
		meta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mergedClean[0].end}
	} else if mLen := leadingRedactedMarkerLen(clean); mLen > 0 {
		meta = diagPreservedTailApplyMeta{leadCleanValid: true, leadCleanEnd: mLen}
	}
	return out, mapped, meta
}

func appendDiagQuoteBarrierWithMinPosSorted(barriers []diagQuoteBarrier, br diagQuoteBarrier, minPos int) []diagQuoteBarrier {
	if br.pos < minPos {
		return barriers
	}
	n := len(barriers)
	if n == 0 || br.pos > barriers[n-1].pos {
		return append(barriers, br)
	}
	idx, found := slices.BinarySearchFunc(barriers, br.pos, func(item diagQuoteBarrier, target int) int {
		return cmp.Compare(item.pos, target)
	})
	if found {
		barriers[idx] = br
		return barriers
	}
	return slices.Insert(barriers, idx, br)
}

func appendDiagQuoteBarrierSorted(barriers []diagQuoteBarrier, br diagQuoteBarrier) []diagQuoteBarrier {
	return appendDiagQuoteBarrierWithMinPosSorted(barriers, br, 1)
}

func appendDiagQuoteBarrierRelSorted(barriers []diagQuoteBarrier, br diagQuoteBarrier) []diagQuoteBarrier {
	return appendDiagQuoteBarrierWithMinPosSorted(barriers, br, 0)
}

func splitCollapsedPrefixBarriers(barriers []diagQuoteBarrier, cPrefLen int) (prefixBarriers, tailBarriers []diagQuoteBarrier, hasPrefSnap, prefSnapKnown, prefSnapQuoted bool) {
	for _, br := range barriers {
		if br.pos <= cPrefLen {
			prefixBarriers = append(prefixBarriers, br)
			hasPrefSnap = true
			prefSnapKnown = br.enterLogfmtKnown
			prefSnapQuoted = br.enterLogfmtKnown && br.enterLogfmtQuoted
		} else {
			tailBarriers = append(tailBarriers, diagQuoteBarrier{
				pos:               br.pos - cPrefLen,
				enterLogfmtKnown:  br.enterLogfmtKnown,
				enterLogfmtQuoted: br.enterLogfmtQuoted,
			})
		}
	}
	return prefixBarriers, tailBarriers, hasPrefSnap, prefSnapKnown, prefSnapQuoted
}

func populateEntryBarriersFromRebuilt(
	ent *diagRawLineEntry,
	segStart int,
	rm diagRetainedLineMeta,
	lineLen int,
	rebuiltBarriers []diagQuoteBarrier,
) {
	ent.quoteBarriersRel = nil
	ent.quoteBarrierAfter = false
	ent.quoteBarrierKnown = false
	ent.quoteBarrierLogfmt = false
	relStart := int(rm.cleanStart) - segStart
	relEnd := int(rm.cleanEnd) - segStart
	for _, br := range rebuiltBarriers {
		if (br.pos > relStart || (br.pos == relStart && relStart > 0)) && br.pos <= relStart+lineLen {
			ent.quoteBarriersRel = appendDiagQuoteBarrierRelSorted(ent.quoteBarriersRel, diagQuoteBarrier{
				pos:               br.pos - relStart,
				enterLogfmtKnown:  br.enterLogfmtKnown,
				enterLogfmtQuoted: br.enterLogfmtQuoted,
			})
		} else if br.pos == relEnd {
			ent.quoteBarrierAfter = true
			ent.quoteBarrierKnown = br.enterLogfmtKnown
			ent.quoteBarrierLogfmt = br.enterLogfmtQuoted
		}
	}
}

func suppressedAnchorOffsetInRebuilt(
	segStart, fallbackEnd, allIdx int,
	rebuiltLineMetaIdx []int,
	rebuiltMeta []diagRetainedLineMeta,
) int {
	for nextAll := max(allIdx+1, 0); nextAll < len(rebuiltLineMetaIdx); nextAll++ {
		if nm := rebuiltLineMetaIdx[nextAll]; nm >= 0 && nm < len(rebuiltMeta) {
			return int(rebuiltMeta[nm].cleanStart)
		}
	}
	for prevAll := min(allIdx-1, len(rebuiltLineMetaIdx)-1); prevAll >= 0; prevAll-- {
		if pm := rebuiltLineMetaIdx[prevAll]; pm >= 0 && pm < len(rebuiltMeta) {
			return int(rebuiltMeta[pm].cleanEnd)
		}
	}
	if len(rebuiltMeta) > 0 {
		return fallbackEnd
	}
	return segStart
}

func (b *BoundedDiagBuffer) materializeSegmentBeforeEvictLocked(targetSegID int) bool {
	if len(b.rawLines) == 0 || len(b.multilineSecrets) == 0 {
		return false
	}
	segStart := 0
	segEntryInLogfmt := false
	var segEntryNonCredJSON diagNonCredJSONState
	if targetSegID > 0 && targetSegID-1 < len(b.omittedMarkers) {
		segStart = b.omittedMarkers[targetSegID-1].end
		mPrev := b.omittedMarkers[targetSegID-1]
		segEntryInLogfmt = mPrev.exitLogfmt || mPrev.exitQuote == diagOpenQuoteEscapedLogfmt
		segEntryNonCredJSON = mPrev.exitNonCredJSON
	}
	segEnd := b.retained.Len()
	if targetSegID < len(b.omittedMarkers) {
		segEnd = b.omittedMarkers[targetSegID].start
	}
	kEnd := 0
	for kEnd < len(b.rawLines) && b.rawLines[kEnd].segID == targetSegID {
		kEnd++
	}
	if kEnd == 0 || segEnd <= segStart {
		return false
	}
	retainedFull := b.retained.String()
	outStr, _, _, _, rebuiltBarriers, rebuiltMeta, lastMatchedRawIdx, rebuiltLineMetaIdx, evictMeta := sanitizeSegmentWithMultilineRecoveryFullWithSegNonCred(
		retainedFull,
		segStart,
		segEnd,
		b.rawLines[:kEnd],
		segEntryInLogfmt,
		segEntryNonCredJSON,
		false, "", "", false, false, false, 0, false, false, pendingAuthArrayState{}, diagSecretArrayState{}, diagCredContainerState{}, diagNonCredJSONState{}, diagOpenQuoteNone, diagOpenQuoteNone, false, false,
		b.quoteBarriers,
		b.retainedMeta,
		b.preparedSecrets,
		b.multilineSecrets,
		b.redactedExporterForms,
	)
	fullEvictMeta := evictMeta

	// Re-materialize only through the last matched raw line so unclosed trailing lines for a
	// subsequent multiline secret are not collapsed or dropped from b.rawLines.
	subEnd := segEnd
	matCount := kEnd
	dropCount := kEnd
	if lastMatchedRawIdx < 0 {
		matCount = 0
		dropCount = 0
		pEnd := clampDiagOffset(b.rawLines[0].cleanEnd, segStart, segEnd)
		if pEnd <= segStart {
			return false
		}
		if pEnd < segEnd {
			subEnd = pEnd
			outStr, _, _, _, rebuiltBarriers, rebuiltMeta, _, rebuiltLineMetaIdx, evictMeta = sanitizeSegmentWithMultilineRecoveryFullWithSegNonCred(
				retainedFull,
				segStart,
				subEnd,
				b.rawLines[:1],
				segEntryInLogfmt,
				segEntryNonCredJSON,
				false, "", "", false, false, false, 0, false, false, pendingAuthArrayState{}, diagSecretArrayState{}, diagCredContainerState{}, diagNonCredJSONState{}, diagOpenQuoteNone, diagOpenQuoteNone, false, false,
				b.quoteBarriers,
				b.retainedMeta,
				b.preparedSecrets,
				b.multilineSecrets,
				b.redactedExporterForms,
			)
		}
	} else {
		needOwnerExtension := b.rawLines[lastMatchedRawIdx].collapsedIntoNext
		if !needOwnerExtension && b.rawLines[lastMatchedRawIdx].suppress {
			for prev := lastMatchedRawIdx - 1; prev >= 0; prev-- {
				if b.rawLines[prev].suppress {
					continue
				}
				needOwnerExtension = b.rawLines[prev].collapsedIntoNext || b.rawLines[prev].quoteBarrierAfter
				break
			}
		}
		if needOwnerExtension {
			for lastMatchedRawIdx+1 < kEnd && (b.rawLines[lastMatchedRawIdx].collapsedIntoNext || b.rawLines[lastMatchedRawIdx].suppress) {
				lastMatchedRawIdx++
			}
		}
		matCount = lastMatchedRawIdx + 1
		if lastMatchedRawIdx+1 < kEnd {
			pEnd := segStart
			for j := lastMatchedRawIdx; j >= 0; j-- {
				if !b.rawLines[j].suppress {
					pEnd = clampDiagOffset(b.rawLines[j].cleanEnd, segStart, segEnd)
					break
				}
			}
			if pEnd <= segStart {
				b.captureSafePrefixesBeforeRawDropLocked(b.rawLines[:matCount])
				// All matched lines were suppressed in b.retained; keep trailing overlap lines within maxMLLen if rawBytes fits.
				keepFrom := matCount
				rawAfterMatched := b.rawBytes
				for j := range matCount {
					rawAfterMatched -= len(b.rawLines[j].rawWithNL)
				}
				if b.maxMultilineSecretLen > 0 && rawAfterMatched < b.maxMultilineSecretLen {
					accNorm := 0
					for j := matCount; j < kEnd; j++ {
						accNorm += len(b.rawLines[j].rawLine) + 1
					}
					for cand := lastMatchedRawIdx; cand >= 1; cand-- {
						candPhys := len(b.rawLines[cand].rawWithNL)
						candNorm := len(b.rawLines[cand].rawLine) + 1
						if rawAfterMatched+candPhys > collectorMaxDiagBytes || accNorm+candNorm > b.maxMultilineSecretLen {
							break
						}
						rawAfterMatched += candPhys
						accNorm += candNorm
						keepFrom = cand
					}
				}
				if keepFrom == 0 {
					keepFrom = 1
				}
				for j := range keepFrom {
					b.rawBytes -= len(b.rawLines[j].rawWithNL)
					b.rawLines[j] = diagRawLineEntry{}
				}
				for j := keepFrom; j < matCount; j++ {
					anchor := clampDiagOffset(b.rawLines[j].cleanStart, segStart, segEnd)
					b.rawLines[j].overlapPreserved = true
					b.rawLines[j].collapsedPrefixLen = 0
					b.rawLines[j].collapsedPrefixContrib = false
					b.rawLines[j].collapsedAppliedSpans = nil
					b.rawLines[j].collapsedAppliedCross = false
					b.rawLines[j].cleanLine = ""
					b.rawLines[j].cleanStart = anchor
					b.rawLines[j].cleanEnd = anchor
				}
				b.rawLines = b.rawLines[keepFrom:]
				return true
			}
			if pEnd < segEnd {
				subEnd = pEnd
				outStr, _, _, _, rebuiltBarriers, rebuiltMeta, _, rebuiltLineMetaIdx, evictMeta = sanitizeSegmentWithMultilineRecoveryFullWithSegNonCred(
					retainedFull,
					segStart,
					subEnd,
					b.rawLines[:matCount],
					segEntryInLogfmt,
					segEntryNonCredJSON,
					false, "", "", false, false, false, 0, false, false, pendingAuthArrayState{}, diagSecretArrayState{}, diagCredContainerState{}, diagNonCredJSONState{}, diagOpenQuoteNone, diagOpenQuoteNone, false, false,
					b.quoteBarriers,
					b.retainedMeta,
					b.preparedSecrets,
					b.multilineSecrets,
					b.redactedExporterForms,
				)
			}
		}
		b.captureSafePrefixesBeforeRawDropLocked(b.rawLines[:matCount])
		// Keep matched trailing lines whose normalized bytes lie within maxMultilineSecretLen of the
		// active raw window end so overlapping multiline literals (e.g. A\nB and B\nC) retain shared lines.
		keepFrom := matCount
		rawAfter := b.rawBytes
		for j := range matCount {
			rawAfter -= len(b.rawLines[j].rawWithNL)
		}
		if b.maxMultilineSecretLen > 0 && rawAfter <= collectorMaxDiagBytes {
			accNorm := 0
			for j := matCount; j < len(b.rawLines); j++ {
				accNorm += len(b.rawLines[j].rawLine) + 1
			}
			for cand := lastMatchedRawIdx; cand >= 1; cand-- {
				candPhys := len(b.rawLines[cand].rawWithNL)
				candNorm := len(b.rawLines[cand].rawLine) + 1
				if rawAfter+candPhys > collectorMaxDiagBytes || accNorm >= b.maxMultilineSecretLen {
					break
				}
				rawAfter += candPhys
				accNorm += candNorm
				keepFrom = cand
			}
		}
		dropCount = keepFrom
	}

	oldSegLen := subEnd - segStart
	retainedChanged := len(outStr) != oldSegLen || outStr != retainedFull[segStart:subEnd]
	if !retainedChanged && dropCount == 0 {
		return false
	}
	delta := len(outStr) - oldSegLen

	if retainedChanged {
		var nextBuf bytes.Buffer
		if newLen := b.retained.Len() + delta; newLen > 0 {
			nextBuf.Grow(newLen)
		}
		nextBuf.WriteString(retainedFull[:segStart])
		nextBuf.WriteString(outStr)
		nextBuf.WriteString(retainedFull[subEnd:])
		b.retained = nextBuf

		for i := targetSegID; i < len(b.omittedMarkers); i++ {
			b.omittedMarkers[i].start += delta
			b.omittedMarkers[i].end += delta
		}

		var nextBarriers []diagQuoteBarrier
		for _, br := range b.quoteBarriers {
			if br.pos <= segStart {
				nextBarriers = append(nextBarriers, br)
			}
		}
		for _, relBr := range rebuiltBarriers {
			absBr := diagQuoteBarrier{
				pos:               segStart + relBr.pos,
				enterLogfmtKnown:  relBr.enterLogfmtKnown,
				enterLogfmtQuoted: relBr.enterLogfmtQuoted,
			}
			if absBr.pos > segStart && absBr.pos <= segStart+len(outStr) {
				nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, absBr)
			}
		}
		suffix := retainedFull[subEnd:]
		suffixStartsLine := (len(outStr) > 0 && outStr[len(outStr)-1] == '\n') ||
			(len(outStr) == 0 && (segStart == 0 || retainedFull[segStart-1] == '\n'))
		suffixUnknown := false
		if len(nextBarriers) > 0 && len(b.quoteBarriers) > 0 && b.quoteBarriers[len(b.quoteBarriers)-1].pos >= subEnd {
			lastB := nextBarriers[len(nextBarriers)-1]
			if !lastB.enterLogfmtKnown && !lastB.untypedInherit {
				outStartAfterMidLine := func() int {
					if segStart > 0 && retainedFull[segStart-1] != '\n' {
						if nl := strings.IndexByte(outStr, '\n'); nl >= 0 {
							return nl + 1
						}
						return len(outStr)
					}
					return 0
				}
				switch {
				case lastB.pos > segStart && lastB.pos <= segStart+len(outStr):
					relFrom := lastB.pos - segStart
					known, _ := advanceUnknownAcrossStructuredLines(outStr, false, relFrom, relFrom, len(outStr))
					suffixUnknown = !known
				case lastB.pos == segStart:
					outFrom := outStartAfterMidLine()
					known, _ := advanceUnknownAcrossStructuredLines(outStr, false, outFrom, outFrom, len(outStr))
					suffixUnknown = !known
				case lastB.pos < segStart:
					known, _ := advanceUnknownAcrossStructuredLines(retainedFull, false, 0, lastB.pos, segStart)
					if !known {
						outFrom := outStartAfterMidLine()
						known, _ = advanceUnknownAcrossStructuredLines(outStr, false, outFrom, outFrom, len(outStr))
					}
					suffixUnknown = !known
				}
			}
		}
		suffixCursor := 0
		if !suffixStartsLine {
			if nl := strings.IndexByte(suffix, '\n'); nl >= 0 {
				suffixCursor = nl + 1
			} else {
				suffixCursor = len(suffix)
			}
		}
		advanceSuffixCursorPastRel := func(relPos int) {
			if suffixCursor >= relPos {
				return
			}
			if (relPos == 0 && suffixStartsLine) || (relPos > 0 && relPos <= len(suffix) && suffix[relPos-1] == '\n') {
				suffixCursor = relPos
			} else if relPos < len(suffix) {
				if nl := strings.IndexByte(suffix[relPos:], '\n'); nl >= 0 {
					suffixCursor = relPos + nl + 1
				} else {
					suffixCursor = len(suffix)
				}
			}
		}
		prevRel := 0
		for _, br := range b.quoteBarriers {
			if br.pos < subEnd {
				continue
			}
			relPos := br.pos - subEnd
			suffixKnown := !suffixUnknown
			suffixKnown, suffixCursor = advanceUnknownAcrossStructuredLines(suffix, suffixKnown, suffixCursor, prevRel, relPos)
			suffixUnknown = !suffixKnown
			prevRel = relPos

			mappedPos := br.pos + delta
			if suffixUnknown {
				atLineStart := (relPos == 0 && suffixStartsLine) ||
					(relPos > 0 && relPos <= len(suffix) && suffix[relPos-1] == '\n')
				if atLineStart && relPos < len(suffix) && nextLineStartsStructuredRecord(suffix, relPos) {
					suffixUnknown = false
					nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, diagQuoteBarrier{
						pos:               mappedPos,
						enterLogfmtKnown:  true,
						enterLogfmtQuoted: false,
					})
					continue
				}
				if br.enterLogfmtKnown || br.untypedInherit {
					continue
				}
			}
			if !br.enterLogfmtKnown && !br.untypedInherit {
				suffixUnknown = true
				advanceSuffixCursorPastRel(relPos)
			}
			if br.pos == subEnd && len(nextBarriers) > 0 && nextBarriers[len(nextBarriers)-1].pos == mappedPos &&
				!nextBarriers[len(nextBarriers)-1].enterLogfmtKnown && !nextBarriers[len(nextBarriers)-1].untypedInherit {
				continue
			}
			nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, diagQuoteBarrier{
				pos:               mappedPos,
				enterLogfmtKnown:  br.enterLogfmtKnown,
				enterLogfmtQuoted: br.enterLogfmtQuoted,
				untypedInherit:    br.untypedInherit,
			})
		}
		b.quoteBarriers = nextBarriers

		var nextMeta []diagRetainedLineMeta
		for _, m := range b.retainedMeta {
			if int(m.cleanEnd) <= segStart {
				nextMeta = append(nextMeta, m)
			}
		}
		nextMeta = append(nextMeta, rebuiltMeta...)
		for _, m := range b.retainedMeta {
			if int(m.cleanStart) >= subEnd {
				m.cleanStart += int32(delta)
				m.cleanEnd += int32(delta)
				nextMeta = append(nextMeta, m)
			}
		}
		b.retainedMeta = nextMeta
	}

	if dropCount < matCount {
		if len(rebuiltLineMetaIdx) == 0 || len(rebuiltMeta) == 0 {
			dropCount = matCount
		} else {
			prefixCount := len(rebuiltLineMetaIdx) - matCount
			if prefixCount < 0 {
				prefixCount = 0
			}
			// Compute last line index contributing to each rebuiltMeta entry so collapsed runs emit cleanLine once.
			lastLineForMeta := make([]int, len(rebuiltMeta))
			for i := range lastLineForMeta {
				lastLineForMeta[i] = -1
			}
			for allIdx, mIdx := range rebuiltLineMetaIdx {
				if mIdx >= 0 && mIdx < len(lastLineForMeta) {
					lastLineForMeta[mIdx] = allIdx
				}
			}
			for j := dropCount; j < matCount; j++ {
				allIdx := prefixCount + j
				if j < len(evictMeta.segLineAllIdx) {
					allIdx = evictMeta.segLineAllIdx[j]
				}
				mIdx := -1
				if allIdx < len(rebuiltLineMetaIdx) {
					mIdx = rebuiltLineMetaIdx[allIdx]
				}
				b.rawLines[j].overlapPreserved = true
				b.rawLines[j].trimmedTail = false
				if mIdx < 0 || mIdx >= len(rebuiltMeta) {
					b.rawLines[j].quoteBarriersRel = nil
					b.rawLines[j].quoteBarrierAfter = false
					b.rawLines[j].quoteBarrierKnown = false
					b.rawLines[j].quoteBarrierLogfmt = false
					b.rawLines[j].suppress = true
					b.rawLines[j].collapsedIntoNext = false
					b.rawLines[j].collapsedPrefixLen = 0
					b.rawLines[j].collapsedPrefixContrib = false
					b.rawLines[j].collapsedAppliedSpans = nil
					b.rawLines[j].collapsedAppliedCross = false
					anchor := suppressedAnchorOffsetInRebuilt(segStart, segStart+len(outStr), allIdx, rebuiltLineMetaIdx, rebuiltMeta)
					b.rawLines[j].cleanLine = ""
					b.rawLines[j].cleanStart = anchor
					b.rawLines[j].cleanEnd = anchor
					continue
				}
				rm := rebuiltMeta[mIdx]
				b.rawLines[j].suppress = false
				b.rawLines[j].metaMinID = rm.minID
				b.rawLines[j].metaMaxID = rm.maxID
				if lastLineForMeta[mIdx] != allIdx {
					b.rawLines[j].quoteBarriersRel = nil
					b.rawLines[j].quoteBarrierAfter = false
					b.rawLines[j].quoteBarrierKnown = false
					b.rawLines[j].quoteBarrierLogfmt = false
					if !b.rawLines[j].collapsedIntoNext {
						if allIdx < len(evictMeta.collapsedAppliedSpans) {
							b.rawLines[j].collapsedAppliedSpans = evictMeta.collapsedAppliedSpans[allIdx]
						}
						b.rawLines[j].collapsedAppliedCross = allIdx < len(evictMeta.collapsedAppliedCross) && evictMeta.collapsedAppliedCross[allIdx]
					}
					b.rawLines[j].collapsedIntoNext = true
					b.rawLines[j].collapsedPrefixLen = 0
					b.rawLines[j].collapsedPrefixContrib = b.rawLines[j].collapsedPrefixContrib || (allIdx < len(evictMeta.collapsedContribs) && evictMeta.collapsedContribs[allIdx])
					b.rawLines[j].cleanLine = ""
					b.rawLines[j].cleanStart = int(rm.cleanStart)
					b.rawLines[j].cleanEnd = int(rm.cleanStart)
				} else {
					relStart := int(rm.cleanStart) - segStart
					relEnd := int(rm.cleanEnd) - segStart
					var lineStr string
					if relStart >= 0 && relEnd <= len(outStr) && relStart < relEnd {
						lineStr = strings.TrimSuffix(outStr[relStart:relEnd], "\n")
					}
					b.rawLines[j].collapsedIntoNext = false
					b.rawLines[j].collapsedPrefixLen = int(rm.collapsedPrefixLen)
					b.rawLines[j].collapsedPrefixContrib = false
					b.rawLines[j].collapsedAppliedSpans = nil
					b.rawLines[j].collapsedAppliedCross = false
					b.rawLines[j].cleanLine = lineStr
					b.rawLines[j].cleanStart = int(rm.cleanStart)
					b.rawLines[j].cleanEnd = int(rm.cleanEnd)
					populateEntryBarriersFromRebuilt(&b.rawLines[j], segStart, rm, len(lineStr), rebuiltBarriers)
				}
			}
		}
	}

	for j := matCount; j < len(b.rawLines); j++ {
		b.rawLines[j].cleanStart += delta
		b.rawLines[j].cleanEnd += delta
	}
	for j := range dropCount {
		b.rawBytes -= len(b.rawLines[j].rawWithNL)
		b.rawLines[j] = diagRawLineEntry{}
	}
	b.rawLines = b.rawLines[dropCount:]
	if lastMatchedRawIdx >= 0 && targetSegID == b.curSegID && fullEvictMeta.hasExitCredContainer && fullEvictMeta.exitCredContainer.active {
		b.pendingCredContainer = fullEvictMeta.exitCredContainer
		b.pendingNonCredJSON.reset()
		b.pendingQuotedSecret = diagOpenQuoteNone
		b.pendingAuthQuote = diagOpenQuoteNone
		b.pendingSecretArray = diagSecretArrayState{}
		b.pendingLogfmtQuoted = false
		for j := range b.rawLines {
			if b.rawLines[j].segID != targetSegID {
				break
			}
			if b.rawLines[j].suppress {
				b.rawLines[j].pendCredContainer = fullEvictMeta.exitCredContainer
				b.rawLines[j].pendNonCredJSON.reset()
			}
		}
	} else if targetSegID == b.curSegID && lastMatchedRawIdx >= 0 && b.pendingNonCredJSON.active {
		curRetained := b.retained.String()
		if segStart <= len(curRetained) {
			rebuiltNonCred := computeSegmentExitNonCredJSON(curRetained[segStart:], segEntryNonCredJSON)
			if b.pendingNonCredJSON.topEffCred() && rebuiltNonCred.active && !rebuiltNonCred.topEffCred() {
				rebuiltNonCred.reset()
			}
			b.pendingNonCredJSON = rebuiltNonCred
			for j := range b.rawLines {
				if b.rawLines[j].segID != targetSegID {
					break
				}
				if b.rawLines[j].suppress {
					b.rawLines[j].pendNonCredJSON = rebuiltNonCred
				}
			}
		}
	}

	// Fail closed when replacement expands past collectorMaxDiagBytes: apply the redaction
	// and truncate the excess retained suffix cleanly rather than popping unredacted lines.
	if b.retained.Len() > collectorMaxDiagBytes {
		b.truncateRetainedOverflowLocked()
	}
	return true
}

func (b *BoundedDiagBuffer) truncateRetainedOverflowLocked() {
	if b.retained.Len() <= collectorMaxDiagBytes {
		return
	}
	b.markTruncatedLocked()
	kept := b.retained.Bytes()[:collectorMaxDiagBytes]
	truncEnd := len(kept)
	if lastNL := bytes.LastIndexByte(kept, '\n'); lastNL >= 0 {
		truncEnd = lastNL + 1
	}
	truncatedCopy := append([]byte(nil), kept[:truncEnd]...)
	b.retained.Reset()
	b.retained.Write(truncatedCopy)

	keepMarkers := 0
	for keepMarkers < len(b.omittedMarkers) && b.omittedMarkers[keepMarkers].end <= truncEnd {
		keepMarkers++
	}
	b.omittedMarkers = b.omittedMarkers[:keepMarkers]
	if b.curSegID > keepMarkers {
		b.curSegID = keepMarkers
	}

	var prunedBarriers []diagQuoteBarrier
	for _, br := range b.quoteBarriers {
		if br.pos <= truncEnd {
			prunedBarriers = append(prunedBarriers, br)
		}
	}
	b.quoteBarriers = prunedBarriers

	var prunedMeta []diagRetainedLineMeta
	for _, m := range b.retainedMeta {
		if int(m.cleanEnd) <= truncEnd {
			prunedMeta = append(prunedMeta, m)
		}
	}
	b.retainedMeta = prunedMeta

	keepRaw := 0
	for keepRaw < len(b.rawLines) {
		if b.rawLines[keepRaw].cleanEnd > truncEnd || b.rawLines[keepRaw].cleanStart > truncEnd {
			break
		}
		keepRaw++
	}
	for j := keepRaw; j < len(b.rawLines); j++ {
		b.rawBytes -= len(b.rawLines[j].rawWithNL)
		b.rawLines[j] = diagRawLineEntry{}
	}
	b.rawLines = b.rawLines[:keepRaw]
}

func (b *BoundedDiagBuffer) resolvePendingShortFoldLocked() {
	if len(b.pendingShortFold) == 0 || b.truncated {
		b.pendingShortFold = nil
		return
	}
	pending := b.pendingShortFold
	b.pendingShortFold = nil
	b.resolvePendingFoldSliceLocked(pending, true)
}

func (b *BoundedDiagBuffer) resolvePendingAuthFoldLocked() {
	if len(b.pendingAuthFold) == 0 || b.truncated {
		b.pendingAuthFold = nil
		return
	}
	pending := b.pendingAuthFold
	b.pendingAuthFold = nil
	b.resolvePendingFoldSliceLocked(pending, false)
}

type diagFoldShiftPatch struct {
	posStart int
	posEnd   int
	delta    int
}

func binarySearchIndex(n int, pred func(int) bool) int {
	lo, hi := 0, n
	for lo < hi {
		mid := lo + (hi-lo)/2
		if pred(mid) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo
}

func buildDiagFoldShiftFuncs(patches []diagFoldShiftPatch) (shiftStartPos, shiftEndPos func(oldPos int) int) {
	prefixDelta := make([]int, len(patches)+1)
	for i, pt := range patches {
		prefixDelta[i+1] = prefixDelta[i] + pt.delta
	}
	shiftStartPos = func(oldPos int) int {
		idx := binarySearchIndex(len(patches), func(i int) bool {
			return oldPos <= patches[i].posStart
		})
		return oldPos + prefixDelta[idx]
	}
	shiftEndPos = func(oldPos int) int {
		idx := binarySearchIndex(len(patches), func(i int) bool {
			return oldPos < patches[i].posEnd
		})
		return oldPos + prefixDelta[idx]
	}
	return shiftStartPos, shiftEndPos
}

func extractPrePEMDeferAuthToken(clean string) string {
	noCR := strings.TrimSuffix(clean, "\r")
	if strings.HasSuffix(noCR, "[REDACTED_PRIVATE_KEY]") {
		prePEM := strings.TrimSuffix(noCR, "[REDACTED_PRIVATE_KEY]")
		return strings.TrimRight(prePEM, " \t")
	}
	return noCR
}

func isRedactedAndSpaceOnly(s string) bool {
	for i := 0; i < len(s); {
		if s[i] == ' ' || s[i] == '\t' || s[i] == '\r' {
			i++
			continue
		}
		if s[i] == '[' {
			if mLen, ok := matchRedactedTokenLenAt(s, i); ok {
				i += mLen
				continue
			}
		}
		return false
	}
	return true
}

func matchDiagDeferTokenEnd(text string, minStart, noCREnd int, token string) (tokStart, tokEnd int, ok bool) {
	if token == "" || noCREnd <= minStart || noCREnd > len(text) {
		return 0, 0, false
	}
	tokLen := len(token)
	if noCREnd-tokLen >= minStart && text[noCREnd-tokLen:noCREnd] == token {
		return noCREnd - tokLen, noCREnd, true
	}
	const pemMarker = "[REDACTED_PRIVATE_KEY]"
	if noCREnd-minStart >= len(pemMarker)+tokLen &&
		text[noCREnd-len(pemMarker):noCREnd] == pemMarker &&
		!strings.HasSuffix(token, pemMarker) {
		subEnd := noCREnd - len(pemMarker)
		for subEnd > minStart && (text[subEnd-1] == ' ' || text[subEnd-1] == '\t') {
			subEnd--
		}
		if subEnd-tokLen >= minStart && text[subEnd-tokLen:subEnd] == token {
			return subEnd - tokLen, subEnd, true
		}
	}
	return 0, 0, false
}

func matchDiagDeferTokenEndBytes(text []byte, minStart, noCREnd int, token string) (tokStart, tokEnd int, ok bool) {
	if token == "" || noCREnd <= minStart || noCREnd > len(text) {
		return 0, 0, false
	}
	tokLen := len(token)
	if noCREnd-tokLen >= minStart && string(text[noCREnd-tokLen:noCREnd]) == token {
		return noCREnd - tokLen, noCREnd, true
	}
	const pemMarker = "[REDACTED_PRIVATE_KEY]"
	if noCREnd-minStart >= len(pemMarker)+tokLen &&
		string(text[noCREnd-len(pemMarker):noCREnd]) == pemMarker &&
		!strings.HasSuffix(token, pemMarker) {
		subEnd := noCREnd - len(pemMarker)
		for subEnd > minStart && (text[subEnd-1] == ' ' || text[subEnd-1] == '\t') {
			subEnd--
		}
		if subEnd-tokLen >= minStart && string(text[subEnd-tokLen:subEnd]) == token {
			return subEnd - tokLen, subEnd, true
		}
	}
	return 0, 0, false
}

func replaceDeferTokenPreservingPEM(token string) string {
	const pemMarker = "[REDACTED_PRIVATE_KEY]"
	if !strings.Contains(token, pemMarker) {
		return "[REDACTED]"
	}
	var sb strings.Builder
	cur := 0
	for cur < len(token) {
		segStart := cur
		idx := strings.Index(token[cur:], pemMarker)
		var seg string
		if idx < 0 {
			seg = token[cur:]
			cur = len(token)
		} else {
			seg = token[cur : cur+idx]
			cur += idx + len(pemMarker)
		}
		if seg != "" {
			if isRedactedAndSpaceOnly(seg) {
				sb.WriteString(seg)
			} else {
				lead := 0
				for lead < len(seg) && (seg[lead] == ' ' || seg[lead] == '\t') {
					lead++
				}
				trail := len(seg)
				for trail > lead && (seg[trail-1] == ' ' || seg[trail-1] == '\t') {
					trail--
				}
				if lead > 0 && segStart > 0 {
					sb.WriteString(seg[:lead])
				}
				sb.WriteString("[REDACTED]")
				if trail < len(seg) && idx >= 0 {
					sb.WriteString(seg[trail:])
				}
			}
		}
		if idx >= 0 {
			sb.WriteString(pemMarker)
		}
	}
	return sb.String()
}

func (b *BoundedDiagBuffer) resolvePendingFoldSliceLocked(pending []diagPendingShortFoldLine, clearDeferTok bool) {
	if len(pending) == 0 || b.truncated {
		return
	}

	buf := b.retained.Bytes()
	type foldPatch struct {
		metaID   int32
		metaIdx  int
		posStart int
		posEnd   int
		delta    int
		tokLen   int
		token    string
		repl     string
	}
	var patches []foldPatch
	for _, ps := range pending {
		if ps.token == "" {
			continue
		}
		mIdx, found := slices.BinarySearchFunc(b.retainedMeta, ps.metaID, func(m diagRetainedLineMeta, id int32) int {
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
		m := b.retainedMeta[mIdx]
		posEnd := int(m.cleanEnd)
		if posEnd > int(m.cleanStart) && posEnd <= len(buf) && buf[posEnd-1] == '\n' {
			posEnd--
		}
		if posEnd > int(m.cleanStart) && posEnd <= len(buf) && buf[posEnd-1] == '\r' {
			posEnd--
		}
		minStart := int(m.cleanStart) + int(m.collapsedPrefixLen)
		posStart, patchEnd, ok := matchDiagDeferTokenEndBytes(buf, minStart, posEnd, ps.token)
		if !ok {
			continue
		}
		tokLen := patchEnd - posStart
		if len(patches) > 0 && (posStart < patches[len(patches)-1].posEnd || mIdx <= patches[len(patches)-1].metaIdx) {
			continue
		}
		repl := replaceDeferTokenPreservingPEM(ps.token)
		patches = append(patches, foldPatch{
			metaID:   ps.metaID,
			metaIdx:  mIdx,
			posStart: posStart,
			posEnd:   patchEnd,
			delta:    len(repl) - tokLen,
			tokLen:   tokLen,
			token:    ps.token,
			repl:     repl,
		})
	}
	if len(patches) == 0 {
		return
	}

	if clearDeferTok && len(b.pendingAuthFold) > 0 {
		for _, pt := range patches {
			for ai := range b.pendingAuthFold {
				if b.pendingAuthFold[ai].metaID == pt.metaID {
					tok := b.pendingAuthFold[ai].token
					if tokStart, tokEnd, ok := matchDiagDeferTokenEnd(tok, 0, len(tok), pt.token); ok {
						b.pendingAuthFold[ai].token = tok[:tokStart] + pt.repl + tok[tokEnd:]
					}
				}
			}
		}
	}

	firstPos := patches[0].posStart
	tailCopy := append([]byte(nil), buf[firstPos:]...)
	b.retained.Truncate(firstPos)
	cursor := firstPos
	for _, pt := range patches {
		if pt.posStart > cursor {
			b.retained.Write(tailCopy[cursor-firstPos : pt.posStart-firstPos])
		}
		b.retained.WriteString(pt.repl)
		cursor = pt.posEnd
	}
	if cursor < len(buf) {
		b.retained.Write(tailCopy[cursor-firstPos:])
	}

	shiftPatches := make([]diagFoldShiftPatch, len(patches))
	for i, pt := range patches {
		shiftPatches[i] = diagFoldShiftPatch{
			posStart: pt.posStart,
			posEnd:   pt.posEnd,
			delta:    pt.delta,
		}
	}
	shiftStartPos, shiftEndPos := buildDiagFoldShiftFuncs(shiftPatches)

	for i := patches[0].metaIdx; i < len(b.retainedMeta); i++ {
		b.retainedMeta[i].cleanStart = int32(shiftStartPos(int(b.retainedMeta[i].cleanStart)))
		b.retainedMeta[i].cleanEnd = int32(shiftEndPos(int(b.retainedMeta[i].cleanEnd)))
	}
	for i := len(b.quoteBarriers) - 1; i >= 0; i-- {
		if b.quoteBarriers[i].pos < firstPos {
			break
		}
		b.quoteBarriers[i].pos = shiftEndPos(b.quoteBarriers[i].pos)
	}
	for i := len(b.omittedMarkers) - 1; i >= 0; i-- {
		if b.omittedMarkers[i].end < firstPos {
			break
		}
		b.omittedMarkers[i].start = shiftStartPos(b.omittedMarkers[i].start)
		b.omittedMarkers[i].end = shiftEndPos(b.omittedMarkers[i].end)
	}
	firstRaw := len(b.rawLines)
	minID := patches[0].metaID
	for firstRaw > 0 {
		r := b.rawLines[firstRaw-1]
		if r.cleanEnd <= firstPos && r.metaMaxID < minID {
			break
		}
		firstRaw--
	}
	for i := firstRaw; i < len(b.rawLines); i++ {
		r := &b.rawLines[i]
		if !r.suppress && !r.collapsedIntoNext {
			pIdx := binarySearchIndex(len(patches), func(j int) bool {
				return patches[j].metaID >= r.metaMinID
			})
			if pIdx < len(patches) && patches[pIdx].metaID <= r.metaMaxID {
				pt := patches[pIdx]
				cleanNoCRLen := len(r.cleanLine)
				if cleanNoCRLen > 0 && r.cleanLine[cleanNoCRLen-1] == '\r' {
					cleanNoCRLen--
				}
				minStart := min(cleanNoCRLen, r.collapsedPrefixLen)
				if tokStart, patchEnd, ok := matchDiagDeferTokenEnd(r.cleanLine, minStart, cleanNoCRLen, pt.token); ok {
					r.cleanLine = r.cleanLine[:tokStart] + pt.repl + r.cleanLine[patchEnd:]
					for bi := range r.quoteBarriersRel {
						if r.quoteBarriersRel[bi].pos >= patchEnd {
							r.quoteBarriersRel[bi].pos += pt.delta
						} else if r.quoteBarriersRel[bi].pos > tokStart {
							r.quoteBarriersRel[bi].pos = tokStart + len(pt.repl)
						}
					}
				}
				rawNoCRLen := len(r.rawLine)
				if rawNoCRLen > 0 && r.rawLine[rawNoCRLen-1] == '\r' {
					rawNoCRLen--
				}
				if !clearDeferTok {
					rawEnd := rawNoCRLen
					if pemSpans, nextInPEM := collectPEMLineSpans(r.rawLine[:rawNoCRLen]); nextInPEM && len(pemSpans) > 0 {
						rawEnd = pemSpans[len(pemSpans)-1].start
						for rawEnd > 0 && (r.rawLine[rawEnd-1] == ' ' || r.rawLine[rawEnd-1] == '\t') {
							rawEnd--
						}
					}
					if rawEnd > 0 {
						r.resolvedShortFoldStart = 0
						r.resolvedShortFoldEnd = rawEnd
					}
				} else if rawNoCRLen >= pt.tokLen && r.rawLine[rawNoCRLen-pt.tokLen:rawNoCRLen] == pt.token {
					r.resolvedShortFoldStart = rawNoCRLen - pt.tokLen
					r.resolvedShortFoldEnd = rawNoCRLen
				}
				if clearDeferTok {
					r.deferShortFoldTok = ""
					if r.deferAuthFoldTok != "" {
						if tokStart, tokEnd, ok := matchDiagDeferTokenEnd(r.deferAuthFoldTok, 0, len(r.deferAuthFoldTok), pt.token); ok {
							r.deferAuthFoldTok = r.deferAuthFoldTok[:tokStart] + pt.repl + r.deferAuthFoldTok[tokEnd:]
						}
					}
				} else {
					r.deferAuthFoldTok = ""
				}
			}
		}
		r.cleanStart = shiftStartPos(r.cleanStart)
		r.cleanEnd = shiftEndPos(r.cleanEnd)
	}
}

func (b *BoundedDiagBuffer) materializeCurrentSegMultilineBeforeOverlongLocked() {
	if b.truncated || len(b.multilineSecrets) == 0 || len(b.rawLines) == 0 {
		return
	}
	segID := b.curSegID
	segStart := 0
	segEntryInLogfmt := false
	var segEntryNonCredJSON diagNonCredJSONState
	if segID > 0 && segID-1 < len(b.omittedMarkers) {
		segStart = b.omittedMarkers[segID-1].end
		mPrev := b.omittedMarkers[segID-1]
		segEntryInLogfmt = mPrev.exitLogfmt || mPrev.exitQuote == diagOpenQuoteEscapedLogfmt
		segEntryNonCredJSON = mPrev.exitNonCredJSON
	}
	segEnd := b.retained.Len()
	if segEnd <= segStart {
		return
	}
	curStart := len(b.rawLines)
	for curStart > 0 && b.rawLines[curStart-1].segID == segID {
		curStart--
	}
	curSegRawLines := b.rawLines[curStart:]
	if len(curSegRawLines) == 0 {
		return
	}
	outStr, _, _, _, _, _, lastMatchedSegIdx, _, matMeta := sanitizeSegmentWithMultilineRecoveryFullWithSegNonCred(
		b.retained.String(),
		segStart,
		segEnd,
		curSegRawLines,
		segEntryInLogfmt,
		segEntryNonCredJSON,
		false, "", "", false, false, false, 0, false, false, pendingAuthArrayState{},
		diagSecretArrayState{}, diagCredContainerState{}, diagNonCredJSONState{}, diagOpenQuoteNone, diagOpenQuoteNone, false, false,
		b.quoteBarriers,
		b.retainedMeta,
		b.preparedSecrets,
		b.multilineSecrets,
		b.redactedExporterForms,
	)
	if lastMatchedSegIdx < 0 {
		return
	}
	if matMeta.hasExitCredContainer && matMeta.exitCredContainer.active {
		b.pendingCredContainer = matMeta.exitCredContainer
		b.pendingNonCredJSON.reset()
		b.pendingQuotedSecret = diagOpenQuoteNone
		b.pendingAuthQuote = diagOpenQuoteNone
		b.pendingSecretArray = diagSecretArrayState{}
		b.pendingLogfmtQuoted = false
		return
	}
	if b.pendingNonCredJSON.active {
		rebuiltNonCred := computeSegmentExitNonCredJSON(outStr, segEntryNonCredJSON)
		if b.pendingNonCredJSON.topEffCred() && rebuiltNonCred.active && !rebuiltNonCred.topEffCred() {
			rebuiltNonCred.reset()
		}
		b.pendingNonCredJSON = rebuiltNonCred
	}
}

func (b *BoundedDiagBuffer) tryMaterializeCompletedLineLockedWithNonCred(
	line, rawPending, clean string,
	curLineMetaID, newLinePEMOcc int32,
	entryInPEM, entryBearer, entryFold bool,
	entryFoldMin uint8,
	entryExplicitBearer, entryExplicitAuthHeaderOnly bool,
	entryExplicitAuthArray pendingAuthArrayState,
	entrySecretArray diagSecretArrayState,
	entryCredContainer diagCredContainerState,
	entryNonCredJSON diagNonCredJSONState,
	entryQuote diagOpenQuoteKind,
	entryAuthQuote diagOpenQuoteKind,
	entryLogfmt bool,
	nextQuotedSecret diagOpenQuoteKind,
	nextPendingFold bool,
	continuedPrevFold bool,
	deferTok, deferAuthTok string,
	evictHysteresis int,
) (bool, string) {
	if b.truncated || len(b.multilineSecrets) == 0 || !b.canLineCompleteMultilineSecretLocked(line) {
		return false, ""
	}
	segID := b.curSegID
	segStart := 0
	segEntryInLogfmt := false
	var segEntryNonCredJSON diagNonCredJSONState
	if segID > 0 && segID-1 < len(b.omittedMarkers) {
		segStart = b.omittedMarkers[segID-1].end
		mPrev := b.omittedMarkers[segID-1]
		segEntryInLogfmt = mPrev.exitLogfmt || mPrev.exitQuote == diagOpenQuoteEscapedLogfmt
		segEntryNonCredJSON = mPrev.exitNonCredJSON
	}
	segEnd := b.retained.Len()
	if segEnd <= segStart {
		return false, ""
	}
	curStart := len(b.rawLines)
	for curStart > 0 && b.rawLines[curStart-1].segID == segID {
		curStart--
	}
	curSegRawLines := b.rawLines[curStart:]
	if len(curSegRawLines) == 0 {
		return false, ""
	}
	outStr, rebuiltPending, pendingHandled, pendingCrossed, rebuiltBarriers, rebuiltMeta, lastMatchedSegIdx, rebuiltLineMetaIdx, pendingMeta := sanitizeSegmentWithMultilineRecoveryFullWithSegNonCred(
		b.retained.String(),
		segStart,
		segEnd,
		curSegRawLines,
		segEntryInLogfmt,
		segEntryNonCredJSON,
		true, rawPending, clean, entryInPEM, entryBearer, entryFold, entryFoldMin, entryExplicitBearer, entryExplicitAuthHeaderOnly, entryExplicitAuthArray,
		entrySecretArray, entryCredContainer, entryNonCredJSON, entryQuote, entryAuthQuote, entryLogfmt, false,
		b.quoteBarriers,
		b.retainedMeta,
		b.preparedSecrets,
		b.multilineSecrets,
		b.redactedExporterForms,
	)
	if !pendingHandled || len(rebuiltLineMetaIdx) == 0 {
		return false, ""
	}
	if rebuiltPending != "" {
		hasTrailingCR := strings.HasSuffix(rebuiltPending, "\r")
		rebuiltPendingTrim := strings.TrimSuffix(rebuiltPending, "\r")
		pendingExplicitQuote := entryQuote
		pendingAuthArr := entryExplicitAuthArray
		if pendingCrossed {
			pendingExplicitQuote = diagOpenQuoteNone
			pendingAuthArr = pendingAuthArrayState{}
		}
		if remSpans := collectPendingExplicitBearerSpansWithAuthArray(
			rebuiltPendingTrim,
			false,
			entryBearer && !pendingCrossed,
			entryExplicitBearer && !pendingCrossed,
			entryExplicitAuthHeaderOnly && !pendingCrossed,
			pendingAuthArr,
			pendingExplicitQuote,
		); len(remSpans) > 0 {
			rebuiltPending = applyDiagRedactionSpans(rebuiltPendingTrim, remSpans)
			if hasTrailingCR {
				rebuiltPending += "\r"
			}
		}
	}

	var newLineClean string
	var newLineStart, newLineEnd int
	var newSegText string
	var collapsedLinePrefix string
	collapsedTail := pendingCrossed && strings.HasSuffix(outStr, "[REDACTED]\n") && strings.HasPrefix(rebuiltPending, "[REDACTED]")
	if collapsedTail {
		newLineClean = "[REDACTED]" + rebuiltPending[len("[REDACTED]"):]
		prefixOut := outStr[:len(outStr)-len("[REDACTED]\n")]
		newLineStart = segStart + len(prefixOut)
		newSegText = prefixOut + newLineClean + "\n"
		newLineEnd = segStart + len(newSegText)
		if nl := strings.LastIndexByte(prefixOut, '\n'); nl >= 0 {
			collapsedLinePrefix = prefixOut[nl+1:]
		} else {
			collapsedLinePrefix = prefixOut
		}
	} else {
		newLineClean = rebuiltPending
		newLineStart = segStart + len(outStr)
		newSegText = outStr + rebuiltPending + "\n"
		newLineEnd = segStart + len(newSegText)
	}

	b.retained.Truncate(segStart)
	b.retained.WriteString(newSegText)
	if pendingMeta.hasExitCredContainer && pendingMeta.exitCredContainer.active {
		b.pendingCredContainer = pendingMeta.exitCredContainer
		b.pendingNonCredJSON.reset()
		b.pendingQuotedSecret = diagOpenQuoteNone
		b.pendingAuthQuote = diagOpenQuoteNone
		b.pendingSecretArray = diagSecretArrayState{}
		b.pendingLogfmtQuoted = false
	}
	if (collapsedTail || lastMatchedSegIdx >= 0) && b.pendingNonCredJSON.active {
		rebuiltNonCred := computeSegmentExitNonCredJSON(newSegText, segEntryNonCredJSON)
		if b.pendingNonCredJSON.topEffCred() && rebuiltNonCred.active && !rebuiltNonCred.topEffCred() {
			rebuiltNonCred.reset()
		}
		b.pendingNonCredJSON = rebuiltNonCred
	}

	var nextBarriers []diagQuoteBarrier
	for _, br := range b.quoteBarriers {
		if br.pos <= segStart {
			nextBarriers = append(nextBarriers, br)
		}
	}
	for _, relBr := range rebuiltBarriers {
		absBr := diagQuoteBarrier{
			pos:               min(segStart+relBr.pos, newLineEnd),
			enterLogfmtKnown:  relBr.enterLogfmtKnown,
			enterLogfmtQuoted: relBr.enterLogfmtQuoted,
		}
		if absBr.pos > segStart {
			nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, absBr)
		}
	}
	barrierAfter := false
	barrierKnown := false
	barrierEnterLogfmt := false
	effLine, effPEMOff, effPEMExited := effectiveNonPEMDiagLine(line, entryInPEM)
	needBarrierFromLine := entryQuote != diagOpenQuoteNone && !b.inPEMKeyBlock && effPEMExited && !isFreshDiagStructuredRecordLine(effLine)
	closedInClean := false
	if needBarrierFromLine && nextQuotedSecret == diagOpenQuoteNone && !pendingMeta.extraClosedPendQuote {
		if entryQuote.isEscaped() {
			closedInClean = findClosingJSONEscapedQuote(newLineClean) >= 0 || findEscapedQuoteOuterCloseFallback(newLineClean, entryQuote == diagOpenQuoteEscapedLogfmt) >= 0
		} else {
			closedInClean = findClosingDoubleQuoteOnLine(newLineClean) >= 0
		}
	}
	lineClosedBarrierNeeded := needBarrierFromLine && (pendingMeta.extraClosedPendQuote || (nextQuotedSecret == diagOpenQuoteNone && !closedInClean))
	alreadyUnknownAtOutEOF := segEndsUnknownAtEOF(outStr, rebuiltBarriers)
	outEndUnknown := !collapsedTail && (alreadyUnknownAtOutEOF || (pendingMeta.prevBarrier && !pendingMeta.prevBarrierKnown))
	emitCollapsedMidBarrier := func() {
		known := !alreadyUnknownAtOutEOF && !outEndUnknown && !b.inPEMKeyBlock && effPEMExited && !isFreshDiagStructuredRecordLine(effLine) && (!pendingMeta.prevBarrier || pendingMeta.prevBarrierKnown) && pendingMeta.extraStartZeroEnd > 0
		atLogfmt := false
		if known {
			effEnd := max(0, pendingMeta.extraStartZeroEnd-effPEMOff)
			prefixEnd := min(len(effLine), effEnd)
			atLogfmt = computeLineExitLogfmtQuoted(effLine[:prefixEnd], entryLogfmt || entryQuote == diagOpenQuoteEscapedLogfmt)
		}
		collapsePos := newLineStart + len("[REDACTED]")
		if collapsePos > segStart && collapsePos < newLineEnd {
			nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, diagQuoteBarrier{
				pos:               collapsePos,
				enterLogfmtKnown:  known,
				enterLogfmtQuoted: atLogfmt,
			})
		}
	}
	emittedMid := false
	if strings.HasPrefix(newLineClean, "[REDACTED]") && len(newLineClean) > len("[REDACTED]") &&
		(pendingMeta.prevBarrier || lineClosedBarrierNeeded) &&
		(collapsedTail || pendingMeta.extraStartZeroEnd > 0) {
		emitCollapsedMidBarrier()
		emittedMid = true
	}
	emittedStart := false
	emitNewLineStartBarrier := func() {
		if newLineStart > segStart && !alreadyUnknownAtOutEOF && !collapsedTail {
			nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, diagQuoteBarrier{
				pos:               newLineStart,
				enterLogfmtKnown:  pendingMeta.prevBarrierFromAfter && pendingMeta.prevBarrierKnown,
				enterLogfmtQuoted: pendingMeta.prevBarrierLogfmt,
			})
			emittedStart = true
		}
	}
	if !emittedMid && pendingMeta.prevBarrier {
		if !strings.HasPrefix(newLineClean, "[REDACTED]") {
			emitNewLineStartBarrier()
		} else if nextQuotedSecret != diagOpenQuoteNone {
			if pendingMeta.extraStartZeroEnd > 0 {
				emitCollapsedMidBarrier()
				emittedStart = true
			} else {
				emitNewLineStartBarrier()
			}
		}
	}
	prevSatisfied := pendingMeta.prevBarrier && !emittedStart && (collapsedTail || !isFreshDiagStructuredRecordLine(effLine))
	needEOLBarrier := !emittedMid && nextQuotedSecret == diagOpenQuoteNone &&
		((collapsedTail && (prevSatisfied || lineClosedBarrierNeeded)) ||
			(!collapsedTail && (prevSatisfied || (needBarrierFromLine && !closedInClean))))
	if needEOLBarrier && (len(nextBarriers) == 0 || newLineEnd > nextBarriers[len(nextBarriers)-1].pos) {
		barrierKnown = !alreadyUnknownAtOutEOF && !outEndUnknown && !b.inPEMKeyBlock && effPEMExited && !isFreshDiagStructuredRecordLine(effLine) && (!pendingMeta.prevBarrier || pendingMeta.prevBarrierKnown)
		if barrierKnown {
			barrierEnterLogfmt = computeLineExitLogfmtQuoted(effLine, entryLogfmt || entryQuote == diagOpenQuoteEscapedLogfmt)
		}
		nextBarriers = appendDiagQuoteBarrierSorted(nextBarriers, diagQuoteBarrier{
			pos:               newLineEnd,
			enterLogfmtKnown:  barrierKnown,
			enterLogfmtQuoted: barrierEnterLogfmt,
		})
		barrierAfter = true
	}
	b.quoteBarriers = nextBarriers

	var nextMeta []diagRetainedLineMeta
	for _, m := range b.retainedMeta {
		if int(m.cleanEnd) <= segStart {
			nextMeta = append(nextMeta, m)
		}
	}
	origRebuiltMeta := slices.Clone(rebuiltMeta)
	newEntryMinID := curLineMetaID
	if collapsedTail && len(rebuiltMeta) > 0 {
		last := &rebuiltMeta[len(rebuiltMeta)-1]
		last.cleanEnd = int32(newLineEnd)
		last.exitQuote = nextQuotedSecret
		last.collapsedPrefixLen = int32(len(collapsedLinePrefix))
		if last.minID == 0 || curLineMetaID < last.minID {
			last.minID = curLineMetaID
		}
		if curLineMetaID > last.maxID {
			last.maxID = curLineMetaID
		}
		newEntryMinID = last.minID
		nextMeta = append(nextMeta, rebuiltMeta...)
	} else {
		prevKnown, prevQuoted := false, false
		if newLineStart == segStart {
			if segStart == 0 {
				prevKnown = true
			}
		} else if len(rebuiltMeta) > 0 {
			pm := rebuiltMeta[len(rebuiltMeta)-1]
			if int(pm.cleanEnd) == newLineStart {
				prevKnown = pm.exitLogfmtKnown
				prevQuoted = pm.exitLogfmt
			}
		}
		hasBarrierForNewLine := false
		for _, br := range nextBarriers {
			if br.pos >= newLineStart {
				hasBarrierForNewLine = true
				break
			}
		}
		newExitKnown, newExitLogfmt := false, false
		if prevKnown && !entryInPEM && !b.inPEMKeyBlock &&
			entryQuote == diagOpenQuoteNone && nextQuotedSecret == diagOpenQuoteNone &&
			!barrierAfter && !hasBarrierForNewLine &&
			newLineClean == line && !strings.Contains(newLineClean, "[REDACTED") {
			newExitKnown = true
			newExitLogfmt = stepLogfmtQuotedSlice(newLineClean, prevQuoted, true)
		}
		nextMeta = append(nextMeta, rebuiltMeta...)
		nextMeta = append(nextMeta, diagRetainedLineMeta{
			cleanStart:      int32(newLineStart),
			cleanEnd:        int32(newLineEnd),
			minID:           curLineMetaID,
			maxID:           curLineMetaID,
			pemMarkerOcc:    newLinePEMOcc,
			inPEM:           entryInPEM,
			exitInPEM:       b.inPEMKeyBlock,
			pendQuote:       entryQuote,
			exitQuote:       nextQuotedSecret,
			exitLogfmtKnown: newExitKnown,
			exitLogfmt:      newExitLogfmt,
		})
	}
	b.retainedMeta = nextMeta

	if len(rebuiltLineMetaIdx) == 0 || len(rebuiltMeta) == 0 {
		b.captureSafePrefixesBeforeRawDropLocked(curSegRawLines)
		for j := range curSegRawLines {
			b.rawBytes -= len(curSegRawLines[j].rawWithNL)
			curSegRawLines[j] = diagRawLineEntry{}
		}
		b.rawLines = b.rawLines[:curStart]
	} else {
		prefixCount := max(0, len(rebuiltLineMetaIdx)-len(curSegRawLines))
		lastLineForMeta := make([]int, len(rebuiltMeta))
		for i := range lastLineForMeta {
			lastLineForMeta[i] = -1
		}
		for allIdx, mIdx := range rebuiltLineMetaIdx {
			if mIdx >= 0 && mIdx < len(lastLineForMeta) {
				lastLineForMeta[mIdx] = allIdx
			}
		}
		for j := range curSegRawLines {
			allIdx := prefixCount + j
			if j < len(pendingMeta.segLineAllIdx) {
				allIdx = pendingMeta.segLineAllIdx[j]
			}
			mIdx := -1
			if allIdx < len(rebuiltLineMetaIdx) {
				mIdx = rebuiltLineMetaIdx[allIdx]
			}
			if j <= lastMatchedSegIdx || collapsedTail {
				b.captureSafePrefixesBeforeRawDropLocked(curSegRawLines[j : j+1])
				curSegRawLines[j].overlapPreserved = true
				curSegRawLines[j].trimmedTail = false
			}
			if mIdx < 0 || mIdx >= len(rebuiltMeta) {
				if curSegRawLines[j].overlapPreserved {
					curSegRawLines[j].quoteBarriersRel = nil
					curSegRawLines[j].quoteBarrierAfter = false
					curSegRawLines[j].quoteBarrierKnown = false
					curSegRawLines[j].quoteBarrierLogfmt = false
				}
				curSegRawLines[j].suppress = true
				curSegRawLines[j].collapsedIntoNext = false
				curSegRawLines[j].collapsedPrefixLen = 0
				curSegRawLines[j].collapsedPrefixContrib = false
				curSegRawLines[j].collapsedAppliedSpans = nil
				curSegRawLines[j].collapsedAppliedCross = false
				anchor := suppressedAnchorOffsetInRebuilt(segStart, segStart+len(outStr), allIdx, rebuiltLineMetaIdx, origRebuiltMeta)
				curSegRawLines[j].cleanLine = ""
				curSegRawLines[j].cleanStart = anchor
				curSegRawLines[j].cleanEnd = anchor
				continue
			}
			rm := rebuiltMeta[mIdx]
			curSegRawLines[j].suppress = false
			curSegRawLines[j].metaMinID = rm.minID
			curSegRawLines[j].metaMaxID = rm.maxID
			isCollapsed := (collapsedTail && mIdx == len(rebuiltMeta)-1) || lastLineForMeta[mIdx] != allIdx
			if isCollapsed {
				if curSegRawLines[j].overlapPreserved {
					curSegRawLines[j].quoteBarriersRel = nil
					curSegRawLines[j].quoteBarrierAfter = false
					curSegRawLines[j].quoteBarrierKnown = false
					curSegRawLines[j].quoteBarrierLogfmt = false
				}
				if !curSegRawLines[j].collapsedIntoNext {
					if allIdx < len(pendingMeta.collapsedAppliedSpans) {
						curSegRawLines[j].collapsedAppliedSpans = pendingMeta.collapsedAppliedSpans[allIdx]
					}
					curSegRawLines[j].collapsedAppliedCross = allIdx < len(pendingMeta.collapsedAppliedCross) && pendingMeta.collapsedAppliedCross[allIdx]
				}
				curSegRawLines[j].collapsedIntoNext = true
				curSegRawLines[j].collapsedPrefixLen = 0
				curSegRawLines[j].collapsedPrefixContrib = curSegRawLines[j].collapsedPrefixContrib || (allIdx < len(pendingMeta.collapsedContribs) && pendingMeta.collapsedContribs[allIdx])
				curSegRawLines[j].cleanLine = ""
				curSegRawLines[j].cleanStart = int(rm.cleanStart)
				curSegRawLines[j].cleanEnd = int(rm.cleanStart)
			} else {
				relStart := int(rm.cleanStart) - segStart
				relEnd := int(rm.cleanEnd) - segStart
				var lineStr string
				if relStart >= 0 && relEnd <= len(outStr) && relStart < relEnd {
					lineStr = strings.TrimSuffix(outStr[relStart:relEnd], "\n")
				}
				curSegRawLines[j].collapsedIntoNext = false
				curSegRawLines[j].collapsedPrefixLen = int(rm.collapsedPrefixLen)
				curSegRawLines[j].collapsedPrefixContrib = false
				curSegRawLines[j].collapsedAppliedSpans = nil
				curSegRawLines[j].collapsedAppliedCross = false
				curSegRawLines[j].cleanLine = lineStr
				curSegRawLines[j].cleanStart = int(rm.cleanStart)
				curSegRawLines[j].cleanEnd = int(rm.cleanEnd)
				if curSegRawLines[j].overlapPreserved {
					populateEntryBarriersFromRebuilt(&curSegRawLines[j], segStart, rm, len(lineStr), rebuiltBarriers)
				}
			}
		}
	}

	entryCleanLine := newLineClean
	entryCleanStart := newLineStart
	if collapsedLinePrefix != "" {
		entryCleanLine = collapsedLinePrefix + newLineClean
		entryCleanStart -= len(collapsedLinePrefix)
	}
	var entryQuoteBarriersRel []diagQuoteBarrier
	for _, br := range nextBarriers {
		if br.pos >= entryCleanStart && br.pos < newLineEnd {
			entryQuoteBarriersRel = appendDiagQuoteBarrierRelSorted(entryQuoteBarriersRel, diagQuoteBarrier{
				pos:               br.pos - entryCleanStart,
				enterLogfmtKnown:  br.enterLogfmtKnown,
				enterLogfmtQuoted: br.enterLogfmtQuoted,
			})
		}
	}
	entryRawWithNL := rawPending + "\n"
	keepDeferTok := ""
	entryCleanNoCR := strings.TrimSuffix(entryCleanLine, "\r")
	if deferTok != "" && nextPendingFold && b.retained.Len() <= collectorMaxDiagBytes && len(entryCleanNoCR) >= len(deferTok) && entryCleanNoCR[len(entryCleanNoCR)-len(deferTok):] == deferTok {
		keepDeferTok = deferTok
		b.pendingShortFold = append(b.pendingShortFold, diagPendingShortFoldLine{
			metaID: curLineMetaID,
			token:  deferTok,
		})
	}
	keepDeferAuthTok := ""
	if deferAuthTok != "" && b.retained.Len() <= collectorMaxDiagBytes {
		cand := extractPrePEMDeferAuthToken(newLineClean)
		if cand != "" && !isRedactedAndSpaceOnly(cand) {
			minStart := min(len(entryCleanNoCR), len(collapsedLinePrefix))
			if _, _, ok := matchDiagDeferTokenEnd(entryCleanNoCR, minStart, len(entryCleanNoCR), cand); ok {
				keepDeferAuthTok = cand
			}
		}
	}
	b.appendRawLineLocked(diagRawLineEntry{
		rawLine:                    line,
		rawWithNL:                  entryRawWithNL,
		cleanLine:                  entryCleanLine,
		cleanStart:                 entryCleanStart,
		cleanEnd:                   newLineEnd,
		metaID:                     curLineMetaID,
		metaMinID:                  newEntryMinID,
		metaMaxID:                  curLineMetaID,
		pemMarkerOcc:               newLinePEMOcc,
		inPEM:                      entryInPEM,
		exitInPEM:                  b.inPEMKeyBlock,
		pendBearer:                 entryBearer,
		pendFold:                   entryFold,
		pendFoldMin:                entryFoldMin,
		continuedShortFold:         continuedPrevFold,
		deferShortFoldTok:          keepDeferTok,
		deferAuthFoldTok:           keepDeferAuthTok,
		pendExplicitBearer:         entryExplicitBearer,
		pendExplicitAuthHeaderOnly: entryExplicitAuthHeaderOnly,
		pendExplicitAuthArray:      entryExplicitAuthArray,
		pendSecretArray:            entrySecretArray,
		pendCredContainer:          entryCredContainer,
		pendNonCredJSON:            entryNonCredJSON,
		pendQuote:                  entryQuote,
		pendAuthQuote:              entryAuthQuote,
		pendLogfmt:                 entryLogfmt,
		exitQuote:                  nextQuotedSecret,
		suppress:                   false,
		overlapPreserved:           true,
		collapsedPrefixLen:         len(collapsedLinePrefix),
		quoteBarrierAfter:          barrierAfter,
		quoteBarrierKnown:          barrierKnown,
		quoteBarrierLogfmt:         barrierEnterLogfmt,
		quoteBarriersRel:           entryQuoteBarriersRel,
		segID:                      segID,
	})
	b.rawBytes += len(entryRawWithNL)
	b.evictMatchDirty = b.multilineHasRedactedMarker || curStart > 0
	b.evictSafeBytes = 0
	if b.retained.Len() > collectorMaxDiagBytes {
		b.truncateRetainedOverflowLocked()
	} else if b.rawBytes > collectorMaxDiagBytes+evictHysteresis {
		b.evictOverflowRawLinesLocked()
	}
	return true, keepDeferAuthTok
}

func (b *BoundedDiagBuffer) evictOverflowRawLinesLocked() {
	const evictMultilineScanStride = 4096
	for b.rawBytes > collectorMaxDiagBytes && len(b.rawLines) > 0 {
		ent0 := b.rawLines[0]
		if len(b.multilineSecrets) > 0 && (b.evictMatchDirty || b.multilineHasRedactedMarker) && (b.evictSafeBytes < len(ent0.rawWithNL) || b.multilineHasRedactedMarker) {
			matched, safeBytes, scannedAll := b.evictWindowScanMultilineLocked(ent0.segID, evictMultilineScanStride)
			if matched && b.materializeSegmentBeforeEvictLocked(ent0.segID) {
				b.evictSafeBytes = 0
				b.evictMatchDirty = len(b.rawLines) > 0
				continue
			}
			b.evictSafeBytes = safeBytes
			if !matched && safeBytes == 0 && scannedAll {
				b.evictMatchDirty = false
			}
		}
		b.captureSafePrefixesBeforeRawDropLocked(b.rawLines[:1])
		ent0Len := len(b.rawLines[0].rawWithNL)
		need := b.rawBytes - collectorMaxDiagBytes
		// Normalize-lower-bound check: rawLine is split at '\n' (no interior "\r\n"), so each
		// trailing line loses at most 1 '\r' byte upon CRLF normalization. When dirty/redacted-marker
		// tracking is clear and remaining buffer bytes already exceed maxMultilineSecretLen, pop whole.
		normAfterLowerBound := (b.rawBytes - ent0Len) - max(0, len(b.rawLines)-1)
		needSafeTailTrim := b.evictMatchDirty || b.multilineHasRedactedMarker || normAfterLowerBound < b.maxMultilineSecretLen
		if len(b.multilineSecrets) > 0 && needSafeTailTrim && b.evictSafeBytes < ent0Len && need > 0 && need <= len(b.rawLines[0].rawLine) {
			trim := need
			if b.evictSafeBytes > 0 && b.evictSafeBytes < ent0Len {
				trim = max(need, min(b.evictSafeBytes, len(b.rawLines[0].rawLine)))
			}
			b.rawLines[0].rawLine = b.rawLines[0].rawLine[trim:]
			b.rawLines[0].rawWithNL = b.rawLines[0].rawWithNL[trim:]
			b.rawLines[0].trimmedTail = true
			b.rawBytes -= trim
			b.evictSafeBytes = max(0, b.evictSafeBytes-trim)
			continue
		}
		popLen := ent0Len
		b.rawBytes -= popLen
		b.evictSafeBytes = max(0, b.evictSafeBytes-popLen)
		b.rawLines[0] = diagRawLineEntry{}
		b.rawLines = b.rawLines[1:]
	}
	if len(b.rawLines) == 0 {
		b.rawLines = nil
		b.rawLinesBacking = nil
		b.evictSafeBytes = 0
		b.evictMatchDirty = false
	}
}

func buildPlainRetainedLineMeta(segStart int, text string) []diagRetainedLineMeta {
	if text == "" {
		return nil
	}
	var out []diagRetainedLineMeta
	for rel := 0; rel < len(text); {
		nl := strings.IndexByte(text[rel:], '\n')
		nextRel := len(text)
		if nl >= 0 {
			nextRel = rel + nl + 1
		}
		out = append(out, diagRetainedLineMeta{
			cleanStart: int32(segStart + rel),
			cleanEnd:   int32(segStart + nextRel),
		})
		rel = nextRel
	}
	return out
}

func computeLineExitLogfmtQuoted(rawLine string, entryInLogfmt bool) bool {
	return stepLogfmtQuotedSlice(rawLine, entryInLogfmt, true)
}

func stepLogfmtQuotedSlice(slice string, entryInLogfmt, atLineStart bool) bool {
	if atLineStart && entryInLogfmt && isFreshDiagStructuredRecordLine(slice) {
		entryInLogfmt = false
	}
	sc := logfmtPrefixScanner{
		pos:      0,
		inQuoted: entryInLogfmt,
	}
	return sc.advanceTo(slice, len(slice))
}

func stepLogfmtQuotedSliceWithValidity(slice string, entryInLogfmt, atLineStart bool) (known, quoted bool) {
	if atLineStart && entryInLogfmt && isFreshDiagStructuredRecordLine(slice) {
		entryInLogfmt = false
	}
	sc := logfmtPrefixScanner{
		pos:      0,
		inQuoted: entryInLogfmt,
	}
	quoted = sc.advanceTo(slice, len(slice))
	return !sc.invalid, quoted
}

func cPrefSpansAlterLogfmtQuoteState(cPref string, spans []diagSpan) bool {
	for _, sp := range spans {
		if sp.start < 0 || sp.end > len(cPref) || sp.start > sp.end {
			return true
		}
		if sp.start > 0 && cPref[sp.start-1] == '\\' {
			return true
		}
		if strings.ContainsAny(cPref[sp.start:sp.end], "\"\\{}=\t\r\n ") {
			return true
		}
	}
	return false
}

func stepLogfmtWithTypedBarriers(text string, barriers []diagQuoteBarrier, entryKnown, entryQuoted bool) (known, quoted bool) {
	curPos := 0
	curKnown := entryKnown
	curQuoted := entryKnown && entryQuoted
	for _, br := range barriers {
		if br.pos < curPos || br.pos > len(text) {
			continue
		}
		if !br.enterLogfmtKnown {
			curKnown = false
			curQuoted = false
			curPos = br.pos
			continue
		}
		curPos = br.pos
		curKnown = true
		curQuoted = br.enterLogfmtQuoted
	}
	if !curKnown {
		return false, false
	}
	return true, stepLogfmtQuotedSlice(text[curPos:], curQuoted, curPos == 0)
}

type diagPendingCollapseMeta struct {
	extraStartZeroEnd     int
	extraClosedPendQuote  bool
	prevBarrier           bool
	prevBarrierKnown      bool
	prevBarrierLogfmt     bool
	prevBarrierFromAfter  bool
	collapsedContribs     []bool
	collapsedAppliedSpans [][]diagSpan
	collapsedAppliedCross []bool
	segLineAllIdx         []int
	hasExitCredContainer  bool
	exitCredContainer     diagCredContainerState
}

func shiftDiagSpansByOffset(spans []diagSpan, offset int) []diagSpan {
	if offset <= 0 || len(spans) == 0 {
		return spans
	}
	var out []diagSpan
	for _, sp := range spans {
		if sp.end > offset {
			out = append(out, diagSpan{
				start: max(0, sp.start-offset),
				end:   sp.end - offset,
				kind:  sp.kind,
				repl:  sp.repl,
			})
		}
	}
	return out
}

func effectiveNonPEMDiagLine(line string, entryInPEM bool) (effLine string, offset int, pemExited bool) {
	if !entryInPEM {
		return line, 0, true
	}
	endLoc := reDiagPEMEnd.FindStringIndex(line)
	if endLoc == nil {
		return "", 0, false
	}
	return line[endLoc[1]:], endLoc[1], true
}

func computeEffEntryLogfmtWithFreshRecordCheck(line string, entryInPEM bool, pendQuote diagOpenQuoteKind, pendLogfmt, allowFreshRecord bool) (effEntryLogfmt, isFreshRecord bool) {
	rem := line
	if entryInPEM {
		effLine, _, pemExited := effectiveNonPEMDiagLine(line, true)
		if !pemExited || effLine == "" {
			return pendLogfmt || pendQuote == diagOpenQuoteEscapedLogfmt, false
		}
		rem = effLine
	}
	if allowFreshRecord {
		isFreshRecord = isFreshDiagStructuredRecordLine(rem)
	}
	effEntryLogfmt = !isFreshRecord && (pendLogfmt || pendQuote == diagOpenQuoteEscapedLogfmt)
	return effEntryLogfmt, isFreshRecord
}

func computeEffEntryLogfmt(line string, entryInPEM bool, pendQuote diagOpenQuoteKind, pendLogfmt bool) (effEntryLogfmt, isFreshRecord bool) {
	return computeEffEntryLogfmtWithFreshRecordCheck(line, entryInPEM, pendQuote, pendLogfmt, true)
}

func leadingRedactedMarkerLen(s string) int {
	if strings.HasPrefix(s, "[REDACTED]") {
		return len("[REDACTED]")
	}
	if strings.HasPrefix(s, "[REDACTED_PRIVATE_KEY]") {
		return len("[REDACTED_PRIVATE_KEY]")
	}
	return 0
}

func pendingQuoteClosedInLineKind(rawLine string, pendQuote diagOpenQuoteKind) (closedStart, closedEnd int, viaJSONEscaped, ok bool) {
	if pendQuote == diagOpenQuoteNone {
		return -1, -1, false, false
	}
	if pendQuote.isEscaped() {
		escRel := findClosingJSONEscapedQuote(rawLine)
		bareRel := findEscapedQuoteOuterCloseFallback(rawLine, pendQuote == diagOpenQuoteEscapedLogfmt)
		if escRel >= 0 && (bareRel < 0 || escRel <= bareRel) {
			return escRel, escRel + 2, true, true
		}
		if bareRel >= 0 {
			return bareRel, bareRel + 1, false, true
		}
		return -1, -1, false, false
	}
	if endRel := findClosingDoubleQuoteOnLine(rawLine); endRel >= 0 {
		return endRel, endRel + 1, false, true
	}
	return -1, -1, false, false
}

func pendingQuoteClosedInLine(rawLine string, pendQuote diagOpenQuoteKind) (closedStart, closedEnd int, ok bool) {
	cs, ce, _, ok := pendingQuoteClosedInLineKind(rawLine, pendQuote)
	return cs, ce, ok
}

func stepLogfmtFromPendingQuoteCloseTail(sliceAfterClose string, pendQuote diagOpenQuoteKind, inPendingLogfmt, closedViaEsc bool) bool {
	if !inPendingLogfmt {
		return false
	}
	if pendQuote == diagOpenQuoteEscapedLogfmt && closedViaEsc {
		return stepLogfmtQuotedSlice(sliceAfterClose, true, false)
	}
	sc := logfmtPrefixScanner{
		pos:         0,
		inQuoted:    false,
		expectSpace: true,
	}
	return sc.advanceTo(sliceAfterClose, len(sliceAfterClose))
}

func stepLogfmtAfterLeadRaw(effRaw string, pendQuote diagOpenQuoteKind, entryLogfmt, allowFreshRecord bool, leadRaw, tailGap string) (exitQuoted, ok bool) {
	combined := leadRaw + tailGap
	inPendingLogfmt := entryLogfmt || pendQuote == diagOpenQuoteEscapedLogfmt
	effEntryLogfmt, isFreshRec := computeEffEntryLogfmtWithFreshRecordCheck(effRaw, false, pendQuote, entryLogfmt, allowFreshRecord)
	if pendQuote != diagOpenQuoteNone && !isFreshRec {
		if !inPendingLogfmt {
			return false, true
		}
		closeStart, closeEnd, closedViaEsc, closed := pendingQuoteClosedInLineKind(effRaw, pendQuote)
		if !closed || len(combined) <= closeStart {
			return true, true
		}
		if len(combined) < closeEnd {
			return false, false
		}
		return stepLogfmtFromPendingQuoteCloseTail(
			combined[closeEnd:],
			pendQuote,
			true,
			closedViaEsc,
		), true
	}
	return stepLogfmtQuotedSlice(combined, effEntryLogfmt, allowFreshRecord), true
}

func spansCoverRange(spans []diagSpan, start, end int) bool {
	for _, sp := range spans {
		if sp.start <= start && sp.end >= end {
			return true
		}
	}
	return false
}

func isFreshStructuredRecordAtPos(s string, pos int) bool {
	return pos >= 0 && pos < len(s) && (pos == 0 || s[pos-1] == '\n') && nextLineStartsStructuredRecord(s, pos)
}

func advanceUnknownAcrossStructuredLines(s string, known bool, lineCursor, fromPos, toPos int) (bool, int) {
	if known || toPos <= fromPos {
		return known, lineCursor
	}
	ls := lineCursor
	limit := min(toPos, len(s))
	if ls < fromPos || (ls == fromPos && fromPos > 0 && fromPos <= len(s) && s[fromPos-1] != '\n') {
		switch {
		case fromPos <= 0:
			ls = 0
		case fromPos <= len(s) && s[fromPos-1] == '\n':
			ls = fromPos
		default:
			if fromPos >= limit {
				return false, limit
			}
			nl := strings.IndexByte(s[fromPos:limit], '\n')
			if nl < 0 {
				return false, limit
			}
			ls = fromPos + nl + 1
		}
	}
	for ls < limit {
		if nextLineStartsStructuredRecord(s, ls) {
			return true, ls
		}
		nl := strings.IndexByte(s[ls:limit], '\n')
		if nl < 0 {
			return false, limit
		}
		ls = ls + nl + 1
	}
	return false, ls
}

func computeSegmentExitNonCredJSON(seg string, entry diagNonCredJSONState) diagNonCredJSONState {
	cur := entry
	off := 0
	for off < len(seg) {
		nl := strings.IndexByte(seg[off:], '\n')
		var line string
		if nl < 0 {
			line = seg[off:]
			off = len(seg)
		} else {
			line = seg[off : off+nl]
			off += nl + 1
		}
		_, cur = stepNonCredJSONLine(line, cur, true, nil)
	}
	return cur
}

func reSanitizePendingAfterUnknownEOF(pendingRaw string, preparedSecrets, redactedExporterForms []string) (string, bool) {
	if pendingRaw == "" || nextLineStartsStructuredRecord(pendingRaw, 0) {
		return "", false
	}
	pendSpans := mergeDiagRedactionSpans(collectSegmentSpansWithTypedQuoteBarriers(pendingRaw, []diagQuoteBarrier{{pos: 0, enterLogfmtKnown: false}}, false, preparedSecrets, redactedExporterForms))
	return applyDiagRedactionSpans(pendingRaw, pendSpans), true
}

func collectSingleLineQuoteMutationPositions(seg string, barriers []diagQuoteBarrier, singlePrepared, redactedExporterForms []string) []int {
	if len(seg) == 0 || (len(singlePrepared) == 0 && len(redactedExporterForms) == 0) {
		return nil
	}
	singleSpans := mergeDiagRedactionSpans(append(
		collectLiteralSecretSpans(seg, singlePrepared),
		collectExporterIDSpans(seg, redactedExporterForms)...,
	))
	if len(singleSpans) == 0 {
		return nil
	}
	var candidates []int
	spIdx := 0
	brIdx := 0
	for lStart := 0; lStart < len(seg); {
		nl := strings.IndexByte(seg[lStart:], '\n')
		lEnd := len(seg)
		lEndWithNL := len(seg)
		if nl >= 0 {
			lEnd = lStart + nl
			lEndWithNL = lEnd + 1
		}
		for spIdx < len(singleSpans) && singleSpans[spIdx].end <= lStart {
			spIdx++
		}
		for brIdx < len(barriers) && barriers[brIdx].pos < lStart {
			brIdx++
		}
		var lineBarriers []diagQuoteBarrier
		for b := brIdx; b < len(barriers) && barriers[b].pos < lEnd; b++ {
			lineBarriers = append(lineBarriers, barriers[b])
		}
		var lineSpans []diagSpan
		for j := spIdx; j < len(singleSpans) && singleSpans[j].start < lEnd; j++ {
			sOff := max(0, singleSpans[j].start-lStart)
			eOff := min(lEnd-lStart, singleSpans[j].end-lStart)
			if eOff > sOff {
				lineSpans = append(lineSpans, diagSpan{
					start: sOff,
					end:   eOff,
					kind:  singleSpans[j].kind,
					repl:  singleSpans[j].repl,
				})
			}
		}
		if len(lineSpans) > 0 {
			line := seg[lStart:lEnd]
			checkSlice := func(subStart int, entryInLogfmt, atLineStart bool) bool {
				var subSpans []diagSpan
				for _, sp := range lineSpans {
					if sp.end <= subStart {
						continue
					}
					subSpans = append(subSpans, diagSpan{
						start: max(0, sp.start-subStart),
						end:   sp.end - subStart,
						kind:  sp.kind,
						repl:  sp.repl,
					})
				}
				if len(subSpans) == 0 {
					return false
				}
				subRaw := line[subStart:]
				if cPrefSpansAlterLogfmtQuoteState(subRaw, subSpans) {
					return true
				}
				subClean := strings.TrimSuffix(applyDiagRedactionSpans(subRaw+"\n", subSpans), "\n")
				rawKnown, rawQuoted := stepLogfmtQuotedSliceWithValidity(subRaw, entryInLogfmt, atLineStart)
				cleanKnown, cleanQuoted := stepLogfmtQuotedSliceWithValidity(subClean, entryInLogfmt, atLineStart)
				return rawKnown != cleanKnown || rawQuoted != cleanQuoted
			}
			needsUnknown := checkSlice(0, false, true)
			if !needsUnknown {
				for _, br := range lineBarriers {
					if !br.enterLogfmtKnown {
						continue
					}
					subStart := br.pos - lStart
					if subStart == 0 && !br.enterLogfmtQuoted {
						continue
					}
					if checkSlice(subStart, br.enterLogfmtQuoted, subStart == 0) {
						needsUnknown = true
						break
					}
				}
			}
			if needsUnknown {
				candidates = append(candidates, lEndWithNL)
			}
		}
		lStart = lEndWithNL
	}
	return candidates
}

func mergeDiagQuoteBarriersWithUnknownPositions(seg string, orig []diagQuoteBarrier, downgraded []bool, positions []int, onlyTransitions bool) []diagQuoteBarrier {
	merged := make([]diagQuoteBarrier, 0, len(orig)+len(positions))
	curKnown := true
	prevPos := 0
	lineCursor := 0

	i, k := 0, 0
	for i < len(orig) || k < len(positions) {
		var pos int
		switch {
		case i >= len(orig):
			pos = positions[k]
		case k >= len(positions):
			pos = orig[i].pos
		case orig[i].pos <= positions[k]:
			pos = orig[i].pos
		default:
			pos = positions[k]
		}
		hasOrig := false
		allDowngraded := true
		var origBr diagQuoteBarrier
		for i < len(orig) && orig[i].pos == pos {
			hasOrig = true
			if !downgraded[i] {
				allDowngraded = false
				origBr = orig[i]
			}
			i++
		}
		hasPos := false
		for k < len(positions) && positions[k] == pos {
			hasPos = true
			k++
		}
		if onlyTransitions && pos >= len(seg) {
			continue
		}
		if hasPos {
			curKnown, lineCursor = advanceUnknownAcrossStructuredLines(seg, curKnown, lineCursor, prevPos, pos)
			startsFresh := isFreshStructuredRecordAtPos(seg, pos)
			if startsFresh {
				if hasOrig {
					merged = append(merged, diagQuoteBarrier{
						pos:               pos,
						enterLogfmtKnown:  true,
						enterLogfmtQuoted: false,
					})
				}
				curKnown = true
			} else {
				if !onlyTransitions || curKnown || pos == 0 {
					merged = append(merged, diagQuoteBarrier{
						pos:               pos,
						enterLogfmtKnown:  false,
						enterLogfmtQuoted: false,
					})
				}
				curKnown = false
			}
			prevPos = pos
			continue
		}
		if hasOrig && !allDowngraded {
			curKnown, lineCursor = advanceUnknownAcrossStructuredLines(seg, curKnown, lineCursor, prevPos, pos)
			if !curKnown {
				switch {
				case isFreshStructuredRecordAtPos(seg, pos):
					merged = append(merged, diagQuoteBarrier{
						pos:               pos,
						enterLogfmtKnown:  true,
						enterLogfmtQuoted: false,
					})
					curKnown = true
				case origBr.enterLogfmtKnown || origBr.untypedInherit:
					prevPos = pos
					continue
				default:
					if !onlyTransitions || pos == 0 {
						merged = append(merged, origBr)
					}
					curKnown = false
				}
				prevPos = pos
				continue
			}
			merged = append(merged, origBr)
			if origBr.enterLogfmtKnown || origBr.untypedInherit {
				curKnown = true
			} else {
				curKnown = false
			}
			prevPos = pos
		}
	}
	return merged
}

func sortAndDedupePositiveInts(vals []int) []int {
	if len(vals) <= 1 {
		return vals
	}
	slices.Sort(vals)
	out := vals[:1]
	for _, v := range vals[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}

func segEndsUnknownAtEOF(outStr string, barriers []diagQuoteBarrier) bool {
	if len(barriers) == 0 {
		return false
	}
	last := barriers[len(barriers)-1]
	if last.enterLogfmtKnown || last.untypedInherit || last.pos > len(outStr) {
		return false
	}
	ls := last.pos
	if ls > 0 && outStr[ls-1] != '\n' {
		nl := strings.IndexByte(outStr[ls:], '\n')
		if nl < 0 {
			return true
		}
		ls = ls + nl + 1
	}
	for ls < len(outStr) {
		if nextLineStartsStructuredRecord(outStr, ls) {
			return false
		}
		nl := strings.IndexByte(outStr[ls:], '\n')
		if nl < 0 {
			break
		}
		ls = ls + nl + 1
	}
	return true
}

func injectSingleLineQuoteSecretUnknownBarriers(seg string, barriers []diagQuoteBarrier, entryInLogfmtQuoted bool, preparedSecrets, singlePrepared, redactedExporterForms []string) []diagQuoteBarrier {
	rawCandidates := collectSingleLineQuoteMutationPositions(seg, barriers, singlePrepared, redactedExporterForms)
	if len(rawCandidates) == 0 {
		return barriers
	}
	curPositions := slices.Clone(rawCandidates)
	downgradedOrig := make([]bool, len(barriers))
	j := 0
	for _, cand := range rawCandidates {
		for j < len(barriers) && barriers[j].pos < cand {
			j++
		}
		for j < len(barriers) && barriers[j].pos == cand {
			downgradedOrig[j] = true
			j++
		}
	}

	resolveAgainstSpans := func(baseSpans []diagSpan) (bool, []int) {
		changed := false
		spIdx := 0
		nextPositions := make([]int, 0, len(curPositions))
		for _, p := range curPositions {
			for spIdx < len(baseSpans) && baseSpans[spIdx].end <= p {
				spIdx++
			}
			newP := p
			probe := spIdx
			for probe < len(baseSpans) && baseSpans[probe].start < newP && newP < baseSpans[probe].end {
				newP = baseSpans[probe].end
				changed = true
				for probe < len(baseSpans) && baseSpans[probe].end <= newP {
					probe++
				}
			}
			if newP != p && newP > 0 && newP < len(seg) {
				closingLineEnd := len(seg)
				if seg[newP-1] == '\n' {
					closingLineEnd = newP
				} else if nl := strings.IndexByte(seg[newP:], '\n'); nl >= 0 {
					closingLineEnd = newP + nl + 1
				}
				if closingLineEnd > newP {
					origIdx, _ := slices.BinarySearchFunc(barriers, newP+1, func(item diagQuoteBarrier, target int) int {
						return cmp.Compare(item.pos, target)
					})
					for origIdx < len(barriers) && barriers[origIdx].pos <= closingLineEnd {
						if !downgradedOrig[origIdx] && (barriers[origIdx].enterLogfmtKnown || barriers[origIdx].untypedInherit) {
							downgradedOrig[origIdx] = true
							nextPositions = append(nextPositions, barriers[origIdx].pos)
							changed = true
						}
						origIdx++
					}
				}
			}
			nextPositions = append(nextPositions, newP)
		}
		return changed, sortAndDedupePositiveInts(nextPositions)
	}

	// Pass 0 evaluates unsplit spans from existing barriers so candidates crossing an existing multiline span defer before activation.
	initialBarriers := mergeDiagQuoteBarriersWithUnknownPositions(seg, barriers, downgradedOrig, nil, true)
	initialSpans := mergeDiagRedactionSpans(collectSegmentSpansWithTypedQuoteBarriers(seg, initialBarriers, entryInLogfmtQuoted, preparedSecrets, redactedExporterForms))
	_, curPositions = resolveAgainstSpans(initialSpans)

	// Recompute spans with transition barriers until fixed point so earlier unknown barriers that widen downstream spans defer later candidates.
	maxPasses := len(curPositions) + len(barriers) + 2
	for pass := 0; pass < maxPasses; pass++ {
		scanBarriers := mergeDiagQuoteBarriersWithUnknownPositions(seg, barriers, downgradedOrig, curPositions, true)
		baseSpans := mergeDiagRedactionSpans(collectSegmentSpansWithTypedQuoteBarriers(seg, scanBarriers, entryInLogfmtQuoted, preparedSecrets, redactedExporterForms))
		changed, nextPositions := resolveAgainstSpans(baseSpans)
		curPositions = nextPositions
		if !changed {
			break
		}
	}

	return mergeDiagQuoteBarriersWithUnknownPositions(seg, barriers, downgradedOrig, curPositions, false)
}
