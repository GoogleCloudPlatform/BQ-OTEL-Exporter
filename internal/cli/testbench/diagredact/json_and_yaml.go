// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

func collectCollectorPathErrorSpansInLine(line string, lineOffset int) []diagSpan {
	spans, _ := collectCollectorPathErrorSpansInLineWithContainerState(line, lineOffset)
	return spans
}

func collectCollectorPathErrorSpansInLineWithContainerState(line string, lineOffset int) ([]diagSpan, diagCredContainerState) {
	return collectCollectorPathErrorSpansInLineWithContainerStateAndEnclosingMasks(line, lineOffset, nil, true)
}

func hasLineAuthHTTPStatus401Or403(line string) bool {
	for _, needle := range [2]string{"401", "403"} {
		for pos := 0; pos+3 <= len(line); {
			rel := strings.Index(line[pos:], needle)
			if rel < 0 {
				break
			}
			idx := pos + rel
			pos = idx + 3
			if (idx > 0 && line[idx-1] >= '0' && line[idx-1] <= '9') ||
				(idx+3 < len(line) && line[idx+3] >= '0' && line[idx+3] <= '9') {
				continue
			}
			p := idx
			for p > 0 && (line[p-1] == ' ' || line[p-1] == '\t') {
				p--
			}
			if p > 0 && line[p-1] == '"' {
				p--
				if p > 0 && line[p-1] == '\\' {
					p--
				}
				for p > 0 && (line[p-1] == ' ' || line[p-1] == '\t') {
					p--
				}
			}
			if p == 0 || (line[p-1] != '=' && line[p-1] != ':') {
				continue
			}
			p--
			for p > 0 && (line[p-1] == ' ' || line[p-1] == '\t') {
				p--
			}
			if p > 0 && line[p-1] == '"' {
				p--
				if p > 0 && line[p-1] == '\\' {
					p--
				}
			}
			kEnd := p
			kStart := kEnd
			minK := max(0, kEnd-32)
			for kStart > minK {
				b := line[kStart-1]
				if !isASCIIAlnum(b) && b != '_' && b != '-' && b != '.' {
					break
				}
				kStart--
			}
			if kEnd <= kStart {
				continue
			}
			key := line[kStart:kEnd]
			switch len(key) {
			case len("status"):
				if strings.EqualFold(key, "status") {
					return true
				}
			case len("response"):
				if strings.EqualFold(key, "response") {
					return true
				}
			case len("http_code"):
				if strings.EqualFold(key, "http_code") {
					return true
				}
			case len("status_code"):
				if strings.EqualFold(key, "status_code") || strings.EqualFold(key, "http_status") {
					return true
				}
			case len("response_code"):
				if strings.EqualFold(key, "response_code") {
					return true
				}
			case len("http.status_code"):
				if strings.EqualFold(key, "http.status_code") {
					return true
				}
			}
		}
	}
	return false
}

func isBenignNonAuthMetadataFieldKeyLow(low string) bool {
	switch low {
	case "user_agent", "user-agent", "ua",
		"http.user_agent", "http_user_agent",
		"http.request.header.user_agent", "http.request.header.user-agent",
		"client_name", "client-name", "logger", "component", "service",
		"app", "agent", "proxy", "upstream", "workload", "job",
		"pod", "container", "deployment", "hostname", "host":
		return true
	default:
		return strings.HasSuffix(low, ".user_agent") || strings.HasSuffix(low, ".user-agent")
	}
}

func isMatchInsideBenignMetadataFieldValue(line string, matchIdx, matchLen int) bool {
	matchEnd := matchIdx + matchLen
	// Check 1: Unquoted logfmt `key=val` with zero intervening whitespace or delimiters.
	minUnquoted := max(0, matchIdx-128)
	for p := matchIdx; p > minUnquoted; p-- {
		b := line[p-1]
		if b == '=' {
			key := extractFieldKeyBeforeAssign(line, p-1)
			if key != "" && isBenignNonAuthMetadataFieldKeyLow(strings.ToLower(key)) {
				return true
			}
			break
		}
		if b == ' ' || b == '\t' || b == '"' || b == '\'' || b == ',' || b == ';' ||
			b == '{' || b == '}' || b == '[' || b == ']' {
			break
		}
	}
	// Check 2: Quoted logfmt (`key="..."` / `key='...'`) or JSON (`"key":"..."` / `\"key\":\"...\"`).
	minQuoted := max(0, matchIdx-256)
	for p := matchIdx; p > minQuoted; p-- {
		b := line[p-1]
		if b != '"' && b != '\'' {
			continue
		}
		qIdx := p - 1
		bs := 0
		if b == '"' {
			k := qIdx
			for k > minQuoted && line[k-1] == '\\' {
				k--
			}
			bs = qIdx - k
		}
		assignScan := qIdx - bs
		for assignScan > minQuoted && (line[assignScan-1] == ' ' || line[assignScan-1] == '\t') {
			assignScan--
		}
		if assignScan <= minQuoted || (line[assignScan-1] != '=' && line[assignScan-1] != ':') {
			if b == '"' && bs%2 == 1 {
				// Escaped inner quote inside an outer quoted string (e.g. `\"quoted\"` in JSON UA); keep scanning.
				p = qIdx - bs + 1
				continue
			}
			return false
		}
		key := extractFieldKeyBeforeAssign(line, assignScan-1)
		if key == "" || !isBenignNonAuthMetadataFieldKeyLow(strings.ToLower(key)) {
			return false
		}
		// Verify no matching closing quote occurs before matchEnd.
		for f := qIdx + 1; f < matchEnd && f < len(line); f++ {
			if b == '\'' {
				if line[f] == '\'' {
					return false
				}
				continue
			}
			if line[f] == '\\' {
				k := f
				for k < len(line) && line[k] == '\\' {
					k++
				}
				fBS := k - f
				if k < len(line) && line[k] == '"' {
					if bs > 0 && fBS == bs {
						return false
					}
					if bs == 0 && fBS%2 == 0 {
						return false
					}
					f = k
					continue
				}
				f = k - 1
				continue
			}
			if line[f] == '"' && bs == 0 {
				return false
			}
		}
		return true
	}
	return false
}

func containsAuthProtocolOutsideBenignMetadata(line, lowerNeedle string) bool {
	for pos := 0; pos+len(lowerNeedle) <= len(line); {
		rel := indexASCIIFold(line[pos:], lowerNeedle)
		if rel < 0 {
			return false
		}
		idx := pos + rel
		if !isMatchInsideBenignMetadataFieldValue(line, idx, len(lowerNeedle)) {
			return true
		}
		pos = idx + len(lowerNeedle)
	}
	return false
}

func hasLineAuthOrCapabilityContext(line string) bool {
	if hasLineCollectorCredContext(line) {
		return true
	}
	if hasLineAuthHTTPStatus401Or403(line) {
		return true
	}
	return containsASCIIFold(line, "authorization") ||
		containsASCIIFold(line, "unauthorized") ||
		containsASCIIFold(line, "unauthenticated") ||
		containsASCIIFold(line, "forbidden") ||
		containsASCIIFold(line, "authentication") ||
		containsASCIIFold(line, "www-authenticate") ||
		containsASCIIFold(line, "permission denied") ||
		containsASCIIFold(line, "permission_denied") ||
		containsASCIIFold(line, "access denied") ||
		containsASCIIFold(line, "access_denied") ||
		containsASCIIFold(line, "x-api-key") ||
		containsASCIIFold(line, "x-goog-api-key") ||
		containsAuthProtocolOutsideBenignMetadata(line, "oauth") ||
		containsAuthProtocolOutsideBenignMetadata(line, "oidc") ||
		containsAuthProtocolOutsideBenignMetadata(line, "saml")
}

func hasLineCollectorCredContext(line string) bool {
	hasCandOrOp := strings.IndexByte(line, 'c') >= 0 || strings.IndexByte(line, 'C') >= 0 ||
		strings.Contains(line, "open {")
	if !hasCandOrOp {
		return false
	}
	return containsASCIIFold(line, "credentials") ||
		strings.Contains(line, "open {") ||
		strings.Contains(line, `open {\"`) ||
		strings.Contains(line, "CreateFile {") ||
		strings.Contains(line, `CreateFile {\"`)
}

func collectCollectorPathErrorSpansInLineWithContainerStateAndEnclosingMasks(line string, lineOffset int, enclosingMasks []diagSpan, allowZeroObjStart bool) ([]diagSpan, diagCredContainerState) {
	hasEq := strings.IndexByte(line, '=') >= 0
	hasCredContext := hasLineCollectorCredContext(line)
	if !hasCredContext && !hasEq {
		return nil, diagCredContainerState{}
	}
	if !hasCredContext {
		if !hasEq {
			return nil, diagCredContainerState{}
		}
		scanLine := line
		if jsonCtx := buildLineJSONObjectContextAt(line, allowZeroObjStart); jsonCtx != nil {
			if jsonCtx.objStart <= 0 {
				return nil, diagCredContainerState{}
			}
			scanLine = line[:jsonCtx.objStart]
			if strings.IndexByte(scanLine, '=') < 0 {
				return nil, diagCredContainerState{}
			}
			spans, exitCont := collectStandaloneLogfmtCredentialSpansWithContainerAndEnclosingMasks(scanLine, lineOffset, enclosingMasks, allowZeroObjStart)
			if exitCont.active {
				return collectStandaloneLogfmtCredentialSpansWithContainerAndEnclosingMasks(line, lineOffset, enclosingMasks, allowZeroObjStart)
			}
			return spans, exitCont
		}
		return collectStandaloneLogfmtCredentialSpansWithContainerAndEnclosingMasks(scanLine, lineOffset, enclosingMasks, allowZeroObjStart)
	}

	jsonCtx := buildLineJSONObjectContextAt(line, allowZeroObjStart)
	var logfmtCtx *lineLogfmtContext
	var unsafeLogfmtSiblingSpans []diagSpan
	var exitCredContainer diagCredContainerState
	if jsonCtx == nil {
		logfmtCtx, unsafeLogfmtSiblingSpans, exitCredContainer = buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, lineOffset, true, enclosingMasks, allowZeroObjStart)
	} else if jsonCtx.objStart > 0 && hasEq && strings.IndexByte(line[:jsonCtx.objStart], '=') >= 0 {
		prefix := trimTrailingJSONSuffixLabel(line[:jsonCtx.objStart])
		logfmtCtx, unsafeLogfmtSiblingSpans, exitCredContainer = buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(prefix, lineOffset, true, enclosingMasks, allowZeroObjStart)
		if exitCredContainer.active {
			logfmtCtx, unsafeLogfmtSiblingSpans, exitCredContainer = buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, lineOffset, true, enclosingMasks, allowZeroObjStart)
		}
	}
	var spans []diagSpan
	unsafeLogfmtSiblingSpans = sortAndMergeOverlappingSpans(unsafeLogfmtSiblingSpans)
	unsafeCovIdx := 0
	var lastErrnoKey pathErrorErrnoCacheKey
	var lastErrnoCache *pathErrorErrnoSegCache
	var errnoCacheBySeg map[pathErrorErrnoCacheKey]*pathErrorErrnoSegCache
	coveredTailStart := -1
	coveredTailEnd := -1
	cursor := 0
	for cursor < len(line) {
		if !mayContainDiagPathOpPrefix(line[cursor:]) {
			break
		}
		relStart, relEnd, ok := findNextDiagPathOpPrefix(line[cursor:])
		if !ok {
			break
		}
		op := line[cursor+relStart : cursor+relEnd]
		opStart := cursor + relStart
		pathStart := cursor + relEnd
		if coveredTailStart >= 0 && opStart >= coveredTailStart && opStart < coveredTailEnd {
			cursor = max(pathStart, coveredTailEnd)
			continue
		}
		if cov, covered := coveringSortedSpanAt(unsafeLogfmtSiblingSpans, &unsafeCovIdx, opStart); covered {
			cursor = max(pathStart, cov.end)
			continue
		}
		if logfmtCtx.isSafeStatusString(opStart) {
			cursor = pathStart
			continue
		}
		if strings.Contains(strings.ToLower(op), "credentials") && !looksLikePathOrQuoteOperandInLine(line, opStart, pathStart, jsonCtx, logfmtCtx) {
			cursor = pathStart
			continue
		}
		isExplicitOp := !strings.Contains(strings.ToLower(op), "credentials")
		appendExplicitQuotedTail := func(closePos int) int {
			if !isExplicitOp || closePos >= len(line) {
				return closePos
			}
			scanBase, segEnd := scanCredentialPathSegEndWithBase(line, opStart, closePos, jsonCtx, logfmtCtx)
			if segEnd <= closePos {
				return closePos
			}
			cacheKey := pathErrorErrnoCacheKey{scanBase: scanBase, segEnd: segEnd}
			var cache *pathErrorErrnoSegCache
			switch {
			case lastErrnoCache != nil && lastErrnoKey == cacheKey:
				cache = lastErrnoCache
			case errnoCacheBySeg != nil && errnoCacheBySeg[cacheKey] != nil:
				cache = errnoCacheBySeg[cacheKey]
			default:
				cache = buildPathErrorErrnoSegCache(line, scanBase, segEnd)
				if lastErrnoCache == nil {
					lastErrnoKey = cacheKey
					lastErrnoCache = cache
				} else {
					if errnoCacheBySeg == nil {
						errnoCacheBySeg = map[pathErrorErrnoCacheKey]*pathErrorErrnoSegCache{
							lastErrnoKey: lastErrnoCache,
						}
					}
					errnoCacheBySeg[cacheKey] = cache
				}
			}
			if _, tailRel, ok := cache.queryWithPartialTail(line, closePos); ok && tailRel >= 0 && closePos+tailRel < segEnd {
				unsafeTailStart := closePos + tailRel
				tailEnd := trimPathErrorUnsafeTailBeforeSafeLogfmtKV(line, opStart, unsafeTailStart, segEnd, jsonCtx, logfmtCtx)
				if tailEnd > unsafeTailStart && (coveredTailStart < 0 || unsafeTailStart < coveredTailStart || tailEnd > coveredTailEnd) {
					spans = append(spans, diagSpan{
						start: lineOffset + unsafeTailStart,
						end:   lineOffset + tailEnd,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
					coveredTailStart = unsafeTailStart
					coveredTailEnd = tailEnd
				}
				return tailEnd
			}
			return closePos
		}
		if strings.HasPrefix(line[pathStart:], `\"`) {
			qStart := pathStart + 2
			endRel := findClosingJSONEscapedQuote(line[qStart:])
			if endRel >= 0 {
				if endRel > 0 {
					spans = append(spans, diagSpan{
						start: lineOffset + qStart,
						end:   lineOffset + qStart + endRel,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
				cursor = appendExplicitQuotedTail(qStart + endRel + 2)
				continue
			}
			// Fallback: unclosed JSON-escaped path has no closing delimiter yet,
			// so redact up to the next unescaped '"' or EOL without leaving filename suffixes behind.
			segEnd := max(qStart, stripSingleTrailingCR(line, qStart+scanUnescapedQuoteOrEOL(line[qStart:])))
			if segEnd > qStart {
				spans = append(spans, diagSpan{
					start: lineOffset + qStart,
					end:   lineOffset + segEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
			cursor = max(qStart+1, segEnd)
			continue
		}
		if pathStart < len(line) && line[pathStart] == '"' {
			qStart := pathStart + 1
			if endRel := findClosingDoubleQuote(line[qStart:]); endRel >= 0 {
				if endRel > 0 {
					spans = append(spans, diagSpan{
						start: lineOffset + qStart,
						end:   lineOffset + qStart + endRel,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
				cursor = appendExplicitQuotedTail(qStart + endRel + 1)
				continue
			}
			segEnd := qStart
			for segEnd < len(line) && line[segEnd] != '\n' {
				segEnd++
			}
			segEnd = max(qStart, stripSingleTrailingCR(line, segEnd))
			if segEnd > qStart {
				spans = append(spans, diagSpan{
					start: lineOffset + qStart,
					end:   lineOffset + segEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
			cursor = max(qStart+1, segEnd)
			continue
		}
		// Scan to the validated enclosing JSON/logfmt string closing quote or end of line.
		scanBase, segEnd := scanCredentialPathSegEndWithBase(line, opStart, pathStart, jsonCtx, logfmtCtx)
		if segEnd <= pathStart {
			cursor = pathStart + 1
			continue
		}
		// Strip trailing ": <os errno>" only when prefixed with ": " and non-path suffix.
		pathEnd := segEnd
		unsafeTailStart := -1
		if isExplicitOp {
			cacheKey := pathErrorErrnoCacheKey{scanBase: scanBase, segEnd: segEnd}
			var cache *pathErrorErrnoSegCache
			switch {
			case lastErrnoCache != nil && lastErrnoKey == cacheKey:
				cache = lastErrnoCache
			case errnoCacheBySeg != nil && errnoCacheBySeg[cacheKey] != nil:
				cache = errnoCacheBySeg[cacheKey]
			default:
				cache = buildPathErrorErrnoSegCache(line, scanBase, segEnd)
				if lastErrnoCache == nil {
					lastErrnoKey = cacheKey
					lastErrnoCache = cache
				} else {
					if errnoCacheBySeg == nil {
						errnoCacheBySeg = map[pathErrorErrnoCacheKey]*pathErrorErrnoSegCache{
							lastErrnoKey: lastErrnoCache,
						}
					}
					errnoCacheBySeg[cacheKey] = cache
				}
			}
			if colonIdx, tailRel, ok := cache.queryWithPartialTail(line, pathStart); ok {
				pathEnd = pathStart + colonIdx
				if tailRel >= 0 && pathStart+tailRel < segEnd {
					unsafeTailStart = pathStart + tailRel
				}
			}
		} else {
			if colonIdx, ok := findFirstRecognizedErrnoColon(line[pathStart:segEnd], false); ok {
				pathEnd = pathStart + colonIdx
			}
		}
		if pathEnd > pathStart {
			spans = append(spans, diagSpan{
				start: lineOffset + pathStart,
				end:   lineOffset + pathEnd,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
		if unsafeTailStart >= 0 && segEnd > unsafeTailStart {
			tailEnd := trimPathErrorUnsafeTailBeforeSafeLogfmtKV(line, opStart, unsafeTailStart, segEnd, jsonCtx, logfmtCtx)
			if tailEnd > unsafeTailStart && (coveredTailStart < 0 || unsafeTailStart < coveredTailStart || tailEnd > coveredTailEnd) {
				spans = append(spans, diagSpan{
					start: lineOffset + unsafeTailStart,
					end:   lineOffset + tailEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
				coveredTailStart = unsafeTailStart
				coveredTailEnd = tailEnd
			}
		}
		if pathEnd <= pathStart {
			cursor = pathStart + 1
		} else {
			cursor = pathEnd
		}
	}
	for _, sp := range unsafeLogfmtSiblingSpans {
		spans = append(spans, diagSpan{
			start: lineOffset + sp.start,
			end:   lineOffset + sp.end,
			kind:  sp.kind,
			repl:  sp.repl,
		})
	}
	return spans, exitCredContainer
}

func isComponentIDTokenChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-' || b == '@'
}

func hasQualifiedComponentSlash(target string) bool {
	if strings.Contains(target, "/") {
		return true
	}
	if strings.Contains(target, "%2F") || strings.Contains(target, "%2f") {
		return true
	}
	return strings.Contains(target, `\u002f`) || strings.Contains(target, `\u002F`)
}

func jsonEncodeInner(s string, escapeHTML bool) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(s); err != nil {
		return ""
	}
	trimmed := strings.TrimSpace(buf.String())
	if len(trimmed) < 2 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
		return ""
	}
	return trimmed[1 : len(trimmed)-1]
}

func lowerPercentHex(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHexByte(s[i+1]) && isHexByte(s[i+2]) {
			b.WriteByte('%')
			b.WriteByte(lowerASCIIHex(s[i+1]))
			b.WriteByte(lowerASCIIHex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func lowerASCIIHex(b byte) byte {
	if b >= 'A' && b <= 'F' {
		return b + ('a' - 'A')
	}
	return b
}

func buildExporterIDRedactionForms(id string) []string {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	seen := make(map[string]struct{}, 24)
	var forms []string
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		forms = append(forms, s)
	}
	addJSONVariants := func(s string) {
		for _, escHTML := range []bool{false, true} {
			if j1 := jsonEncodeInner(s, escHTML); j1 != "" {
				add(j1)
				for _, escHTML2 := range []bool{false, true} {
					if j2 := jsonEncodeInner(j1, escHTML2); j2 != "" && j2 != j1 {
						add(j2)
					}
				}
			}
		}
	}
	addSlashUnicodeVariants := func(s string) {
		if !strings.ContainsRune(s, '/') {
			return
		}
		for _, slashEsc := range []string{`\u002f`, `\u002F`} {
			variant := strings.ReplaceAll(s, "/", slashEsc)
			add(variant)
			addJSONVariants(variant)
		}
	}
	add(id)
	addJSONVariants(id)
	addSlashUnicodeVariants(id)
	if htmlEsc := jsonEncodeInner(id, true); htmlEsc != "" && htmlEsc != id {
		addSlashUnicodeVariants(htmlEsc)
	}
	if q := strconv.Quote(id); len(q) >= 2 {
		qInner := q[1 : len(q)-1]
		add(qInner)
		addSlashUnicodeVariants(qInner)
		if q2 := strconv.Quote(qInner); len(q2) >= 2 {
			add(q2[1 : len(q2)-1])
		}
	}
	percentBases := []string{
		url.PathEscape(id),
		url.QueryEscape(id),
	}
	if strings.ContainsRune(id, '/') {
		percentBases = append(percentBases,
			strings.ReplaceAll(id, "/", "%2F"),
			strings.ReplaceAll(id, "/", "%2f"),
		)
	}
	for _, escaped := range percentBases {
		add(escaped)
		addJSONVariants(escaped)
		if lower := lowerPercentHex(escaped); lower != escaped {
			add(lower)
			addJSONVariants(lower)
		}
	}
	slices.SortFunc(forms, func(a, b string) int {
		if len(a) != len(b) {
			return cmp.Compare(len(b), len(a))
		}
		return strings.Compare(a, b)
	})
	return forms
}

type diagSpanKind int

const (
	diagSpanExporterID diagSpanKind = iota + 1
	diagSpanCred
	diagSpanPEM
)

type diagSpan struct {
	start int
	end   int
	kind  diagSpanKind
	repl  string
}

func componentIDBoundaryOK(raw string, idx, end int, isQualified bool) bool {
	leftOK := idx == 0
	if !leftOK {
		prev := raw[idx-1]
		switch {
		case isComponentIDTokenChar(prev):
			leftOK = false
		case prev == '.':
			// Qualified type/name IDs can appear after confmap section prefixes
			// (e.g. exporters.bigquery/east), while bare type IDs stay protected
			// inside dotted hostnames.
			leftOK = isQualified
		case prev == '/':
			// Qualified type/name IDs can appear after path prefixes
			// (e.g. exporters/bigquery/east), but never directly after "://".
			leftOK = isQualified && (idx < 2 || raw[idx-2] != '/')
		default:
			leftOK = true
		}
	}
	rightOK := end == len(raw)
	if !rightOK {
		next := raw[end]
		switch {
		case isComponentIDTokenChar(next):
			rightOK = false
		case next == '.':
			// Allow trailing sentence punctuation ("... bigquery/east."), while
			// blocking dotted hostnames and dotted names ("bigquery/east.canary").
			rightOK = end+1 == len(raw) || !isComponentIDTokenChar(raw[end+1])
		case next == '/':
			// Qualified type/name IDs can precede path suffixes
			// (e.g. bigquery/east/logs), while bare type IDs stay protected
			// inside URL paths (e.g. /bigquery/v2).
			rightOK = isQualified
		default:
			rightOK = true
		}
	}
	return leftOK && rightOK
}

func collectExporterIDSpans(raw string, forms []string) []diagSpan {
	if raw == "" || len(forms) == 0 {
		return nil
	}
	var spans []diagSpan
	for _, target := range forms {
		if target == "" {
			continue
		}
		isQualified := hasQualifiedComponentSlash(target)
		pos := 0
		for pos <= len(raw)-len(target) {
			rel := strings.Index(raw[pos:], target)
			if rel < 0 {
				break
			}
			idx := pos + rel
			end := idx + len(target)
			if componentIDBoundaryOK(raw, idx, end, isQualified) {
				spans = append(spans, diagSpan{
					start: idx,
					end:   end,
					kind:  diagSpanExporterID,
					repl:  interpolatedExporterPlaceholder,
				})
				pos = end
			} else {
				pos = idx + 1
			}
		}
	}
	return spans
}

func collectLiteralSecretSpans(raw string, secrets []string) []diagSpan {
	if raw == "" || len(secrets) == 0 {
		return nil
	}
	var spans []diagSpan
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		pos := 0
		for pos <= len(raw)-len(secret) {
			rel := strings.Index(raw[pos:], secret)
			if rel < 0 {
				break
			}
			idx := pos + rel
			spans = append(spans, diagSpan{
				start: idx,
				end:   idx + len(secret),
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
			pos = idx + 1
		}
	}
	return spans
}

func parseASCII2Digits(a, b byte) (int, bool) {
	if a < '0' || a > '9' || b < '0' || b > '9' {
		return 0, false
	}
	return int(a-'0')*10 + int(b-'0'), true
}

func hasISO8601DateTimeParts(s string) bool {
	if len(s) != 19 || s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != ' ') || s[13] != ':' || s[16] != ':' {
		return false
	}
	yHi, ok0 := parseASCII2Digits(s[0], s[1])
	yLo, ok1 := parseASCII2Digits(s[2], s[3])
	mon, ok2 := parseASCII2Digits(s[5], s[6])
	day, ok3 := parseASCII2Digits(s[8], s[9])
	hour, ok4 := parseASCII2Digits(s[11], s[12])
	minVal, ok5 := parseASCII2Digits(s[14], s[15])
	sec, ok6 := parseASCII2Digits(s[17], s[18])
	if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return false
	}
	year := yHi*100 + yLo
	if mon < 1 || mon > 12 || day < 1 || day > 31 || hour > 23 || minVal > 59 || sec > 59 {
		return false
	}
	parsed := time.Date(year, time.Month(mon), day, hour, minVal, sec, 0, time.UTC)
	return parsed.Year() == year && int(parsed.Month()) == mon && parsed.Day() == day &&
		parsed.Hour() == hour && parsed.Minute() == minVal && parsed.Second() == sec
}

func isUnbracketedTimestampTokenDelim(s string, i int) bool {
	return s[i] == ' ' || s[i] == '\t' || (s[i] == '\r' && i == len(s)-1)
}

func isTimestampStructuredLevelToken(tok string) bool {
	if tok == "" || len(tok) > 12 {
		return false
	}
	trimmed := strings.TrimSuffix(tok, ":")
	if len(trimmed) >= 3 && trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']' {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	switch strings.ToLower(trimmed) {
	case "trace", "debug", "info", "warn", "warning", "error", "dpanic", "panic", "fatal":
		return true
	default:
		return false
	}
}

func hasISO8601TimestampPrefix(s string) bool {
	return hasISO8601TimestampPrefixWithDelim(s, false)
}

func hasISO8601TimestampPrefixWithDelim(s string, requireTrailingDelim bool) bool {
	if len(s) < 19 || !hasISO8601DateTimeParts(s[:19]) {
		return false
	}
	hasTrailingHorizDelim := func(pos int) bool {
		return pos < len(s) && (s[pos] == ' ' || s[pos] == '\t')
	}
	tokEnd := 19
	for tokEnd < len(s) && !isUnbracketedTimestampTokenDelim(s, tokEnd) {
		tokEnd++
	}
	hasZone, ok := parseTimestampZoneSuffix(s[19:tokEnd])
	if !ok {
		return false
	}
	if hasZone {
		return !requireTrailingDelim || hasTrailingHorizDelim(tokEnd)
	}
	if tokEnd >= len(s) || (s[tokEnd] != ' ' && s[tokEnd] != '\t') {
		return false
	}
	nextStart := tokEnd
	for nextStart < len(s) && (s[nextStart] == ' ' || s[nextStart] == '\t') {
		nextStart++
	}
	if nextStart >= len(s) {
		return false
	}
	nextTokEnd := nextStart
	for nextTokEnd < len(s) && !isUnbracketedTimestampTokenDelim(s, nextTokEnd) {
		nextTokEnd++
	}
	nextTok := s[nextStart:nextTokEnd]
	if isTimestampStructuredLevelToken(nextTok) {
		return !requireTrailingDelim || hasTrailingHorizDelim(nextTokEnd)
	}
	if s[tokEnd] == ' ' {
		if nextHasZone, nextOK := parseTimestampZoneSuffix(" " + nextTok); nextOK && nextHasZone {
			return !requireTrailingDelim || hasTrailingHorizDelim(nextTokEnd)
		}
	}
	return false
}

func isValidBracketTimestampZoneAbbr(abbr string) bool {
	switch abbr {
	case "UTC", "GMT", "PST", "PDT", "MST", "MDT", "CST", "CDT", "EST", "EDT", "CET", "CEST", "IST", "JST", "BST":
		return true
	default:
		return false
	}
}

func parseTimestampZoneSuffix(suffix string) (hasZone bool, ok bool) {
	if suffix == "" {
		return false, true
	}
	if len(suffix) > 20 {
		return false, false
	}
	rest := suffix
	if rest[0] == '.' || rest[0] == ',' {
		rest = rest[1:]
		digits := 0
		for digits < len(rest) && digits < 9 && rest[digits] >= '0' && rest[digits] <= '9' {
			digits++
		}
		if digits == 0 {
			return false, false
		}
		rest = rest[digits:]
		if rest == "" {
			return false, true
		}
	}
	if rest[0] == ' ' {
		rest = rest[1:]
		if rest == "" {
			return false, false
		}
		if isValidBracketTimestampZoneAbbr(rest) {
			return true, true
		}
	}
	if rest == "Z" || rest == "z" {
		return true, true
	}
	if rest[0] != '+' && rest[0] != '-' {
		return false, false
	}
	rest = rest[1:]
	if len(rest) < 2 {
		return false, false
	}
	hh, okH := parseASCII2Digits(rest[0], rest[1])
	if !okH || hh > 23 {
		return false, false
	}
	rest = rest[2:]
	if rest != "" {
		switch {
		case rest[0] == ':':
			if len(rest) < 3 {
				return false, false
			}
			mm, okM := parseASCII2Digits(rest[1], rest[2])
			if !okM || mm > 59 {
				return false, false
			}
			rest = rest[3:]
		case len(rest) >= 2 && rest[0] >= '0' && rest[0] <= '9':
			mm, okM := parseASCII2Digits(rest[0], rest[1])
			if !okM || mm > 59 {
				return false, false
			}
			rest = rest[2:]
		case rest[0] == ' ':
		default:
			return false, false
		}
	}
	if rest == "" {
		return true, true
	}
	valid := len(rest) > 1 && rest[0] == ' ' && isValidBracketTimestampZoneAbbr(rest[1:])
	return valid, valid
}

func isValidTimestampZoneSuffix(suffix string) bool {
	_, ok := parseTimestampZoneSuffix(suffix)
	return ok
}

func isValidBracketTimestampPrefix(trimmed string) bool {
	return isValidBracketTimestampPrefixWithDelim(trimmed, false)
}

func isValidBracketTimestampPrefixWithDelim(trimmed string, requireTrailingDelim bool) bool {
	if len(trimmed) < 21 || trimmed[0] != '[' {
		return false
	}
	closeRel := strings.IndexByte(trimmed[1:], ']')
	if closeRel < 19 || closeRel > 39 {
		return false
	}
	inner := trimmed[1 : 1+closeRel]
	if !hasISO8601DateTimeParts(inner[:19]) {
		return false
	}
	if !isValidTimestampZoneSuffix(inner[19:]) {
		return false
	}
	afterIdx := 1 + closeRel + 1
	if afterIdx < len(trimmed) {
		return trimmed[afterIdx] == ' ' || trimmed[afterIdx] == '\t'
	}
	return !requireTrailingDelim
}

func hasZapLogLevelPrefix(trimmed string) bool {
	for _, zapLevel := range []string{"DEBUG\t", "INFO\t", "WARN\t", "ERROR\t", "DPANIC\t", "PANIC\t", "FATAL\t"} {
		if strings.HasPrefix(trimmed, zapLevel) {
			return true
		}
	}
	return false
}

func isFreshOverlongDiagRecordPrefix(prefix string) bool {
	trimmed := strings.TrimLeft(prefix, " \t\r")
	if trimmed == "" {
		return false
	}
	// Never match '{' on a truncated 4 KiB prefix of an overlong line; fail closed.
	return isValidBracketTimestampPrefixWithDelim(trimmed, true) ||
		hasISO8601TimestampPrefixWithDelim(trimmed, true) ||
		hasZapLogLevelPrefix(trimmed)
}

func startsWithNormalizedJSONQuotedSecretPrefix(s string, escapedJSON bool) bool {
	var keyStart int
	if escapedJSON {
		if len(s) < 6 || s[0] != '\\' || s[1] != '"' {
			return false
		}
		keyStart = 2
	} else {
		if len(s) < 4 || s[0] != '"' {
			return false
		}
		keyStart = 1
	}
	keyEnd := keyStart
	for keyEnd < len(s) && isDiagJSONKeyScanByte(s[keyEnd]) {
		keyEnd++
	}
	if keyEnd == keyStart {
		return false
	}
	pos := keyEnd
	if escapedJSON {
		if pos+2 > len(s) || s[pos] != '\\' || s[pos+1] != '"' {
			return false
		}
		pos += 2
	} else {
		if pos >= len(s) || s[pos] != '"' {
			return false
		}
		pos++
	}
	if classifyDiagJSONKey(s[keyStart:keyEnd]) != overlongKeyMatchSecret {
		return false
	}
	pos = skipDiagJSONPrefixWSForward(s, pos, escapedJSON, true)
	if pos >= len(s) || s[pos] != ':' {
		return false
	}
	pos = skipDiagJSONPrefixWSForward(s, pos+1, escapedJSON, true)
	if escapedJSON {
		return pos+2 <= len(s) && s[pos] == '\\' && s[pos+1] == '"'
	}
	return pos < len(s) && s[pos] == '"'
}

func startsWithQuotedDiagSecretPrefix(s string, escapedJSON bool) bool {
	if s == "" {
		return false
	}
	if startsWithNormalizedJSONQuotedSecretPrefix(s, escapedJSON) {
		return true
	}
	if startsWithDiagCredFileQuotedPrefix(s, escapedJSON) {
		return true
	}
	re := reDiagUnsupportedTypePlainPrefix
	if escapedJSON {
		re = reDiagUnsupportedTypeEscapedPrefix
	}
	loc := re.FindStringIndex(s)
	return loc != nil && loc[0] == 0
}

func isValidStructuredLogLevelValue(val any) bool {
	s, ok := val.(string)
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "trace", "debug", "info", "notice", "warn", "warning", "error", "err",
		"dpanic", "panic", "fatal", "critical", "alert", "emergency":
		return true
	default:
		return false
	}
}

func isValidStructuredLogTimestampValue(val any) bool {
	switch v := val.(type) {
	case float64:
		return v >= 1_000_000_000 && v <= 1e19
	case string:
		return len(v) >= 19 && hasISO8601DateTimeParts(v[:19]) && isValidTimestampZoneSuffix(v[19:])
	default:
		return false
	}
}

func hasStructuredLogJSONEnvelopeRaw(obj map[string]json.RawMessage) bool {
	if len(obj) == 0 {
		return false
	}
	hasAnchor := false
	envelopeCount := 0
	for k, rawVal := range obj {
		switch strings.ToLower(k) {
		case "level", "severity":
			var v any
			if json.Unmarshal(rawVal, &v) == nil && isValidStructuredLogLevelValue(v) {
				return true
			}
		case "ts", "timestamp", "time":
			var v any
			if json.Unmarshal(rawVal, &v) == nil && isValidStructuredLogTimestampValue(v) {
				return true
			}
		case "logger", "caller":
			var s string
			if json.Unmarshal(rawVal, &s) == nil && s != "" && !strings.ContainsAny(s, "\"\r\n") {
				hasAnchor = true
				envelopeCount++
			}
		case "msg", "message", "error", "stacktrace", "otelcol.component.id":
			envelopeCount++
		}
	}
	return hasAnchor && envelopeCount >= 2
}

func isFreshDiagStructuredRecordLine(line string) bool {
	trimmed := strings.Trim(line, " \t\r")
	if trimmed == "" {
		return false
	}
	switch trimmed[0] {
	case '{':
		if len(trimmed) < 2 || trimmed[len(trimmed)-1] != '}' {
			return false
		}
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(trimmed), &obj) != nil {
			return false
		}
		return hasStructuredLogJSONEnvelopeRaw(obj)
	case '[':
		return isValidBracketTimestampPrefix(trimmed)
	}
	return hasISO8601TimestampPrefix(trimmed) || hasZapLogLevelPrefix(trimmed)
}

func stripHTTPHeaderLeafIndexSuffix(leaf string) string {
	for {
		if strings.HasSuffix(leaf, "]") {
			if open := strings.LastIndexByte(leaf, '['); open > 0 && open+1 < len(leaf)-1 && isAllASCIIDigits(leaf[open+1:len(leaf)-1]) {
				leaf = leaf[:open]
				continue
			}
		}
		if dot := strings.LastIndexByte(leaf, '.'); dot > 0 && dot+1 < len(leaf) && isAllASCIIDigits(leaf[dot+1:]) {
			leaf = leaf[:dot]
			continue
		}
		break
	}
	return leaf
}

func hasCredentialLeafSuffix(leaf string) bool {
	if strings.IndexByte(leaf, '_') < 0 && strings.IndexByte(leaf, '-') < 0 {
		return false
	}
	for _, suf := range []string{
		"_authorization", "-authorization",
		"_password", "-password",
		"_passwd", "-passwd",
		"_passphrase", "-passphrase",
		"_cookie", "-cookie",
		"_bearer", "-bearer",
		"_jwt", "-jwt",
		"_jwt_assertion", "-jwt-assertion",
		"_secret", "-secret",
		"_secret_key", "-secret-key",
		"_api_key", "-api-key",
		"_auth_token", "-auth-token",
		"_access_token", "-access-token",
		"_refresh_token", "-refresh-token",
		"_id_token", "-id-token",
		"_subject_token", "-subject-token",
		"_actor_token", "-actor-token",
		"_session_token", "-session-token",
		"_bearer_token", "-bearer-token",
		"_api_token", "-api-token",
		"_oauth_token", "-oauth-token",
		"_oauth_verifier", "-oauth-verifier",
		"_code_verifier", "-code-verifier",
		"_pkce_verifier", "-pkce-verifier",
		"_oauth_signature", "-oauth-signature",
		"_confirmation_code", "-confirmation-code",
		"_confirm_code", "-confirm-code",
		"_verification_code", "-verification-code",
		"_verify_code", "-verify-code",
		"_recovery_code", "-recovery-code",
		"_reset_code", "-reset-code",
		"_backup_code", "-backup-code",
		"_security_code", "-security-code",
		"_activation_code", "-activation-code",
		"_challenge_code", "-challenge-code",
		"_one_time_code", "-one-time-code",
		"_otp_code", "-otp-code",
		"_mfa_code", "-mfa-code",
		"_totp_code", "-totp-code",
		"_hotp_code", "-hotp-code",
		"_pin_code", "-pin-code",
		"_auth_code", "-auth-code",
		"_authorization_code", "-authorization-code",
		"_oauth_code", "-oauth-code",
		"_login_code", "-login-code",
		"_signup_code", "-signup-code",
		"_invite_code", "-invite-code",
		"_sms_code", "-sms-code",
		"_email_code", "-email-code",
		"_2fa_code", "-2fa-code",
		"_device_code", "-device-code",
		"_user_code", "-user-code",
		"_private_key", "-private-key",
		"_private_key_id", "-private-key-id",
		"_client_secret", "-client-secret",
		"_client_email", "-client-email",
		"_client_id", "-client-id",
		"_credentials_json", "-credentials-json",
		"_credentials_file", "-credentials-file",
		"_credential_file", "-credential-file",
		"_token_json", "-token-json",
	} {
		if strings.HasSuffix(leaf, suf) {
			return true
		}
	}
	return false
}

func stripHTTPHeaderKeyPrefix(low string) (leaf string, ok bool) {
	if len(low) < 7 || (low[0] != 'h' && low[0] != 'r') {
		return "", false
	}
	for _, hdrPrefix := range []string{
		"http.request.header.", "http.request.headers.",
		"http.response.header.", "http.response.headers.",
		"http.header.", "http.headers.",
		"request.header.", "request.headers.",
		"response.header.", "response.headers.",
		"req.header.", "req.headers.",
		"resp.header.", "resp.headers.",
		"header.", "headers.",
		"http_request_header_", "http_request_headers_",
		"http_response_header_", "http_response_headers_",
		"http_header_", "http_headers_",
		"request_header_", "request_headers_",
		"response_header_", "response_headers_",
		"req_header_", "req_headers_",
		"resp_header_", "resp_headers_",
		"http-request-header-", "http-response-header-",
		"http-header-", "request-header-", "response-header-",
	} {
		if strings.HasPrefix(low, hdrPrefix) {
			return low[len(hdrPrefix):], true
		}
	}
	return "", false
}

func isHTTPHeaderCredentialLeaf(leaf string) bool {
	leaf = stripHTTPHeaderLeafIndexSuffix(leaf)
	if strings.EqualFold(leaf, "auth") || strings.EqualFold(leaf, "token") {
		return true
	}
	if classifyNormalizedDiagKeyLeaf(leaf, false) != overlongKeyMatchNone {
		return true
	}
	return hasCredentialLeafSuffix(strings.ToLower(leaf))
}

func isExplicitStandaloneCredentialLeaf(leaf string) bool {
	if classifyNormalizedDiagKeyLeaf(leaf, false) != overlongKeyMatchNone {
		return true
	}
	return hasCredentialLeafSuffix(strings.ToLower(leaf))
}

func isExplicitStandaloneCredentialLogfmtKey(key string) bool {
	if isSafeNonSecretTelemetryKey(key) {
		return false
	}
	low := strings.ToLower(key)
	if hdrLeaf, ok := stripHTTPHeaderKeyPrefix(low); ok {
		origLeaf := key[len(key)-len(hdrLeaf):]
		if isHTTPHeaderCredentialLeaf(origLeaf) {
			return true
		}
	}
	baseOrig := stripHTTPHeaderLeafIndexSuffix(key)
	if isExplicitStandaloneCredentialLeaf(baseOrig) {
		return true
	}
	if dot := strings.LastIndexByte(baseOrig, '.'); dot >= 0 && dot+1 < len(baseOrig) {
		return isExplicitStandaloneCredentialLeaf(baseOrig[dot+1:])
	}
	return false
}

func isCredentialBearingLogfmtKey(key string) bool {
	if isSafeNonSecretTelemetryKey(key) {
		return false
	}
	if !isSafeLogfmtKeyName(key) || isExplicitStandaloneCredentialLogfmtKey(key) {
		return true
	}
	baseOrig := stripHTTPHeaderLeafIndexSuffix(key)
	if classifyNormalizedDiagKeyLeaf(baseOrig, true) != overlongKeyMatchNone {
		return true
	}
	if dot := strings.LastIndexByte(baseOrig, '.'); dot >= 0 && dot+1 < len(baseOrig) {
		if classifyNormalizedDiagKeyLeaf(baseOrig[dot+1:], true) != overlongKeyMatchNone {
			return true
		}
	}
	baseLow := strings.ToLower(baseOrig)
	switch baseLow {
	case "auth", "client_id", "audience", "private":
		return true
	}
	if dot := strings.LastIndexByte(baseLow, '.'); dot >= 0 && dot+1 < len(baseLow) {
		if baseLow[dot+1:] == "client_id" {
			return true
		}
	}
	return false
}

func hasExplicitBackslashPath(val string) bool {
	if strings.IndexByte(val, '\\') < 0 {
		return false
	}
	if len(val) >= 3 && val[0] == '\\' && val[1] == '\\' && val[2] != '"' && val[2] != '\\' {
		return true
	}
	for i := 0; i < len(val); i++ {
		if val[i] != '\\' {
			continue
		}
		if i+1 >= len(val) {
			return true
		}
		switch val[i+1] {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't', 'u':
			i++
		default:
			return true
		}
	}
	return false
}

func hasUnsafeLogfmtFilenameOperandInSuffix(key, val string) bool {
	if isSafeLogfmtCallerSourceLocation(key, val) || isSafeLogfmtLoggerIdentifier(key, val) {
		return false
	}
	if strings.EqualFold(key, "logger") && strings.ContainsRune(val, '.') {
		return true
	}
	if hasDisallowedCredentialFileExt(val) || strings.IndexByte(val, '/') >= 0 || hasWindowsDrivePrefixAnywhere(val) || hasExplicitBackslashPath(val) {
		return true
	}
	if mayContainDiagPathOpPrefix(val) {
		if _, relEnd, ok := findNextDiagPathOpPrefix(val); ok && looksLikePathOrQuoteOperand(val[relEnd:]) {
			return true
		}
	}
	return false
}

func parseLogfmtTailAndCollectSpans(line string, gapStartRel, lineAbsOffset int) (valid bool, lastFieldRel int, spans []diagSpan) {
	if gapStartRel < 0 || gapStartRel >= len(line) {
		return false, 0, nil
	}
	i := gapStartRel
	count := 0
	for i < len(line) {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) || isTrailingLineCR(line, i) {
			break
		}
		kEnd, _ := scanLogfmtKeyEnd(line, i, len(line))
		if kEnd == i || kEnd >= len(line) || line[kEnd] != '=' {
			return false, 0, nil
		}
		lastFieldRel = i
		key := line[i:kEnd]
		valStart := kEnd + 1
		if valStart >= len(line) || isTrailingLineCR(line, valStart) {
			return false, 0, nil
		}
		if line[valStart] == '"' {
			rel := scanUnescapedQuoteOrEOL(line[valStart+1:])
			closeQ := valStart + 1 + rel
			if closeQ >= len(line) {
				return false, 0, nil
			}
			switch {
			case closeQ+1 >= len(line):
				i = closeQ + 1
			case line[closeQ+1] == ',' && isValidLogfmtTrailingSeparatorAfterComma(line, closeQ+1):
				i = closeQ + 2
			case line[closeQ+1] == ' ' || line[closeQ+1] == '\t' || isTrailingLineCR(line, closeQ+1):
				i = closeQ + 1
			default:
				return false, 0, nil
			}
			val := line[valStart+1 : closeQ]
			if closeQ > valStart+1 && (isCredentialBearingLogfmtKey(key) || hasUnsafeLogfmtFilenameOperandInSuffix(key, val)) {
				spans = append(spans, diagSpan{
					start: lineAbsOffset + valStart + 1,
					end:   lineAbsOffset + closeQ,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
		} else {
			vEnd := valStart
			for vEnd < len(line) && line[vEnd] != ' ' && line[vEnd] != '\t' && !isTrailingLineCR(line, vEnd) {
				if line[vEnd] == ',' && isValidLogfmtTrailingSeparatorAfterComma(line, vEnd) {
					break
				}
				vEnd++
			}
			val := line[valStart:vEnd]
			if vEnd == valStart || strings.ContainsAny(val, `"{}\`) {
				return false, 0, nil
			}
			if isCredentialBearingLogfmtKey(key) || hasUnsafeLogfmtFilenameOperandInSuffix(key, val) {
				spans = append(spans, diagSpan{
					start: lineAbsOffset + valStart,
					end:   lineAbsOffset + vEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
			}
			if vEnd < len(line) && line[vEnd] == ',' {
				i = vEnd + 1
			} else {
				i = vEnd
			}
		}
		count++
	}
	if count == 0 {
		return false, 0, nil
	}
	return true, lastFieldRel, spans
}

type logfmtPrefixScanner struct {
	pos         int
	inQuoted    bool
	inEsc       bool
	expectSpace bool
	invalid     bool
	unknown     bool
}

func nextLineStartsStructuredRecord(s string, lineStart int) bool {
	if lineStart >= len(s) {
		return false
	}
	lineEnd := len(s)
	if nl := strings.IndexByte(s[lineStart:], '\n'); nl >= 0 {
		lineEnd = lineStart + nl
	}
	return isFreshDiagStructuredRecordLine(s[lineStart:lineEnd])
}

func (sc *logfmtPrefixScanner) advanceTo(s string, target int) bool {
	if target <= sc.pos {
		return sc.inQuoted && !sc.invalid && !sc.unknown
	}
	resetAtLineStart := func(lineStart int) {
		*sc = logfmtPrefixScanner{
			pos:     lineStart,
			unknown: sc.unknown && !nextLineStartsStructuredRecord(s, lineStart),
		}
	}
	for sc.pos < target {
		if sc.unknown || sc.invalid {
			nl := strings.IndexByte(s[sc.pos:target], '\n')
			if nl < 0 {
				sc.pos = target
				return false
			}
			resetAtLineStart(sc.pos + nl + 1)
			continue
		}
		if sc.inQuoted {
			p := sc.pos
			didReset := false
			for p < target {
				b := s[p]
				if sc.inEsc {
					sc.inEsc = false
					if b == '\n' {
						if nextLineStartsStructuredRecord(s, p+1) {
							resetAtLineStart(p + 1)
							didReset = true
							break
						}
					}
					p++
					continue
				}
				if b == '\n' {
					if nextLineStartsStructuredRecord(s, p+1) {
						resetAtLineStart(p + 1)
						didReset = true
						break
					}
					p++
					continue
				}
				if b == '\\' {
					sc.inEsc = true
					p++
					continue
				}
				if b == '"' {
					sc.inQuoted = false
					sc.expectSpace = true
					p++
					break
				}
				p++
			}
			if !didReset {
				sc.pos = p
			}
			continue
		}
		if sc.expectSpace {
			if s[sc.pos] == '\n' {
				resetAtLineStart(sc.pos + 1)
				continue
			}
			if s[sc.pos] == '\r' && sc.pos+1 < target && s[sc.pos+1] == '\n' {
				resetAtLineStart(sc.pos + 2)
				continue
			}
			if s[sc.pos] == ',' && isValidLogfmtTrailingSeparatorAfterComma(s, sc.pos) {
				sc.pos++
				sc.expectSpace = false
				continue
			}
			if s[sc.pos] != ' ' && s[sc.pos] != '\t' {
				sc.invalid = true
				continue
			}
			sc.expectSpace = false
		}
		for sc.pos < target && (s[sc.pos] == ' ' || s[sc.pos] == '\t') {
			sc.pos++
		}
		if sc.pos >= target {
			return false
		}
		if s[sc.pos] == '\n' {
			resetAtLineStart(sc.pos + 1)
			continue
		}
		if s[sc.pos] == '\r' {
			if sc.pos+1 < target && s[sc.pos+1] == '\n' {
				resetAtLineStart(sc.pos + 2)
				continue
			}
			sc.invalid = true
			continue
		}
		kEnd, incomplete := scanLogfmtKeyEnd(s, sc.pos, target)
		if incomplete {
			return false
		}
		if kEnd == sc.pos || s[kEnd] != '=' {
			sc.invalid = true
			continue
		}
		valStart := kEnd + 1
		if valStart >= target {
			return false
		}
		if s[valStart] == '"' {
			sc.inQuoted = true
			sc.inEsc = false
			sc.pos = valStart + 1
			continue
		}
		vEnd := valStart
		invalidVal := false
		for vEnd < target && s[vEnd] != ' ' && s[vEnd] != '\t' && s[vEnd] != '\n' && s[vEnd] != '\r' {
			if s[vEnd] == ',' && isValidLogfmtTrailingSeparatorAfterComma(s, vEnd) {
				break
			}
			switch s[vEnd] {
			case '"', '{', '}', '\\':
				sc.invalid = true
				sc.pos = vEnd + 1
				invalidVal = true
			}
			if invalidVal {
				break
			}
			vEnd++
		}
		if invalidVal {
			continue
		}
		if vEnd == target {
			return false
		}
		sc.pos = vEnd
		if s[sc.pos] == ',' {
			sc.pos++
		}
	}
	return sc.inQuoted && !sc.invalid && !sc.unknown
}

type logfmtTailLineCache struct {
	lineStart         int
	lineEnd           int
	hasTrimmedEnd     bool
	trimmedEndAbs     int
	valid             bool
	validFromAbs      int
	lastFieldAbsStart int
	emitted           bool
	emittedFromAbs    int
	invalidAtAbs      int
	trimScans         int
	trimBytesScanned  int
	scanNLReady       bool
	scanLineStart     int
	scanCachedNL      int
}

func nextCachedLineBounds(raw string, pos int, tc *logfmtTailLineCache) (lineStart, lineEnd int, hasNL bool) {
	if tc == nil {
		if nl := strings.LastIndexByte(raw[:pos], '\n'); nl >= 0 {
			lineStart = nl + 1
		}
		if rel := strings.IndexByte(raw[pos:], '\n'); rel >= 0 {
			return lineStart, pos + rel, true
		}
		return lineStart, len(raw), false
	}
	if !tc.scanNLReady || pos < tc.scanLineStart {
		if nl := strings.LastIndexByte(raw[:pos], '\n'); nl >= 0 {
			tc.scanLineStart = nl + 1
		} else {
			tc.scanLineStart = 0
		}
		if rel := strings.IndexByte(raw[pos:], '\n'); rel >= 0 {
			tc.scanCachedNL = pos + rel
		} else {
			tc.scanCachedNL = -1
		}
		tc.scanNLReady = true
	} else if tc.scanCachedNL >= 0 && pos > tc.scanCachedNL {
		startSearch := tc.scanCachedNL + 1
		if nl := strings.LastIndexByte(raw[startSearch:pos], '\n'); nl >= 0 {
			tc.scanLineStart = startSearch + nl + 1
		} else {
			tc.scanLineStart = startSearch
		}
		if rel := strings.IndexByte(raw[pos:], '\n'); rel >= 0 {
			tc.scanCachedNL = pos + rel
		} else {
			tc.scanCachedNL = -1
		}
	}
	if tc.scanCachedNL >= 0 {
		return tc.scanLineStart, tc.scanCachedNL, true
	}
	return tc.scanLineStart, len(raw), false
}

func isJSONContainerString(s string) bool {
	lo := 0
	hi := len(s)
	for lo < hi && (s[lo] == ' ' || s[lo] == '\t' || s[lo] == '\r') {
		lo++
	}
	for hi > lo && (s[hi-1] == ' ' || s[hi-1] == '\t' || s[hi-1] == '\r') {
		hi--
	}
	if hi-lo < 2 {
		return false
	}
	trimmed := s[lo:hi]
	if (trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}') && (trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']') {
		return false
	}
	return json.Valid([]byte(trimmed))
}

func findEscapedQuoteOuterCloseWithTailCache(
	raw string,
	lineAbsStart, lineAbsEndNoCR, sliceAbsStart int,
	allowLogfmtTail, collectSuffixSpans bool,
	tailCache *logfmtTailLineCache,
) (bareRel int, extraSpans []diagSpan) {
	sameLine := tailCache != nil && tailCache.lineStart == lineAbsStart && tailCache.lineEnd == lineAbsEndNoCR && tailCache.hasTrimmedEnd
	var trimmedEndAbs int
	if sameLine {
		trimmedEndAbs = tailCache.trimmedEndAbs
	} else {
		trimmedEndAbs = lineAbsEndNoCR
		for trimmedEndAbs > lineAbsStart && (raw[trimmedEndAbs-1] == ' ' || raw[trimmedEndAbs-1] == '\t' || raw[trimmedEndAbs-1] == '\r') {
			trimmedEndAbs--
		}
		if tailCache != nil {
			tailCache.lineStart = lineAbsStart
			tailCache.lineEnd = lineAbsEndNoCR
			tailCache.hasTrimmedEnd = true
			tailCache.trimmedEndAbs = trimmedEndAbs
			tailCache.valid = false
			tailCache.validFromAbs = 0
			tailCache.lastFieldAbsStart = 0
			tailCache.emitted = false
			tailCache.emittedFromAbs = 0
			tailCache.invalidAtAbs = -1
			tailCache.trimScans++
			trimScanned := lineAbsEndNoCR - trimmedEndAbs
			if trimScanned == 0 && lineAbsEndNoCR > lineAbsStart {
				// Count the inspected terminal non-whitespace byte when no trailing padding is stripped.
				trimScanned = 1
			}
			tailCache.trimBytesScanned += trimScanned
			sameLine = true
		}
	}
	if sliceAbsStart >= trimmedEndAbs {
		return -1, nil
	}
	slice := raw[sliceAbsStart:trimmedEndAbs]
	if isJSONContainerString(slice) {
		return -1, nil
	}
	bareRel = scanUnescapedQuoteOrEOL(slice)
	if bareRel >= len(slice) {
		return -1, nil
	}
	gapAbsStart := sliceAbsStart + bareRel + 1
	firstNS := gapAbsStart
	for firstNS < trimmedEndAbs && (raw[firstNS] == ' ' || raw[firstNS] == '\t') {
		firstNS++
	}
	if firstNS >= trimmedEndAbs || raw[firstNS] == '}' || raw[firstNS] == ',' || raw[firstNS] == ']' {
		return bareRel, nil
	}
	if !allowLogfmtTail || gapAbsStart >= trimmedEndAbs || (raw[gapAbsStart] != ' ' && raw[gapAbsStart] != '\t') {
		return -1, nil
	}
	if sameLine {
		if tailCache.invalidAtAbs == gapAbsStart {
			return -1, nil
		}
		if tailCache.valid && gapAbsStart >= tailCache.validFromAbs &&
			(!collectSuffixSpans || (tailCache.emitted && gapAbsStart >= tailCache.emittedFromAbs)) {
			if firstNS > tailCache.lastFieldAbsStart {
				return -1, nil
			}
			return bareRel, nil
		}
	}
	valid, lastFieldRel, suffixSpans := parseLogfmtTailAndCollectSpans(raw[lineAbsStart:trimmedEndAbs], gapAbsStart-lineAbsStart, lineAbsStart)
	if !valid {
		if tailCache != nil {
			tailCache.invalidAtAbs = gapAbsStart
		}
		return -1, nil
	}
	newValidFrom := gapAbsStart
	newLastField := lineAbsStart + lastFieldRel
	prevEmitted := false
	prevEmittedFrom := 0
	prevInvalid := -1
	if sameLine {
		prevEmitted = tailCache.emitted
		prevEmittedFrom = tailCache.emittedFromAbs
		prevInvalid = tailCache.invalidAtAbs
		if tailCache.valid {
			if tailCache.validFromAbs < newValidFrom {
				newValidFrom = tailCache.validFromAbs
			}
			if tailCache.lastFieldAbsStart > newLastField {
				newLastField = tailCache.lastFieldAbsStart
			}
		}
	}
	newEmitted := prevEmitted
	newEmittedFrom := prevEmittedFrom
	if collectSuffixSpans {
		newEmitted = true
		if !prevEmitted {
			extraSpans = suffixSpans
			newEmittedFrom = gapAbsStart
		} else if gapAbsStart < prevEmittedFrom {
			for _, sp := range suffixSpans {
				if sp.start < prevEmittedFrom {
					extraSpans = append(extraSpans, sp)
				}
			}
			newEmittedFrom = gapAbsStart
		}
	}
	if tailCache != nil {
		tailCache.lineStart = lineAbsStart
		tailCache.lineEnd = lineAbsEndNoCR
		tailCache.hasTrimmedEnd = true
		tailCache.trimmedEndAbs = trimmedEndAbs
		tailCache.valid = true
		tailCache.validFromAbs = newValidFrom
		tailCache.lastFieldAbsStart = newLastField
		tailCache.emitted = newEmitted
		tailCache.emittedFromAbs = newEmittedFrom
		tailCache.invalidAtAbs = prevInvalid
	}
	return bareRel, extraSpans
}

func findEscapedQuoteOuterCloseFallback(line string, allowLogfmtTail bool) int {
	trimmedEnd := len(strings.TrimRight(line, "\r"))
	bareRel, _ := findEscapedQuoteOuterCloseWithTailCache(line, 0, trimmedEnd, 0, allowLogfmtTail, false, nil)
	return bareRel
}

func collectQuotedDiagSpansWithOpenState(raw string, prefixRe *regexp.Regexp, escapedJSON, unclosedFallback bool) ([]diagSpan, int) {
	return collectQuotedDiagSpansWithEntryKnownState(raw, prefixRe, escapedJSON, unclosedFallback, false, true, true)
}

func collectQuotedDiagSpansWithEntryKnownState(raw string, prefixRe *regexp.Regexp, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart bool) ([]diagSpan, int) {
	tailCache := logfmtTailLineCache{lineStart: -1, invalidAtAbs: -1}
	return collectQuotedDiagSpansWithEntryKnownStateWithCache(raw, prefixRe, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart, &tailCache)
}

func parseJSONAuthBearerInfo(raw string, valStart, lineEndNoCR int, escapedJSON bool) (isBearer bool, tokStart int, hasTokOnLine bool) {
	if valStart >= len(raw) {
		return false, valStart, false
	}
	segEnd := max(valStart, lineEndNoCR)
	seg := raw[valStart:segEnd]
	p := 0
	for p < len(seg) {
		if isHorizontalOrVerticalSpace(seg[p]) {
			p++
			continue
		}
		if escLen := matchBearerEscapedSepLen(seg[p:], false); escLen > 0 {
			p += escLen
			continue
		}
		break
	}
	if len(seg)-p < len("bearer") || !strings.EqualFold(seg[p:p+len("bearer")], "bearer") {
		return false, valStart, false
	}
	p += len("bearer")
	if p == len(seg) {
		return true, valStart + p, false
	}
	if seg[p] == '"' || (escapedJSON && strings.HasPrefix(seg[p:], `\"`)) {
		return true, valStart + p, false
	}
	switch {
	case isHorizontalOrVerticalSpace(seg[p]) || seg[p] == '\r':
		p++
	default:
		escLen := matchBearerEscapedSepLen(seg[p:], true)
		if escLen == 0 {
			return false, valStart, false
		}
		p += escLen
	}
	for p < len(seg) {
		if isHorizontalOrVerticalSpace(seg[p]) || seg[p] == '\r' {
			p++
			continue
		}
		if escLen := matchBearerEscapedSepLen(seg[p:], true); escLen > 0 {
			p += escLen
			continue
		}
		break
	}
	tokStart = valStart + p
	hasTokOnLine = p < len(seg) && seg[p] != '"' && (!escapedJSON || !strings.HasPrefix(seg[p:], `\"`))
	return true, tokStart, hasTokOnLine
}

func hasBearerEscapedNewline(s string, allowDoubleBS bool) bool {
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			if !allowDoubleBS && i+1 < len(s) && s[i+1] == '\\' {
				i += 2
				continue
			}
			if escAll := matchBearerEscapedSepLen(s[i:], true); escAll > 0 {
				if matchBearerEscapedSepLen(s[i:], false) == 0 {
					return true
				}
				i += escAll
				continue
			}
		}
		i++
	}
	return false
}

func collectQuotedDiagSpansWithEntryKnownStateWithCache(raw string, prefixRe *regexp.Regexp, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart bool, tailCache *logfmtTailLineCache) ([]diagSpan, int) {
	return collectQuotedDiagSpansWithEntryKnownStateWithCacheAndAuth(raw, prefixRe, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart, tailCache, false)
}

func collectQuotedDiagSpansWithEntryKnownStateWithCacheAndAuth(raw string, prefixRe *regexp.Regexp, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart bool, tailCache *logfmtTailLineCache, authHeader bool) ([]diagSpan, int) {
	spans, openStart, _ := collectQuotedDiagSpansWithEntryKnownStateWithCacheAuthAndEnvelopes(raw, prefixRe, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart, tailCache, authHeader)
	return spans, openStart
}

func skipDiagJSONPrefixWSForward(s string, pos int, escapedJSON, allowVerticalWS bool) int {
	for pos < len(s) {
		b := s[pos]
		if b == ' ' || b == '\t' {
			pos++
			continue
		}
		if allowVerticalWS && (b == '\r' || b == '\n' || b == '\f') {
			pos++
			continue
		}
		if escapedJSON && b == '\\' && pos+1 < len(s) && (s[pos+1] == 'n' || s[pos+1] == 'r' || s[pos+1] == 't') {
			pos += 2
			continue
		}
		break
	}
	return pos
}

func skipDiagJSONPrefixWSBackward(s string, end, limit int, escapedJSON, allowVerticalWS bool) int {
	pos := end
	for pos > limit {
		b := s[pos-1]
		if b == ' ' || b == '\t' {
			pos--
			continue
		}
		if allowVerticalWS && (b == '\r' || b == '\n' || b == '\f') {
			pos--
			continue
		}
		if escapedJSON && pos-2 >= limit && s[pos-2] == '\\' && (b == 'n' || b == 'r' || b == 't') {
			bs := 1
			for pos-2-bs >= limit && s[pos-2-bs] == '\\' {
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

func matchJSONKeyAndNameBeforeColon(raw string, colonIdx, minStart int, escapedJSON, allowVerticalWS bool) (overlongKeyMatchKind, string, int) {
	beforeColon := skipDiagJSONPrefixWSBackward(raw, colonIdx, minStart, escapedJSON, allowVerticalWS)
	var keyEnd int
	if escapedJSON {
		if beforeColon-2 < minStart || raw[beforeColon-1] != '"' || raw[beforeColon-2] != '\\' {
			return overlongKeyMatchNone, "", 0
		}
		keyEnd = beforeColon - 2
	} else {
		if beforeColon-1 < minStart || raw[beforeColon-1] != '"' {
			return overlongKeyMatchNone, "", 0
		}
		keyEnd = beforeColon - 1
	}
	keyStart := keyEnd
	for keyStart > minStart && isDiagJSONKeyScanByte(raw[keyStart-1]) {
		keyStart--
	}
	if keyStart == keyEnd {
		return overlongKeyMatchNone, "", 0
	}
	if escapedJSON {
		if keyStart-2 < minStart || raw[keyStart-1] != '"' || raw[keyStart-2] != '\\' {
			return overlongKeyMatchNone, "", 0
		}
	} else {
		if keyStart-1 < minStart || raw[keyStart-1] != '"' {
			return overlongKeyMatchNone, "", 0
		}
	}
	return classifyDiagJSONKey(raw[keyStart:keyEnd]), raw[keyStart:keyEnd], keyStart
}

func matchJSONKeyBeforeColon(raw string, colonIdx, minStart int, escapedJSON, allowVerticalWS bool) overlongKeyMatchKind {
	kind, _, _ := matchJSONKeyAndNameBeforeColon(raw, colonIdx, minStart, escapedJSON, allowVerticalWS)
	return kind
}

func findNextJSONQuotedKeyValStart(raw string, cursor int, escapedJSON bool, wantKind overlongKeyMatchKind) (int, bool) {
	valStart, _, _, ok := findNextJSONQuotedKeyValStartWithKey(raw, cursor, escapedJSON, wantKind)
	return valStart, ok
}

func findNextJSONQuotedKeyValStartWithKey(raw string, cursor int, escapedJSON bool, wantKind overlongKeyMatchKind) (valStart int, keyName string, keyStart int, ok bool) {
	allowVerticalWS := wantKind == overlongKeyMatchSecret
	for pos := cursor; pos < len(raw); {
		rel := strings.IndexByte(raw[pos:], ':')
		if rel < 0 {
			return 0, "", 0, false
		}
		colonIdx := pos + rel
		pos = colonIdx + 1
		afterColon := skipDiagJSONPrefixWSForward(raw, colonIdx+1, escapedJSON, allowVerticalWS)
		if escapedJSON {
			if afterColon+2 > len(raw) || raw[afterColon] != '\\' || raw[afterColon+1] != '"' {
				continue
			}
		} else {
			if afterColon >= len(raw) || raw[afterColon] != '"' {
				continue
			}
		}
		kind, kName, kStart := matchJSONKeyAndNameBeforeColon(raw, colonIdx, cursor, escapedJSON, allowVerticalWS)
		if kind != wantKind {
			continue
		}
		if escapedJSON {
			return afterColon + 2, kName, kStart, true
		}
		return afterColon + 1, kName, kStart, true
	}
	return 0, "", 0, false
}

func findNextJSONContainerSecretPrefix(raw string, cursor int, escapedJSON bool) (prefixEnd int, openByte byte, ok bool) {
	for pos := cursor; pos < len(raw); {
		rel := strings.IndexByte(raw[pos:], ':')
		if rel < 0 {
			return 0, 0, false
		}
		colonIdx := pos + rel
		pos = colonIdx + 1
		afterColon := skipDiagJSONPrefixWSForward(raw, colonIdx+1, escapedJSON, true)
		if afterColon >= len(raw) || (raw[afterColon] != '[' && raw[afterColon] != '{') {
			continue
		}
		keyKind := matchJSONKeyBeforeColon(raw, colonIdx, cursor, escapedJSON, true)
		if keyKind != overlongKeyMatchSecret && (raw[afterColon] != '{' || keyKind != overlongKeyMatchAuth) {
			continue
		}
		return afterColon + 1, raw[afterColon], true
	}
	return 0, 0, false
}

func collectQuotedDiagSpansWithEntryKnownStateWithCacheAuthAndEnvelopes(raw string, prefixRe *regexp.Regexp, escapedJSON, unclosedFallback, entryInLogfmtQuoted, entryInLogfmtKnown, atLineStart bool, tailCache *logfmtTailLineCache, authHeader bool) ([]diagSpan, int, []diagSpan) {
	if atLineStart && nextLineStartsStructuredRecord(raw, 0) {
		entryInLogfmtQuoted = false
		entryInLogfmtKnown = true
	}
	var spans []diagSpan
	var envelopes []diagSpan
	trailingOpenStart := -1
	cachedNL := -2
	lineStart := 0
	cachedLineBearerStart := -1
	var cachedLineBearerSpans []diagSpan
	appendEscapedNLBearerSpanIfUncovered := func(isBearer, hasTok bool, lStart, lEndNoCR, vStart, rStart, cEnd int) {
		if !isBearer || !hasTok || cEnd <= rStart || !hasBearerEscapedNewline(raw[vStart:cEnd], escapedJSON) {
			return
		}
		endTrimmed := trimRightJSONWhitespaceEndFrom(raw, cEnd, rStart, true)
		if escapedJSON {
			for endTrimmed-3 >= rStart {
				b := raw[endTrimmed-1]
				if (b == 'n' || b == 'r' || b == 't') && raw[endTrimmed-2] == '\\' && countBackslashesBefore(raw, endTrimmed-1) == 2 {
					endTrimmed = trimRightJSONWhitespaceEndFrom(raw, endTrimmed-3, rStart, true)
					continue
				}
				break
			}
		}
		if endTrimmed <= rStart {
			return
		}
		if cachedLineBearerStart != lStart {
			cachedLineBearerStart = lStart
			cachedLineBearerSpans = collectBearerTokenSpans(raw[lStart:lEndNoCR])
		}
		relStart := rStart - lStart
		relEnd := endTrimmed - lStart
		idx := binarySearchIndex(len(cachedLineBearerSpans), func(i int) bool {
			return cachedLineBearerSpans[i].end > relStart
		})
		var shifted []diagSpan
		for ; idx < len(cachedLineBearerSpans) && cachedLineBearerSpans[idx].start < relEnd; idx++ {
			sp := cachedLineBearerSpans[idx]
			shifted = append(shifted, diagSpan{
				start: max(0, sp.start-relStart),
				end:   min(relEnd-relStart, sp.end-relStart),
				kind:  sp.kind,
				repl:  sp.repl,
			})
		}
		if hasUncoveredNonWSInPrefixOpts(raw[rStart:endTrimmed], shifted, true) {
			spans = append(spans, diagSpan{start: rStart, end: endTrimmed, kind: diagSpanCred, repl: "[REDACTED]"})
		}
	}
	logfmtSc := logfmtPrefixScanner{
		pos:      0,
		inQuoted: entryInLogfmtKnown && entryInLogfmtQuoted,
		unknown:  !entryInLogfmtKnown,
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
		}
		return logfmtSc.advanceTo(raw, valStart)
	}
	useFastKeyScanner := prefixRe == reDiagJSONSecretPlainPrefix ||
		prefixRe == reDiagJSONSecretEscapedPrefix ||
		prefixRe == reDiagJSONAuthPlainPrefix ||
		prefixRe == reDiagJSONAuthEscapedPrefix
	useFastCredFileScanner := prefixRe == reDiagCredFileQuotedPlainPrefix ||
		prefixRe == reDiagCredFileQuotedEscapedPrefix
	credFileEscaped := prefixRe == reDiagCredFileQuotedEscapedPrefix
	wantKeyKind := overlongKeyMatchSecret
	if authHeader {
		wantKeyKind = overlongKeyMatchAuth
	}
	for cursor := 0; cursor < len(raw); {
		var valStart int
		var matchedKey string
		matchedKeyStart := -1
		var ok bool
		switch {
		case useFastKeyScanner:
			valStart, matchedKey, matchedKeyStart, ok = findNextJSONQuotedKeyValStartWithKey(raw, cursor, escapedJSON, wantKeyKind)
		case useFastCredFileScanner:
			valStart, ok = findNextDiagCredFileQuotedValStart(raw, cursor, credFileEscaped)
		default:
			if m := prefixRe.FindStringSubmatchIndex(raw[cursor:]); m != nil {
				valStart = cursor + m[1]
				ok = true
			}
		}
		if !ok {
			break
		}
		if cachedNL == -2 {
			if nl := strings.LastIndexByte(raw[:valStart], '\n'); nl >= 0 {
				lineStart = nl + 1
			} else {
				lineStart = 0
			}
		} else if cachedNL >= 0 && valStart > cachedNL {
			startSearch := cachedNL + 1
			if nl := strings.LastIndexByte(raw[startSearch:valStart], '\n'); nl >= 0 {
				lineStart = startSearch + nl + 1
			} else {
				lineStart = startSearch
			}
		}
		if cachedNL != -1 && (cachedNL == -2 || cachedNL < valStart) {
			if rel := strings.IndexByte(raw[valStart:], '\n'); rel >= 0 {
				cachedNL = valStart + rel
			} else {
				cachedNL = -1
			}
		}
		line1NL := -1
		line1End := len(raw)
		if cachedNL >= 0 {
			line1NL = cachedNL - valStart
			line1End = cachedNL
		}
		line1EndNoCR := line1End
		if line1EndNoCR > lineStart && raw[line1EndNoCR-1] == '\r' {
			line1EndNoCR--
		}
		seg1 := raw[min(valStart, line1EndNoCR):line1EndNoCR]

		authIsBearer := false
		hasTokBeforeNL := false
		redactStart := valStart
		if authHeader {
			var authTokStart int
			authIsBearer, authTokStart, hasTokBeforeNL = parseJSONAuthBearerInfo(raw, valStart, line1EndNoCR, escapedJSON)
			if authIsBearer && authTokStart > valStart {
				redactStart = authTokStart
			}
		}

		closedOnLine := false
		stoppedAtBareQuote := false
		allowLogfmtTail := false
		if escapedJSON {
			if endRel := findClosingJSONEscapedQuote(seg1); endRel >= 0 {
				if endRel > 0 {
					closeEnd := valStart + endRel
					if !authHeader && matchedKey != "" && matchedKeyStart >= lineStart && isSafeBooleanPasswordMetadataKV(matchedKey, raw[valStart:closeEnd]) {
						cursor = valStart + endRel + 2
						continue
					}
					envelopes = append(envelopes, diagSpan{start: valStart, end: closeEnd, kind: diagSpanCred, repl: "[REDACTED]"})
					if !authIsBearer {
						spans = append(spans, diagSpan{start: valStart, end: closeEnd, kind: diagSpanCred, repl: "[REDACTED]"})
					} else {
						appendEscapedNLBearerSpanIfUncovered(authIsBearer, hasTokBeforeNL, lineStart, line1EndNoCR, valStart, redactStart, closeEnd)
					}
				}
				cursor = valStart + endRel + 2
				closedOnLine = true
			} else {
				allowLogfmtTail = checkLogfmtTail(valStart)
				if bareRel, suffixSpans := findEscapedQuoteOuterCloseWithTailCache(raw, lineStart, line1EndNoCR, min(valStart, line1EndNoCR), allowLogfmtTail, unclosedFallback, tailCache); bareRel >= 0 {
					stoppedAtBareQuote = true
					switch {
					case unclosedFallback && !authIsBearer:
						if bareRel > 0 {
							spans = append(spans, diagSpan{start: valStart, end: valStart + bareRel, kind: diagSpanCred, repl: "[REDACTED]"})
							envelopes = append(envelopes, diagSpan{start: valStart, end: valStart + bareRel, kind: diagSpanCred, repl: "[REDACTED]"})
						}
						if len(suffixSpans) > 0 {
							spans = append(spans, suffixSpans...)
						}
						cursor = max(valStart+1, valStart+bareRel)
					case authIsBearer:
						if bareRel > 0 {
							closeEnd := valStart + bareRel
							envelopes = append(envelopes, diagSpan{start: valStart, end: closeEnd, kind: diagSpanCred, repl: "[REDACTED]"})
							if unclosedFallback {
								appendEscapedNLBearerSpanIfUncovered(authIsBearer, hasTokBeforeNL, lineStart, line1EndNoCR, valStart, redactStart, closeEnd)
							}
						}
						if unclosedFallback && len(suffixSpans) > 0 {
							spans = append(spans, suffixSpans...)
						}
						cursor = max(valStart+1, valStart+bareRel)
					default:
						cursor = valStart
					}
				}
			}
		} else {
			if endRel := findClosingDoubleQuoteOnLine(seg1); endRel >= 0 {
				if endRel > 0 {
					closeEnd := valStart + endRel
					if !authHeader && matchedKey != "" && matchedKeyStart >= lineStart && isSafeBooleanPasswordMetadataKV(matchedKey, raw[valStart:closeEnd]) {
						cursor = valStart + endRel + 1
						continue
					}
					envelopes = append(envelopes, diagSpan{start: valStart, end: closeEnd, kind: diagSpanCred, repl: "[REDACTED]"})
					if !authIsBearer {
						spans = append(spans, diagSpan{start: valStart, end: closeEnd, kind: diagSpanCred, repl: "[REDACTED]"})
					} else {
						appendEscapedNLBearerSpanIfUncovered(authIsBearer, hasTokBeforeNL, lineStart, line1EndNoCR, valStart, redactStart, closeEnd)
					}
				}
				cursor = valStart + endRel + 1
				closedOnLine = true
			}
		}
		if closedOnLine || stoppedAtBareQuote {
			continue
		}
		if authIsBearer && !hasTokBeforeNL {
			nextCursorDefault := max(valStart+1, valStart+len("bearer"))
			if line1NL < 0 {
				cursor = nextCursorDefault
				continue
			}
			type authLineSlice struct {
				start int
				end   int
			}
			var visited []authLineSlice
			resolvedAuth := false
			emitAuthEnd := -1
			var emitAuthExtra []diagSpan
			nextCursorAuth := nextCursorDefault
			for pos := line1End + 1; pos < len(raw); {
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
					break
				}
				if escapedJSON {
					if endRel := findClosingJSONEscapedQuote(nextLine); endRel >= 0 {
						emitAuthEnd = pos + endRel
						visited = append(visited, authLineSlice{start: pos, end: emitAuthEnd})
						if startsWithQuotedDiagSecretPrefix(nextLine[endRel:], true) {
							nextCursorAuth = pos + endRel
						} else {
							nextCursorAuth = pos + endRel + 2
						}
						resolvedAuth = true
						break
					}
					if bareRel, suffixSpans := findEscapedQuoteOuterCloseWithTailCache(raw, pos, nextLineEndNoCR, pos, allowLogfmtTail, unclosedFallback, tailCache); bareRel >= 0 {
						emitAuthEnd = pos + bareRel
						visited = append(visited, authLineSlice{start: pos, end: emitAuthEnd})
						if unclosedFallback {
							emitAuthExtra = suffixSpans
						}
						nextCursorAuth = max(valStart+1, emitAuthEnd)
						resolvedAuth = true
						break
					}
				} else if endRel := findClosingDoubleQuoteOnLine(nextLine); endRel >= 0 {
					emitAuthEnd = pos + endRel
					visited = append(visited, authLineSlice{start: pos, end: emitAuthEnd})
					if startsWithQuotedDiagSecretPrefix(nextLine[endRel:], false) {
						nextCursorAuth = pos + endRel
					} else {
						nextCursorAuth = pos + endRel + 1
					}
					resolvedAuth = true
					break
				}
				visited = append(visited, authLineSlice{start: pos, end: nextLineEndNoCR})
				if nextNL < 0 {
					break
				}
				pos = nextLineEnd + 1
			}
			if !resolvedAuth {
				cursor = nextCursorDefault
				continue
			}
			if emitAuthEnd > valStart {
				envelopes = append(envelopes, diagSpan{start: valStart, end: emitAuthEnd, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			// Redact any non-whitespace lines inside the closed JSON Authorization string that
			// collectBearerTokenSpans leaves exposed (such as non-indented continuation lines).
			trailerEnd := emitAuthEnd
			if escapedJSON && trailerEnd+2 <= len(raw) && raw[trailerEnd:trailerEnd+2] == `\"` {
				trailerEnd += 2
			} else if !escapedJSON && trailerEnd < len(raw) && raw[trailerEnd] == '"' {
				trailerEnd++
			}
			bearerSpans := collectBearerTokenSpans(raw[lineStart:trailerEnd])
			bIdx := 0
			for _, ln := range visited {
				if ln.end <= ln.start {
					continue
				}
				relStart := ln.start - lineStart
				relEnd := ln.end - lineStart
				for bIdx < len(bearerSpans) && bearerSpans[bIdx].end <= relStart {
					bIdx++
				}
				var lineBearer []diagSpan
				for k := bIdx; k < len(bearerSpans) && bearerSpans[k].start < relEnd; k++ {
					sp := bearerSpans[k]
					lineBearer = append(lineBearer, diagSpan{
						start: max(0, sp.start-relStart),
						end:   min(relEnd-relStart, sp.end-relStart),
						kind:  sp.kind,
						repl:  sp.repl,
					})
				}
				if hasUncoveredNonWSInPrefixOpts(raw[ln.start:ln.end], lineBearer, true) {
					spans = append(spans, diagSpan{start: ln.start, end: ln.end, kind: diagSpanCred, repl: "[REDACTED]"})
				}
			}
			if len(emitAuthExtra) > 0 {
				spans = append(spans, emitAuthExtra...)
			}
			cursor = nextCursorAuth
			continue
		}

		// Line 1 reached EOL without closing; bridge continuation lines unless a fresh structured record begins.
		lastSegEnd := min(valStart, line1EndNoCR) + len(seg1)
		if line1NL < 0 {
			if unclosedFallback {
				if lastSegEnd > redactStart {
					spans = append(spans, diagSpan{start: redactStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				if lastSegEnd > valStart {
					envelopes = append(envelopes, diagSpan{start: valStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
				}
				trailingOpenStart = redactStart
				cursor = max(valStart+1, lastSegEnd)
			} else {
				cursor = valStart
			}
			continue
		}

		resolved := false
		emitStart := valStart
		emitEnd := -1
		var emitExtra []diagSpan
		nextCursor := valStart
		for pos := line1End + 1; pos < len(raw); {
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
				if unclosedFallback {
					emitStart = redactStart
					emitEnd = lastSegEnd
				}
				nextCursor = max(valStart+1, pos)
				resolved = true
				break
			}
			if escapedJSON {
				if endRel := findClosingJSONEscapedQuote(nextLine); endRel >= 0 {
					emitStart = redactStart
					emitEnd = pos + endRel
					if startsWithQuotedDiagSecretPrefix(nextLine[endRel:], true) {
						nextCursor = pos + endRel
					} else {
						nextCursor = pos + endRel + 2
					}
					resolved = true
					break
				}
				if bareRel, suffixSpans := findEscapedQuoteOuterCloseWithTailCache(raw, pos, nextLineEndNoCR, pos, allowLogfmtTail, unclosedFallback, tailCache); bareRel >= 0 {
					if unclosedFallback {
						emitStart = redactStart
						emitEnd = pos + bareRel
						emitExtra = suffixSpans
						nextCursor = max(valStart+1, pos+bareRel)
					} else {
						nextCursor = pos + bareRel
					}
					resolved = true
					break
				}
			} else if endRel := findClosingDoubleQuoteOnLine(nextLine); endRel >= 0 {
				emitStart = redactStart
				emitEnd = pos + endRel
				if startsWithQuotedDiagSecretPrefix(nextLine[endRel:], false) {
					nextCursor = pos + endRel
				} else {
					nextCursor = pos + endRel + 1
				}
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
			if emitEnd > emitStart {
				spans = append(spans, diagSpan{start: emitStart, end: emitEnd, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			if emitEnd > valStart {
				envelopes = append(envelopes, diagSpan{start: valStart, end: emitEnd, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			if len(emitExtra) > 0 {
				spans = append(spans, emitExtra...)
			}
			cursor = nextCursor
			continue
		}
		if unclosedFallback {
			if lastSegEnd > redactStart {
				spans = append(spans, diagSpan{start: redactStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			if lastSegEnd > valStart {
				envelopes = append(envelopes, diagSpan{start: valStart, end: lastSegEnd, kind: diagSpanCred, repl: "[REDACTED]"})
			}
			cursor = max(valStart+1, lastSegEnd)
			continue
		}
		cursor = valStart
	}
	return spans, trailingOpenStart, envelopes
}

func collectStructuralCredentialSpans(raw string, includePEMRegex bool) []diagSpan {
	spans, _ := collectStructuralCredentialSpansWithOpenState(raw, includePEMRegex)
	return spans
}

func appendPEMRegexSpans(spans []diagSpan, raw string) []diagSpan {
	if !strings.Contains(raw, "-----BEGIN ") {
		return spans
	}
	tailStart := 0
	for _, loc := range reDiagPEMBlock.FindAllStringIndex(raw, -1) {
		if loc[1] > loc[0] {
			spans = append(spans, diagSpan{
				start: loc[0],
				end:   loc[1],
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
		if loc[1] > tailStart {
			tailStart = loc[1]
		}
	}
	if tailStart < len(raw) {
		if loc := reDiagPEMPrefix.FindStringIndex(raw[tailStart:]); loc != nil && loc[1] > loc[0] {
			spans = append(spans, diagSpan{
				start: tailStart + loc[0],
				end:   tailStart + loc[1],
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
	}
	return spans
}

func sliceSortedMasksForLine(masks []diagSpan, cursor *int, lineStart, lineEnd int) []diagSpan {
	for *cursor < len(masks) && masks[*cursor].end <= lineStart {
		*cursor++
	}
	var out []diagSpan
	for i := *cursor; i < len(masks) && masks[i].start < lineEnd; i++ {
		out = append(out, diagSpan{
			start: max(0, masks[i].start-lineStart),
			end:   min(lineEnd-lineStart, masks[i].end-lineStart),
			kind:  masks[i].kind,
			repl:  masks[i].repl,
		})
	}
	return out
}

func shiftAndClipSortedMasksToRange(masks []diagSpan, start, end int) []diagSpan {
	if len(masks) == 0 || start >= end {
		return nil
	}
	limit := end - start
	var out []diagSpan
	for _, sp := range masks {
		if sp.start >= end {
			break
		}
		if sp.end <= start {
			continue
		}
		out = append(out, diagSpan{
			start: max(0, sp.start-start),
			end:   min(limit, sp.end-start),
			kind:  sp.kind,
			repl:  sp.repl,
		})
	}
	return out
}

func anyRelativeSpanTouchesNonCredOpen(line string, offset int, spans []diagSpan) bool {
	for _, sp := range spans {
		relStart := max(0, sp.start-offset)
		relEnd := min(len(line), sp.end-offset)
		if relEnd > relStart && (strings.IndexByte(line[relStart:relEnd], '{') >= 0 || strings.IndexByte(line[relStart:relEnd], '[') >= 0) {
			return true
		}
	}
	return false
}

func appendNonQuotedStructuralSpansWithEntryLogfmtAndNonCredState(spans []diagSpan, raw string, includePEMRegex bool, entryNonCredJSON diagNonCredJSONState, entryInLogfmtQuoted, trackLogfmt, allowFreshRecord bool) []diagSpan {
	var extraBlocked []diagSpan
	if len(spans) > 0 {
		extraBlocked = mergeSortedDiagIntervals(slices.Clone(spans))
	}
	out, _, _, _ := appendNonQuotedStructuralSpansCore(
		spans, raw, includePEMRegex, true, diagCredContainerState{}, entryNonCredJSON, entryInLogfmtQuoted, trackLogfmt, true, allowFreshRecord, nil, extraBlocked,
	)
	return out
}

func isURISchemeByte(b byte) bool {
	return isASCIIAlnum(b) || b == '+' || b == '-' || b == '.'
}

func isHexOrUUIDUserinfoToken(low string) bool {
	if len(low) < 16 {
		return false
	}
	if isLowerHexToken(low) {
		return true
	}
	hexCount := 0
	hasDigit := false
	prevDash := true
	for i := 0; i < len(low); i++ {
		c := low[i]
		switch {
		case c >= '0' && c <= '9':
			hexCount++
			hasDigit = true
			prevDash = false
		case c >= 'a' && c <= 'f':
			hexCount++
			prevDash = false
		case c == '-':
			if prevDash || i == len(low)-1 {
				return false
			}
			prevDash = true
		default:
			return false
		}
	}
	return hexCount >= 16 && hasDigit
}

func isNumericLDAPOID(low string) bool {
	s := strings.TrimPrefix(low, "oid.")
	if len(s) < 3 || strings.IndexByte(s, '.') < 0 {
		return false
	}
	segLen := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' {
			if segLen == 0 {
				return false
			}
			segLen = 0
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		segLen++
	}
	return segLen > 0
}

func isLDAPDNAttributeKeyLow(low string) bool {
	switch low {
	case "cn", "ou", "dc", "uid", "o", "c", "l", "st", "sn", "gn", "dn", "mail",
		"givenname", "samaccountname", "serialnumber", "emailaddress", "userprincipalname",
		"commonname", "organizationalunitname", "organizationname", "countryname",
		"localityname", "stateorprovincename", "streetaddress", "street", "title",
		"surname", "userid", "domaincomponent", "employeenumber", "telephonenumber":
		return true
	default:
		return isNumericLDAPOID(low)
	}
}

func isLDAPDistinguishedName(user string) bool {
	if strings.IndexByte(user, '=') <= 0 {
		return false
	}
	var sep byte
	switch {
	case strings.IndexByte(user, ',') >= 0:
		sep = ','
	case strings.IndexByte(user, ';') >= 0:
		sep = ';'
	default:
		return false
	}
	count := 0
	start := 0
	for i := 0; i <= len(user); i++ {
		if i < len(user) && user[i] == '\\' {
			for i < len(user) && user[i] == '\\' {
				i++
			}
			continue
		}
		if i == len(user) || user[i] == sep {
			part := user[start:i]
			eq := strings.IndexByte(part, '=')
			if eq <= 0 || eq+1 >= len(part) || !isLDAPDNAttributeKeyLow(strings.ToLower(part[:eq])) {
				return false
			}
			count++
			start = i + 1
		}
	}
	return count >= 2
}

func isSecretDSNUserinfoUsername(scheme, user string, emptyPasswordColon bool) bool {
	if user == "" || user == "[REDACTED]" || user == "[REDACTED_PRIVATE_KEY]" || isLDAPDistinguishedName(user) {
		return false
	}
	low := strings.ToLower(user)
	if hasSecretTokenPrefix(low) || (strings.Count(user, ".") == 2 && strings.HasPrefix(user, "eyJ")) {
		return true
	}
	if isHexOrUUIDUserinfoToken(low) {
		return true
	}
	hasPercentBase64Sym := strings.Contains(low, "%2b") || strings.Contains(low, "%2f") || strings.Contains(low, "%3d")
	hasUpper, hasLower, hasDigit, hasSecretSym := false, false, false, hasPercentBase64Sym
	for i := 0; i < len(user); i++ {
		c := user[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '=' || c == '+' || c == '/':
			hasSecretSym = true
		}
	}
	isHTTP := strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")
	if emptyPasswordColon && isHTTP {
		if len(user) >= 12 {
			return true
		}
		return len(user) >= 6 && (hasUpper || hasDigit || hasSecretSym || strings.ContainsAny(user, "_-"))
	}
	if hasPercentBase64Sym && len(user) >= 12 && (hasLower || hasUpper) {
		return true
	}
	if len(user) < 16 || isVersionedServiceIdentifier(low) {
		return false
	}
	if (hasUpper && hasLower && hasDigit) || (hasUpper && hasDigit && strings.IndexByte(user, '-') < 0) {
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
	if hasSecretSym {
		classes++
	}
	if hasSecretSym && classes >= 2 {
		return true
	}
	return classes >= 2 && hasDigit && strings.IndexByte(user, '-') < 0 && strings.IndexByte(user, '_') < 0
}

func isFreeFormMessageKeyLow(low string) bool {
	switch low {
	case "msg", "message", "log", "body", "text", "err", "error",
		"detail", "details", "reason", "summary", "description",
		"output", "stdout", "stderr":
		return true
	default:
		return false
	}
}

// testDSNAuthorityCommaScanBytesHook is an optional test-only hook invoked with
// the number of bytes examined while checking comma/semicolon authority
// continuations in collectDSNUserinfoSpansInLine. Nil in production.
var testDSNAuthorityCommaScanBytesHook func(int)

func isSingleLabelHostOrInstance(host string) bool {
	if host == "" || len(host) > 128 {
		return false
	}
	if !isASCIIAlnum(host[0]) || !isASCIIAlnum(host[len(host)-1]) {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !isASCIIAlnum(c) && c != '-' && c != '_' && c != '\\' {
			return false
		}
	}
	return true
}

func isHostPortAtLastColon(norm string, authStart, lastColonIdx, hardEnd int, hasEqOrAtBeforeLastColon bool) bool {
	if lastColonIdx <= authStart || lastColonIdx+1 >= hardEnd || hasEqOrAtBeforeLastColon {
		return false
	}
	portLen := hardEnd - lastColonIdx - 1
	if portLen > 5 {
		return false
	}
	port := norm[lastColonIdx+1 : hardEnd]
	if testDSNAuthorityCommaScanBytesHook != nil {
		testDSNAuthorityCommaScanBytesHook(portLen)
	}
	if !isAllASCIIDigitsStr(port) {
		return false
	}
	host := norm[authStart:lastColonIdx]
	if strings.EqualFold(host, "localhost") || (len(host) >= 3 && host[0] == '[' && host[len(host)-1] == ']') {
		return true
	}
	if testDSNAuthorityCommaScanBytesHook != nil {
		testDSNAuthorityCommaScanBytesHook(len(host))
	}
	return strings.IndexByte(host, '.') > 0 && !strings.ContainsAny(host, "=@")
}

func isLDAPDNPrefixAt(norm string, authStart, hardEnd int) bool {
	limit := min(hardEnd, authStart+33)
	seg := norm[authStart:limit]
	if testDSNAuthorityCommaScanBytesHook != nil {
		testDSNAuthorityCommaScanBytesHook(len(seg))
	}
	firstEq := strings.IndexByte(seg, '=')
	if firstEq <= 0 {
		return false
	}
	return isLDAPDNAttributeKeyLow(strings.ToLower(seg[:firstEq]))
}

func isLDAPDNAfterSepKeyAt(norm string, sepIdx int) bool {
	if sepIdx+2 >= len(norm) || (norm[sepIdx] != ',' && norm[sepIdx] != ';') {
		return false
	}
	limit := min(len(norm), sepIdx+1+33)
	after := norm[sepIdx+1 : limit]
	if testDSNAuthorityCommaScanBytesHook != nil {
		testDSNAuthorityCommaScanBytesHook(len(after))
	}
	eq := strings.IndexByte(after, '=')
	if eq <= 0 || eq > 32 {
		return false
	}
	return isLDAPDNAttributeKeyLow(strings.ToLower(after[:eq]))
}

func extractFieldKeyBeforeAssign(s string, assignIdx int) string {
	p := assignIdx
	for p > 0 && (s[p-1] == ' ' || s[p-1] == '\t') {
		p--
	}
	if p > 0 && s[p-1] == '"' {
		p--
		for p > 0 && s[p-1] == '\\' {
			p--
		}
	}
	kEnd := p
	if kEnd > 2 && s[kEnd-1] == ']' {
		dEnd := kEnd - 1
		dStart := dEnd
		for dStart > 0 && s[dStart-1] >= '0' && s[dStart-1] <= '9' {
			dStart--
		}
		if dStart < dEnd && dStart > 0 && s[dStart-1] == '[' {
			kEnd = dStart - 1
		}
	}
	kStart := kEnd
	minK := max(0, kEnd-64)
	for kStart > minK {
		b := s[kStart-1]
		if !isASCIIAlnum(b) && b != '_' && b != '-' && b != '.' {
			break
		}
		kStart--
	}
	return s[kStart:kEnd]
}

func matchOracleJDBCPrefixLenAt(s string, pos int) int {
	rest := s[pos:]
	for _, pref := range []string{"jdbc:oracle:thin:", "jdbc:oracle:oci8:", "jdbc:oracle:oci:", "jdbc:oracle:kprb:"} {
		if len(rest) >= len(pref) && strings.EqualFold(rest[:len(pref)], pref) {
			return len(pref)
		}
	}
	return 0
}

func matchOracleDelimAt(s string, pos int) (delim byte, n int, ok bool) {
	if pos >= len(s) {
		return 0, 0, false
	}
	if s[pos] == '/' || s[pos] == '@' {
		return s[pos], 1, true
	}
	if s[pos] != '\\' {
		return 0, 0, false
	}
	bs := 0
	for pos+bs < len(s) && s[pos+bs] == '\\' {
		bs++
	}
	if bs != 1 && bs != 2 {
		return 0, 0, false
	}
	uPos := pos + bs
	if uPos+5 > len(s) || (s[uPos] != 'u' && s[uPos] != 'U') || s[uPos+1] != '0' || s[uPos+2] != '0' {
		return 0, 0, false
	}
	switch {
	case s[uPos+3] == '2' && (s[uPos+4] == 'f' || s[uPos+4] == 'F'):
		return '/', bs + 5, true
	case s[uPos+3] == '4' && s[uPos+4] == '0':
		return '@', bs + 5, true
	default:
		return 0, 0, false
	}
}

func matchOraclePrivilegeClauseBeforeSlash(s string, pos int) (endPos int, ok bool) {
	p := pos
	for p < len(s) && (s[p] == ' ' || s[p] == '\t') {
		p++
	}
	if p == pos || p+2 >= len(s) || !strings.EqualFold(s[p:p+2], "as") {
		return 0, false
	}
	p += 2
	wsStart := p
	for p < len(s) && (s[p] == ' ' || s[p] == '\t') {
		p++
	}
	if p == wsStart {
		return 0, false
	}
	for _, priv := range []string{"sysbackup", "sysdba", "sysoper", "sysasm", "sysdg", "syskm"} {
		if p+len(priv) <= len(s) && strings.EqualFold(s[p:p+len(priv)], priv) {
			after := p + len(priv)
			for after < len(s) && (s[after] == ' ' || s[after] == '\t') {
				after++
			}
			if d, _, matched := matchOracleDelimAt(s, after); matched && d == '/' {
				return after, true
			}
		}
	}
	return 0, false
}

// testOracleJDBCScanBytesHook is an optional test-only hook invoked with the
// number of bytes scanned by collectOracleJDBCCredSpansInNorm. Nil in production.
var testOracleJDBCScanBytesHook func(int)

func matchOraclePrivilegeClauseBeforeAt(s string, pos int, isOCI bool) (endPos int, ok bool) {
	p := pos
	for p < len(s) && (s[p] == ' ' || s[p] == '\t') {
		p++
	}
	if p == pos || p+2 >= len(s) || !strings.EqualFold(s[p:p+2], "as") {
		return 0, false
	}
	p += 2
	wsStart := p
	for p < len(s) && (s[p] == ' ' || s[p] == '\t') {
		p++
	}
	if p == wsStart {
		return 0, false
	}
	for _, priv := range []string{"sysbackup", "sysdba", "sysoper", "sysasm", "sysdg", "syskm"} {
		if p+len(priv) <= len(s) && strings.EqualFold(s[p:p+len(priv)], priv) {
			after := p + len(priv)
			for after < len(s) && (s[after] == ' ' || s[after] == '\t') {
				after++
			}
			check := after
			if isOCI {
				if dSlash, dSlashLen, okSlash := matchOracleDelimAt(s, check); okSlash && dSlash == '/' {
					check += dSlashLen
				}
			}
			if d, _, matched := matchOracleDelimAt(s, check); matched && d == '@' {
				return after, true
			}
		}
	}
	return 0, false
}

func isOCIEndOfTarget(norm string, afterAtIdx int, enclosingQuote byte) bool {
	if afterAtIdx >= len(norm) {
		return true
	}
	switch norm[afterAtIdx] {
	case ' ', '\t', ',', ';', '}', ']', ')', '>':
		return true
	case '"':
		return enclosingQuote != '\''
	case '\'':
		return enclosingQuote == '\'' || enclosingQuote == 0
	case '\\':
		k := afterAtIdx
		for k < len(norm) && norm[k] == '\\' {
			k++
		}
		if k >= len(norm) {
			return true
		}
		bs := k - afterAtIdx
		return norm[k] == '"' || (bs%2 == 1 && (norm[k] == 'n' || norm[k] == 'r' || norm[k] == 't'))
	}
	return false
}

func collectOracleJDBCCredSpansInNorm(norm string, appendMapped func(nStart, nEnd int)) {
	scannedBytes := 0
	for pos := 0; pos+len("jdbc:oracle:") < len(norm); {
		rel := indexASCIIFold(norm[pos:], "jdbc:oracle:")
		if rel < 0 {
			break
		}
		start := pos + rel
		prefLen := matchOracleJDBCPrefixLenAt(norm, start)
		if prefLen == 0 {
			pos = start + len("jdbc:oracle:")
			continue
		}
		isOCI := strings.EqualFold(norm[start:start+prefLen], "jdbc:oracle:oci:") ||
			strings.EqualFold(norm[start:start+prefLen], "jdbc:oracle:oci8:")
		credStart := start + prefLen
		pos = credStart
		if credStart >= len(norm) {
			continue
		}
		if d, _, ok := matchOracleDelimAt(norm, credStart); ok && d == '@' {
			continue
		}
		var enclosingQuote byte
		enclosingQuoteBS := 0
		if start > 0 && (norm[start-1] == '"' || norm[start-1] == '\'') {
			enclosingQuote = norm[start-1]
			if enclosingQuote == '"' {
				k := start - 1
				for k > 0 && norm[k-1] == '\\' {
					k--
				}
				enclosingQuoteBS = (start - 1) - k
			}
		}
		// Find first '/' (or \u002f) user/password separator before '@' or hard URI delimiter.
		slashIdx := -1
		slashLen := 0
		p := credStart
		// Support quoted Oracle usernames such as `"sys as sysdba"/pw@...` or `\"sys as sysdba\"/pw@...`.
		if p < len(norm) {
			openUserQBS := -1
			userQBodyStart := -1
			switch {
			case norm[p] == '"' && (enclosingQuote == '\'' || enclosingQuote == 0):
				openUserQBS = 0
				userQBodyStart = p + 1
			case norm[p] == '\\':
				k := p
				for k < len(norm) && norm[k] == '\\' {
					k++
				}
				bs := k - p
				if k < len(norm) && norm[k] == '"' && bs%2 == 1 && bs > enclosingQuoteBS {
					openUserQBS = bs
					userQBodyStart = k + 1
				}
			}
			if openUserQBS >= 0 {
				limit := min(len(norm), userQBodyStart+128)
				scan := userQBodyStart
				closedAt := -1
				hitNextPrefix := -1
				for scan < limit {
					if (norm[scan] == 'j' || norm[scan] == 'J') &&
						scan+len("jdbc:oracle:") <= len(norm) && strings.EqualFold(norm[scan:scan+len("jdbc:oracle:")], "jdbc:oracle:") {
						hitNextPrefix = scan
						break
					}
					if norm[scan] == '\\' {
						k := scan
						for k < limit && norm[k] == '\\' {
							k++
						}
						bs := k - scan
						if k < limit && norm[k] == '"' && openUserQBS > 0 {
							if bs == openUserQBS {
								closedAt = k + 1
								break
							}
							if enclosingQuote == '"' && bs == enclosingQuoteBS {
								break
							}
						}
						if k < limit && bs%2 == 1 && (norm[k] == 'n' || norm[k] == 'r' || norm[k] == 't') {
							break
						}
						scan = k
						if scan < limit && norm[scan] == '"' {
							scan++
						}
						continue
					}
					if norm[scan] == '\'' && enclosingQuote == '\'' {
						break
					}
					if norm[scan] == '"' {
						if openUserQBS == 0 {
							if scan+1 < limit && norm[scan+1] == '"' {
								scan += 2
								continue
							}
							closedAt = scan + 1
							break
						}
						if enclosingQuote == '"' && enclosingQuoteBS == 0 {
							break
						}
					}
					scan++
				}
				scannedBytes += scan - userQBodyStart
				if hitNextPrefix >= 0 {
					pos = max(pos, hitNextPrefix)
					continue
				}
				if closedAt > userQBodyStart {
					p = closedAt
					if d, dLen, ok := matchOracleDelimAt(norm, p); ok && d == '/' {
						slashIdx = p
						slashLen = dLen
					}
				}
			}
		}
		if slashIdx < 0 {
			pStart := p
			for p < len(norm) {
				if p > credStart && (norm[p] == 'j' || norm[p] == 'J') &&
					p+len("jdbc:oracle:") <= len(norm) && strings.EqualFold(norm[p:p+len("jdbc:oracle:")], "jdbc:oracle:") {
					break
				}
				if d, dLen, ok := matchOracleDelimAt(norm, p); ok {
					if d == '/' {
						slashIdx = p
						slashLen = dLen
					}
					break
				}
				b := norm[p]
				if b == ' ' || b == '\t' {
					if nextP, ok := matchOraclePrivilegeClauseBeforeSlash(norm, p); ok {
						p = nextP
						continue
					}
					break
				}
				if b == ';' || b == ',' || b == '?' ||
					b == '}' || b == ']' || b == '<' || b == '>' || b == ')' ||
					(b == '"' && enclosingQuote != '\'') || (b == '\'' && enclosingQuote == '\'') {
					break
				}
				if b == '\\' {
					k := p
					for k < len(norm) && norm[k] == '\\' {
						k++
					}
					if k >= len(norm) || norm[k] == '"' || ((k-p)%2 == 1 && (norm[k] == 'n' || norm[k] == 'r' || norm[k] == 't')) {
						break
					}
					p = k
					continue
				}
				p++
			}
			scannedBytes += p - pStart
		}
		if slashIdx <= credStart || slashLen == 0 {
			pos = max(pos, p)
			continue
		}
		// Scan from slashIdx+slashLen for the last '@' (or \u0040) before URI/host termination.
		passStart := slashIdx + slashLen
		// Support quoted Oracle passwords containing spaces or punctuation (e.g.
		// `reader/"Fixture Pass47"@//host`, `reader/\"Fixture Pass47\"@//host`,
		// `reader/\\\"Fixture Pass47\\\"@//host`), masking strictly inside the quotes
		// so enclosing JSON/logfmt quoting stays valid.
		if passStart < len(norm) {
			openPassQBS := -1
			passBodyStart := -1
			switch {
			case norm[passStart] == '"' && (enclosingQuote == '\'' || enclosingQuote == 0):
				openPassQBS = 0
				passBodyStart = passStart + 1
			case norm[passStart] == '\\':
				k := passStart
				for k < len(norm) && norm[k] == '\\' {
					k++
				}
				bs := k - passStart
				if k < len(norm) && norm[k] == '"' && bs%2 == 1 && bs > enclosingQuoteBS {
					openPassQBS = bs
					passBodyStart = k + 1
				}
			}
			if openPassQBS >= 0 {
				limit := min(len(norm), passBodyStart+256)
				scan := passBodyStart
				bodyEnd := -1
				afterCloseQ := -1
				for scan < limit {
					if (norm[scan] == 'j' || norm[scan] == 'J') &&
						scan+len("jdbc:oracle:") <= len(norm) && strings.EqualFold(norm[scan:scan+len("jdbc:oracle:")], "jdbc:oracle:") {
						break
					}
					if norm[scan] == '\\' {
						k := scan
						for k < limit && norm[k] == '\\' {
							k++
						}
						bs := k - scan
						if k < limit && norm[k] == '"' && openPassQBS > 0 && bs == openPassQBS {
							bodyEnd = scan
							afterCloseQ = k + 1
							break
						}
						if k < limit && bs%2 == 1 && (norm[k] == 'n' || norm[k] == 'r' || norm[k] == 't') {
							break
						}
						scan = k
						if scan < limit && norm[scan] == '"' {
							scan++
						}
						continue
					}
					if norm[scan] == '\'' && enclosingQuote == '\'' {
						break
					}
					if norm[scan] == '"' && openPassQBS == 0 {
						if scan+1 < limit && norm[scan+1] == '"' {
							scan += 2
							continue
						}
						bodyEnd = scan
						afterCloseQ = scan + 1
						break
					}
					scan++
				}
				scannedBytes += scan - passBodyStart
				if afterCloseQ > passBodyStart && bodyEnd > passBodyStart {
					atPos := afterCloseQ
					if nextPos, okPriv := matchOraclePrivilegeClauseBeforeAt(norm, atPos, isOCI); okPriv {
						atPos = nextPos
					}
					if isOCI {
						if dSlash, dSlashLen, okSlash := matchOracleDelimAt(norm, atPos); okSlash && dSlash == '/' {
							atPos += dSlashLen
						}
					}
					if d, dLen, ok := matchOracleDelimAt(norm, atPos); ok && d == '@' {
						afterAtIdx := atPos + dLen
						validAfterAt := false
						if afterAtIdx < len(norm) {
							nextB := norm[afterAtIdx]
							validAfterAt = isASCIIAlnum(nextB) || nextB == '/' || nextB == '(' || nextB == '['
							if !validAfterAt {
								if d2, _, ok2 := matchOracleDelimAt(norm, afterAtIdx); ok2 && d2 == '/' {
									validAfterAt = true
								}
							}
						}
						if !validAfterAt && isOCI {
							validAfterAt = isOCIEndOfTarget(norm, afterAtIdx, enclosingQuote)
						}
						if validAfterAt {
							pass := norm[passBodyStart:bodyEnd]
							if pass != "[REDACTED]" && pass != "[REDACTED_PRIVATE_KEY]" {
								appendMapped(passBodyStart, bodyEnd)
							}
							pos = max(pos, afterAtIdx)
							continue
						}
					}
				}
				pos = max(pos, scan)
				continue
			}
		}
		lastAt := -1
		lastAtLen := 0
		lastSlashBeforeAtStart := -1
		lastSlashBeforeAtEnd := -1
		privClauseBeforeAtStart := -1
		privClauseBeforeAtEnd := -1
		sawOpenParenAfterAt := false
		q := passStart
		for q < len(norm) {
			if (norm[q] == 'j' || norm[q] == 'J') &&
				q+len("jdbc:oracle:") <= len(norm) && strings.EqualFold(norm[q:q+len("jdbc:oracle:")], "jdbc:oracle:") {
				break
			}
			if d, dLen, ok := matchOracleDelimAt(norm, q); ok {
				if d == '@' {
					lastAt = q
					lastAtLen = dLen
					sawOpenParenAfterAt = false
					q += dLen
					continue
				}
				// d == '/'
				if lastAt >= 0 {
					if isOCI {
						if dNext, _, okNext := matchOracleDelimAt(norm, q+dLen); okNext && dNext == '@' {
							lastSlashBeforeAtStart = q
							lastSlashBeforeAtEnd = q + dLen
							q += dLen
							continue
						}
					}
					afterAt := lastAt + lastAtLen
					isFirstAfterAt := q == afterAt
					isSecondAfterAt := false
					if d1, d1Len, ok1 := matchOracleDelimAt(norm, afterAt); ok1 && d1 == '/' && q == afterAt+d1Len {
						isSecondAfterAt = true
					}
					if !isFirstAfterAt && !isSecondAfterAt {
						break
					}
				} else {
					lastSlashBeforeAtStart = q
					lastSlashBeforeAtEnd = q + dLen
				}
				q += dLen
				continue
			}
			b := norm[q]
			if b == '\\' {
				k := q
				for k < len(norm) && norm[k] == '\\' {
					k++
				}
				bs := k - q
				if k < len(norm) && norm[k] == '"' && bs%2 == 1 && bs > enclosingQuoteBS && lastAt < 0 {
					q = k + 1
					continue
				}
				if k >= len(norm) || norm[k] == '"' || (bs%2 == 1 && (norm[k] == 'n' || norm[k] == 'r' || norm[k] == 't')) {
					break
				}
				q = k
				continue
			}
			if b == ' ' || b == '\t' {
				if nextQ, okPriv := matchOraclePrivilegeClauseBeforeAt(norm, q, isOCI); okPriv {
					privClauseBeforeAtStart = q
					privClauseBeforeAtEnd = nextQ
					q = nextQ
					continue
				}
				break
			}
			if (b == '"' && enclosingQuote != '\'') || (b == '\'' && enclosingQuote == '\'') {
				break
			}
			if (b == ',' || b == ';') && (lastAt >= 0 || enclosingQuote == 0) &&
				(q+1 >= len(norm) || norm[q+1] == ' ' || norm[q+1] == '\t' || hasValidLogfmtKeyAfterComma(norm, q)) {
				break
			}
			if (b == '?' || b == '#' || b == '<' || b == '>') && lastAt >= 0 {
				break
			}
			if (b == '}' || b == ']') && (lastAt >= 0 || enclosingQuote == 0) {
				break
			}
			if b == '(' && lastAt >= 0 {
				sawOpenParenAfterAt = true
			}
			if b == ')' && lastAt >= 0 && !sawOpenParenAfterAt {
				break
			}
			q++
		}
		scannedBytes += q - passStart
		if lastAt <= passStart {
			pos = max(pos, q)
			continue
		}
		afterAtIdx := lastAt + lastAtLen
		validAfterAt := false
		isOCIBequeathEnd := false
		if afterAtIdx < len(norm) {
			nextB := norm[afterAtIdx]
			validAfterAt = isASCIIAlnum(nextB) || nextB == '/' || nextB == '(' || nextB == '['
			if !validAfterAt {
				if d, _, ok := matchOracleDelimAt(norm, afterAtIdx); ok && d == '/' {
					validAfterAt = true
				}
			}
		}
		if !validAfterAt && isOCI && isOCIEndOfTarget(norm, afterAtIdx, enclosingQuote) {
			validAfterAt = true
			isOCIBequeathEnd = true
		}
		if !validAfterAt {
			pos = max(pos, q)
			continue
		}
		passEnd := lastAt
		if isOCIBequeathEnd && lastSlashBeforeAtEnd == lastAt {
			passEnd = lastSlashBeforeAtStart
		}
		if privClauseBeforeAtStart >= passStart && privClauseBeforeAtEnd == passEnd {
			passEnd = privClauseBeforeAtStart
		}
		if passEnd > passStart {
			pass := norm[passStart:passEnd]
			if pass != "[REDACTED]" && pass != "[REDACTED_PRIVATE_KEY]" {
				appendMapped(passStart, passEnd)
			}
		}
		pos = max(pos, q)
	}
	if testOracleJDBCScanBytesHook != nil {
		testOracleJDBCScanBytesHook(scannedBytes)
	}
}

// testJSONUnicodeBackslashStepsHook is an optional test-only hook invoked with
// the number of backslashes traversed by matchJSONUnicodeEscapeAt. Nil in prod.
var testJSONUnicodeBackslashStepsHook func(int)

// matchJSONUnicodeEscapeAt evaluates a contiguous backslash run at s[pos:] for
// an active JSON \uXXXX (bs%2 == 1, consuming 1 backslash) or double-escaped
// \\uXXXX (bs%4 == 2, consuming 2 backslashes) escape. prefixKeep is the count
// of leading literal backslashes preceding the active escape, and totalLen is
// bs + 5 when ok is true, or bs (the full contiguous backslash run length) when
// ok is false so callers advance past long backslash runs in O(1).
func matchJSONUnicodeEscapeAt(s string, pos int) (cp int, prefixKeep, totalLen int, ok bool) {
	if pos >= len(s) || s[pos] != '\\' {
		return 0, 0, 0, false
	}
	bs := 0
	for pos+bs < len(s) && s[pos+bs] == '\\' {
		bs++
	}
	if testJSONUnicodeBackslashStepsHook != nil {
		testJSONUnicodeBackslashStepsHook(bs)
	}
	var bsUsed int
	switch {
	case bs%2 == 1:
		bsUsed = 1
	case bs%4 == 2:
		bsUsed = 2
	default:
		return 0, 0, bs, false
	}
	uPos := pos + bs
	if uPos+5 > len(s) || (s[uPos] != 'u' && s[uPos] != 'U') {
		return 0, 0, bs, false
	}
	h0 := hexNibble(s[uPos+1])
	h1 := hexNibble(s[uPos+2])
	h2 := hexNibble(s[uPos+3])
	h3 := hexNibble(s[uPos+4])
	if h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0 {
		return 0, 0, bs, false
	}
	return (h0 << 12) | (h1 << 8) | (h2 << 4) | h3, bs - bsUsed, bs + 5, true
}

func isMySQLNativeProtoChar(b byte) bool {
	return isASCIIAlnum(b) || b == '_' || b == '-'
}

func isMySQLNativeBareTransportLow(protoLow string) bool {
	switch protoLow {
	case "tcp", "tcp4", "tcp6", "unix", "unixgram", "unixpacket", "pipe":
		return true
	default:
		return false
	}
}

func matchMySQLSlashAt(s string, pos int) int {
	if pos >= len(s) {
		return 0
	}
	if s[pos] == '/' {
		return 1
	}
	if s[pos] == '\\' {
		if cp, prefixKeep, totalLen, ok := matchJSONUnicodeEscapeAt(s, pos); ok && cp == '/' && prefixKeep == 0 {
			return totalLen
		}
	}
	return 0
}

func hasClosingMySQLQuoteAfter(norm string, targetEnd int, quote byte, quoteBS int) bool {
	limit := min(len(norm), targetEnd+256)
	for j := targetEnd; j < limit; j++ {
		c := norm[j]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			return false
		}
		if c == '\\' {
			k := j
			for k < limit && norm[k] == '\\' {
				k++
			}
			bs := k - j
			if k < limit && norm[k] == quote && bs == quoteBS {
				return true
			}
			if quoteBS == 0 && k < limit && bs%2 == 1 && (norm[k] == 'n' || norm[k] == 'r' || norm[k] == 't') {
				return false
			}
			j = k - 1
			continue
		}
		if c == quote {
			return quoteBS == 0
		}
	}
	return false
}

// findMySQLQuotedFieldOpen scans backward from atIdx within [minScan, atIdx)
// to detect if atIdx sits inside a non-message quoted field (e.g.
// `uri="reader:Secret Pass47@tcp(...)/db"`, `"dsn":"reader:pa\"ss@tcp(...)/db"`,
// `msg="dsn=\"reader:Secret Pass47@tcp(...)/db\""`,
// `{"msg":"{\"dsn\":\"reader:Secret Pass47@tcp(...)/db\"}"}`), returning the
// opening body start index and enclosing quote metadata.
func findMySQLQuotedFieldOpen(norm string, minScan, atIdx, targetEnd int) (bodyStart int, quote byte, quoteBS int, ok bool) {
	closedSingle := false
	closedEscDouble := false
	for i := atIdx - 1; i >= minScan; i-- {
		c := norm[i]
		if c == '\r' || c == '\n' {
			break
		}
		if c != '"' && c != '\'' {
			continue
		}
		bs := 0
		for i-1-bs >= minScan && norm[i-1-bs] == '\\' {
			bs++
		}
		p := i - bs
		for p > 0 && (norm[p-1] == ' ' || norm[p-1] == '\t') {
			p--
		}
		switch {
		case c == '"' && bs == 0:
			if p > 0 && (norm[p-1] == '=' || norm[p-1] == ':') {
				key := extractFieldKeyBeforeAssign(norm, p-1)
				if key != "" && !isFreeFormMessageKeyLow(strings.ToLower(key)) && hasClosingMySQLQuoteAfter(norm, targetEnd, '"', 0) {
					return i + 1, '"', 0, true
				}
			}
			return 0, 0, 0, false
		case c == '\'' && bs == 0:
			if !closedSingle && p > 0 && norm[p-1] == '=' {
				key := extractFieldKeyBeforeAssign(norm, p-1)
				if key != "" && !isFreeFormMessageKeyLow(strings.ToLower(key)) && hasClosingMySQLQuoteAfter(norm, targetEnd, '\'', 0) {
					return i + 1, '\'', 0, true
				}
			}
			closedSingle = true
		case c == '"' && bs == 1:
			if !closedEscDouble && p > 0 && (norm[p-1] == '=' || norm[p-1] == ':') {
				key := extractFieldKeyBeforeAssign(norm, p-1)
				if key != "" && !isFreeFormMessageKeyLow(strings.ToLower(key)) && hasClosingMySQLQuoteAfter(norm, targetEnd, '"', 1) {
					return i + 1, '"', 1, true
				}
			}
			closedEscDouble = true
		}
		i -= bs
	}
	return 0, 0, 0, false
}

func isMySQLEmptyDBBoundaryAt(norm string, pos int) bool {
	if pos >= len(norm) {
		return true
	}
	switch norm[pos] {
	case ' ', '\t', '\r', '\n', '"', '\'', ',', ';', ')', ']', '}', '>':
		return true
	case '\\':
		if cp, prefixKeep, _, ok := matchJSONUnicodeEscapeAt(norm, pos); ok && prefixKeep == 0 {
			return cp == '?' || cp <= 0x20 || cp == '"' || cp == '\'' ||
				cp == ',' || cp == ';' || cp == ')' || cp == ']' || cp == '}' || cp == '>'
		}
		return pos+1 >= len(norm) || norm[pos+1] == '"' || norm[pos+1] == '\'' ||
			norm[pos+1] == 'n' || norm[pos+1] == 'r' || norm[pos+1] == 't'
	default:
		return false
	}
}

func isKnownURISchemeBeforeDoubleSlash(schemeLow string) bool {
	switch schemeLow {
	case "http", "https", "mysql", "mariadb", "postgres", "postgresql",
		"mongodb", "redis", "rediss", "amqp", "amqps",
		"ftp", "sftp", "ssh", "ws", "wss", "ldap", "ldaps", "file", "grpc":
		return true
	default:
		return false
	}
}

// hasURISchemeDoubleSlashPrefix reports whether s begins with a scheme-relative
// `//` or a valid `<scheme>://` (or `jdbc:<subproto>://`) prefix that should be
// delegated to the `//` URI scanner, rather than a MySQL native DSN whose
// base64 password contains `//` or `://` (e.g. `reader:ZGVt//9Pbmx5@tcp(...)`,
// `reader:a://b@tcp(...)`, `reader://9Pbmx5@tcp(...)`).
func hasURISchemeDoubleSlashPrefix(s string, isParenTarget bool) bool {
	if strings.HasPrefix(s, "//") {
		return true
	}
	rest := s
	hadJDBC := false
	if len(rest) >= 5 && strings.EqualFold(rest[:5], "jdbc:") {
		rest = rest[5:]
		hadJDBC = true
	}
	if len(rest) < 5 {
		return false
	}
	isFirstLetter := (rest[0] >= 'a' && rest[0] <= 'z') || (rest[0] >= 'A' && rest[0] <= 'Z')
	if !isFirstLetter {
		return false
	}
	for i := 1; i < len(rest) && i < 24; i++ {
		if rest[i] == ':' {
			if i < 2 || i+2 >= len(rest) || rest[i+1] != '/' || rest[i+2] != '/' {
				return false
			}
			if hadJDBC {
				return true
			}
			afterDS := rest[i+3:]
			if strings.IndexByte(afterDS, ':') >= 0 || containsASCIIFold(afterDS, `\u003a`) {
				return true
			}
			return !isParenTarget && isKnownURISchemeBeforeDoubleSlash(strings.ToLower(rest[:i]))
		}
		if !isURISchemeByte(rest[i]) {
			return false
		}
	}
	return false
}

// collectMySQLNativeDSNSpansInNorm masks passwords (and secret API-key usernames)
// in Go go-sql-driver/mysql native DSNs without a `scheme://` prefix (e.g.
// `user:pass@tcp(host:3306)/db`, `user:pass@unix(/path)/db`,
// `user:pass@cloudsql(proj:region:inst)/db`, `user:pass@(host:3306)/db`,
// `user:pass@/db`, `user:pass@/`, `user:pass@tcp/db`).
func collectMySQLNativeDSNSpansInNorm(norm string, appendMapped func(nStart, nEnd int)) {
	lastConsumedEnd := 0
	for pos := 0; pos < len(norm); {
		atIdx := -1
		atLen := 0
		for i := pos; i < len(norm); i++ {
			if norm[i] == '@' {
				atIdx = i
				atLen = 1
				break
			}
			if norm[i] == '\\' {
				if cp, prefixKeep, totalLen, ok := matchJSONUnicodeEscapeAt(norm, i); ok {
					if cp == '@' {
						atIdx = i + prefixKeep
						atLen = totalLen - prefixKeep
						break
					}
					i += totalLen - 1
				} else if totalLen > 1 {
					i += totalLen - 1
				}
			}
		}
		if atIdx < 0 {
			break
		}
		afterAt := atIdx + atLen
		pos = afterAt
		targetEnd := -1
		isParenTarget := false
		// Shape B: parenthesis-free default transport (`user:pass@/mydb` or
		// empty-db `user:pass@/` at quote/field/EOL boundary, never `@//`).
		if sLen := matchMySQLSlashAt(norm, afterAt); sLen > 0 {
			afterSlash := afterAt + sLen
			if afterSlash >= len(norm) {
				targetEnd = afterSlash
			} else if matchMySQLSlashAt(norm, afterSlash) == 0 {
				nextB := norm[afterSlash]
				if isASCIIAlnum(nextB) || nextB == '_' || nextB == '-' || nextB == '?' || nextB == '.' ||
					isMySQLEmptyDBBoundaryAt(norm, afterSlash) {
					targetEnd = afterSlash
				}
			}
		}
		if targetEnd < 0 {
			// Match optional protocol name `[a-zA-Z][a-zA-Z0-9_-]{0,31}` followed by
			// either `(<addr>)/` (Shape A) or `/<db>` for known MySQL transports (Shape C).
			p := afterAt
			if p < len(norm) && ((norm[p] >= 'a' && norm[p] <= 'z') || (norm[p] >= 'A' && norm[p] <= 'Z')) {
				protoEnd := p + 1
				for protoEnd < len(norm) && protoEnd-p < 32 && isMySQLNativeProtoChar(norm[protoEnd]) {
					protoEnd++
				}
				p = protoEnd
			}
			if p < len(norm) && norm[p] == '(' {
				openParen := p
				addrLimit := min(len(norm), openParen+1+256)
				closeParen := -1
				for k := openParen + 1; k < addrLimit; k++ {
					b := norm[k]
					if b == ')' {
						closeParen = k
						break
					}
					if b == '(' || b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '"' || b == '\'' || b == '<' || b == '>' || b == '{' || b == '}' {
						break
					}
					if b == '\\' {
						if cp, _, totalLen, ok := matchJSONUnicodeEscapeAt(norm, k); ok {
							if cp <= 0x20 || cp == '"' || cp == '\'' || cp == '(' || cp == ')' {
								break
							}
							k += totalLen - 1
							continue
						}
						break
					}
				}
				if closeParen >= 0 {
					afterClose := closeParen + 1
					if sLen := matchMySQLSlashAt(norm, afterClose); sLen > 0 {
						targetEnd = afterClose + sLen
						isParenTarget = true
					}
				}
			} else if p > afterAt && isMySQLNativeBareTransportLow(strings.ToLower(norm[afterAt:p])) {
				if sLen := matchMySQLSlashAt(norm, p); sLen > 0 && matchMySQLSlashAt(norm, p+sLen) == 0 {
					targetEnd = p + sLen
				}
			}
		}
		if targetEnd < 0 {
			continue
		}
		// Locate credential token start: prefer enclosing non-message quoted field
		// (allowing spaces, `{`, `<`, opposite quotes, and `\"` inside passwords),
		// falling back to strict unquoted token boundaries.
		minScan := max(lastConsumedEnd, atIdx-512)
		tokStart := atIdx
		quotedField := false
		if qStart, _, _, qOK := findMySQLQuotedFieldOpen(norm, minScan, atIdx, targetEnd); qOK {
			tokStart = qStart
			quotedField = true
		} else {
			for tokStart > minScan {
				prev := norm[tokStart-1]
				if prev == ' ' || prev == '\t' || prev == '\r' || prev == '\n' ||
					prev == '\'' || prev == '{' || prev == '<' {
					break
				}
				if prev == '"' {
					bs := 0
					for tokStart-2-bs >= minScan && norm[tokStart-2-bs] == '\\' {
						bs++
					}
					if bs%2 == 0 {
						break
					}
					// Escaped quote `\"` preceded by `=` or `:` opens an embedded quoted value (`dsn=\"...` or `\"dsn\":\"...`).
					if tokStart-1-bs > 0 && (norm[tokStart-2-bs] == '=' || norm[tokStart-2-bs] == ':') {
						break
					}
					tokStart -= bs + 1
					continue
				}
				if prev == '/' && tokStart-2 >= minScan && norm[tokStart-2] == '/' {
					// Stop at `//` only when it introduces a leading scheme-relative URI (`//...`),
					// not when `//` or `://` appears inside an unquoted MySQL password.
					if tokStart-2 == minScan {
						break
					}
					bBefore := norm[tokStart-3]
					if bBefore == ' ' || bBefore == '\t' || bBefore == '=' || bBefore == '"' || bBefore == '\'' || bBefore == '(' || bBefore == ',' || bBefore == ';' || bBefore == '[' {
						break
					}
				}
				if (prev == 'n' || prev == 'r' || prev == 't') && tokStart-2 >= minScan && norm[tokStart-2] == '\\' {
					bs := 0
					for tokStart-2-bs >= minScan && norm[tokStart-2-bs] == '\\' {
						bs++
					}
					if bs%2 == 1 {
						break
					}
				}
				tokStart--
			}
		}
		// Scheme-relative URIs (`//user:pass@host`) are handled by the `//` scanner.
		if tokStart >= 2 && norm[tokStart-2:tokStart] == "//" {
			pos = targetEnd
			lastConsumedEnd = targetEnd
			continue
		}
		// Find first ':' (or \u003a) separating username and password.
		firstColon := -1
		firstColonLen := 0
		for k := tokStart; k < atIdx; k++ {
			if norm[k] == ':' {
				firstColon = k
				firstColonLen = 1
				break
			}
			if norm[k] == '\\' {
				if cp, prefixKeep, totalLen, ok := matchJSONUnicodeEscapeAt(norm, k); ok {
					if cp == ':' {
						firstColon = k + prefixKeep
						firstColonLen = totalLen - prefixKeep
						break
					}
					k += totalLen - 1
				} else if totalLen > 1 {
					k += totalLen - 1
				}
			}
		}
		if !quotedField {
			bound := atIdx
			if firstColon > tokStart {
				bound = firstColon
			}
			if delimRel := strings.LastIndexAny(norm[tokStart:bound], ",;(["); delimRel >= 0 {
				tokStart += delimRel + 1
			}
			if eqRel := strings.IndexByte(norm[tokStart:bound], '='); eqRel > 0 {
				keyCand := norm[tokStart : tokStart+eqRel]
				if isSafeLogfmtKeyName(keyCand) {
					tokStart += eqRel + 1
				}
			}
		}
		// Skip actual scheme-prefixed URIs (`mysql://user:pass@...`, `https://alice@/...`);
		// MySQL native DSN passwords containing `//` or `://` are masked here.
		if hasURISchemeDoubleSlashPrefix(norm[tokStart:atIdx], isParenTarget) {
			pos = targetEnd
			lastConsumedEnd = targetEnd
			continue
		}
		if firstColon < tokStart {
			user := norm[tokStart:atIdx]
			if user != "" && !strings.ContainsAny(user, "/?#()[]{} \t") && isSecretDSNUserinfoUsername("mysql", user, false) {
				appendMapped(tokStart, atIdx)
				pos = targetEnd
				lastConsumedEnd = targetEnd
			}
			continue
		}
		user := norm[tokStart:firstColon]
		if user == "" || strings.ContainsAny(user, "/?#()[]{} \t") {
			continue
		}
		passStart := firstColon + firstColonLen
		emptyPass := passStart >= atIdx
		redacted := false
		if isSecretDSNUserinfoUsername("mysql", user, emptyPass) {
			appendMapped(tokStart, firstColon)
			redacted = true
		}
		if !emptyPass {
			pass := norm[passStart:atIdx]
			if pass != "[REDACTED]" && pass != "[REDACTED_PRIVATE_KEY]" {
				appendMapped(passStart, atIdx)
			}
			redacted = true
		}
		if redacted {
			pos = targetEnd
			lastConsumedEnd = targetEnd
		}
	}
}

func collectDSNUserinfoSpansInLine(line string, lineOffset int, enclosingMasks []diagSpan) []diagSpan {
	hasOracleJDBC := containsASCIIFold(line, "jdbc:oracle:")
	hasMySQLNative := strings.IndexByte(line, '/') >= 0 || containsASCIIFold(line, `\u002f`)
	hasDoubleSlashRaw := strings.Contains(line, "//") || strings.Contains(line, `\/\/`) || strings.Contains(line, `\\/\\/`)
	hasAt := strings.IndexByte(line, '@') >= 0 || containsASCIIFold(line, `\u0040`)
	if !hasAt || (!hasOracleJDBC && !hasMySQLNative && !hasDoubleSlashRaw) {
		return nil
	}
	eol := stripSingleTrailingCR(line, len(line))
	norm, idxMap := normalizeJSONEscapedSlashesWithMap(line[:eol])
	hasDoubleSlash := strings.Contains(norm, "//")
	if !hasOracleJDBC && !hasMySQLNative && !hasDoubleSlash {
		return nil
	}
	var spans []diagSpan
	appendMapped := func(nStart, nEnd int) {
		if nEnd <= nStart {
			return
		}
		origStart, origEnd := nStart, nEnd
		if idxMap != nil {
			origStart = idxMap[nStart]
			origEnd = idxMap[nEnd]
		}
		if isPosCoveredBySortedMasks(lineOffset+origStart, enclosingMasks) {
			return
		}
		spans = append(spans, diagSpan{
			start: lineOffset + origStart,
			end:   lineOffset + origEnd,
			kind:  diagSpanCred,
			repl:  "[REDACTED]",
		})
	}
	if hasOracleJDBC {
		collectOracleJDBCCredSpansInNorm(norm, appendMapped)
	}
	if hasMySQLNative {
		collectMySQLNativeDSNSpansInNorm(norm, appendMapped)
	}
	if !hasDoubleSlash {
		return spans
	}
	for pos := 0; pos+2 < len(norm); {
		rel := strings.Index(norm[pos:], "//")
		if rel < 0 {
			break
		}
		slashPos := pos + rel
		pos = slashPos + 2
		isSchemeRelative := true
		schemeStart := slashPos
		scheme := ""
		if slashPos > 0 && norm[slashPos-1] == ':' {
			sep := slashPos - 1
			schemeStart = sep
			for schemeStart > 0 && sep-schemeStart < 24 && isURISchemeByte(norm[schemeStart-1]) {
				schemeStart--
			}
			schemeLen := sep - schemeStart
			if schemeLen >= 2 && ((norm[schemeStart] >= 'a' && norm[schemeStart] <= 'z') || (norm[schemeStart] >= 'A' && norm[schemeStart] <= 'Z')) &&
				(schemeStart == 0 || !isURISchemeByte(norm[schemeStart-1])) {
				isSchemeRelative = false
				scheme = norm[schemeStart:sep]
			} else {
				continue
			}
		} else {
			// Scheme-relative URI (`//user:pass@host/`): require a clean leading
			// boundary and immediate non-whitespace, non-slash userinfo start so
			// C/Go/JS line comments (`// contact: alice@example.com`) never match.
			if slashPos > 0 {
				prevB := norm[slashPos-1]
				if prevB != ' ' && prevB != '\t' && prevB != '"' && prevB != '\'' &&
					prevB != '=' && prevB != '(' && prevB != '[' && prevB != '<' && prevB != '{' &&
					prevB != ',' && prevB != ';' && prevB != ':' {
					continue
				}
			}
			if slashPos+2 >= len(norm) || norm[slashPos+2] == ' ' || norm[slashPos+2] == '\t' || norm[slashPos+2] == '/' {
				continue
			}
		}
		var enclosingQuote byte
		quotedFieldURI := false
		if schemeStart > 0 {
			switch norm[schemeStart-1] {
			case '"', '\'':
				enclosingQuote = norm[schemeStart-1]
				p := schemeStart - 1
				for p > 0 && norm[p-1] == '\\' {
					p--
				}
				for p > 0 && (norm[p-1] == ' ' || norm[p-1] == '\t') {
					p--
				}
				if p > 0 && (norm[p-1] == '=' || norm[p-1] == ':') {
					key := extractFieldKeyBeforeAssign(norm, p-1)
					if key != "" && !isFreeFormMessageKeyLow(strings.ToLower(key)) {
						quotedFieldURI = true
					}
				}
			}
		}
		authStart := slashPos + 2
		// Scan up to the first hard URI authority delimiter to find the last '@' in the
		// candidate authority span, allowing RFC 3986 sub-delims (';', ',', ')', '\'')
		// and RFC 4514 DN escapes ('\,', '\;', '\+') inside userinfo before '@' while
		// stopping at the enclosing field quote, host-terminating delimiters, or outer
		// closing ')' after '@'.
		hardEnd := authStart
		lastAtBeforeHard := -1
		lastAtLen := 1
		firstColonIdx := -1
		firstColonLen := 1
		lastColonIdx := -1
		hasEqOrAt := false
		hasEqOrAtBeforeLastColon := false
		ldapPrefixChecked := false
		hasLDAPPrefix := false
		inIPv6 := false
		for hardEnd < len(norm) {
			b := norm[hardEnd]
			if b == '[' {
				inIPv6 = true
				hardEnd++
				continue
			}
			if b == ']' && inIPv6 {
				inIPv6 = false
				hardEnd++
				continue
			}
			if b == '\\' {
				if cp, prefixKeep, totalLen, ok := matchJSONUnicodeEscapeAt(norm, hardEnd); ok {
					switch {
					case cp == '@':
						lastAtBeforeHard = hardEnd + prefixKeep
						lastAtLen = totalLen - prefixKeep
						hasEqOrAt = true
						hardEnd += totalLen
						continue
					case cp == ':':
						if firstColonIdx < 0 {
							firstColonIdx = hardEnd + prefixKeep
							firstColonLen = totalLen - prefixKeep
						}
						lastColonIdx = hardEnd + prefixKeep
						hasEqOrAtBeforeLastColon = hasEqOrAt
						hardEnd += totalLen
						continue
					case cp == '=':
						hasEqOrAt = true
						hardEnd += totalLen
						continue
					case cp == ';' || cp == ',':
						if isHostPortAtLastColon(norm, authStart, lastColonIdx, hardEnd+prefixKeep, hasEqOrAtBeforeLastColon) {
							hardEnd += prefixKeep
							break
						}
						hardEnd += totalLen
						continue
					case cp <= 0x20 || cp == '"' || cp == '/' || cp == '?' || cp == '#' ||
						((cp == '<' || cp == '>') && lastAtBeforeHard >= 0) ||
						cp == '}' || (cp == ']' && !inIPv6) ||
						(cp == '\'' && enclosingQuote == '\''):
						hardEnd += prefixKeep
					default:
						hardEnd += totalLen
						continue
					}
					break
				}
				bs := 0
				for hardEnd+bs < len(norm) && norm[hardEnd+bs] == '\\' {
					bs++
				}
				if hardEnd+bs >= len(norm) {
					break
				}
				next := norm[hardEnd+bs]
				if next == '"' || (bs%2 == 1 && (next == 'n' || next == 'r' || next == 't')) {
					break
				}
				if bs%2 == 0 {
					hardEnd += bs
					continue
				}
				if bs >= 1 && (next == ',' || next == ';' || next == '+' || next == '<' || next == '>' || next == '#' || next == '=' || next == ' ') {
					hardEnd += bs + 1
					continue
				}
				break
			}
			if b == '/' || b == '?' || b == '#' || b == ' ' || b == '\t' ||
				b == '<' || b == '>' || b == '}' || b == ']' {
				break
			}
			if b == '"' && enclosingQuote != '\'' {
				break
			}
			if b == '\'' && enclosingQuote == '\'' {
				break
			}
			if b == ')' && lastAtBeforeHard >= 0 {
				break
			}
			if (b == ',' || b == ';') && (hardEnd+1 >= len(norm) || norm[hardEnd+1] == ' ' || norm[hardEnd+1] == '\t' || hasValidLogfmtKeyAfterComma(norm, hardEnd)) {
				if isHostPortAtLastColon(norm, authStart, lastColonIdx, hardEnd, hasEqOrAtBeforeLastColon) {
					break
				}
				if b == ';' && firstColonIdx == lastColonIdx && lastColonIdx > authStart && lastColonIdx+1 < hardEnd && !hasEqOrAtBeforeLastColon &&
					hardEnd-lastColonIdx-1 <= 5 && isAllASCIIDigitsStr(norm[lastColonIdx+1:hardEnd]) &&
					hasValidLogfmtKeyAfterComma(norm, hardEnd) && isSingleLabelHostOrInstance(norm[authStart:lastColonIdx]) {
					break
				}
				if quotedFieldURI {
					hardEnd++
					continue
				}
				if b == ';' && firstColonIdx >= 0 && lastAtBeforeHard < 0 && hardEnd+1 < len(norm) && norm[hardEnd+1] != ' ' && norm[hardEnd+1] != '\t' {
					hardEnd++
					continue
				}
				if firstColonIdx < 0 {
					if !ldapPrefixChecked {
						hasLDAPPrefix = isLDAPDNPrefixAt(norm, authStart, hardEnd)
						ldapPrefixChecked = true
					}
					if hasLDAPPrefix && isLDAPDNAfterSepKeyAt(norm, hardEnd) {
						hardEnd++
						continue
					}
				}
				break
			}
			switch b {
			case ':':
				if firstColonIdx < 0 {
					firstColonIdx = hardEnd
					firstColonLen = 1
				}
				lastColonIdx = hardEnd
				hasEqOrAtBeforeLastColon = hasEqOrAt
			case '=':
				hasEqOrAt = true
			case '@':
				lastAtBeforeHard = hardEnd
				lastAtLen = 1
				hasEqOrAt = true
			}
			hardEnd++
		}
		if lastAtBeforeHard < 0 {
			continue
		}
		atIdx := lastAtBeforeHard
		afterAtIdx := atIdx + lastAtLen
		authEnd := hardEnd
		for k := afterAtIdx; k < authEnd; k++ {
			if norm[k] == ',' || norm[k] == ';' {
				authEnd = k
				break
			}
		}
		colonIdx := -1
		colonLen := 0
		if firstColonIdx >= authStart && firstColonIdx < atIdx {
			colonIdx = firstColonIdx
			colonLen = firstColonLen
		}
		hasExplicitPass := colonIdx >= 0 && colonIdx+colonLen < atIdx
		validAfterAt := false
		hasURITailAtHardEnd := false
		if hardEnd < len(norm) {
			switch norm[hardEnd] {
			case '/', '?', '#':
				hasURITailAtHardEnd = true
			case '\\':
				if cp, _, _, ok := matchJSONUnicodeEscapeAt(norm, hardEnd); ok && (cp == '/' || cp == '?' || cp == '#') {
					hasURITailAtHardEnd = true
				}
			}
		}
		if isSchemeRelative {
			// For scheme-relative URIs (`//user:pass@host/`), require a real host
			// and either a URI path/query/fragment/port continuation or a field/quote
			// delimiter before `//` so spaceless comments (`//author:bob@corp.com`)
			// at line start stay untouched.
			if afterAtIdx < authEnd {
				hostFirst := norm[afterAtIdx]
				hasHost := isASCIIAlnum(hostFirst) || hostFirst == '['
				hasURITail := hasURITailAtHardEnd || strings.IndexByte(norm[afterAtIdx:authEnd], ':') > 0
				hasFieldPrefix := quotedFieldURI || (slashPos > 0 && norm[slashPos-1] == '=')
				validAfterAt = hasHost && (hasURITail || hasFieldPrefix)
			}
		} else {
			validAfterAt = hasExplicitPass
			if !validAfterAt {
				switch {
				case afterAtIdx < authEnd:
					hostFirst := norm[afterAtIdx]
					validAfterAt = isASCIIAlnum(hostFirst) || hostFirst == '[' ||
						(hostFirst == '%' && afterAtIdx+2 < authEnd && hexNibble(norm[afterAtIdx+1]) >= 0 && hexNibble(norm[afterAtIdx+2]) >= 0) ||
						(hostFirst == ':' && afterAtIdx+1 < authEnd && isAllASCIIDigitsStr(norm[afterAtIdx+1:authEnd]))
				case hasURITailAtHardEnd:
					validAfterAt = true
				}
			}
		}
		if !validAfterAt {
			continue
		}
		if colonIdx < 0 {
			user := norm[authStart:atIdx]
			if isSecretDSNUserinfoUsername(scheme, user, false) {
				appendMapped(authStart, atIdx)
			}
			pos = max(pos, authEnd)
			continue
		}
		userEnd := colonIdx
		passStart := userEnd + colonLen
		emptyPass := passStart >= atIdx
		user := norm[authStart:userEnd]
		if isSecretDSNUserinfoUsername(scheme, user, emptyPass) {
			appendMapped(authStart, userEnd)
		}
		if !emptyPass {
			pass := norm[passStart:atIdx]
			if pass != "[REDACTED]" && pass != "[REDACTED_PRIVATE_KEY]" {
				appendMapped(passStart, atIdx)
			}
		}
		pos = max(pos, authEnd)
	}
	return spans
}

func isHandledColonAuthHeaderKeyLow(low string) bool {
	switch low {
	case "authorization", "proxy-authorization",
		"x-goog-iap-jwt-assertion", "x_goog_iap_jwt_assertion",
		"iap-jwt-assertion", "iap_jwt_assertion",
		"x-api-key", "x_api_key",
		"x-goog-api-key", "x_goog_api_key":
		return true
	default:
		return false
	}
}

func isSafeYAMLPlaceholderScalar(s string) bool {
	if !strings.HasPrefix(s, "${") || !strings.HasSuffix(s, "}") {
		return false
	}
	if strings.IndexByte(s, '}') != len(s)-1 || strings.ContainsAny(s, " \t") {
		return false
	}
	inner := s[2 : len(s)-1]
	return inner != "" && !strings.Contains(inner, ":-") && !strings.Contains(inner, ":=")
}

func collectYAMLCredentialLineSpans(line string, lineOffset int, enclosingMasks []diagSpan) []diagSpan {
	if strings.IndexByte(line, ':') < 0 {
		return nil
	}
	eol := stripSingleTrailingCR(line, len(line))
	i := 0
	for i < eol {
		for i < eol && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i+1 < eol && line[i] == '-' && (line[i+1] == ' ' || line[i+1] == '\t') {
			i += 2
			continue
		}
		break
	}
	if i >= eol {
		return nil
	}
	if (line[i] < 'a' || line[i] > 'z') && (line[i] < 'A' || line[i] > 'Z') {
		return nil
	}
	keyStart := i
	for i < eol && (isASCIIAlnum(line[i]) || line[i] == '_' || line[i] == '-' || line[i] == '.') {
		i++
	}
	if i == keyStart || i >= eol || line[i] != ':' {
		return nil
	}
	// YAML block mapping requires horizontal whitespace after ':'.
	if i+1 >= eol || (line[i+1] != ' ' && line[i+1] != '\t') {
		return nil
	}
	key := line[keyStart:i]
	lowKey := strings.ToLower(key)
	isNegatedAuthKey := strings.HasPrefix(lowKey, "non_") || strings.HasPrefix(lowKey, "non-") ||
		strings.Contains(lowKey, ".non_") || strings.Contains(lowKey, ".non-")
	if isHandledColonAuthHeaderKeyLow(lowKey) ||
		lowKey == "credentials" || (lowKey == "credential" && keyStart == 0) ||
		(isNegatedAuthKey && classifyNormalizedDiagKeyLeaf(key, false) == overlongKeyMatchAuth) ||
		!isExplicitStandaloneCredentialLogfmtKey(key) {
		return nil
	}
	valStart := i + 1
	for valStart < eol && (line[valStart] == ' ' || line[valStart] == '\t') {
		valStart++
	}
	if valStart >= eol {
		return nil
	}
	if isPosCoveredBySortedMasks(lineOffset+valStart, enclosingMasks) {
		return nil
	}
	first := line[valStart]
	switch first {
	case '#', '|', '>', '{', '&', '*':
		return nil
	case '[':
		if _, _, spoofed := classifyRedactedPrefixAt(line, valStart); !spoofed {
			return nil
		}
	case '"', '\'':
		q := first
		innerStart := valStart + 1
		innerEnd := eol
		for j := innerStart; j < eol; j++ {
			if q == '"' && line[j] == '\\' && j+1 < eol {
				j++
				continue
			}
			if q == '\'' && line[j] == '\'' && j+1 < eol && line[j+1] == '\'' {
				j++
				continue
			}
			if line[j] == q {
				innerEnd = j
				break
			}
		}
		if innerEnd <= innerStart {
			return nil
		}
		inner := line[innerStart:innerEnd]
		if inner == "[REDACTED]" || inner == "[REDACTED_PRIVATE_KEY]" || isSafeYAMLPlaceholderScalar(inner) {
			return nil
		}
		return []diagSpan{{
			start: lineOffset + innerStart,
			end:   lineOffset + innerEnd,
			kind:  diagSpanCred,
			repl:  "[REDACTED]",
		}}
	}
	valEnd := eol
	for j := valStart; j < eol; j++ {
		if line[j] == '#' && j > valStart && (line[j-1] == ' ' || line[j-1] == '\t') {
			valEnd = j
			break
		}
	}
	for valEnd > valStart && (line[valEnd-1] == ' ' || line[valEnd-1] == '\t') {
		valEnd--
	}
	if valEnd <= valStart {
		return nil
	}
	val := line[valStart:valEnd]
	if val == "[REDACTED]" || val == "[REDACTED_PRIVATE_KEY]" || isSafeYAMLPlaceholderScalar(val) {
		return nil
	}
	if isExemptNumericTokensCounterCached(line, nil, key, val) {
		return nil
	}
	switch strings.ToLower(val) {
	case "null", "~", "true", "false":
		return nil
	}
	return []diagSpan{{
		start: lineOffset + valStart,
		end:   lineOffset + valEnd,
		kind:  diagSpanCred,
		repl:  "[REDACTED]",
	}}
}

func isJSONLogMessageKVScanKey(key string) bool {
	switch strings.ToLower(key) {
	case "msg", "message", "error", "err", "detail", "details", "reason", "cause", "description":
		return true
	default:
		return false
	}
}

func isJSONMsgEscapedWSBefore(s string, idx int, escapedJSON bool) bool {
	if idx < 2 {
		return false
	}
	prev := s[idx-1]
	if prev != 'n' && prev != 'r' && prev != 't' {
		return false
	}
	bs := countBackslashesBefore(s, idx-1)
	if bs == 0 {
		return false
	}
	if escapedJSON {
		return bs == 1 || bs == 2 || bs%2 == 1
	}
	return bs%2 == 1
}

func isEscapedJSONMsgDelim(s string, idx int, escapedJSON bool) bool {
	if isEscapedJSONIAPDelim(s, idx) {
		return true
	}
	return escapedJSON && idx+2 < len(s) && s[idx] == '\\' && s[idx+1] == '\\' &&
		(s[idx+2] == 'n' || s[idx+2] == 'r' || s[idx+2] == 't')
}

func isJSONMsgUnquotedSepBoundary(inner string, sepIdx int, escapedJSON bool) bool {
	if sepIdx+1 >= len(inner) {
		return true
	}
	next := inner[sepIdx+1]
	if next == ' ' || next == '\t' || next == ')' || next == ']' || next == '}' || next == '"' || next == '\'' {
		return true
	}
	if isEscapedJSONMsgDelim(inner, sepIdx+1, escapedJSON) {
		return true
	}
	return hasValidLogfmtKeyAfterComma(inner, sepIdx)
}

func findBalancedJSONMsgContainerEnd(inner string, start int, escapedJSON bool, budget *int) (int, bool) {
	if start >= len(inner) || (inner[start] != '[' && inner[start] != '{') {
		return 0, false
	}
	if budget != nil && *budget <= 0 {
		return 0, false
	}
	openB := inner[start]
	closeB := byte(']')
	if openB == '{' {
		closeB = '}'
	}
	limit := min(len(inner), start+4096)
	if budget != nil && start+*budget < limit {
		limit = start + *budget
	}
	depth := 0
	inEscQuote := false
	escQuoteBS := 0
	j := start
	for j < limit {
		b := inner[j]
		if b == '\\' {
			k := j
			for k < limit && inner[k] == '\\' {
				k++
			}
			bs := k - j
			if k < limit && inner[k] == '"' {
				if inEscQuote {
					if bs == escQuoteBS || classifyJSONEscapedQuoteBS(bs, escQuoteBS) == jsonEscapedQuoteClose {
						inEscQuote = false
						escQuoteBS = 0
					}
					j = k + 1
					continue
				}
				validOpen := (!escapedJSON && bs == 1) || (escapedJSON && bs > 1 && isJSONEscapedQuoteBS(bs))
				if validOpen {
					inEscQuote = true
					escQuoteBS = bs
					j = k + 1
					continue
				}
			}
			j = k
			if j < limit {
				j++
			}
			continue
		}
		if !inEscQuote {
			switch b {
			case openB:
				depth++
			case closeB:
				depth--
				if depth == 0 {
					return j + 1, true
				}
			}
		}
		j++
	}
	if budget != nil {
		*budget = max(0, *budget-(j-start))
	}
	return 0, false
}

func scanURLQueryParamKeyEnd(s string, start int) int {
	j := start
	for j < len(s) {
		c := s[j]
		if !isASCIIAlnum(c) && c != '_' && c != '-' && c != '.' && c != '%' && c != '[' && c != ']' {
			break
		}
		j++
	}
	return j
}

// testJSONMsgURLLookaheadScanBytesHook is an optional test-only hook invoked
// with the number of bytes scanned by the unquoted URL percent-lookahead in
// collectKVSecretSpansInJSONMsgSlice. Nil in production.
var testJSONMsgURLLookaheadScanBytesHook func(int)

func scanJSONMsgJDBCPropValEnd(inner string, valStart int, escapedJSON, inSingleQuotedURL, urlOpenParen bool, urlOpenQuoteBS int, isDirectCredKey bool) (vTrimStart, vTrimEnd, nextPos int) {
	p := valStart
	for p < len(inner) && (inner[p] == ' ' || inner[p] == '\t') {
		p++
	}
	vTrimStart = p
	inBraces := false
	if b, bLen, ok := matchJDBCBraceAt(inner, p, true); ok && b == '{' {
		inBraces = true
		p += bLen
	}
	for p < len(inner) {
		c := inner[p]
		if inBraces {
			if c == '"' || (c == '\'' && inSingleQuotedURL) {
				break
			}
			if c == '\\' {
				if b, bLen, ok := matchJDBCBraceAt(inner, p, true); ok && b == '}' {
					p += bLen
					if nextB, nextLen, ok2 := matchJDBCBraceAt(inner, p, true); ok2 && nextB == '}' {
						p += nextLen
						continue
					}
					inBraces = false
					continue
				}
				k := p
				for k < len(inner) && inner[k] == '\\' {
					k++
				}
				bs := k - p
				if k < len(inner) && inner[k] == '"' && bs%2 == 1 && bs > urlOpenQuoteBS {
					p = k + 1
					continue
				}
				stopIdx, stop, nextIdx := scanBackslashRunInSpoofedSuffix(inner, p, escapedJSON)
				if stop {
					vTrimEnd = stopIdx
					for vTrimEnd > vTrimStart && (inner[vTrimEnd-1] == ' ' || inner[vTrimEnd-1] == '\t') {
						vTrimEnd--
					}
					return vTrimStart, vTrimEnd, stopIdx
				}
				p = nextIdx
				continue
			}
			if c == '}' {
				p++
				if nextB, nextLen, ok2 := matchJDBCBraceAt(inner, p, true); ok2 && nextB == '}' {
					p += nextLen
					continue
				}
				inBraces = false
				continue
			}
			p++
			continue
		}
		if c == '[' {
			switch {
			case strings.HasPrefix(inner[p:], "[REDACTED_PRIVATE_KEY]"):
				p += len("[REDACTED_PRIVATE_KEY]")
				continue
			case strings.HasPrefix(inner[p:], "[REDACTED]"):
				p += len("[REDACTED]")
				continue
			}
		}
		if c == ' ' || c == '\t' {
			q := p
			for q < len(inner) && (inner[q] == ' ' || inner[q] == '\t') {
				q++
			}
			if q >= len(inner) || inner[q] == ';' || inner[q] == '"' || inner[q] == '}' || inner[q] == ']' ||
				(inner[q] == '\'' && inSingleQuotedURL) || (inner[q] == ')' && urlOpenParen) ||
				(inner[q] == '\\' && isEscapedJSONMsgDelim(inner, q, escapedJSON)) ||
				func() bool {
					if inner[q] == '\\' {
						d, prefixKeep, _, ok := matchJSONUnicodeURLSepAt(inner, q, true)
						return ok && d == ';' && prefixKeep == 0
					}
					return false
				}() {
				vTrimEnd = p
				return vTrimStart, vTrimEnd, q
			}
			if urlOpenQuoteBS > 0 || inSingleQuotedURL || !looksLikeFollowingLogfmtKV(inner, q) {
				p = q
				continue
			}
			break
		}
		if c == ';' || c == '"' || c == '}' || c == ']' ||
			(c == '\'' && inSingleQuotedURL) || (c == ')' && urlOpenParen) {
			break
		}
		if !isDirectCredKey && (c == '&' || c == '#' || c == '?') {
			break
		}
		if c == '\\' {
			k := p
			for k < len(inner) && inner[k] == '\\' {
				k++
			}
			if k < len(inner) && inner[k] == ';' && isBackslashEscapedJDBCSemi(k-p, true, escapedJSON || urlOpenQuoteBS > 0) {
				p = k + 1
				continue
			}
			if d, prefixKeep, _, ok := matchJSONUnicodeURLSepAt(inner, p, true); ok && d != '=' {
				if d == ';' || !isDirectCredKey {
					vTrimEnd = p + prefixKeep
					for vTrimEnd > vTrimStart && (inner[vTrimEnd-1] == ' ' || inner[vTrimEnd-1] == '\t') {
						vTrimEnd--
					}
					return vTrimStart, vTrimEnd, p + prefixKeep
				}
			}
			stopIdx, stop, nextIdx := scanBackslashRunInSpoofedSuffix(inner, p, escapedJSON)
			if stop {
				vTrimEnd = stopIdx
				for vTrimEnd > vTrimStart && (inner[vTrimEnd-1] == ' ' || inner[vTrimEnd-1] == '\t') {
					vTrimEnd--
				}
				return vTrimStart, vTrimEnd, stopIdx
			}
			p = nextIdx
			continue
		}
		p++
	}
	vTrimEnd = p
	for vTrimEnd > vTrimStart && (inner[vTrimEnd-1] == ' ' || inner[vTrimEnd-1] == '\t') {
		vTrimEnd--
	}
	return vTrimStart, vTrimEnd, p
}

// appendColonKVSecretSpansInJSONMsg scans unquoted `key: value` pairs inside a
// JSON message string (e.g. `"oauth_verifier: 123456, confirmation_code: 483726"`)
// where key is an explicit standalone credential key, excluding URL schemes
// (`://`), JSON quoted keys (`\"key\":`), and safe boolean password metadata.
func appendColonKVSecretSpansInJSONMsg(inner string, baseOff int, appendSpan func(s, e int)) {
	if strings.IndexByte(inner, ':') < 0 {
		return
	}
	for pos := 0; pos < len(inner); {
		rel := strings.IndexByte(inner[pos:], ':')
		if rel < 0 {
			break
		}
		colonIdx := pos + rel
		pos = colonIdx + 1
		if colonIdx+2 < len(inner) && inner[colonIdx+1] == '/' && inner[colonIdx+2] == '/' {
			continue
		}
		if colonIdx == 0 || inner[colonIdx-1] == '"' || inner[colonIdx-1] == '\\' {
			continue
		}
		kEnd := colonIdx
		kStart := kEnd
		minK := max(0, kEnd-48)
		for kStart > minK {
			b := inner[kStart-1]
			if !isASCIIAlnum(b) && b != '_' && b != '-' && b != '.' {
				break
			}
			if (b == 'n' || b == 'r' || b == 't') && kStart-2 >= 0 && inner[kStart-2] == '\\' && countBackslashesBefore(inner, kStart-1)%2 == 1 {
				break
			}
			kStart--
		}
		if kStart == kEnd {
			continue
		}
		if kStart > 0 {
			prev := inner[kStart-1]
			if prev != ' ' && prev != '\t' && prev != ',' && prev != ';' && prev != '(' && prev != '[' && prev != '{' && prev != '\'' {
				isEscapedWS := (prev == 'n' || prev == 'r' || prev == 't') && kStart >= 2 && inner[kStart-2] == '\\' && countBackslashesBefore(inner, kStart-1)%2 == 1
				isEscapedQuote := prev == '"' && kStart >= 2 && inner[kStart-2] == '\\' && countBackslashesBefore(inner, kStart-1)%2 == 1
				if !isEscapedWS && !isEscapedQuote {
					continue
				}
			}
		}
		key := inner[kStart:kEnd]
		keyLow := strings.ToLower(key)
		if keyLow == "credentials" || keyLow == "credential" ||
			!isExplicitStandaloneCredentialLogfmtKey(key) || isHTTPAuthSchemeLogfmtKey(key, false) ||
			strings.HasPrefix(keyLow, "x-") || strings.HasPrefix(keyLow, "x_") {
			continue
		}
		if _, isHdr := stripHTTPHeaderKeyPrefix(keyLow); isHdr {
			continue
		}
		vStart := colonIdx + 1
		for vStart < len(inner) && (inner[vStart] == ' ' || inner[vStart] == '\t') {
			vStart++
		}
		if vStart >= len(inner) {
			break
		}
		firstV := inner[vStart]
		if firstV == '\'' {
			qStart := vStart + 1
			if closeRel := strings.IndexByte(inner[qStart:], '\''); closeRel >= 0 {
				qEnd := qStart + closeRel
				if qEnd > qStart {
					v := inner[qStart:qEnd]
					if v != "[REDACTED]" && v != "[REDACTED_PRIVATE_KEY]" && !isSafeBooleanPasswordMetadataKV(key, v) {
						appendSpan(baseOff+qStart, baseOff+qEnd)
					}
				}
				pos = qEnd + 1
			}
			continue
		}
		if firstV == '\\' {
			bs := 0
			for vStart+bs < len(inner) && inner[vStart+bs] == '\\' {
				bs++
			}
			if bs == 1 && vStart+1 < len(inner) && inner[vStart+1] == '"' {
				qStart := vStart + 2
				if closeRel := findClosingJSONEscapedQuote(inner[qStart:]); closeRel >= 0 {
					qEnd := qStart + closeRel
					if qEnd > qStart {
						v := inner[qStart:qEnd]
						if v != "[REDACTED]" && v != "[REDACTED_PRIVATE_KEY]" && !isSafeBooleanPasswordMetadataKV(key, v) {
							appendSpan(baseOff+qStart, baseOff+qEnd)
						}
					}
					pos = qEnd + 2
				}
			}
			continue
		}
		if firstV == '"' || firstV == '{' || firstV == '[' {
			continue
		}
		if strings.HasPrefix(inner[vStart:], "Str(") || strings.HasPrefix(inner[vStart:], "Slice(") || strings.HasPrefix(inner[vStart:], "Map(") {
			continue
		}
		vEnd := vStart
		for vEnd < len(inner) {
			c := inner[vEnd]
			if c == ' ' || c == '\t' || c == ',' || c == ';' || c == ')' || c == ']' || c == '}' || c == '"' || c == '\'' || c == '\r' || c == '\n' {
				break
			}
			if c == '\\' {
				cp, prefixKeep, totalLen, ok := matchJSONUnicodeEscapeAt(inner, vEnd)
				if ok {
					if cp <= 0x20 || cp == '"' || cp == '\'' || cp == ',' || cp == ';' || cp == ')' || cp == ']' || cp == '}' {
						vEnd += prefixKeep
						break
					}
					vEnd += totalLen
					continue
				}
				k := vEnd + totalLen
				bs := totalLen
				if k >= len(inner) || inner[k] == '"' || inner[k] == '\'' {
					vEnd = k - (bs % 2)
					break
				}
				if bs%2 == 1 && (inner[k] == 'n' || inner[k] == 'r' || inner[k] == 't') {
					vEnd = k - 1
					break
				}
				vEnd = k
				continue
			}
			vEnd++
		}
		if vEnd <= vStart {
			continue
		}
		v := inner[vStart:vEnd]
		if v == "[REDACTED]" || v == "[REDACTED_PRIVATE_KEY]" || isSafeBooleanPasswordMetadataKV(key, v) {
			continue
		}
		appendSpan(baseOff+vStart, baseOff+vEnd)
		pos = vEnd
	}
}

func collectKVSecretSpansInJSONMsgSlice(line, inner string, baseOff int, escapedJSON, allowAmbiguousOpaque bool, enclosingMasks []diagSpan, bareTokensCtx *bareTokensLineContext) []diagSpan {
	var spans []diagSpan
	appendSensitiveWebhookURLPathSpansWithOpts(inner, baseOff, func(s, e int) {
		if !isPosCoveredBySortedMasks(s, enclosingMasks) {
			spans = append(spans, diagSpan{
				start: s,
				end:   e,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
	}, 0, allowAmbiguousOpaque)
	appendStandaloneFormEncodedSecretSpans(inner, baseOff, func(s, e int) {
		if !isPosCoveredBySortedMasks(s, enclosingMasks) {
			spans = append(spans, diagSpan{
				start: s,
				end:   e,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
	})
	appendColonKVSecretSpansInJSONMsg(inner, baseOff, func(s, e int) {
		if !isPosCoveredBySortedMasks(s, enclosingMasks) {
			spans = append(spans, diagSpan{
				start: s,
				end:   e,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
	})
	appendConnectionStringKVSecretSpans(inner, baseOff, func(s, e int) {
		if !isPosCoveredBySortedMasks(s, enclosingMasks) {
			spans = append(spans, diagSpan{
				start: s,
				end:   e,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
	})
	if strings.IndexByte(inner, '=') < 0 && !strings.Contains(inner, "u003d") && !strings.Contains(inner, "u003D") {
		return spans
	}
	containerFailBudget := 4096
	type pendingInfluxPass struct {
		scope string
		start int
		end   int
	}
	var pendingInfluxPasses []pendingInfluxPass
	var sawInfluxUserScopes map[string]bool
	markInfluxUserScope := func(scope string) {
		if sawInfluxUserScopes == nil {
			sawInfluxUserScopes = make(map[string]bool, 2)
		}
		sawInfluxUserScopes[scope] = true
	}
	flushInfluxPair := func() {
		if len(sawInfluxUserScopes) > 0 {
			for _, p := range pendingInfluxPasses {
				if sawInfluxUserScopes[p.scope] && !isPosCoveredBySortedMasks(p.start, enclosingMasks) {
					spans = append(spans, diagSpan{
						start: p.start,
						end:   p.end,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
			}
			clear(sawInfluxUserScopes)
		}
		pendingInfluxPasses = pendingInfluxPasses[:0]
	}
	urlQueryPos := 0
	paramMode := urlParamModeNone
	sawURLPathSlash := false
	sawURLSchemeDoubleSlash := false
	inURLJDBCScheme := false
	inURLOracleJDBCScheme := false
	sawAtInURLOracleJDBC := false
	sawURLAuthEqOrNonPortColon := false
	inURLAuthColonPort := false
	inURLAuthIPv6 := false
	inSingleQuotedURL := false
	urlOpenQuoteBS := 0
	urlOpenParen := false
	urlBracketDepth := 0
	inURLParamVal := false
	atURLJDBCValStart := false
	inURLJDBCBraces := false
	resetURLQueryState := func() {
		flushInfluxPair()
		paramMode = urlParamModeNone
		sawURLPathSlash = false
		sawURLSchemeDoubleSlash = false
		inURLJDBCScheme = false
		inURLOracleJDBCScheme = false
		sawAtInURLOracleJDBC = false
		sawURLAuthEqOrNonPortColon = false
		inURLAuthColonPort = false
		inURLAuthIPv6 = false
		inSingleQuotedURL = false
		urlOpenQuoteBS = 0
		urlOpenParen = false
		urlBracketDepth = 0
		inURLParamVal = false
		atURLJDBCValStart = false
		inURLJDBCBraces = false
	}
	advanceURLQueryState := func(target int) {
		for urlQueryPos < target && urlQueryPos < len(inner) {
			c := inner[urlQueryPos]
			if inURLJDBCBraces {
				switch c {
				case '"':
					resetURLQueryState()
					urlQueryPos++
					continue
				case '\'':
					if inSingleQuotedURL {
						resetURLQueryState()
					}
					urlQueryPos++
					continue
				case '}':
					urlQueryPos++
					if nextB, nextLen, ok2 := matchJDBCBraceAt(inner, urlQueryPos, true); ok2 && nextB == '}' {
						urlQueryPos += nextLen
						continue
					}
					inURLJDBCBraces = false
					continue
				case '\\':
					if b, bLen, ok := matchJDBCBraceAt(inner, urlQueryPos, true); ok && b == '}' {
						urlQueryPos += bLen
						if nextB, nextLen, ok2 := matchJDBCBraceAt(inner, urlQueryPos, true); ok2 && nextB == '}' {
							urlQueryPos += nextLen
							continue
						}
						inURLJDBCBraces = false
						continue
					}
					k := urlQueryPos
					for k < len(inner) && inner[k] == '\\' {
						k++
					}
					bs := k - urlQueryPos
					if k < len(inner) && inner[k] == '"' && bs%2 == 1 && bs > urlOpenQuoteBS {
						urlQueryPos = k + 1
						continue
					}
					if k < len(inner) && (inner[k] == '"' || (bs%2 == 1 && (inner[k] == 'n' || inner[k] == 'r' || inner[k] == 't'))) {
						resetURLQueryState()
						urlQueryPos = k + 1
						continue
					}
					urlQueryPos = k
					continue
				default:
					urlQueryPos++
					continue
				}
			}
			if atURLJDBCValStart {
				if c == ' ' || c == '\t' {
					urlQueryPos++
					continue
				}
				atURLJDBCValStart = false
				if b, bLen, ok := matchJDBCBraceAt(inner, urlQueryPos, true); ok && b == '{' {
					inURLJDBCBraces = true
					urlQueryPos += bLen
					continue
				}
			}
			switch c {
			case '/':
				if paramMode == urlParamModeMatrix {
					paramMode = urlParamModeNone
					urlBracketDepth = 0
					inURLParamVal = false
				}
				if paramMode != urlParamModeJDBCMatrix {
					isFirstSchemeSlash := urlQueryPos > 0 && inner[urlQueryPos-1] == ':' && urlQueryPos+1 < len(inner) && inner[urlQueryPos+1] == '/'
					isSecondSchemeSlash := urlQueryPos >= 2 && inner[urlQueryPos-2] == ':' && inner[urlQueryPos-1] == '/'
					if isFirstSchemeSlash || isSecondSchemeSlash {
						sawURLSchemeDoubleSlash = true
						if isFirstSchemeSlash && isJDBCSchemePrefixAt(inner, urlQueryPos) {
							inURLJDBCScheme = true
						}
						sawURLAuthEqOrNonPortColon = false
						inURLAuthColonPort = false
						inURLAuthIPv6 = false
					} else {
						sawURLPathSlash = true
						inURLAuthColonPort = false
						inURLAuthIPv6 = false
					}
				}
			case '@':
				if inURLOracleJDBCScheme {
					sawAtInURLOracleJDBC = true
				}
			case '?', '#':
				if paramMode != urlParamModeJDBCMatrix && (c != '#' || !inURLOracleJDBCScheme || sawAtInURLOracleJDBC) {
					paramMode = urlParamModeQuery
					urlBracketDepth = 0
					inURLParamVal = false
				}
			case '&':
				if paramMode != urlParamModeNone && paramMode != urlParamModeJDBCMatrix {
					urlBracketDepth = 0
					inURLParamVal = false
				}
			case ';':
				switch {
				case paramMode == urlParamModeNone && inURLJDBCScheme && isHostPortJDBCSemicolonPropStart(inner[urlQueryPos+1:], sawURLAuthEqOrNonPortColon, true):
					paramMode = urlParamModeJDBCMatrix
					urlBracketDepth = 0
					inURLParamVal = false
				case paramMode == urlParamModeNone && sawURLPathSlash:
					paramMode = urlParamModeMatrix
					urlBracketDepth = 0
					inURLParamVal = false
				case paramMode == urlParamModeNone && sawURLSchemeDoubleSlash && isHostPortJDBCSemicolonPropStart(inner[urlQueryPos+1:], sawURLAuthEqOrNonPortColon, false):
					paramMode = urlParamModeJDBCMatrix
					urlBracketDepth = 0
					inURLParamVal = false
				case paramMode != urlParamModeNone:
					urlBracketDepth = 0
					inURLParamVal = false
				}
			case ':':
				switch {
				case paramMode == urlParamModeNone && !inURLJDBCScheme && isJDBCColonPrefixAt(inner, urlQueryPos):
					inURLJDBCScheme = true
					if urlQueryPos+8 <= len(inner) && strings.EqualFold(inner[urlQueryPos+1:urlQueryPos+8], "oracle:") {
						inURLOracleJDBCScheme = true
						sawAtInURLOracleJDBC = false
					}
				case paramMode == urlParamModeNone && sawURLPathSlash && sawURLSchemeDoubleSlash && isJDBCColonPropStart(inner[urlQueryPos+1:]):
					paramMode = urlParamModeJDBCMatrix
					urlBracketDepth = 0
					inURLParamVal = false
				case paramMode == urlParamModeNone && sawURLSchemeDoubleSlash && !sawURLPathSlash && !inURLAuthIPv6:
					if inURLAuthColonPort {
						sawURLAuthEqOrNonPortColon = true
					} else {
						inURLAuthColonPort = true
					}
				}
			case '=':
				if paramMode != urlParamModeNone {
					inURLParamVal = true
					urlBracketDepth = 0
					if paramMode == urlParamModeJDBCMatrix {
						atURLJDBCValStart = true
					}
				} else if sawURLSchemeDoubleSlash && !sawURLPathSlash {
					sawURLAuthEqOrNonPortColon = true
				}
			case '(':
				if paramMode == urlParamModeNone && !sawURLPathSlash && !inURLJDBCScheme {
					urlOpenParen = true
				}
			case '[':
				if strings.HasPrefix(inner[urlQueryPos:], "[REDACTED_PRIVATE_KEY]") {
					urlQueryPos += len("[REDACTED_PRIVATE_KEY]")
					continue
				}
				if strings.HasPrefix(inner[urlQueryPos:], "[REDACTED]") {
					urlQueryPos += len("[REDACTED]")
					continue
				}
				if paramMode == urlParamModeNone && sawURLSchemeDoubleSlash && !sawURLPathSlash {
					inURLAuthIPv6 = true
				} else if paramMode != urlParamModeNone && !inURLParamVal {
					urlBracketDepth++
				}
			case '\'':
				if paramMode == urlParamModeNone {
					resetURLQueryState()
					inSingleQuotedURL = true
				} else if inSingleQuotedURL {
					resetURLQueryState()
				}
			case ')':
				if urlOpenParen || (!inURLJDBCScheme && paramMode == urlParamModeNone) {
					resetURLQueryState()
				}
			case ']':
				switch {
				case paramMode == urlParamModeNone && inURLAuthIPv6:
					inURLAuthIPv6 = false
				case !inURLParamVal && urlBracketDepth > 0:
					urlBracketDepth--
				default:
					resetURLQueryState()
				}
			case ' ', '\t':
				if paramMode == urlParamModeJDBCMatrix {
					p := urlQueryPos
					for p < len(inner) && (inner[p] == ' ' || inner[p] == '\t') {
						p++
					}
					keepJDBC := p < len(inner) && (inner[p] == '=' || inner[p] == ';' || func() bool {
						if inner[p] == '\\' {
							d, prefixKeep, _, ok := matchJSONUnicodeURLSepAt(inner, p, true)
							if ok && (d == '=' || d == ';') && prefixKeep == 0 {
								return true
							}
							if isEscapedJSONMsgDelim(inner, p, escapedJSON) {
								return false
							}
						}
						if !inURLParamVal {
							_, ok := startsWithJDBCPropAssign(inner[p:], false)
							return ok
						}
						if inner[p] == '"' || inner[p] == '}' || inner[p] == ']' ||
							(inner[p] == '\'' && inSingleQuotedURL) || (inner[p] == ')' && urlOpenParen) {
							return false
						}
						return urlOpenQuoteBS > 0 || inSingleQuotedURL || !looksLikeFollowingLogfmtKV(inner, p)
					}())
					if keepJDBC {
						urlQueryPos = p
						continue
					}
				}
				resetURLQueryState()
			case '"', '}':
				resetURLQueryState()
			case '\\':
				if paramMode == urlParamModeJDBCMatrix && inURLParamVal {
					k := urlQueryPos
					for k < len(inner) && inner[k] == '\\' {
						k++
					}
					if k < len(inner) && inner[k] == ';' && isBackslashEscapedJDBCSemi(k-urlQueryPos, true, escapedJSON || urlOpenQuoteBS > 0) {
						urlQueryPos = k + 1
						continue
					}
				}
				if d, _, n, ok := matchJSONUnicodeURLSepAt(inner, urlQueryPos, true); ok {
					switch d {
					case '?', '#':
						if paramMode != urlParamModeJDBCMatrix && (d != '#' || !inURLOracleJDBCScheme || sawAtInURLOracleJDBC) {
							paramMode = urlParamModeQuery
							urlBracketDepth = 0
							inURLParamVal = false
						}
					case '&':
						if paramMode != urlParamModeNone && paramMode != urlParamModeJDBCMatrix {
							urlBracketDepth = 0
							inURLParamVal = false
						}
					case ';':
						switch {
						case paramMode == urlParamModeNone && inURLJDBCScheme && isHostPortJDBCSemicolonPropStart(inner[urlQueryPos+n:], sawURLAuthEqOrNonPortColon, true):
							paramMode = urlParamModeJDBCMatrix
							urlBracketDepth = 0
							inURLParamVal = false
						case paramMode == urlParamModeNone && sawURLPathSlash:
							paramMode = urlParamModeMatrix
							urlBracketDepth = 0
							inURLParamVal = false
						case paramMode == urlParamModeNone && sawURLSchemeDoubleSlash && isHostPortJDBCSemicolonPropStart(inner[urlQueryPos+n:], sawURLAuthEqOrNonPortColon, false):
							paramMode = urlParamModeJDBCMatrix
							urlBracketDepth = 0
							inURLParamVal = false
						case paramMode != urlParamModeNone:
							urlBracketDepth = 0
							inURLParamVal = false
						}
					case '=':
						if paramMode != urlParamModeNone {
							inURLParamVal = true
							urlBracketDepth = 0
							if paramMode == urlParamModeJDBCMatrix {
								atURLJDBCValStart = true
							}
						} else if sawURLSchemeDoubleSlash && !sawURLPathSlash {
							sawURLAuthEqOrNonPortColon = true
						}
					}
					urlQueryPos += n
					continue
				}
				k := urlQueryPos
				for k < len(inner) && inner[k] == '\\' {
					k++
				}
				bs := k - urlQueryPos
				if k < len(inner) && (inner[k] == '"' || (bs%2 == 1 && (inner[k] == 'n' || inner[k] == 'r' || inner[k] == 't'))) {
					prevQuoteBS := urlOpenQuoteBS
					prevMode := paramMode
					resetURLQueryState()
					if inner[k] == '"' && bs%2 == 1 && prevMode == urlParamModeNone && prevQuoteBS == 0 {
						urlOpenQuoteBS = bs
					}
					urlQueryPos = k + 1
					continue
				}
				if paramMode == urlParamModeNone && inURLAuthColonPort {
					sawURLAuthEqOrNonPortColon = true
				}
				urlQueryPos = k
				continue
			default:
				if paramMode == urlParamModeNone && inURLAuthColonPort && (c < '0' || c > '9') {
					sawURLAuthEqOrNonPortColon = true
				}
			}
			urlQueryPos++
		}
	}
	hasPercentInInner := strings.IndexByte(inner, '%') >= 0
	var innerSemiRuns []anchoredSemiConnRun
	innerSemiRunsComputed := false
	classifyInnerSemiRunAt := func(pos int) semiConnRunMatch {
		if !innerSemiRunsComputed {
			innerSemiRuns = collectAnchoredSemicolonConnStringRuns(inner)
			innerSemiRunsComputed = true
		}
		return classifyPosInAnchoredSemiConnRuns(innerSemiRuns, pos)
	}
	digestAuthCtx := int8(0)
	hasDigestCtx := func() bool {
		if digestAuthCtx == 0 {
			if hasLineDigestAuthContext(inner) || hasLineDigestAuthContext(line) {
				digestAuthCtx = 2
			} else {
				digestAuthCtx = 1
			}
		}
		return digestAuthCtx == 2
	}
	escQuote1Pos := 0
	escQuote1Open := false
	inEscapedQuote1At := func(target int) bool {
		if escapedJSON {
			return false
		}
		for escQuote1Pos < target {
			if inner[escQuote1Pos] == '\\' {
				k := escQuote1Pos
				for k < len(inner) && inner[k] == '\\' {
					k++
				}
				bs := k - escQuote1Pos
				if k < len(inner) && inner[k] == '"' {
					if bs == 1 || (escQuote1Open && classifyJSONEscapedQuoteBS(bs, 1) == jsonEscapedQuoteClose) {
						escQuote1Open = !escQuote1Open
					}
					escQuote1Pos = k + 1
					continue
				}
				escQuote1Pos = k
				continue
			}
			escQuote1Pos++
		}
		return escQuote1Open
	}
	lastUnquotedURLScanEnd := 0
	unclosedEscQuoteScanAt := len(inner) + 1
	unclosedSingleQuoteScanAt := len(inner) + 1
	for i := 0; i < len(inner); {
		advanceURLQueryState(i)
		b := inner[i]
		inURLParam := paramMode != urlParamModeNone
		afterQueryDelim := i > 0 && (inner[i-1] == '?' || inner[i-1] == '&' || inner[i-1] == '#' || ((inner[i-1] == ';' || inner[i-1] == ':') && inURLParam))
		if !afterQueryDelim {
			if d, ok := hasSuffixJSONUnicodeURLSep(inner, i, true); ok {
				if d == '?' || d == '#' || (d == '&' && inURLParam) || (d == ';' && inURLParam) {
					afterQueryDelim = true
				}
			}
		}
		if !afterQueryDelim && paramMode == urlParamModeJDBCMatrix && i > 0 && (inner[i-1] == ' ' || inner[i-1] == '\t') {
			p := i
			for p > 0 && (inner[p-1] == ' ' || inner[p-1] == '\t') {
				p--
			}
			if p > 0 && (inner[p-1] == ';' || inner[p-1] == ':' || func() bool {
				d, ok := hasSuffixJSONUnicodeURLSep(inner, p, true)
				return ok && d == ';'
			}()) {
				afterQueryDelim = true
			}
		}
		if !isASCIIAlnum(b) && b != '_' && (!afterQueryDelim || (b != '%' && b != '[')) {
			i++
			continue
		}
		if i > 0 && !afterQueryDelim {
			prev := inner[i-1]
			if prev != ' ' && prev != '\t' && prev != ',' && prev != ';' && prev != '&' &&
				prev != '?' && prev != '#' && prev != '(' && prev != '[' && prev != '{' && prev != ':' &&
				!isJSONMsgEscapedWSBefore(inner, i, escapedJSON) {
				i++
				continue
			}
		}
		var kEnd int
		var incomplete bool
		if afterQueryDelim {
			kEnd = scanURLQueryParamKeyEnd(inner, i)
		} else {
			kEnd, incomplete = scanLogfmtKeyEnd(inner, i, len(inner))
		}
		eqPos := kEnd
		if afterQueryDelim && paramMode == urlParamModeJDBCMatrix {
			for eqPos < len(inner) && (inner[eqPos] == ' ' || inner[eqPos] == '\t') {
				eqPos++
			}
		}
		eqLen := 0
		if !incomplete && kEnd > i && eqPos < len(inner) {
			if inner[eqPos] == '=' {
				eqLen = 1
			} else if afterQueryDelim && inner[eqPos] == '\\' {
				if d, prefixKeep, n, ok := matchJSONUnicodeURLSepAt(inner, eqPos, true); ok && d == '=' && prefixKeep == 0 {
					eqLen = n
				}
			}
		}
		if eqLen == 0 {
			i++
			continue
		}
		key := inner[i:kEnd]
		valStart := eqPos + eqLen
		isURLQueryCred := afterQueryDelim && isSensitiveURLQueryParamKey(key)
		isInfluxUserOrPass := false
		isInfluxPass := false
		influxScope := ""
		if afterQueryDelim && !isURLQueryCred {
			influxScope, isInfluxPass, isInfluxUserOrPass = classifyInfluxUserOrPassKey(key)
		}
		isURLQueryCandidate := afterQueryDelim && !isURLQueryCred && !isInfluxUserOrPass
		isMatrixCred := (isURLQueryCred || isInfluxUserOrPass || isURLQueryCandidate) && paramMode == urlParamModeMatrix
		isDirectCredKey := isExplicitStandaloneCredentialLogfmtKey(key) || isURLQueryCred
		isDigestResponseKey := !afterQueryDelim && strings.EqualFold(key, "response") && hasDigestCtx()
		if !isDirectCredKey && !isDigestResponseKey && !isInfluxUserOrPass && !isURLQueryCandidate {
			if hasPercentInInner && isJSONURLQueryScanKey(key) && valStart < len(inner) {
				// Scan standalone percent-encoded URL fields inside JSON "msg"
				// (e.g. `redirect_uri=\"https%3A%2F%2F...%3Faccess_token%3D...\"`).
				switch inner[valStart] {
				case '\\':
					if valStart < unclosedEscQuoteScanAt {
						bs := 0
						for valStart+bs < len(inner) && inner[valStart+bs] == '\\' {
							bs++
						}
						validBS := (!escapedJSON && bs == 1) || (escapedJSON && bs > 1 && isJSONEscapedQuoteBS(bs))
						if validBS && valStart+bs < len(inner) && inner[valStart+bs] == '"' {
							qStart := valStart + bs + 1
							qEnd := len(inner)
							if closeRel := findClosingJSONEscapedQuoteWithBS(inner[qStart:], bs); closeRel >= 0 {
								qEnd = qStart + closeRel
							} else {
								unclosedEscQuoteScanAt = qStart
							}
							if qEnd > qStart && strings.IndexByte(inner[qStart:qEnd], '%') >= 0 {
								appendPercentEncodedInnerURLSpans(inner[qStart:qEnd], baseOff+qStart, 0, allowAmbiguousOpaque, func(s, e int) {
									if !isPosCoveredBySortedMasks(s, enclosingMasks) {
										spans = append(spans, diagSpan{
											start: s,
											end:   e,
											kind:  diagSpanCred,
											repl:  "[REDACTED]",
										})
									}
								})
							}
						}
					}
				case '\'':
					if valStart < unclosedSingleQuoteScanAt {
						qStart := valStart + 1
						qEnd := len(inner)
						if closeRel := strings.IndexByte(inner[qStart:], '\''); closeRel >= 0 {
							qEnd = qStart + closeRel
						} else {
							unclosedSingleQuoteScanAt = qStart
						}
						if qEnd > qStart && strings.IndexByte(inner[qStart:qEnd], '%') >= 0 {
							appendPercentEncodedInnerURLSpans(inner[qStart:qEnd], baseOff+qStart, 0, allowAmbiguousOpaque, func(s, e int) {
								if !isPosCoveredBySortedMasks(s, enclosingMasks) {
									spans = append(spans, diagSpan{
										start: s,
										end:   e,
										kind:  diagSpanCred,
										repl:  "[REDACTED]",
									})
								}
							})
						}
					}
				default:
					if valStart >= lastUnquotedURLScanEnd {
						isJDBCVal := len(inner)-valStart >= 5 && strings.EqualFold(inner[valStart:valStart+5], "jdbc:")
						scanLimit := min(len(inner), valStart+8192)
						valEnd := valStart
						for valEnd < scanLimit {
							c := inner[valEnd]
							if c == ' ' || c == '\t' || c == '"' || c == '\'' || c == '}' || c == ']' {
								break
							}
							if (c == ',' || (c == ';' && !isJDBCVal)) && isJSONMsgUnquotedSepBoundary(inner, valEnd, escapedJSON) {
								break
							}
							if c == '\\' && isEscapedJSONMsgDelim(inner, valEnd, escapedJSON) {
								break
							}
							valEnd++
						}
						if testJSONMsgURLLookaheadScanBytesHook != nil {
							testJSONMsgURLLookaheadScanBytesHook(valEnd - valStart)
						}
						if valEnd == scanLimit && scanLimit < len(inner) {
							lastUnquotedURLScanEnd = valStart + 4096
						} else {
							lastUnquotedURLScanEnd = valEnd
						}
						if valEnd > valStart && strings.IndexByte(inner[valStart:valEnd], '%') >= 0 {
							appendPercentEncodedInnerURLSpans(inner[valStart:valEnd], baseOff+valStart, 0, allowAmbiguousOpaque, func(s, e int) {
								if !isPosCoveredBySortedMasks(s, enclosingMasks) {
									spans = append(spans, diagSpan{
										start: s,
										end:   e,
										kind:  diagSpanCred,
										repl:  "[REDACTED]",
									})
								}
							})
						}
					}
				}
			}
			i = valStart
			continue
		}
		if valStart >= len(inner) {
			break
		}
		if isPosCoveredBySortedMasks(baseOff+valStart, enclosingMasks) {
			i = valStart + 1
			continue
		}
		// Handle [REDACTED] markers, spoofed [REDACTED]... tokens, and single-line bracketed/braced values.
		if inner[valStart] == '[' {
			mLen, genuine, spoofed := classifyRedactedPrefixAt(inner, valStart)
			isAnyURLParam := isURLQueryCred || isInfluxUserOrPass || isURLQueryCandidate
			afterIdx := valStart + mLen
			keptAfterRedacted := false
			if isAnyURLParam && paramMode == urlParamModeQuery && (genuine || spoofed) && afterIdx < len(inner) {
				switch inner[afterIdx] {
				case ';':
					keptAfterRedacted = shouldKeepSemicolonInQueryValue(key, inner[afterIdx+1:])
				case '?':
					keptAfterRedacted = shouldKeepQuestionMarkInQueryValue(key, inner[valStart:afterIdx], inner[afterIdx+1:])
				case '\\':
					if d, prefixKeep, totalLen, ok := matchJSONUnicodeURLSepAt(inner, afterIdx, true); ok && prefixKeep == 0 {
						switch d {
						case ';':
							keptAfterRedacted = shouldKeepSemicolonInQueryValue(key, inner[afterIdx+totalLen:])
						case '?':
							keptAfterRedacted = shouldKeepQuestionMarkInQueryValue(key, inner[valStart:afterIdx], inner[afterIdx+totalLen:])
						}
					}
				}
				if keptAfterRedacted {
					genuine = false
					spoofed = true
				}
			}
			if !keptAfterRedacted && spoofed && (isEscapedJSONMsgDelim(inner, afterIdx, escapedJSON) ||
				(isMatrixCred && afterIdx < len(inner) && inner[afterIdx] == '/') ||
				(isAnyURLParam && afterIdx < len(inner) && (inner[afterIdx] == '&' || inner[afterIdx] == '#' || inner[afterIdx] == '?' || inner[afterIdx] == ';' ||
					func() bool {
						d, prefixKeep, _, ok := matchJSONUnicodeURLSepAt(inner, afterIdx, true)
						return ok && d != '=' && prefixKeep == 0
					}()))) {
				genuine = true
				spoofed = false
			}
			if genuine {
				if isInfluxUserOrPass && !isInfluxPass {
					markInfluxUserScope(influxScope)
				}
				i = afterIdx
				continue
			}
			if spoofed && isDirectCredKey {
				vEnd := afterIdx
				for vEnd < len(inner) {
					c := inner[vEnd]
					if c == ' ' || c == '\t' || c == '&' || c == '#' || c == ')' || c == ']' || c == '}' || c == '"' || c == '\'' {
						break
					}
					if c == '?' && isAnyURLParam && paramMode == urlParamModeQuery {
						if !shouldKeepQuestionMarkInQueryValue(key, inner[valStart:vEnd], inner[vEnd+1:]) {
							break
						}
					}
					if c == ',' && isJSONMsgUnquotedSepBoundary(inner, vEnd, escapedJSON) {
						break
					}
					if c == ';' {
						if isAnyURLParam && paramMode == urlParamModeQuery {
							if !shouldKeepSemicolonInQueryValue(key, inner[vEnd+1:]) {
								break
							}
						} else if isJSONMsgUnquotedSepBoundary(inner, vEnd, escapedJSON) {
							break
						}
					}
					if c == '\\' {
						if isAnyURLParam && paramMode == urlParamModeQuery {
							if d, prefixKeep, totalLen, ok := matchJSONUnicodeURLSepAt(inner, vEnd, true); ok && d != '=' {
								keepSep := false
								switch d {
								case ';':
									keepSep = shouldKeepSemicolonInQueryValue(key, inner[vEnd+totalLen:])
								case '?':
									keepSep = shouldKeepQuestionMarkInQueryValue(key, inner[valStart:vEnd+prefixKeep], inner[vEnd+totalLen:])
								}
								if !keepSep {
									vEnd += prefixKeep
									break
								}
							}
						}
						stopIdx, stop, nextIdx := scanBackslashRunInSpoofedSuffix(inner, vEnd, escapedJSON)
						if stop {
							vEnd = stopIdx
							break
						}
						vEnd = nextIdx
						continue
					}
					vEnd++
				}
				spans = append(spans, diagSpan{
					start: baseOff + valStart,
					end:   baseOff + vEnd,
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				})
				i = max(valStart+1, vEnd)
				continue
			}
		}
		if afterQueryDelim && paramMode == urlParamModeJDBCMatrix {
			vTrimStart, vTrimEnd, nextPos := scanJSONMsgJDBCPropValEnd(inner, valStart, escapedJSON, inSingleQuotedURL, urlOpenParen, urlOpenQuoteBS, isDirectCredKey)
			if vTrimEnd > vTrimStart {
				v := inner[vTrimStart:vTrimEnd]
				if isInfluxUserOrPass && !isInfluxPass {
					markInfluxUserScope(influxScope)
				}
				if v != "[REDACTED]" && v != "[REDACTED_PRIVATE_KEY]" {
					switch {
					case (isDirectCredKey && !isSafeBooleanPasswordMetadataKV(key, v)) || isCredentialShapedURLQueryValue(key, v):
						spans = append(spans, diagSpan{
							start: baseOff + vTrimStart,
							end:   baseOff + vTrimEnd,
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						})
					case isInfluxUserOrPass && isInfluxPass:
						pendingInfluxPasses = append(pendingInfluxPasses, pendingInfluxPass{
							scope: influxScope,
							start: baseOff + vTrimStart,
							end:   baseOff + vTrimEnd,
						})
					}
				}
			}
			i = max(valStart+1, nextPos)
			continue
		}
		// Braced ODBC/JDBC semicolon property value inside JSON string (e.g. `;PWD={my;sec}}ret};`).
		if isDirectCredKey && inner[valStart] == '{' && i > 0 && inner[i-1] == ';' {
			bStart := valStart + 1
			p := bStart
			foundClose := false
			for p < len(inner) {
				if inner[p] == '}' {
					if p+1 < len(inner) && inner[p+1] == '}' {
						p += 2
						continue
					}
					foundClose = true
					break
				}
				if inner[p] == '"' || inner[p] == '\'' || inner[p] == '\r' || inner[p] == '\n' {
					break
				}
				p++
			}
			if foundClose && p > bStart {
				val := inner[bStart:p]
				if val != "[REDACTED]" && val != "[REDACTED_PRIVATE_KEY]" {
					spans = append(spans, diagSpan{
						start: baseOff + bStart,
						end:   baseOff + p,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
				i = p + 1
				continue
			}
		}
		if isDirectCredKey && (inner[valStart] == '{' || inner[valStart] == '[') {
			if inner[valStart] == '[' {
				// Leave JSON auth string arrays (e.g. authorization=["Basic ..."]) to the dedicated auth-array scanner.
				if isHTTPAuthSchemeLogfmtKey(key, false) {
					p := valStart + 1
					for p < len(inner) && (inner[p] == ' ' || inner[p] == '\t') {
						p++
					}
					if p < len(inner) && (inner[p] == '"' || inner[p] == '\\') {
						i = valStart + 1
						continue
					}
				}
			}
			if cEnd, ok := findBalancedJSONMsgContainerEnd(inner, valStart, escapedJSON, &containerFailBudget); ok {
				if cEnd > valStart+2 {
					spans = append(spans, diagSpan{
						start: baseOff + valStart,
						end:   baseOff + cEnd,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
				i = cEnd
				continue
			}
			// Unclosed opener: advance past opener so any immediate token secret still redacts.
			valStart++
			if valStart >= len(inner) {
				break
			}
		}
		// Escaped quoted value inside JSON string (plain JSON: password=\"...\", escaped JSON: password=\\\"...\\\").
		if (isDirectCredKey || isDigestResponseKey) && inner[valStart] == '\\' {
			bs := 0
			for valStart+bs < len(inner) && inner[valStart+bs] == '\\' {
				bs++
			}
			inEsc1 := !escapedJSON && inEscapedQuote1At(valStart)
			if inEsc1 && valStart+bs < len(inner) && inner[valStart+bs] == '"' && isConnStringEscapedQuoteClose(bs, 1) {
				// Empty credential value right before the closing `\"` of an enclosing escaped string.
				i = valStart + bs + 1
				continue
			}
			validBS := (!escapedJSON && (bs == 1 || (inEsc1 && bs > 1 && isJSONEscapedQuoteBS(bs)))) || (escapedJSON && bs > 1 && isJSONEscapedQuoteBS(bs))
			if validBS && valStart+bs < len(inner) && inner[valStart+bs] == '"' {
				qStart := valStart + bs + 1
				var closeRel int
				if i > 0 && inner[i-1] == ';' {
					closeRel = findClosingConnStringEscapedQuoteWithBS(inner[qStart:], bs)
				} else {
					closeRel = findClosingJSONEscapedQuoteWithBS(inner[qStart:], bs)
				}
				if closeRel >= 0 {
					qEnd := qStart + closeRel
					if qEnd > qStart {
						val := inner[qStart:qEnd]
						if val != "[REDACTED]" && val != "[REDACTED_PRIVATE_KEY]" && !isSafeBooleanPasswordMetadataKV(key, val) &&
							(!isDigestResponseKey || isDigestResponseHashValue(val)) {
							spans = append(spans, diagSpan{
								start: baseOff + qStart,
								end:   baseOff + qEnd,
								kind:  diagSpanCred,
								repl:  "[REDACTED]",
							})
						}
					}
					i = qEnd + bs + 1
					continue
				}
				// Unclosed escaped quote: fail closed across qStart..len(inner).
				if len(inner) > qStart {
					val := inner[qStart:]
					if val != "[REDACTED]" && val != "[REDACTED_PRIVATE_KEY]" &&
						(!isDigestResponseKey || isDigestResponseHashValue(val)) {
						spans = append(spans, diagSpan{
							start: baseOff + qStart,
							end:   baseOff + len(inner),
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						})
					}
				}
				break
			}
		}
		// Single-quoted value inside JSON string (e.g. password='MY_SECRET' or password='a\\'b c').
		if (isDirectCredKey || isDigestResponseKey) && inner[valStart] == '\'' {
			qStart := valStart + 1
			closeRel := -1
			for p := qStart; p < len(inner); {
				if inner[p] == '\\' {
					bs := 0
					for p+bs < len(inner) && inner[p+bs] == '\\' {
						bs++
					}
					if p+bs < len(inner) && inner[p+bs] == '\'' {
						// In JSON strings, `\'` or `\\'` (JSON-encoded libpq `\'`) escapes a literal apostrophe
						// unless `\\'` is followed by whitespace/delimiter closing the quoted value.
						after := p + bs + 1
						if bs%2 == 1 || (after < len(inner) && inner[after] != ' ' && inner[after] != '\t' && inner[after] != ';' && inner[after] != ',') {
							p = after
							continue
						}
					}
					p += bs
					continue
				}
				if inner[p] == '\'' {
					if p+1 < len(inner) && inner[p+1] == '\'' {
						p += 2
						continue
					}
					closeRel = p - qStart
					break
				}
				p++
			}
			if closeRel >= 0 {
				qEnd := qStart + closeRel
				if qEnd > qStart {
					val := inner[qStart:qEnd]
					if val != "[REDACTED]" && val != "[REDACTED_PRIVATE_KEY]" && !isSafeBooleanPasswordMetadataKV(key, val) &&
						(!isDigestResponseKey || isDigestResponseHashValue(val)) {
						spans = append(spans, diagSpan{
							start: baseOff + qStart,
							end:   baseOff + qEnd,
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						})
					}
				}
				i = qEnd + 1
				continue
			}
			if len(inner) > qStart {
				val := inner[qStart:]
				if val != "[REDACTED]" && val != "[REDACTED_PRIVATE_KEY]" &&
					(!isDigestResponseKey || isDigestResponseHashValue(val)) {
					spans = append(spans, diagSpan{
						start: baseOff + qStart,
						end:   baseOff + len(inner),
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
			}
			break
		}
		// Unquoted value inside JSON string.
		vEnd := valStart
		if isHTTPAuthSchemeLogfmtKey(key, false) {
			j := valStart
			for j < len(inner) && inner[j] != ' ' && inner[j] != '\t' && inner[j] != '&' && inner[j] != ';' &&
				inner[j] != ',' && inner[j] != ')' && inner[j] != ']' && inner[j] != '}' && inner[j] != '\\' && inner[j] != '"' {
				j++
			}
			firstWord := inner[valStart:j]
			switch {
			case j > valStart && isHTTPAuthSchemeToken(firstWord):
				vEnd, _, _ = scanHTTPAuthSchemePayloadEnd(inner, valStart, j)
			case j > valStart && looksLikeHTTPAuthSchemeWord(firstWord):
				if !isNonAuthSchemeProseWord(strings.ToLower(firstWord)) {
					extEnd, _, extComma, sawAuthParam, tokenCount, _ := scanHTTPAuthSchemePayloadEndWithMeta(inner, valStart, j)
					vEnd = extEnd
					if !sawAuthParam && !extComma && extEnd > j && tokenCount == 1 &&
						!looksLikeColonHTTPAuthSingleTokenPayload(inner, j, extEnd, false) {
						if trailEnd, ok := scanTrailingCredentialAfterSafeAuthToken(inner, extEnd, false); ok {
							vEnd = trailEnd
						}
					}
				} else {
					vEnd = j
					afterWS := j
					for afterWS < len(inner) && (inner[afterWS] == ' ' || inner[afterWS] == '\t') {
						afterWS++
					}
					if afterWS < len(inner) && !startsWithBareHTTPMethodPath(inner, afterWS) {
						if extEnd, _, extComma, sawAuthParam, tokenCount, _ := scanHTTPAuthSchemePayloadEndWithMeta(inner, valStart, j); extEnd > j {
							if sawAuthParam || (tokenCount == 1 && (looksLikeColonHTTPAuthSingleTokenPayload(inner, j, extEnd, false) || !isBenignLogfmtProseSchemeOperand(inner, j, extEnd))) {
								vEnd = extEnd
								if !sawAuthParam && !extComma {
									if fullEnd := extendNonKVTokensToNextLogfmtKV(inner, extEnd); fullEnd > extEnd {
										vEnd = fullEnd
									}
								}
							} else if !sawAuthParam && !extComma && tokenCount == 1 {
								if trailEnd, ok := scanTrailingCredentialAfterSafeAuthToken(inner, extEnd, true); ok {
									vEnd = trailEnd
								}
							}
						}
					}
				}
			default:
				vEnd = j
			}
		} else {
			for vEnd < len(inner) {
				c := inner[vEnd]
				if c == '[' {
					switch {
					case strings.HasPrefix(inner[vEnd:], "[REDACTED_PRIVATE_KEY]"):
						vEnd += len("[REDACTED_PRIVATE_KEY]")
						continue
					case strings.HasPrefix(inner[vEnd:], "[REDACTED]"):
						vEnd += len("[REDACTED]")
						continue
					}
				}
				isAnyURLParam := isURLQueryCred || isInfluxUserOrPass || isURLQueryCandidate
				if c == ' ' || c == '\t' || c == '&' || c == ']' || c == '}' || c == '"' ||
					(c == '\'' && (!isAnyURLParam || inSingleQuotedURL)) ||
					(c == ')' && (!isAnyURLParam || urlOpenParen)) ||
					(isMatrixCred && c == '/') ||
					(isAnyURLParam && (c == '#' || (c == '?' && (paramMode != urlParamModeQuery || !shouldKeepQuestionMarkInQueryValue(key, inner[valStart:vEnd], inner[vEnd+1:]))))) {
					break
				}
				if c == '\\' {
					if isAnyURLParam {
						if d, prefixKeep, totalLen, ok := matchJSONUnicodeURLSepAt(inner, vEnd, true); ok && d != '=' {
							keepSep := false
							if paramMode == urlParamModeQuery {
								switch d {
								case '?':
									keepSep = shouldKeepQuestionMarkInQueryValue(key, inner[valStart:vEnd+prefixKeep], inner[vEnd+totalLen:])
								case ';':
									keepSep = shouldKeepSemicolonInQueryValue(key, inner[vEnd+totalLen:])
								}
							}
							if !keepSep {
								vEnd += prefixKeep
								break
							}
						}
					}
					stopIdx, stop, nextIdx := scanBackslashRunInSpoofedSuffix(inner, vEnd, escapedJSON)
					if stop {
						vEnd = stopIdx
						break
					}
					vEnd = nextIdx
					continue
				}
				if c == ',' && isJSONMsgUnquotedSepBoundary(inner, vEnd, escapedJSON) {
					break
				}
				if c == ';' {
					if isAnyURLParam && paramMode == urlParamModeQuery {
						if !shouldKeepSemicolonInQueryValue(key, inner[vEnd+1:]) {
							break
						}
					} else if isJSONMsgUnquotedSepBoundary(inner, vEnd, escapedJSON) &&
						(!isDirectCredKey || classifyInnerSemiRunAt(i) != semiConnRunDisputedPostAnchor) {
						break
					}
				}
				vEnd++
			}
		}
		if vEnd > valStart {
			val := inner[valStart:vEnd]
			if isInfluxUserOrPass && !isInfluxPass {
				markInfluxUserScope(influxScope)
			}
			if val != "[REDACTED]" && val != "[REDACTED_PRIVATE_KEY]" {
				switch {
				case isInfluxUserOrPass:
					if isCredentialShapedURLQueryValue(key, val) {
						spans = append(spans, diagSpan{
							start: baseOff + valStart,
							end:   baseOff + vEnd,
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						})
					} else {
						if isInfluxPass {
							pendingInfluxPasses = append(pendingInfluxPasses, pendingInfluxPass{
								scope: influxScope,
								start: baseOff + valStart,
								end:   baseOff + vEnd,
							})
						}
						appendPercentEncodedInnerURLSpans(val, baseOff+valStart, 0, allowAmbiguousOpaque, func(s, e int) {
							if !isPosCoveredBySortedMasks(s, enclosingMasks) {
								spans = append(spans, diagSpan{
									start: s,
									end:   e,
									kind:  diagSpanCred,
									repl:  "[REDACTED]",
								})
							}
						})
					}
				case isURLQueryCandidate && !isExplicitStandaloneCredentialLogfmtKey(key):
					if isCredentialShapedURLQueryValue(key, val) {
						spans = append(spans, diagSpan{
							start: baseOff + valStart,
							end:   baseOff + vEnd,
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						})
					} else {
						appendPercentEncodedInnerURLSpans(val, baseOff+valStart, 0, allowAmbiguousOpaque, func(s, e int) {
							if !isPosCoveredBySortedMasks(s, enclosingMasks) {
								spans = append(spans, diagSpan{
									start: s,
									end:   e,
									kind:  diagSpanCred,
									repl:  "[REDACTED]",
								})
							}
						})
					}
				case isDigestResponseKey:
					if isDigestResponseHashValue(val) {
						spans = append(spans, diagSpan{
							start: baseOff + valStart,
							end:   baseOff + vEnd,
							kind:  diagSpanCred,
							repl:  "[REDACTED]",
						})
					}
				case !isExemptNumericTokensCounterCached(line, bareTokensCtx, key, val) && !isSafeBooleanPasswordMetadataKV(key, val):
					spans = append(spans, diagSpan{
						start: baseOff + valStart,
						end:   baseOff + vEnd,
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					})
				}
			}
		}
		i = max(valStart+1, vEnd)
	}
	flushInfluxPair()
	return spans
}

func isJSONURLQueryScanKey(key string) bool {
	low := strings.ToLower(key)
	switch low {
	case "uri", "url", "request_uri", "request-uri", "path", "target",
		"endpoint", "location", "href", "redirect_uri", "redirect-uri",
		"callback_url", "callback-url",
		"dsn", "conn", "connection", "connection_string", "connection-string", "connectionstring", "connectionstrings",
		"conn_str", "conn-str", "connstr", "database_url", "database-url", "databaseurl",
		"db_url", "db-url", "dburl", "db_dsn", "db-dsn", "dbdsn", "odbc", "libpq",
		"http.target", "http.url", "http.uri", "http.request.uri",
		"url.full", "url.original", "url.query", "url.path", "request.uri":
		return true
	}
	if dot := strings.LastIndexByte(low, '.'); dot >= 0 && dot+1 < len(low) {
		switch low[dot+1:] {
		case "uri", "url", "request_uri", "request-uri", "path", "target",
			"endpoint", "location", "href", "redirect_uri", "redirect-uri",
			"callback_url", "callback-url",
			"dsn", "conn", "connection", "connection_string", "connection-string", "connectionstring", "connectionstrings",
			"conn_str", "conn-str", "connstr", "database_url", "database-url", "databaseurl",
			"db_url", "db-url", "dburl", "db_dsn", "db-dsn", "dbdsn":
			return true
		}
	}
	return false
}

func appendJSONStringURLQuerySpans(spans []diagSpan, valSlice string, baseOff int, allowAmbiguousOpaque bool, enclosingMasks []diagSpan) []diagSpan {
	appendSensitiveURLQueryParamSpansFull(valSlice, baseOff, '"', 0, allowAmbiguousOpaque, true, func(s, e int) {
		if !isPosCoveredBySortedMasks(s, enclosingMasks) {
			spans = append(spans, diagSpan{
				start: s,
				end:   e,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
	})
	return spans
}

func isNumericJSONSecretKey(rawKey string) bool {
	if dot := strings.LastIndexByte(rawKey, '.'); dot >= 0 && dot+1 < len(rawKey) {
		rawKey = rawKey[dot+1:]
	}
	if len(rawKey) == 0 {
		return false
	}
	if isNumericJSONSecretKeyLow(strings.ToLower(rawKey)) {
		return true
	}
	// Normalize camelCase / PascalCase / ACRONYMCase (e.g. verificationCode ->
	// verification_code, MFACode -> mfa_code, oauthVerifier -> oauth_verifier,
	// userConfirmationCode -> user_confirmation_code) without heap allocations.
	if len(rawKey) <= 64 {
		var buf [128]byte
		n := 0
		hasBoundary := false
		for i := 0; i < len(rawKey); i++ {
			c := rawKey[i]
			if i > 0 && c >= 'A' && c <= 'Z' {
				prev := rawKey[i-1]
				prevLower := prev >= 'a' && prev <= 'z'
				prevDigit := prev >= '0' && prev <= '9'
				prevUpper := prev >= 'A' && prev <= 'Z'
				nextLower := i+1 < len(rawKey) && rawKey[i+1] >= 'a' && rawKey[i+1] <= 'z'
				isOAuthA := (rawKey[i-1] == 'O' || rawKey[i-1] == 'o') && c == 'A' &&
					(i == 1 || rawKey[i-2] < 'A' || rawKey[i-2] > 'Z') &&
					i-1+5 <= len(rawKey) && strings.EqualFold(rawKey[i-1:i+4], "oauth")
				if !isOAuthA && (prevLower || prevDigit || (prevUpper && nextLower)) {
					buf[n] = '_'
					n++
					hasBoundary = true
				}
			}
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[n] = c
			n++
		}
		if hasBoundary {
			return isNumericJSONSecretKeyLow(string(buf[:n]))
		}
	}
	return false
}

func isNumericJSONSecretKeyLow(keyLow string) bool {
	if dot := strings.LastIndexByte(keyLow, '.'); dot >= 0 && dot+1 < len(keyLow) {
		keyLow = keyLow[dot+1:]
	}
	switch keyLow {
	case "oauth_verifier", "oauth-verifier",
		"code_verifier", "code-verifier",
		"pkce_verifier", "pkce-verifier",
		"confirmation_code", "confirmation-code",
		"confirm_code", "confirm-code",
		"verification_code", "verification-code",
		"verify_code", "verify-code",
		"recovery_code", "recovery-code",
		"reset_code", "reset-code",
		"backup_code", "backup-code",
		"security_code", "security-code",
		"activation_code", "activation-code",
		"challenge_code", "challenge-code",
		"one_time_code", "one-time-code",
		"onetime_code", "onetime-code",
		"otp_code", "otp-code",
		"mfa_code", "mfa-code",
		"totp_code", "totp-code",
		"hotp_code", "hotp-code",
		"pin_code", "pin-code",
		"passcode", "pass_code", "pass-code",
		"auth_code", "auth-code",
		"authorization_code", "authorization-code",
		"oauth_code", "oauth-code",
		"login_code", "login-code",
		"signin_code", "signin-code",
		"signup_code", "signup-code",
		"invite_code", "invite-code",
		"sms_code", "sms-code",
		"email_code", "email-code",
		"2fa_code", "2fa-code",
		"device_code", "device-code",
		"user_code", "user-code",
		"otp", "totp", "hotp", "pin":
		return true
	}
	for _, suf := range []string{
		"_oauth_verifier", "-oauth-verifier",
		"_code_verifier", "-code-verifier",
		"_pkce_verifier", "-pkce-verifier",
		"_confirmation_code", "-confirmation-code",
		"_confirm_code", "-confirm-code",
		"_verification_code", "-verification-code",
		"_verify_code", "-verify-code",
		"_recovery_code", "-recovery-code",
		"_reset_code", "-reset-code",
		"_backup_code", "-backup-code",
		"_security_code", "-security-code",
		"_activation_code", "-activation-code",
		"_challenge_code", "-challenge-code",
		"_one_time_code", "-one-time-code",
		"_otp_code", "-otp-code",
		"_mfa_code", "-mfa-code",
		"_totp_code", "-totp-code",
		"_hotp_code", "-hotp-code",
		"_pin_code", "-pin-code",
		"_passcode", "-passcode",
		"_auth_code", "-auth-code",
		"_authorization_code", "-authorization-code",
		"_oauth_code", "-oauth-code",
		"_login_code", "-login-code",
		"_signin_code", "-signin-code",
		"_signup_code", "-signup-code",
		"_invite_code", "-invite-code",
		"_sms_code", "-sms-code",
		"_email_code", "-email-code",
		"_2fa_code", "-2fa-code",
		"_device_code", "-device-code",
		"_user_code", "-user-code",
		"_otp", "-otp",
	} {
		if strings.HasSuffix(keyLow, suf) {
			return true
		}
	}
	if strings.HasSuffix(keyLow, "_pin") || strings.HasSuffix(keyLow, "-pin") {
		pref := keyLow[:len(keyLow)-4]
		if sep := strings.LastIndexAny(pref, "_-"); sep >= 0 {
			pref = pref[sep+1:]
		}
		return !isBenignPINCompoundPrefix(pref)
	}
	return false
}

// collectJSONNumericSecretSpansInLine masks numeric JSON values for
// verification/confirmation/OTP/OAuth-verifier keys (e.g.
// `{"oauth_verifier":123456}` -> `{"oauth_verifier":"[REDACTED]"}` and escaped
// `\"confirmation_code\":483726` -> `\"confirmation_code\":\"[REDACTED]\"`)
// while keeping output valid JSON.
// collectJSONDigestResponseSpansInLine masks Digest auth `response` hash string
// values in JSON (e.g. `{"authorization":"denied","auth_scheme":"Digest","response":"6629fae4..."}`
// or escaped `\"response\":\"6629fae4...\"`) while preserving HTTP status codes
// (`"response":401`, `"response":"401"`, `"response":"denied"`).
func collectJSONDigestResponseSpansInLine(line string, lineOffset int, enclosingMasks []diagSpan) []diagSpan {
	if strings.IndexByte(line, '"') < 0 || strings.IndexByte(line, ':') < 0 ||
		!containsASCIIFold(line, "response") || !hasLineDigestAuthContext(line) {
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
		minK := max(0, keyInnerEnd-16)
		for kStart > minK {
			b := line[kStart-1]
			if !isASCIIAlnum(b) && b != '_' && b != '-' {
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
		if !strings.EqualFold(line[kStart:keyInnerEnd], "response") {
			continue
		}
		vPos := colonIdx + 1
		for vPos < eol && (line[vPos] == ' ' || line[vPos] == '\t') {
			vPos++
		}
		if vPos >= eol {
			break
		}
		var vStart, vEnd int
		switch {
		case escapedKey && vPos+1 < eol && line[vPos] == '\\' && line[vPos+1] == '"':
			vStart = vPos + 2
			closeRel := findClosingJSONEscapedQuote(line[vStart:eol])
			if closeRel < 0 {
				continue
			}
			vEnd = vStart + closeRel
			pos = vEnd + 2
		case !escapedKey && line[vPos] == '"':
			vStart = vPos + 1
			closeRel := findClosingDoubleQuoteOnLine(line[vStart:eol])
			if closeRel < 0 {
				continue
			}
			vEnd = vStart + closeRel
			pos = vEnd + 1
		default:
			continue
		}
		if vEnd <= vStart || !isDigestResponseHashValue(line[vStart:vEnd]) || isPosCoveredBySortedMasks(lineOffset+vStart, enclosingMasks) {
			continue
		}
		spans = append(spans, diagSpan{
			start: lineOffset + vStart,
			end:   lineOffset + vEnd,
			kind:  diagSpanCred,
			repl:  "[REDACTED]",
		})
	}
	return spans
}
