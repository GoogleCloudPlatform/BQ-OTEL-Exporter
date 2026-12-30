// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"bytes"
	"cmp"
	"slices"
	"strings"
)

// testColonHTTPAuthSchemeScanBytesHook is an optional test-only hook invoked
// with the number of bytes scanned for a candidate scheme in
// collectHTTPAuthSchemeSpanInSubSliceWithMeta. Nil in production.
var testColonHTTPAuthSchemeScanBytesHook func(int)

func collectHTTPAuthSchemeSpanInSubSliceWithMeta(sub string, baseOff int, stopAtKnownScheme bool) (diagSpan, bool, bool) {
	schemeStart := 0
	for schemeStart < len(sub) && (sub[schemeStart] == ' ' || sub[schemeStart] == '\t') {
		schemeStart++
	}
	schemeEnd := schemeStart
	for schemeEnd < len(sub) {
		b := sub[schemeEnd]
		if b == ' ' || b == '\t' || b == ',' || b == '"' || b == '\'' || b == '\\' || b == ';' || isTrailingLineCR(sub, schemeEnd) {
			break
		}
		schemeEnd++
		if schemeEnd-schemeStart > 32 {
			if testColonHTTPAuthSchemeScanBytesHook != nil {
				testColonHTTPAuthSchemeScanBytesHook(schemeEnd)
			}
			return diagSpan{}, false, false
		}
	}
	if testColonHTTPAuthSchemeScanBytesHook != nil {
		testColonHTTPAuthSchemeScanBytesHook(schemeEnd)
	}
	if schemeEnd <= schemeStart {
		return diagSpan{}, false, false
	}
	scheme := sub[schemeStart:schemeEnd]
	if strings.EqualFold(scheme, "bearer") {
		return diagSpan{}, false, false
	}
	isKnownScheme := isHTTPAuthSchemeToken(scheme)
	if !isKnownScheme && !looksLikeHTTPAuthSchemeWord(scheme) {
		return diagSpan{}, false, false
	}
	firstTokEnd := schemeEnd
	if firstTokEnd < len(sub) && sub[firstTokEnd] == ',' {
		firstTokEnd++
	}
	schemeLow := strings.ToLower(scheme)
	vEnd, _, _, sawAuthParam, tokenCount, endedInQuote := scanHTTPAuthSchemePayloadEndWithMetaMode(sub, schemeStart, firstTokEnd, true)
	shouldRedact := vEnd > schemeEnd && shouldRedactColonHTTPAuthPayloadForScheme(sub, schemeLow, schemeEnd, vEnd, isKnownScheme, sawAuthParam, tokenCount)
	if !shouldRedact && !isKnownScheme && vEnd == schemeEnd &&
		(strings.ContainsAny(scheme, "0123456789_=+/.") || hasSecretTokenPrefix(schemeLow)) &&
		looksLikeStrongProseSchemeCredentialToken(scheme) {
		shouldRedact = true
	}
	if !shouldRedact && !isKnownScheme && !sawAuthParam && vEnd > schemeEnd {
		firstTok := strings.TrimSpace(strings.TrimLeft(sub[schemeEnd:vEnd], " \t,"))
		if !stopAtKnownScheme || !isHTTPAuthSchemeToken(firstTok) {
			if trailEnd, ok := scanTrailingCredentialAfterSafeAuthToken(sub, vEnd, isNonAuthSchemeProseWord(schemeLow)); ok {
				vEnd = trailEnd
				shouldRedact = true
			}
		}
	}
	if !shouldRedact {
		return diagSpan{}, false, endedInQuote
	}
	return diagSpan{
		start: baseOff + schemeStart,
		end:   baseOff + vEnd,
		kind:  diagSpanCred,
		repl:  "[REDACTED]",
	}, true, endedInQuote
}

// collectTrailingCommaHTTPAuthSchemeSpans scans additional comma-separated HTTP
// authentication schemes following an already-matched scheme span inside an
// explicit Authorization / Proxy-Authorization header (e.g.
// `Authorization: Basic dTpwdw==, Basic c2Vjb25kOnB3` or
// `Authorization: ApiKey realm="prod", Basic dTpwdw==`), stopping before
// trailing logfmt key=value fields (e.g. `, component=bq`).
func skipLeadingBearerSchemeForCommaContinuation(sub string) (tokStart, tokEnd int, ok bool) {
	pos := 0
	for pos < len(sub) && (sub[pos] == ' ' || sub[pos] == '\t') {
		pos++
	}
	if len(sub)-pos < len("bearer")+1 || !strings.EqualFold(sub[pos:pos+len("bearer")], "bearer") {
		return 0, 0, false
	}
	after := pos + len("bearer")
	if sub[after] != ' ' && sub[after] != '\t' {
		return 0, 0, false
	}
	for after < len(sub) && (sub[after] == ' ' || sub[after] == '\t') {
		after++
	}
	end := scanSingleBearerTokenEnd(sub, after)
	if end <= after {
		return 0, 0, false
	}
	return after, end, true
}

func appendExplicitBearerSpanIfValid(out []diagSpan, sub string, baseOff, tokStart, tokEnd int) []diagSpan {
	if tokEnd > tokStart && isShortExplicitBearerEndTrailer(sub, tokEnd) {
		tok := sub[tokStart:tokEnd]
		if tok != "[REDACTED]" && tok != "[REDACTED_PRIVATE_KEY]" {
			out = append(out, diagSpan{
				start: baseOff + tokStart,
				end:   baseOff + tokEnd,
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			})
		}
	}
	return out
}

func collectTrailingCommaHTTPAuthSchemeSpans(sub string, baseOff, afterFirstEnd int) []diagSpan {
	var out []diagSpan
	cur := afterFirstEnd
	for cur < len(sub) {
		for cur < len(sub) && (sub[cur] == ' ' || sub[cur] == '\t') {
			cur++
		}
		if cur >= len(sub) || sub[cur] != ',' {
			break
		}
		if hasValidLogfmtKeyAfterComma(sub, cur) {
			break
		}
		nextStart := cur + 1
		for nextStart < len(sub) && (sub[nextStart] == ' ' || sub[nextStart] == '\t') {
			nextStart++
		}
		if nextStart >= len(sub) {
			break
		}
		if relTokStart, relTokEnd, isBearer := skipLeadingBearerSchemeForCommaContinuation(sub[nextStart:]); isBearer {
			out = appendExplicitBearerSpanIfValid(out, sub[nextStart:], baseOff+nextStart, relTokStart, relTokEnd)
			cur = nextStart + relTokEnd
			continue
		}
		sp, ok, _ := collectHTTPAuthSchemeSpanInSubSliceWithMeta(sub[nextStart:], baseOff+nextStart, false)
		if !ok {
			break
		}
		out = append(out, sp)
		nextCur := sp.end - baseOff
		if nextCur <= cur {
			break
		}
		cur = nextCur
	}
	return out
}

type deferredColonSpanCursor struct {
	spans []diagSpan
	idx   int
}

func collectColonHTTPAuthSchemeSpansInLine(line string, lineOffset int, enclosingMasks []diagSpan) []diagSpan {
	if strings.IndexByte(line, ':') < 0 {
		return nil
	}
	eol := stripSingleTrailingCR(line, len(line))
	var spans []diagSpan
	var deferredMasks []deferredColonSpanCursor
	usedDeferredMasks := false
	nextCloseParen := -2
	jsonScanState := newColonJSONContainerScanState(eol)
	quoteScanPos := 0
	inOuterDoubleQuote := false
	pos := 0
	for pos < len(line) {
		rel := strings.IndexByte(line[pos:], ':')
		if rel < 0 {
			break
		}
		colonIdx := pos + rel
		pos = colonIdx + 1
		if len(deferredMasks) > 0 {
			absColon := lineOffset + colonIdx
			coveredEnd := -1
			writeIdx := 0
			for i := range deferredMasks {
				c := deferredMasks[i]
				for c.idx < len(c.spans) && c.spans[c.idx].end <= absColon {
					c.idx++
				}
				if c.idx >= len(c.spans) {
					continue
				}
				if sp := c.spans[c.idx]; absColon >= sp.start && absColon < sp.end {
					if endRel := sp.end - lineOffset; endRel > coveredEnd {
						coveredEnd = endRel
					}
				}
				deferredMasks[writeIdx] = c
				writeIdx++
			}
			deferredMasks = deferredMasks[:writeIdx]
			if coveredEnd >= 0 {
				pos = max(pos, coveredEnd)
				continue
			}
		}
		var keyLen int
		directToken := false
		switch {
		case hasSuffixEqualFoldASCII(line, colonIdx, "x-goog-iap-jwt-assertion"):
			keyLen = len("x-goog-iap-jwt-assertion")
			directToken = true
		case hasSuffixEqualFoldASCII(line, colonIdx, "x_goog_iap_jwt_assertion"):
			keyLen = len("x_goog_iap_jwt_assertion")
			directToken = true
		case hasSuffixEqualFoldASCII(line, colonIdx, "iap-jwt-assertion"):
			keyLen = len("iap-jwt-assertion")
			directToken = true
		case hasSuffixEqualFoldASCII(line, colonIdx, "iap_jwt_assertion"):
			keyLen = len("iap_jwt_assertion")
			directToken = true
		case hasSuffixEqualFoldASCII(line, colonIdx, "x-api-key"):
			keyLen = len("x-api-key")
			directToken = true
		case hasSuffixEqualFoldASCII(line, colonIdx, "x_api_key"):
			keyLen = len("x_api_key")
			directToken = true
		case hasSuffixEqualFoldASCII(line, colonIdx, "x-goog-api-key"):
			keyLen = len("x-goog-api-key")
			directToken = true
		case hasSuffixEqualFoldASCII(line, colonIdx, "x_goog_api_key"):
			keyLen = len("x_goog_api_key")
			directToken = true
		case hasSuffixEqualFoldASCII(line, colonIdx, "proxy-authorization"):
			keyLen = len("proxy-authorization")
		case hasSuffixEqualFoldASCII(line, colonIdx, "proxy_authorization"):
			keyLen = len("proxy_authorization")
		case hasSuffixEqualFoldASCII(line, colonIdx, "x-authorization"):
			keyLen = len("x-authorization")
		case hasSuffixEqualFoldASCII(line, colonIdx, "x_authorization"):
			keyLen = len("x_authorization")
		case hasSuffixEqualFoldASCII(line, colonIdx, "authorization"):
			keyLen = len("authorization")
		default:
			continue
		}
		keyStart := colonIdx - keyLen
		if keyStart > 0 {
			prev := line[keyStart-1]
			if isASCIIWordByte(prev) || prev == '-' || prev == '_' {
				continue
			}
		}
		schemeStart := colonIdx + 1
		for schemeStart < len(line) && (line[schemeStart] == ' ' || line[schemeStart] == '\t') {
			schemeStart++
		}
		if directToken {
			quoteScanPos, inOuterDoubleQuote = advanceOuterDoubleQuoteState(line, quoteScanPos, schemeStart, inOuterDoubleQuote)
			multiSpaceAfterColon := schemeStart >= colonIdx+3
			dtSpans, matchedJSONContainer := collectDirectColonAuthTokenSpansAtWithJSONStateMeta(line, lineOffset, schemeStart, enclosingMasks, &nextCloseParen, &jsonScanState, inOuterDoubleQuote, multiSpaceAfterColon)
			if len(dtSpans) > 0 {
				spans = append(spans, dtSpans...)
				if matchedJSONContainer {
					// Keep scanning text before and between sparse JSON container
					// wrapper spans while skipping colons inside already-masked
					// values via deferredMasks.
					deferredMasks = append(deferredMasks, deferredColonSpanCursor{spans: dtSpans})
					usedDeferredMasks = true
				} else {
					pos = max(pos, dtSpans[len(dtSpans)-1].end-lineOffset)
				}
			}
			continue
		}
		if schemeStart >= eol {
			continue
		}
		if isPosCoveredBySortedMasks(lineOffset+schemeStart, enclosingMasks) {
			continue
		}
		// Debug exporter Str(Basic ...) wrapper.
		if strings.HasPrefix(line[schemeStart:], "Str(") {
			innerStart := schemeStart + len("Str(")
			innerEnd := eol
			if closeParen := findNextCloseParenCached(line, innerStart, eol, &nextCloseParen); closeParen >= 0 {
				innerEnd = closeParen
			}
			scanEnd := innerEnd
			sp, ok, endedInQuote := collectHTTPAuthSchemeSpanInSubSliceWithMeta(line[innerStart:innerEnd], lineOffset+innerStart, false)
			if innerEnd < eol && endedInQuote {
				scanEnd = eol
				sp, ok, _ = collectHTTPAuthSchemeSpanInSubSliceWithMeta(line[innerStart:eol], lineOffset+innerStart, false)
			}
			if ok {
				spans = append(spans, sp)
				extra := collectTrailingCommaHTTPAuthSchemeSpans(line[innerStart:scanEnd], lineOffset+innerStart, sp.end-(lineOffset+innerStart))
				if len(extra) > 0 {
					spans = append(spans, extra...)
				}
				pos = max(pos, spans[len(spans)-1].end-lineOffset)
			} else if relTokStart, relTokEnd, isBearer := skipLeadingBearerSchemeForCommaContinuation(line[innerStart:scanEnd]); isBearer {
				beforeCount := len(spans)
				spans = appendExplicitBearerSpanIfValid(spans, line[innerStart:scanEnd], lineOffset+innerStart, relTokStart, relTokEnd)
				extra := collectTrailingCommaHTTPAuthSchemeSpans(line[innerStart:scanEnd], lineOffset+innerStart, relTokEnd)
				if len(extra) > 0 {
					spans = append(spans, extra...)
				}
				if len(spans) > beforeCount {
					pos = max(pos, spans[len(spans)-1].end-lineOffset)
				}
			}
			continue
		}
		// Debug exporter Slice(["Basic ..."]) wrapper.
		if strings.HasPrefix(line[schemeStart:], "Slice([") {
			arrSpans, nextPos := scanAuthArrayNonBearerSpansInSlice(line, lineOffset, schemeStart+len("Slice(["), -1, true)
			if len(arrSpans) > 0 {
				spans = append(spans, arrSpans...)
			}
			pos = max(pos, nextPos)
			continue
		}
		// Go map/gRPC metadata slice dump (e.g. map[authorization:[Basic dTpwdw==]] or authorization:[Basic dTpwdw==]).
		if line[schemeStart] == '[' {
			if strings.HasPrefix(line[schemeStart:], "[REDACTED]") || strings.HasPrefix(line[schemeStart:], "[REDACTED_PRIVATE_KEY]") {
				continue
			}
			innerStart := schemeStart + 1
			for innerStart < eol && (line[innerStart] == ' ' || line[innerStart] == '\t') {
				innerStart++
			}
			if innerStart < eol && line[innerStart] != '"' && line[innerStart] != '\\' && line[innerStart] != ']' {
				closeBracket := innerStart
				inQ := byte(0)
				for closeBracket < eol {
					b := line[closeBracket]
					if inQ != 0 {
						if inQ == '"' && b == '\\' && closeBracket+1 < eol {
							closeBracket += 2
							continue
						}
						if b == inQ {
							inQ = 0
						}
						closeBracket++
						continue
					}
					if b == '"' || b == '\'' {
						inQ = b
						closeBracket++
						continue
					}
					if b == '[' {
						if strings.HasPrefix(line[closeBracket:eol], "[REDACTED_PRIVATE_KEY]") {
							closeBracket += len("[REDACTED_PRIVATE_KEY]")
							continue
						}
						if strings.HasPrefix(line[closeBracket:eol], "[REDACTED]") {
							closeBracket += len("[REDACTED]")
							continue
						}
					}
					if b == ']' {
						break
					}
					closeBracket++
				}
				sub := line[innerStart:closeBracket]
				for cur := 0; cur < len(sub); {
					for cur < len(sub) && (sub[cur] == ' ' || sub[cur] == '\t') {
						cur++
					}
					if cur >= len(sub) {
						break
					}
					if sp, ok, _ := collectHTTPAuthSchemeSpanInSubSliceWithMeta(sub[cur:], lineOffset+innerStart+cur, true); ok {
						spans = append(spans, sp)
						cur = max(cur+1, sp.end-(lineOffset+innerStart))
						continue
					}
					for cur < len(sub) && sub[cur] != ' ' && sub[cur] != '\t' {
						cur++
					}
				}
				pos = max(pos, closeBracket)
			}
			continue
		}
		if sp, ok := collectHTTPAuthSchemeSpanInSubSlice(line[schemeStart:eol], lineOffset+schemeStart); ok {
			spans = append(spans, sp)
			extra := collectTrailingCommaHTTPAuthSchemeSpans(line[schemeStart:eol], lineOffset+schemeStart, sp.end-(lineOffset+schemeStart))
			if len(extra) > 0 {
				spans = append(spans, extra...)
			}
			pos = max(pos, spans[len(spans)-1].end-lineOffset)
		} else if relTokStart, relTokEnd, isBearer := skipLeadingBearerSchemeForCommaContinuation(line[schemeStart:eol]); isBearer {
			beforeCount := len(spans)
			spans = appendExplicitBearerSpanIfValid(spans, line[schemeStart:eol], lineOffset+schemeStart, relTokStart, relTokEnd)
			extra := collectTrailingCommaHTTPAuthSchemeSpans(line[schemeStart:eol], lineOffset+schemeStart, relTokEnd)
			if len(extra) > 0 {
				spans = append(spans, extra...)
			}
			if len(spans) > beforeCount {
				pos = max(pos, spans[len(spans)-1].end-lineOffset)
			}
		}
	}
	if usedDeferredMasks && len(spans) > 1 {
		needsSort := false
		for i := 1; i < len(spans); i++ {
			if spans[i].start < spans[i-1].end {
				needsSort = true
				break
			}
		}
		if needsSort {
			spans = sortAndMergeOverlappingSpans(spans)
		}
	}
	return spans
}

// isPlainLowercaseProseWord reports whether tok is in the closed allowlist of
// plain lowercase diagnostic words permitted in unmasked authorization-denial
// prose. Unknown words fail closed by default; add new benign words as needed.
func isPlainLowercaseProseWord(tok string) bool {
	switch tok {
	case "user", "actor", "caller", "client", "subject", "principal", "account",
		"request", "action", "access", "permission", "permissions",
		"scope", "scopes", "role", "roles", "policy", "policies", "binding", "bindings",
		"not", "no", "is", "was", "are", "be", "to", "for", "by", "from",
		"on", "in", "of", "with", "without", "via", "as", "at", "or", "and", "the", "a", "an",
		"because", "due", "that", "this", "when", "while", "after", "before", "during",
		"under", "over", "into", "onto", "out", "off", "up", "down",
		"missing", "required", "insufficient", "invalid", "expired", "revoked",
		"disabled", "blocked", "denied", "rejected", "refused", "forbidden",
		"unauthorized", "unauthenticated", "permitted", "allowed", "granted",
		"matched", "found", "present", "provided", "given", "verified", "valid",
		"failed", "failure", "error", "reason", "status", "code", "check", "checks", "rule",
		"resource", "endpoint", "method", "operation", "project", "dataset", "table",
		"bigquery", "service", "services", "iam", "gcp", "api", "rpc", "grpc", "http",
		"server", "backend", "collector", "exporter", "pipeline", "context", "identity",
		"member", "group", "org", "organization", "folder", "bucket", "object",
		"topic", "subscription", "location", "region", "zone", "quota", "limit", "rate",
		"timeout", "unavailable", "internal", "unknown", "already", "exists", "empty",
		"malformed", "mismatch", "unsupported", "deprecated",
		"job", "query", "read", "write", "create", "update", "delete", "list", "get",
		"use", "using", "accessing", "key", "keys",
		"run", "call", "invoke", "connect", "stream", "export", "ingest", "storage",
		"returned", "return", "returns", "received", "exceeded",
		"lacks", "has", "have", "does", "did", "cannot", "can", "must", "should", "may", "unable":
		return true
	default:
		return false
	}
}

func isSafeStatusOrRetryDigits(s string) bool {
	if len(s) == 0 || !isAllASCIIDigitsStr(s) {
		return false
	}
	if len(s) > 1 && s[0] == '0' {
		return false
	}
	return len(s) <= 2 || (len(s) == 3 && s[0] >= '1' && s[0] <= '5')
}

func isSafeAuthDenialProseToken(tok string) bool {
	if isPlainLowercaseProseWord(tok) {
		return true
	}
	switch tok {
	case "IAM", "GCP", "API", "RPC", "GRPC", "HTTP", "HTTPS", "SQL", "RBAC", "ACL", "BQ":
		return true
	}
	return isSafeStatusOrRetryDigits(tok)
}

func hasFollowingPlainLowercaseProseWord(line string, after int) bool {
	p := after
	for p < len(line) && (line[p] == ' ' || line[p] == '\t') {
		p++
	}
	if p == after || p >= len(line) || isTrailingLineCR(line, p) {
		return false
	}
	if looksLikeFollowingLogfmtKV(line, p) || startsWithBareHTTPMethodPath(line, p) {
		return false
	}
	end := p
	for end < len(line) && line[end] != ' ' && line[end] != '\t' && line[end] != '"' && line[end] != '\'' &&
		line[end] != '\\' && line[end] != ')' && line[end] != '}' && line[end] != ']' && !isTrailingLineCR(line, end) {
		end++
	}
	if end <= p || line[end-1] == ':' {
		return false
	}
	return isSafeAuthDenialProseToken(strings.TrimRight(line[p:end], ".,;!?"))
}

func isAuthDenialResourceNounLow(low string) bool {
	switch low {
	case "project", "dataset", "table", "bucket", "topic", "subscription",
		"service", "cluster", "instance", "region", "zone", "folder",
		"org", "organization", "pipeline", "collector", "exporter",
		"role", "policy":
		return true
	default:
		return false
	}
}

func isSafeAuthDenialResourceID(tok string) bool {
	if !strings.ContainsAny(tok, "-_") || !isSafeShortLowercaseIdentifier(tok) {
		return false
	}
	for i := 0; i < len(tok); {
		for i < len(tok) && (tok[i] == '-' || tok[i] == '_' || tok[i] == '.') {
			i++
		}
		if i >= len(tok) {
			break
		}
		j := i
		digits := 0
		letters := 0
		for j < len(tok) && tok[j] != '-' && tok[j] != '_' && tok[j] != '.' {
			if tok[j] >= '0' && tok[j] <= '9' {
				digits++
			} else if tok[j] >= 'a' && tok[j] <= 'z' {
				letters++
			}
			j++
		}
		part := tok[i:j]
		if len(part) >= 8 && isLowerHexToken(part) {
			return false
		}
		if len(part) >= 6 && digits == len(part) {
			return false
		}
		if len(part) >= 6 && digits >= 4 && letters > 0 {
			return false
		}
		if part == "tok" || part == "key" || part == "otp" || part == "pin" || part == "jwt" || part == "pat" {
			return false
		}
		i = j
	}
	return true
}

func allRemainingNonKVTokensPlainProse(s string, start int) bool {
	return allRemainingNonKVTokensPlainProseWithPrev(s, start, "")
}

func allRemainingNonKVTokensPlainProseWithPrev(s string, start int, prevWordLow string) bool {
	pos := start
	for pos < len(s) {
		for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
			pos++
		}
		if pos >= len(s) || isTrailingLineCR(s, pos) {
			return true
		}
		b := s[pos]
		if b == '"' || b == '\'' || b == '\\' || b == ')' || b == '}' || b == ']' {
			return true
		}
		if b == '(' {
			if nextPos, ok := matchBenignParenthesizedAuthProseKV(s, pos); ok {
				pos = nextPos
				prevWordLow = ""
				continue
			}
			return false
		}
		if looksLikeFollowingLogfmtKV(s, pos) || startsWithBareHTTPMethodPath(s, pos) {
			return true
		}
		tokEnd := pos
		for tokEnd < len(s) {
			c := s[tokEnd]
			if c == ' ' || c == '\t' || c == '"' || c == '\'' || c == '\\' ||
				c == ')' || c == '}' || c == ']' || isTrailingLineCR(s, tokEnd) {
				break
			}
			if c == ',' || c == ';' {
				after := tokEnd + 1
				for after < len(s) && (s[after] == ' ' || s[after] == '\t') {
					after++
				}
				if after >= len(s) || isTrailingLineCR(s, after) ||
					looksLikeFollowingLogfmtKV(s, after) || startsWithBareHTTPMethodPath(s, after) {
					break
				}
				// Comma/semicolon before another bare word: evaluate the token before
				// the separator and keep scanning the token after it.
				if tokEnd == pos {
					return false
				}
				tokEnd++
				break
			}
			tokEnd++
		}
		if tokEnd <= pos {
			return false
		}
		if s[tokEnd-1] == ':' {
			return true
		}
		tok := strings.TrimRight(s[pos:tokEnd], ".,;!?")
		if tok == "" {
			return false
		}
		isSafeResourceID := isAuthDenialResourceNounLow(prevWordLow) && isSafeAuthDenialResourceID(tok)
		if !isSafeAuthDenialProseToken(tok) &&
			!isSafeResourceID &&
			!isVersionedServiceIdentifier(tok) &&
			!isDiagnosticEndpointOrAddrPort(tok) &&
			!isBenignSingleHTTPURLToken(tok) {
			return false
		}
		prevWordLow = strings.ToLower(tok)
		pos = tokEnd
	}
	return true
}

func isBenignLogfmtProseSchemeOperand(line string, start, end int) bool {
	tok := strings.TrimRight(strings.TrimSpace(strings.TrimLeft(line[start:end], " \t,")), ".,;!?")
	if tok == "" {
		return true
	}
	if _, quoted := unwrapHTTPAuthQuoteToken(tok); quoted {
		return false
	}
	low := strings.ToLower(tok)
	if isSafeAuthDenialProseToken(tok) && hasFollowingPlainLowercaseProseWord(line, end) {
		return allRemainingNonKVTokensPlainProseWithPrev(line, end, low)
	}
	if isSafeUnknownSchemeStatusOrProseToken(low) || isNonAuthSchemeProseWord(low) {
		return allRemainingNonKVTokensPlainProseWithPrev(line, end, low)
	}
	return isVersionedServiceIdentifier(tok) || isDiagnosticEndpointOrAddrPort(tok) || isBenignSingleHTTPURLToken(tok)
}

func scanLogfmtUnquotedFieldEnd(line, key string, valStart int, credContext bool) (vEnd, nextIdx int, commaConsumed bool) {
	var flags logfmtKeyClassFlags
	if isExplicitStandaloneCredentialLogfmtKey(key) {
		flags |= logfmtKeyExplicitCred
	}
	if credContext && isCredentialBearingLogfmtKey(key) {
		flags |= logfmtKeyCredBearing
	}
	if isStructuredCommaUnquotedLogfmtKey(key) {
		flags |= logfmtKeyStructuredComma
	}
	if isHTTPAuthSchemeLogfmtKey(key, credContext) {
		flags |= logfmtKeyHTTPAuthScheme
	}
	return scanLogfmtUnquotedFieldEndWithFlags(line, valStart, flags)
}

func isBareHTTPMethodToken(tok string) bool {
	switch tok {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}

func startsWithBareHTTPMethodPath(s string, pos int) bool {
	if pos >= len(s) {
		return false
	}
	end := pos
	limit := min(len(s), pos+8)
	for end < limit && s[end] >= 'A' && s[end] <= 'Z' {
		end++
	}
	if end <= pos || !isBareHTTPMethodToken(s[pos:end]) {
		return false
	}
	ws := end
	for ws < len(s) && (s[ws] == ' ' || s[ws] == '\t') {
		ws++
	}
	return ws > end && ws < len(s) && (s[ws] == '/' || hasHTTPURLPrefixFold(s[ws:]))
}

func classifyBareHTTPStatusAfterTarget(line string, targetEnd int) (isAuthStatus, isExplicitNonAuthStatus bool) {
	p := targetEnd
	for p < len(line) && (line[p] == ' ' || line[p] == '\t') {
		p++
	}
	if p == targetEnd || p >= len(line) {
		return false, false
	}
	// Skip optional HTTP version token (e.g. "HTTP/1.1", "HTTP/2").
	if p+5 <= len(line) && strings.EqualFold(line[p:p+5], "HTTP/") {
		vEnd := p + 5
		for vEnd < len(line) && line[vEnd] != ' ' && line[vEnd] != '\t' && line[vEnd] != '\r' && line[vEnd] != '\n' {
			vEnd++
		}
		wsStart := vEnd
		for vEnd < len(line) && (line[vEnd] == ' ' || line[vEnd] == '\t') {
			vEnd++
		}
		if vEnd == wsStart || vEnd >= len(line) {
			return false, false
		}
		p = vEnd
	}
	if p+3 > len(line) {
		return false, false
	}
	if p+3 < len(line) && isASCIIAlnum(line[p+3]) {
		return false, false
	}
	switch line[p : p+3] {
	case "401", "403":
		return true, false
	case "200", "201", "202", "204", "304", "404":
		return false, true
	default:
		return false, false
	}
}

func appendBareHTTPRequestTargetSpans(line string, lineOffset int, blockedMasks []diagSpan, appendSpan func(start, end int)) {
	if strings.IndexByte(line, '/') < 0 {
		return
	}
	lineAuthCtx := int8(0)
	hasLineAuthCtx := func() bool {
		if lineAuthCtx == 0 {
			if hasLineAuthOrCapabilityContext(line) {
				lineAuthCtx = 2
			} else {
				lineAuthCtx = 1
			}
		}
		return lineAuthCtx == 2
	}
	for pos := 0; pos < len(line); {
		rel := strings.IndexByte(line[pos:], '/')
		if rel < 0 {
			break
		}
		slashIdx := pos + rel
		pos = slashIdx + 1
		targetStart := -1
		switch {
		case slashIdx > 0 && (line[slashIdx-1] == ' ' || line[slashIdx-1] == '\t'):
			targetStart = slashIdx
		case slashIdx >= 5 && line[slashIdx-1] == ':' && slashIdx+1 < len(line) && line[slashIdx+1] == '/':
			schemeStart := -1
			if slashIdx >= 6 && strings.EqualFold(line[slashIdx-6:slashIdx+2], "https://") {
				schemeStart = slashIdx - 6
			} else if strings.EqualFold(line[slashIdx-5:slashIdx+2], "http://") {
				schemeStart = slashIdx - 5
			}
			if schemeStart > 0 && (line[schemeStart-1] == ' ' || line[schemeStart-1] == '\t') {
				targetStart = schemeStart
			}
		}
		if targetStart < 0 {
			continue
		}
		mEnd := targetStart - 1
		for mEnd > 0 && (line[mEnd-1] == ' ' || line[mEnd-1] == '\t') {
			mEnd--
		}
		mStart := mEnd
		minStart := max(0, mEnd-8)
		for mStart > minStart && line[mStart-1] >= 'A' && line[mStart-1] <= 'Z' {
			mStart--
		}
		if mEnd <= mStart || !isBareHTTPMethodToken(line[mStart:mEnd]) {
			continue
		}
		if mStart > 0 {
			prev := line[mStart-1]
			if prev != ' ' && prev != '\t' && prev != '"' && prev != '\'' &&
				prev != '(' && prev != '[' && prev != ':' && prev != ',' && prev != ';' && prev != '\\' {
				continue
			}
		}
		isAbsURL := targetStart < slashIdx
		authStart := slashIdx + 2
		inAuthority := isAbsURL
		bracketDepth := 0
		targetEnd := targetStart
		for targetEnd < len(line) {
			c := line[targetEnd]
			if c == '[' {
				switch {
				case strings.HasPrefix(line[targetEnd:], "[REDACTED_PRIVATE_KEY]"):
					targetEnd += len("[REDACTED_PRIVATE_KEY]")
					continue
				case strings.HasPrefix(line[targetEnd:], "[REDACTED]"):
					targetEnd += len("[REDACTED]")
					continue
				default:
					bracketDepth++
					targetEnd++
					continue
				}
			}
			if c == ']' {
				if bracketDepth > 0 {
					bracketDepth--
					targetEnd++
					continue
				}
				break
			}
			if inAuthority && targetEnd >= authStart && (c == '/' || c == '?' || c == '#') {
				inAuthority = false
				bracketDepth = 0
			}
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '"' || c == '\'' ||
				c == ')' || c == '}' {
				break
			}
			if c == '\\' {
				bs := 0
				for targetEnd+bs < len(line) && line[targetEnd+bs] == '\\' {
					bs++
				}
				if targetEnd+bs < len(line) {
					next := line[targetEnd+bs]
					if next == '"' || (bs%2 == 1 && (next == 'n' || next == 'r' || next == 't')) {
						break
					}
					if bs%2 == 1 && (next == 'u' || next == 'U') {
						targetEnd += bs + 1
						continue
					}
				}
				targetEnd += bs
				continue
			}
			targetEnd++
		}
		if targetEnd > targetStart {
			isAuthStatus, isExplicitNonAuthStatus := classifyBareHTTPStatusAfterTarget(line, targetEnd)
			allowAmbiguousOpaque := isAuthStatus || hasLineAuthCtx()
			exemptNonAuthBenignID := isExplicitNonAuthStatus && !isAuthStatus
			appendSensitiveURLQueryParamSpansWithExempt(line[targetStart:targetEnd], lineOffset+targetStart, 0, 0, allowAmbiguousOpaque, false, exemptNonAuthBenignID, blockedMasks, appendSpan)
			pos = targetEnd
		}
	}
}

func isPureTitlecaseASCIIWord(s string) bool {
	if len(s) < 2 || s[0] < 'A' || s[0] > 'Z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

// isBenignTitlecaseBasicWordLow reports whether low is in the closed allowlist
// of benign prose nouns allowed after "Basic " in Titlecase diagnostic text
// (for example, "Basic Authentication"). Unknown words fail closed by default;
// add new benign nouns here as needed.
func isBenignTitlecaseBasicWordLow(low string) bool {
	switch low {
	case "authentication", "authorization", "overview", "settings", "configuration",
		"documentation", "example", "examples", "usage", "guide", "setup", "mode",
		"profile", "details", "info", "information", "summary", "status", "schema",
		"format", "header", "headers", "scheme", "options", "parameters", "properties",
		"fields", "metrics", "logging", "tracing", "monitoring", "diagnostics",
		"troubleshooting", "reference", "concepts", "introduction", "quickstart",
		"tutorial", "architecture", "components", "features", "security", "permissions",
		"defaults", "support", "validation", "testing", "benchmark", "checks", "rules",
		"policy", "policies", "workflow", "pipeline", "collector", "exporter",
		"client", "server", "service", "endpoint", "access", "control", "controls",
		"handling", "parsing", "filtering", "routing", "redaction", "masking",
		"sanitization", "telemetry", "analytics", "dashboard", "dashboards",
		"report", "reports", "audit", "auditing", "compliance", "governance",
		"operations", "maintenance", "deployment", "installation", "upgrade",
		"migration", "release", "releases", "version", "versions":
		return true
	default:
		return false
	}
}

func isBareDebugAuthSchemeCredentialToken(schemeLow, tok string) bool {
	if tok == "" || tok == "[REDACTED]" || tok == "[REDACTED_PRIVATE_KEY]" {
		return false
	}
	tokLow := strings.ToLower(tok)
	if isPureTitlecaseASCIIWord(tok) {
		return !isBenignTitlecaseBasicWordLow(tokLow)
	}
	if isSafeHTTPAuthSingleTokenProseWord(tokLow) || isNonAuthSchemeProseWord(tokLow) {
		return false
	}
	if looksLikeStrongProseSchemeCredentialToken(tok) {
		return true
	}
	if schemeLow == "basic" && len(tok) >= 8 {
		hasUpper, hasLower, hasDigit, hasSym := false, false, false, false
		hasInternalUpper := false
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			switch {
			case c >= 'A' && c <= 'Z':
				hasUpper = true
				if i > 0 {
					hasInternalUpper = true
				}
			case c >= 'a' && c <= 'z':
				hasLower = true
			case c >= '0' && c <= '9':
				hasDigit = true
			case c == '=' || c == '+' || c == '/' || c == '-' || c == '_' || c == ':':
				hasSym = true
			default:
				return false
			}
		}
		return (hasInternalUpper && hasLower) || (hasDigit && (hasUpper || hasLower)) || hasSym || (hasUpper && !hasLower && len(tok) >= 12)
	}
	return false
}

func matchBareDebugAuthSchemeSpans(inner string, baseOff int) []diagSpan {
	schemeStart := 0
	for schemeStart < len(inner) && (inner[schemeStart] == ' ' || inner[schemeStart] == '\t') {
		schemeStart++
	}
	schemeEnd := schemeStart
	for schemeEnd < len(inner) {
		b := inner[schemeEnd]
		if b == ' ' || b == '\t' || b == ',' || b == '"' || b == '\'' || b == '\\' || b == ';' || isTrailingLineCR(inner, schemeEnd) {
			break
		}
		schemeEnd++
		if schemeEnd-schemeStart > 32 {
			return nil
		}
	}
	if schemeEnd <= schemeStart {
		return nil
	}
	scheme := inner[schemeStart:schemeEnd]
	if !isHTTPAuthSchemeToken(scheme) {
		return nil
	}
	schemeLow := strings.ToLower(scheme)
	if schemeLow == "bearer" {
		relTokStart, relTokEnd, isBearer := skipLeadingBearerSchemeForCommaContinuation(inner[schemeStart:])
		if !isBearer || relTokEnd <= relTokStart {
			return nil
		}
		tok := inner[schemeStart+relTokStart : schemeStart+relTokEnd]
		if !isBareDebugAuthSchemeCredentialToken(schemeLow, tok) {
			return nil
		}
		var out []diagSpan
		out = appendExplicitBearerSpanIfValid(out, inner[schemeStart:], baseOff+schemeStart, relTokStart, relTokEnd)
		if len(out) > 0 {
			extra := collectTrailingCommaHTTPAuthSchemeSpans(inner[schemeStart:], baseOff+schemeStart, relTokEnd)
			if len(extra) > 0 {
				out = append(out, extra...)
			}
		}
		return out
	}
	firstTokEnd := schemeEnd
	if firstTokEnd < len(inner) && inner[firstTokEnd] == ',' {
		firstTokEnd++
	}
	vEnd, _, _, sawAuthParam, tokenCount, _ := scanHTTPAuthSchemePayloadEndWithMetaMode(inner, schemeStart, firstTokEnd, true)
	if vEnd <= schemeEnd {
		return nil
	}
	shouldRedact := sawAuthParam
	if !shouldRedact && tokenCount == 1 {
		tok := strings.TrimSpace(strings.TrimLeft(inner[schemeEnd:vEnd], " \t,"))
		shouldRedact = isBareDebugAuthSchemeCredentialToken(schemeLow, tok)
	}
	if !shouldRedact {
		return nil
	}
	out := []diagSpan{{
		start: baseOff + schemeStart,
		end:   baseOff + vEnd,
		kind:  diagSpanCred,
		repl:  "[REDACTED]",
	}}
	extra := collectTrailingCommaHTTPAuthSchemeSpans(inner, baseOff, vEnd)
	if len(extra) > 0 {
		out = append(out, extra...)
	}
	return out
}

func collectBareDebugAuthWrapperSpansInLine(line string, lineOffset int, enclosingMasks []diagSpan) []diagSpan {
	if !strings.Contains(line, "Str(") && !strings.Contains(line, "Slice([") {
		return nil
	}
	eol := stripSingleTrailingCR(line, len(line))
	var spans []diagSpan
	nextCloseParen := -2
	nextStrIdx := -1
	nextSliceIdx := -1
	for pos := 0; pos < eol; {
		if nextStrIdx < pos {
			if rel := strings.Index(line[pos:eol], "Str("); rel >= 0 {
				nextStrIdx = pos + rel
			} else {
				nextStrIdx = eol
			}
		}
		if nextSliceIdx < pos {
			if rel := strings.Index(line[pos:eol], "Slice(["); rel >= 0 {
				nextSliceIdx = pos + rel
			} else {
				nextSliceIdx = eol
			}
		}
		if nextStrIdx >= eol && nextSliceIdx >= eol {
			break
		}
		isSlice := false
		idx := nextStrIdx
		if nextSliceIdx < nextStrIdx {
			idx = nextSliceIdx
			isSlice = true
		}
		if idx > 0 && (isASCIIAlnum(line[idx-1]) || line[idx-1] == '_') {
			pos = idx + 1
			continue
		}
		if isPosCoveredBySortedMasks(lineOffset+idx, enclosingMasks) {
			if isSlice {
				pos = idx + len("Slice([")
			} else {
				pos = idx + len("Str(")
			}
			continue
		}
		if !isSlice {
			innerStart := idx + len("Str(")
			innerEnd := eol
			if nextCloseParen == -2 || (nextCloseParen >= 0 && nextCloseParen < innerStart) {
				if rel := strings.IndexByte(line[innerStart:eol], ')'); rel >= 0 {
					nextCloseParen = innerStart + rel
				} else {
					nextCloseParen = -1
				}
			}
			if nextCloseParen >= innerStart {
				innerEnd = nextCloseParen
			}
			// Advance nextStrIdx monotonically past innerStart so repeated unclosed
			// Str( openers stay strictly O(N) without rescanning for absent Slice([.
			if rel := strings.Index(line[innerStart:eol], "Str("); rel >= 0 {
				nextStrIdx = innerStart + rel
			} else {
				nextStrIdx = eol
			}
			if nextStrIdx < innerEnd {
				innerEnd = nextStrIdx
			}
			if nextSliceIdx < innerEnd {
				innerEnd = nextSliceIdx
			}
			if sp := matchBareDebugAuthSchemeSpans(line[innerStart:innerEnd], lineOffset+innerStart); len(sp) > 0 {
				for _, s := range sp {
					if !isPosCoveredBySortedMasks(s.start, enclosingMasks) {
						spans = append(spans, s)
					}
				}
				pos = max(innerStart, sp[len(sp)-1].end-lineOffset)
			} else {
				pos = innerStart
			}
			continue
		}
		// Scan quoted elements inside bare Slice([...]) in strictly O(N).
		cur := idx + len("Slice([")
		expectedQuoteBS := -1
		for cur < eol {
			for cur < eol && (line[cur] == ' ' || line[cur] == '\t' || line[cur] == ',') {
				cur++
			}
			if cur >= eol {
				break
			}
			if line[cur] == ']' {
				cur++
				break
			}
			bs := 0
			for cur+bs < eol && line[cur+bs] == '\\' {
				bs++
			}
			if cur+bs >= eol || line[cur+bs] != '"' {
				break
			}
			if bs > 0 && !isJSONEscapedQuoteBS(bs) {
				break
			}
			if expectedQuoteBS == -1 {
				expectedQuoteBS = bs
			} else if !authArrayQuoteMatches(expectedQuoteBS, bs) {
				break
			}
			valStart := cur + bs + 1
			valEnd := eol
			nextCur := eol
			if bs == 0 {
				if closeRel := findClosingDoubleQuoteOnLine(line[valStart:eol]); closeRel >= 0 {
					valEnd = valStart + closeRel
					nextCur = valEnd + 1
				}
			} else if closeRel := findClosingJSONEscapedQuoteWithBS(line[valStart:eol], bs); closeRel >= 0 {
				valEnd = valStart + closeRel
				nextCur = valEnd + bs + 1
			}
			if valEnd > valStart {
				if sp := matchBareDebugAuthSchemeSpans(line[valStart:valEnd], lineOffset+valStart); len(sp) > 0 {
					for _, s := range sp {
						if !isPosCoveredBySortedMasks(s.start, enclosingMasks) {
							spans = append(spans, s)
						}
					}
				}
			}
			cur = nextCur
		}
		pos = max(idx+len("Slice(["), cur)
	}
	return spans
}

func extendNonKVTokensToNextLogfmtKV(s string, start int) int {
	end := start
	pos := start
	sawNonProseAhead := false
	for pos < len(s) {
		wsStart := pos
		for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
			pos++
		}
		if pos == wsStart || pos >= len(s) || isTrailingLineCR(s, pos) {
			break
		}
		b := s[pos]
		if b == '"' || b == '\'' || b == '\\' || b == ')' || b == '}' || b == ']' || b == ';' || b == ',' {
			break
		}
		if looksLikeFollowingLogfmtKV(s, pos) || startsWithBareHTTPMethodPath(s, pos) {
			break
		}
		tokEnd := pos
		stoppedAtDelim := false
		for tokEnd < len(s) {
			c := s[tokEnd]
			if c == ' ' || c == '\t' || c == '"' || c == '\'' || c == '\\' ||
				c == ')' || c == '}' || c == ']' || isTrailingLineCR(s, tokEnd) {
				break
			}
			if c == ',' || c == ';' {
				after := tokEnd + 1
				for after < len(s) && (s[after] == ' ' || s[after] == '\t') {
					after++
				}
				if after >= len(s) || isTrailingLineCR(s, after) ||
					looksLikeFollowingLogfmtKV(s, after) || startsWithBareHTTPMethodPath(s, after) {
					stoppedAtDelim = true
					break
				}
			}
			tokEnd++
		}
		if tokEnd <= pos {
			break
		}
		// Stop before a subsequent HTTP header label (e.g. "User-Agent: otelcol").
		if s[tokEnd-1] == ':' {
			break
		}
		tok := s[pos:tokEnd]
		if !sawNonProseAhead && isSafeAuthDenialProseToken(strings.TrimRight(tok, ".,;!?")) {
			if allRemainingNonKVTokensPlainProse(s, pos) {
				break
			}
			sawNonProseAhead = true
		}
		end = tokEnd
		pos = tokEnd
		if stoppedAtDelim {
			break
		}
	}
	return end
}

func scanLogfmtUnquotedFieldEndWithFlags(line string, valStart int, keyFlags logfmtKeyClassFlags) (vEnd, nextIdx int, commaConsumed bool) {
	keyStart := valStart
	if valStart > 0 && line[valStart-1] == '=' {
		k := valStart - 1
		for k > 0 {
			b := line[k-1]
			if !isASCIIAlnum(b) && b != '_' && b != '-' && b != '.' {
				break
			}
			k--
		}
		if k < valStart-1 {
			keyStart = k
		}
	}
	return scanLogfmtUnquotedFieldEndWithFlagsAndAnchor(line, keyStart, valStart, keyFlags, nil)
}

func scanLogfmtUnquotedFieldEndWithFlagsAndAnchor(line string, keyStart, valStart int, keyFlags logfmtKeyClassFlags, st *logfmtCredEvalState) (vEnd, nextIdx int, commaConsumed bool) {
	if isDataURIPrefix(line[valStart:]) {
		return scanDataURITokenEnd(line, valStart)
	}
	if st == nil {
		localState := logfmtCredEvalState{line: line}
		st = &localState
	}
	credKey := keyFlags&(logfmtKeyExplicitCred|logfmtKeyCredBearing) != 0
	suppressInternalSplit := keyFlags&logfmtKeyStructuredComma != 0
	seenEq := false
	seenSchemeSep := false
	lastComma := -1
	j := valStart
	for j < len(line) && line[j] != ' ' && line[j] != '\t' && !isTrailingLineCR(line, j) {
		switch line[j] {
		case ':':
			if isJDBCColonPrefixAt(line, j) {
				seenSchemeSep = true
			}
		case '/':
			if j >= valStart+2 && line[j-2] == ':' && line[j-1] == '/' {
				seenSchemeSep = true
			}
		case '=':
			if j > valStart {
				seenEq = true
			}
		case ',':
			lastComma = j
			if !suppressInternalSplit && (!credKey || !seenEq || (j > valStart && line[j-1] == '=')) {
				if hasValidLogfmtKeyAfterComma(line, j) {
					return j, j + 1, true
				}
			}
		case ';':
			if !suppressInternalSplit && !seenSchemeSep {
				restStart := j + 1
				for restStart < len(line) && (line[restStart] == ' ' || line[restStart] == '\t') {
					restStart++
				}
				if !credKey {
					if k2, _ := scanLogfmtKeyEnd(line, restStart, len(line)); k2 > restStart && k2 < len(line) && line[k2] == '=' &&
						!isTrailingBase64PaddingEqAt(line, k2) && isExplicitStandaloneCredentialLogfmtKey(line[restStart:k2]) {
						return j, j + 1, true
					}
				} else if st.inSemicolonConnStringRun(keyStart) &&
					(restStart >= len(line) || isTrailingLineCR(line, restStart) || hasConnStringKVAfterSemicolon(line, restStart)) {
					return j, j + 1, true
				}
			}
		}
		j++
	}
	if j > valStart && lastComma == j-1 {
		return j - 1, j, true
	}
	if lastComma < 0 && j > valStart && keyFlags&logfmtKeyHTTPAuthScheme != 0 {
		firstWord := line[valStart:j]
		if isHTTPAuthSchemeToken(firstWord) {
			return scanHTTPAuthSchemePayloadEnd(line, valStart, j)
		}
		if looksLikeHTTPAuthSchemeWord(firstWord) {
			if !isNonAuthSchemeProseWord(strings.ToLower(firstWord)) {
				vEnd, nextIdx, commaConsumed, sawAuthParam, tokenCount, _ := scanHTTPAuthSchemePayloadEndWithMeta(line, valStart, j)
				if !sawAuthParam && !commaConsumed && vEnd > j && tokenCount == 1 &&
					!looksLikeColonHTTPAuthSingleTokenPayload(line, j, vEnd, false) {
					if trailEnd, ok := scanTrailingCredentialAfterSafeAuthToken(line, vEnd, false); ok {
						return trailEnd, trailEnd, false
					}
				}
				return vEnd, nextIdx, commaConsumed
			}
			afterWS := j
			for afterWS < len(line) && (line[afterWS] == ' ' || line[afterWS] == '\t') {
				afterWS++
			}
			if afterWS < len(line) && !isTrailingLineCR(line, afterWS) && !startsWithBareHTTPMethodPath(line, afterWS) {
				if extEnd, extNext, extComma, sawAuthParam, tokenCount, _ := scanHTTPAuthSchemePayloadEndWithMeta(line, valStart, j); extEnd > j {
					if sawAuthParam || (tokenCount == 1 && (looksLikeColonHTTPAuthSingleTokenPayload(line, j, extEnd, false) || !isBenignLogfmtProseSchemeOperand(line, j, extEnd))) {
						if !sawAuthParam && !extComma {
							if fullEnd := extendNonKVTokensToNextLogfmtKV(line, extEnd); fullEnd > extEnd {
								return fullEnd, fullEnd, false
							}
						}
						return extEnd, extNext, extComma
					}
					if !sawAuthParam && !extComma && tokenCount == 1 {
						if trailEnd, ok := scanTrailingCredentialAfterSafeAuthToken(line, extEnd, true); ok {
							return trailEnd, trailEnd, false
						}
					}
				}
			}
		}
	}
	return j, j, false
}

func findBalancedLogfmtContainerEndWithState(line string, start int, failBudget *int, pemMasks []diagSpan) (int, bool, diagCredContainerState, bool) {
	if start >= len(line) || (line[start] != '{' && line[start] != '[') {
		return 0, false, diagCredContainerState{}, false
	}
	if failBudget != nil && *failBudget <= 0 {
		return 0, false, diagCredContainerState{}, false
	}
	const maxContainerLookahead = 4096
	eol := stripSingleTrailingCR(line, len(line))
	hardLimit := min(eol, start+maxContainerLookahead)
	limit := hardLimit
	cappedByBudget := false
	if failBudget != nil && start+*failBudget < limit {
		limit = start + *failBudget
		cappedByBudget = true
	}
	depth := 0
	inQuote := false
	esc := false
	for i := start; i < limit; {
		if len(pemMasks) > 0 {
			if cov, covered := coveringSortedSpanBinary(pemMasks, i); covered {
				i = min(limit, max(i+1, cov.end))
				continue
			}
		}
		b := line[i]
		if b == '\n' {
			return 0, false, diagCredContainerState{active: depth > 0, inQuote: inQuote, depth: depth}, true
		}
		if inQuote {
			if esc {
				esc = false
				i++
				continue
			}
			if b == '\\' {
				esc = true
				i++
				continue
			}
			if b == '"' {
				inQuote = false
			}
			i++
			continue
		}
		switch b {
		case '"':
			inQuote = true
			esc = false
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return i + 1, true, diagCredContainerState{}, false
			}
		}
		i++
	}
	if failBudget != nil {
		*failBudget -= limit - start
	}
	reachedEOL := !cappedByBudget && limit == eol && eol-start < maxContainerLookahead && depth > 0
	return 0, false, diagCredContainerState{active: reachedEOL, inQuote: inQuote, depth: depth}, reachedEOL
}

func stepDiagCredContainerLineWithMasks(line string, offset int, state diagCredContainerState, skipMasks []diagSpan) (int, diagCredContainerState) {
	if !state.active || state.depth == 0 {
		return 0, diagCredContainerState{}
	}
	eol := stripSingleTrailingCR(line, len(line))
	depth := state.depth
	inQuote := state.inQuote
	esc := state.esc
	for i := 0; i < eol; {
		if len(skipMasks) > 0 {
			if cov, covered := coveringSortedSpanBinary(skipMasks, offset+i); covered {
				i = min(eol, max(i+1, cov.end-offset))
				continue
			}
		}
		b := line[i]
		i++
		if inQuote {
			if esc {
				esc = false
				continue
			}
			if b == '\\' {
				esc = true
				continue
			}
			if b == '"' {
				inQuote = false
			}
			continue
		}
		switch b {
		case '"':
			inQuote = true
			esc = false
		case '{', '[':
			depth++
		case '}', ']':
			if depth > 0 {
				depth--
			}
			if depth == 0 {
				return i, diagCredContainerState{}
			}
		}
	}
	return eol, diagCredContainerState{
		active:  true,
		inQuote: inQuote,
		depth:   depth,
	}
}

func scanLikelyJSONContainerPrefixEnd(line string, start int, noMoreClosingQuote *bool, jsonFailBudget *int) (end int, ok bool) {
	if start >= len(line) || !isLikelyJSONContainerPrefix(line[start:]) {
		return 0, false
	}
	if jsonFailBudget != nil && *jsonFailBudget <= 0 {
		return 0, false
	}
	eol := stripSingleTrailingCR(line, len(line))
	chargeFail := func(pos int) {
		if jsonFailBudget == nil {
			return
		}
		tokEnd := start + 1
		for tokEnd < eol && line[tokEnd] != ' ' && line[tokEnd] != '\t' && (line[tokEnd] != ',' || !hasValidLogfmtKeyAfterComma(line, tokEnd)) {
			tokEnd++
		}
		wasted := max(0, pos-tokEnd)
		if wasted > *jsonFailBudget {
			*jsonFailBudget = 0
		} else {
			*jsonFailBudget -= wasted
		}
	}
	var st diagNonCredJSONState
	if !st.pushFrame(line[start] == '[') {
		return 0, false
	}
	i := start + 1
	for i < eol {
		b := line[i]
		if st.inString {
			if closeRel := findClosingDoubleQuoteOnLine(line[i:eol]); closeRel >= 0 {
				i += closeRel + 1
				st.inString = false
				st.esc = false
				if st.phase == diagNonCredPhaseExpectKeyOrClose || st.phase == diagNonCredPhaseExpectKey {
					st.phase = diagNonCredPhaseExpectColon
				} else {
					st.phase = diagNonCredPhaseExpectCommaOrClose
				}
				continue
			}
			if noMoreClosingQuote != nil {
				*noMoreClosingQuote = true
			}
			chargeFail(eol)
			return 0, false
		}
		if st.scalarKind == diagNonCredScalarNone && (st.phase == diagNonCredPhaseExpectVal || st.phase == diagNonCredPhaseExpectValOrClose) && b == '[' {
			if mLen, mOK := matchRedactedTokenLenWithDelimAt(line, i, true); mOK && i+mLen <= eol {
				i += mLen
				st.phase = diagNonCredPhaseExpectCommaOrClose
				continue
			}
		}
		validActive, closedRoot := st.stepByte(b)
		if closedRoot {
			endPos := i + 1
			if endPos < eol && !isLogfmtContainerTrailingDelim(line[endPos]) {
				chargeFail(endPos)
				return 0, false
			}
			return endPos, true
		}
		if !validActive {
			chargeFail(i)
			return 0, false
		}
		i++
	}
	if !st.finishLine() || st.inString {
		chargeFail(eol)
		return 0, false
	}
	return eol, true
}

func skipMalformedLogfmtTokenWithBudgetAndQuoteHint(line string, start, lineOffset int, enclosingMasks []diagSpan, noMoreClosingQuote *bool, jsonFailBudget *int, allowZeroContainerStart bool) int {
	if commaIdx, ok := scanDataURIHeaderComma(line, start); ok {
		i := commaIdx + 1
		for i < len(line) && line[i] != ' ' && line[i] != '\t' && !isTrailingLineCR(line, i) {
			if line[i] == ',' && hasValidLogfmtKeyAfterComma(line, i) {
				break
			}
			i++
		}
		return i
	}
	startCovered := false
	if len(enclosingMasks) > 0 && start < len(line) {
		_, startCovered = coveringSortedSpanBinary(enclosingMasks, lineOffset+start)
	}
	allowContainerStart := !startCovered && (start > 0 || allowZeroContainerStart) && start < len(line) && isLikelyJSONContainerPrefix(line[start:])
	if allowContainerStart {
		if end, ok := scanLikelyJSONContainerPrefixEnd(line, start, noMoreClosingQuote, jsonFailBudget); ok && end > start {
			return end
		}
	}
	allowQuoted := allowContainerStart
	i := start
	for i < len(line) {
		if len(enclosingMasks) > 0 {
			if cov, covered := coveringSortedSpanBinary(enclosingMasks, lineOffset+i); covered {
				nextI := min(len(line), cov.end-lineOffset)
				if nextI <= i {
					nextI = i + 1
				}
				i = nextI
				continue
			}
		}
		b := line[i]
		if b == ' ' || b == '\t' || isTrailingLineCR(line, i) {
			break
		}
		if b == ',' && hasValidLogfmtKeyAfterComma(line, i) {
			break
		}
		if b == '\\' {
			if i+1 < len(line) && !isTrailingLineCR(line, i+1) && line[i+1] != '\n' {
				i += 2
				continue
			}
			i++
			continue
		}
		if b == ':' {
			if allowQuoted {
				k := i + 1
				for k < len(line) && (line[k] == ' ' || line[k] == '\t') {
					k++
				}
				if k < len(line) && (line[k] == '{' || line[k] == '[') {
					kCovered := false
					if len(enclosingMasks) > 0 {
						_, kCovered = coveringSortedSpanBinary(enclosingMasks, lineOffset+k)
					}
					if !kCovered {
						if end, ok := scanLikelyJSONContainerPrefixEnd(line, k, noMoreClosingQuote, jsonFailBudget); ok && end > k {
							return end
						}
					}
					allowQuoted = true
					i = k
					continue
				}
				if k < len(line) && line[k] == '"' {
					allowQuoted = true
					i = k
					continue
				}
			}
			i++
			continue
		}
		if b == '"' && allowQuoted && noMoreClosingQuote != nil && !*noMoreClosingQuote {
			if closeRel := findClosingDoubleQuoteOnLine(line[i+1:]); closeRel >= 0 {
				i = i + 1 + closeRel + 1
				continue
			}
			*noMoreClosingQuote = true
		}
		i++
	}
	if i == start && start < len(line) {
		return start + 1
	}
	return i
}

func advancePastMalformedLogfmtTokenWithBudgetAndQuoteHint(line string, start, lineOffset int, enclosingMasks []diagSpan, noMoreClosingQuote *bool, jsonFailBudget *int, allowZeroContainerStart bool) int {
	i := skipMalformedLogfmtTokenWithBudgetAndQuoteHint(line, start, lineOffset, enclosingMasks, noMoreClosingQuote, jsonFailBudget, allowZeroContainerStart)
	if i < len(line) && line[i] == ',' && hasValidLogfmtKeyAfterComma(line, i) {
		return i + 1
	}
	return i
}

func (s *logfmtCredEvalState) appendHardUnsafe(start, end int) {
	if end > start {
		s.hardUnsafeSpans = append(s.hardUnsafeSpans, diagSpan{start: start, end: end, kind: diagSpanCred, repl: "[REDACTED]"})
	}
}

func (s *logfmtCredEvalState) appendFramingUnsafe(start, end int) {
	if end > start {
		s.framingOnlyUnsafeSpans = append(s.framingOnlyUnsafeSpans, diagSpan{start: start, end: end, kind: diagSpanCred, repl: "[REDACTED]"})
	}
}

func isTrailingBase64PaddingEqAt(line string, kEnd int) bool {
	if kEnd+1 >= len(line) || line[kEnd+1] != '=' {
		return false
	}
	after := kEnd + 2
	return after >= len(line) ||
		line[after] == ' ' ||
		line[after] == '\t' ||
		line[after] == ',' ||
		line[after] == ';' ||
		isTrailingLineCR(line, after)
}

func isLogfmtContainerTrailingDelim(b byte) bool {
	switch b {
	case ' ', '\t', ',', '\r', ')', ']', '}', ';', ':', '>', '.', '!', '?', '"', '\'':
		return true
	default:
		return false
	}
}

func hasValidLogfmtKeyAfterComma(line string, commaIdx int) bool {
	restStart := commaIdx + 1
	for restStart < len(line) && (line[restStart] == ' ' || line[restStart] == '\t') {
		restStart++
	}
	if restStart >= len(line) || isTrailingLineCR(line, restStart) {
		return true
	}
	k2, _ := scanLogfmtKeyEnd(line, restStart, len(line))
	if k2 <= restStart || k2 >= len(line) || line[k2] != '=' {
		return false
	}
	// Reject Base64 `==` padding at token boundary such as `dTpwdw==` or `eyJ...==`,
	// while still accepting credential keys followed by `==<secret>` (e.g. `password==s3cr3t`).
	return !isTrailingBase64PaddingEqAt(line, k2)
}

func hasDataURIAfterComma(line string, commaIdx int) bool {
	restStart := commaIdx + 1
	for restStart < len(line) && (line[restStart] == ' ' || line[restStart] == '\t') {
		restStart++
	}
	if restStart >= len(line) {
		return false
	}
	_, ok := scanDataURIHeaderComma(line, restStart)
	return ok
}

func matchRedactedTokenLenAt(line string, start int) (int, bool) {
	return matchRedactedTokenLenWithDelimAt(line, start, false)
}

func matchRedactedTokenLenWithDelimAt(line string, start int, allowContainerTrailingDelim bool) (int, bool) {
	for _, marker := range []string{"[REDACTED_PRIVATE_KEY]", "[REDACTED]"} {
		if strings.HasPrefix(line[start:], marker) {
			end := start + len(marker)
			if end >= len(line) || line[end] == ' ' || line[end] == '\t' || line[end] == ',' || isTrailingLineCR(line, end) ||
				(allowContainerTrailingDelim && isLogfmtContainerTrailingDelim(line[end])) {
				return len(marker), true
			}
		}
	}
	return 0, false
}

func hasRedactedMarkerAfterComma(line string, commaIdx int) bool {
	restStart := commaIdx + 1
	for restStart < len(line) && (line[restStart] == ' ' || line[restStart] == '\t') {
		restStart++
	}
	if restStart >= len(line) {
		return false
	}
	_, ok := matchRedactedTokenLenAt(line, restStart)
	return ok
}

func isValidLogfmtTrailingSeparatorAfterComma(line string, commaIdx int) bool {
	return hasValidLogfmtKeyAfterComma(line, commaIdx) ||
		hasDataURIAfterComma(line, commaIdx) ||
		hasRedactedMarkerAfterComma(line, commaIdx)
}

func isSafeLogfmtPathOpPrefix(prefix string) bool {
	trimmed := strings.TrimSpace(prefix)
	if trimmed == "" {
		return true
	}
	if hasDisallowedCredentialFileExt(strings.TrimRight(trimmed, ": \t")) ||
		hasWindowsDrivePrefixAnywhere(trimmed) ||
		strings.ContainsAny(trimmed, `/\?#&={}[]"()<>|*$@;~`+"`"+`_+'0123456789`) {
		return false
	}
	for i := 0; i < len(trimmed); {
		for i < len(trimmed) && isHorizontalOrVerticalSpace(trimmed[i]) {
			i++
		}
		if i >= len(trimmed) {
			break
		}
		start := i
		for i < len(trimmed) && !isHorizontalOrVerticalSpace(trimmed[i]) {
			i++
		}
		end := i
		if end > start && (trimmed[end-1] == ':' || trimmed[end-1] == '.' || trimmed[end-1] == ',' || trimmed[end-1] == '!') {
			end--
		}
		if end <= start || end-start > 64 {
			return false
		}
		var buf [64]byte
		for k := start; k < end; k++ {
			b := trimmed[k]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			} else if (b < 'a' || b > 'z') && b != '-' {
				return false
			}
			buf[k-start] = b
		}
		if !isSafeCredentialsStatusWord(string(buf[:end-start])) {
			return false
		}
	}
	return true
}

func hexNibble(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10
	default:
		return -1
	}
}

// decodePercentASCIIKey decodes valid printable ASCII %XX sequences in a URL
// query or fragment parameter name (up to 3 passes to handle double-encoded
// names such as "access%255Ftoken" -> "access_token" and "%2563ode" -> "code")
// for key classification without mutating output offsets.
func decodePercentASCIIKey(k string) string {
	cur := k
	for range 3 {
		if strings.IndexByte(cur, '%') < 0 || len(cur) > 256 {
			return cur
		}
		var buf [256]byte
		n := 0
		changed := false
		for i := 0; i < len(cur); {
			if cur[i] == '%' && i+2 < len(cur) {
				hi := hexNibble(cur[i+1])
				lo := hexNibble(cur[i+2])
				if hi >= 0 && lo >= 0 {
					b := byte(hi<<4 | lo)
					if b >= 0x20 && b < 0x7f {
						buf[n] = b
						n++
						i += 3
						changed = true
						continue
					}
				}
			}
			buf[n] = cur[i]
			n++
			i++
		}
		if !changed {
			return cur
		}
		cur = string(buf[:n])
	}
	return cur
}

func isAllASCIIDigitsStr(s string) bool {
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

// extractBracketKeySegments splits bracketed form parameter keys such as
// `user[password]`, `credentials[0][api_key]`, or `passwords[]` into non-empty
// segments, returning the last non-numeric leaf segment and all preceding
// non-numeric segments.
func extractBracketKeySegments(k string) (leaf string, parents []string, hasBrackets bool) {
	if strings.IndexByte(k, '[') < 0 && strings.IndexByte(k, ']') < 0 {
		return "", nil, false
	}
	var segs []string
	start := 0
	for i := 0; i <= len(k); i++ {
		if i == len(k) || k[i] == '[' || k[i] == ']' {
			if i > start {
				seg := k[start:i]
				if !isAllASCIIDigitsStr(seg) {
					segs = append(segs, seg)
				}
			}
			start = i + 1
		}
	}
	if len(segs) == 0 {
		return "", nil, true
	}
	return segs[len(segs)-1], segs[:len(segs)-1], true
}

func isSensitiveURLQueryParamKeyPlain(k string) bool {
	if k == "" || isSafeNonSecretTelemetryKey(k) {
		return false
	}
	low := strings.ToLower(k)
	switch low {
	case "page_token", "page-token", "next_page_token", "next-page-token",
		"cursor_token", "cursor-token", "sync_token", "sync-token",
		"idempotency_key", "idempotency-key", "cache_key", "cache-key",
		"sort_key", "sort-key", "partition_key", "partition-key",
		"primary_key", "primary-key", "foreign_key", "foreign-key",
		"status_code", "status-code", "error_code", "error-code",
		"http_code", "http-code", "exit_code", "exit-code",
		"response_code", "response-code", "result_code", "result-code",
		"reason_code", "reason-code", "return_code", "return-code",
		"country_code", "country-code", "region_code", "region-code",
		"currency_code", "currency-code", "language_code", "language-code",
		"lang_code", "lang-code", "locale_code", "locale-code",
		"zip_code", "zip-code", "postal_code", "postal-code",
		"area_code", "area-code", "promo_code", "promo-code",
		"coupon_code", "coupon-code", "product_code", "product-code",
		"item_code", "item-code", "sku_code", "sku-code",
		"project_code", "project-code", "state":
		return false
	}
	if isExplicitStandaloneCredentialLogfmtKey(k) {
		return true
	}
	switch low {
	case "code", "auth_code", "auth-code", "authorization_code", "authorization-code",
		"oauth_code", "oauth-code", "oauth_verifier", "oauth-verifier",
		"code_verifier", "code-verifier", "pkce_verifier", "pkce-verifier",
		"confirmation_code", "confirmation-code", "confirm_code", "confirm-code",
		"verification_code", "verification-code",
		"verify_code", "verify-code", "reset_code", "reset-code",
		"recovery_code", "recovery-code", "backup_code", "backup-code",
		"security_code", "security-code", "activation_code", "activation-code",
		"challenge_code", "challenge-code", "one_time_code", "one-time-code",
		"onetime_code", "onetime-code", "totp_code", "totp-code", "hotp_code", "hotp-code",
		"login_code", "login-code", "signin_code", "signin-code",
		"signup_code", "signup-code", "email_code", "email-code",
		"sms_code", "sms-code", "2fa_code", "2fa-code",
		"invite_code", "invite-code", "device_code", "device-code",
		"user_code", "user-code", "otp_code", "otp-code", "mfa_code", "mfa-code",
		"passcode", "pin_code", "pin-code", "otp", "totp", "hotp", "pin",
		"ticket", "sso_ticket", "sso-ticket", "service_ticket", "service-ticket",
		"auth_ticket", "auth-ticket", "grant_ticket", "grant-ticket",
		"session_ticket", "session-ticket",
		"samlart", "saml_art", "saml-art",
		"samlresponse", "saml_response", "saml-response",
		"samlassertion", "saml_assertion", "saml-assertion",
		"wresult",
		"jsessionid", "jsession_id", "jsession-id",
		"phpsessid", "phpsess_id", "phpsess-id",
		"aspsessionid", "aspsession_id", "aspsession-id",
		"sessionid", "connect.sid",
		"token", "key", "sig", "signature", "auth",
		"access_token", "refresh_token", "id_token",
		"api_key", "apikey", "api-key",
		"secret", "secrets", "password", "passwords", "passwd", "pass", "pwd", "client_secret",
		"session_id", "sid", "jwt", "bearer", "sas",
		"x-goog-signature", "x-goog-credential",
		"x-amz-signature", "x-amz-credential", "x-amz-security-token":
		return true
	default:
		return strings.HasSuffix(low, "_token") || strings.HasSuffix(low, "-token") ||
			strings.HasSuffix(low, "_key") || strings.HasSuffix(low, "-key") ||
			strings.HasSuffix(low, "_secret") || strings.HasSuffix(low, "-secret") ||
			strings.HasSuffix(low, "_sig") || strings.HasSuffix(low, "-sig") ||
			strings.HasSuffix(low, "_signature") || strings.HasSuffix(low, "-signature") ||
			strings.HasSuffix(low, "_passcode") || strings.HasSuffix(low, "-passcode") ||
			strings.HasSuffix(low, "_otp") || strings.HasSuffix(low, "-otp") ||
			strings.HasSuffix(low, "_ticket") || strings.HasSuffix(low, "-ticket") ||
			strings.HasSuffix(low, "sessionid") ||
			strings.HasSuffix(low, "_session_id") || strings.HasSuffix(low, "-session-id") ||
			strings.HasSuffix(low, "_sid") || strings.HasSuffix(low, "-sid") ||
			strings.HasSuffix(low, ".sid") ||
			((strings.HasSuffix(low, "password") || strings.HasSuffix(low, "passwords") || strings.HasSuffix(low, "passwd")) &&
				!isSafePasswordSuffixMetadataKeyLow(low))
	}
}

func isSafeBooleanPasswordMetadataKV(k, v string) bool {
	if !isSafePasswordSuffixMetadataKeyLow(strings.ToLower(k)) {
		return false
	}
	switch strings.ToLower(v) {
	case "true", "false", "0", "1", "yes", "no", "on", "off":
		return true
	default:
		return false
	}
}

func isSafePasswordSuffixMetadataKeyLow(low string) bool {
	if len(low) < 8 || !strings.Contains(low, "pass") {
		return false
	}
	for _, pref := range []string{
		"has_", "has-", "is_", "is-", "use_", "use-", "enable_", "enable-",
		"require_", "require-", "allow_", "allow-", "show_", "show-",
		"forgot_", "forgot-",
		"has", "is", "use", "require", "allow", "enable", "show", "forgot",
	} {
		if strings.HasPrefix(low, pref) && len(low) > len(pref) {
			rem := low[len(pref):]
			if rem == "password" || rem == "passwords" || rem == "passwd" {
				return true
			}
		}
	}
	return false
}

func isBenignBracketMetadataLeaf(low string) bool {
	switch low {
	case "length", "len", "min_length", "max_length", "count",
		"type", "alg", "algorithm", "hint", "enabled", "required",
		"version", "status", "state", "format":
		return true
	default:
		return false
	}
}

func isExplicitBracketSecretContainerParent(seg string) bool {
	low := strings.ToLower(seg)
	if isSafeNonCredentialQueryParamKeyPlain(low) {
		return false
	}
	switch low {
	case "password", "passwords", "passwd", "pass", "pwd", "passphrase",
		"secret", "secrets", "client_secret", "client-secret",
		"api_key", "api-key", "apikey",
		"access_token", "access-token", "refresh_token", "refresh-token",
		"id_token", "id-token", "passcode", "pin", "otp", "totp", "hotp":
		return true
	default:
		return strings.HasSuffix(low, "_secret") || strings.HasSuffix(low, "-secret") ||
			strings.HasSuffix(low, "_password") || strings.HasSuffix(low, "-password") ||
			strings.HasSuffix(low, "_key") || strings.HasSuffix(low, "-key")
	}
}

func classifyInfluxUserOrPassKey(k string) (scope string, isPass bool, ok bool) {
	dec := decodePercentASCIIKey(k)
	if leaf, parents, hasBrackets := extractBracketKeySegments(dec); hasBrackets {
		leafLow := strings.ToLower(leaf)
		if leafLow != "u" && leafLow != "p" {
			return "", false, false
		}
		return strings.ToLower(strings.Join(parents, "\x00")), leafLow == "p", true
	}
	low := strings.ToLower(dec)
	if low == "u" {
		return "", false, true
	}
	if low == "p" {
		return "", true, true
	}
	return "", false, false
}

func isSensitiveURLQueryParamKey(k string) bool {
	k = decodePercentASCIIKey(k)
	if leaf, parents, hasBrackets := extractBracketKeySegments(k); hasBrackets {
		if leaf == "" {
			return false
		}
		if isSensitiveURLQueryParamKeyPlain(leaf) {
			return true
		}
		leafLow := strings.ToLower(leaf)
		if isSafeNonCredentialQueryParamKeyPlain(leaf) || isBenignBracketMetadataLeaf(leafLow) {
			return false
		}
		for _, parent := range parents {
			if isExplicitBracketSecretContainerParent(parent) {
				return true
			}
			pLow := strings.ToLower(parent)
			if pLow == "token" || pLow == "tokens" {
				switch leafLow {
				case "access", "refresh", "id", "bearer", "auth", "session",
					"value", "val", "raw", "text", "current", "new", "primary", "secondary":
					return true
				}
			}
		}
		switch leafLow {
		case "value", "val", "raw", "text":
			for _, parent := range parents {
				if isSensitiveURLQueryParamKeyPlain(parent) {
					return true
				}
			}
		}
		return false
	}
	return isSensitiveURLQueryParamKeyPlain(k)
}

func decodeJSONUnicodeURLDelimAt(s string, uPos int) (byte, bool) {
	if uPos+5 > len(s) || (s[uPos] != 'u' && s[uPos] != 'U') || s[uPos+1] != '0' || s[uPos+2] != '0' {
		return 0, false
	}
	hi := hexNibble(s[uPos+3])
	lo := hexNibble(s[uPos+4])
	if hi < 0 || lo < 0 {
		return 0, false
	}
	d := byte(hi<<4 | lo)
	switch d {
	case '&', '?', '#', ';', '=':
		return d, true
	default:
		return 0, false
	}
}

// matchJSONUnicodeURLSepWithBS evaluates a contiguous run of bs backslashes
// immediately preceding uPos for an active JSON unicode URL separator
// (\u0026 '&', \u003f '?', \u0023 '#', \u003b ';', or \u003d '=').
// For 1-level strings (!allowDoubleEscaped), an escape is active iff bs%2 == 1
// (consuming only the final 1 backslash + u00XX; preceding bs-1 even
// backslashes remain part of the preceding value). Inside JSON-embedded strings
// (allowDoubleEscaped), bs%2 == 1 consumes 1 backslash and bs%4 == 2 consumes
// the final 2 backslashes (\\u00XX), while bs%4 == 0 is literal text.
func matchJSONUnicodeURLSepWithBS(s string, uPos, bs int, allowDoubleEscaped bool) (delim byte, bsUsed int, ok bool) {
	if bs <= 0 {
		return 0, 0, false
	}
	switch {
	case bs%2 == 1:
		bsUsed = 1
	case allowDoubleEscaped && bs%4 == 2:
		bsUsed = 2
	default:
		return 0, 0, false
	}
	d, matched := decodeJSONUnicodeURLDelimAt(s, uPos)
	if !matched {
		return 0, 0, false
	}
	return d, bsUsed, true
}

// matchJSONUnicodeURLSepAt counts the full contiguous backslash run starting at
// pos and checks whether it introduces an active JSON unicode URL separator.
// prefixKeep is the number of leading literal backslashes before the separator.
func matchJSONUnicodeURLSepAt(s string, pos int, allowDoubleEscaped bool) (delim byte, prefixKeep, totalLen int, ok bool) {
	if pos >= len(s) || s[pos] != '\\' {
		return 0, 0, 0, false
	}
	k := pos
	for k < len(s) && s[k] == '\\' {
		k++
	}
	bs := k - pos
	d, bsUsed, matched := matchJSONUnicodeURLSepWithBS(s, k, bs, allowDoubleEscaped)
	if !matched {
		return 0, 0, 0, false
	}
	return d, bs - bsUsed, bs + 5, true
}

func hasSuffixJSONUnicodeURLSep(s string, end int, allowDoubleEscaped bool) (delim byte, ok bool) {
	if end < 6 {
		return 0, false
	}
	uPos := end - 5
	d, matched := decodeJSONUnicodeURLDelimAt(s, uPos)
	if !matched || d == '=' {
		return 0, false
	}
	p := uPos
	for p > 0 && s[p-1] == '\\' {
		p--
	}
	bs := uPos - p
	_, _, active := matchJSONUnicodeURLSepWithBS(s, uPos, bs, allowDoubleEscaped)
	if !active {
		return 0, false
	}
	return d, true
}

func findQueryParamEqInSegWithOpts(seg string, allowDoubleEscaped, allowEmptyVal bool) (eqStart, eqEnd int, ok bool) {
	if eq := strings.IndexByte(seg, '='); eq > 0 && (eq+1 < len(seg) || (allowEmptyVal && eq+1 == len(seg))) {
		return eq, eq + 1, true
	}
	for i := 1; i+5 <= len(seg); {
		if seg[i] != '\\' {
			i++
			continue
		}
		k := i
		for k < len(seg) && seg[k] == '\\' {
			k++
		}
		if d, bsUsed, matched := matchJSONUnicodeURLSepWithBS(seg, k, k-i, allowDoubleEscaped); matched && d == '=' && (k+5 < len(seg) || (allowEmptyVal && k+5 == len(seg))) {
			eqStart := k - bsUsed
			if eqStart > 0 {
				return eqStart, k + 5, true
			}
		}
		i = k
	}
	return 0, 0, false
}

func findQueryParamEqInSeg(seg string, allowDoubleEscaped bool) (eqStart, eqEnd int, ok bool) {
	return findQueryParamEqInSegWithOpts(seg, allowDoubleEscaped, false)
}

// testURLQueryParamScanBytesHook is an optional test-only hook invoked with the
// number of bytes inspected by appendSensitiveURLQueryParamSpans. Nil in production.
var testURLQueryParamScanBytesHook func(int)

const (
	urlParamModeNone uint8 = iota
	urlParamModeMatrix
	urlParamModeJDBCMatrix
	urlParamModeQuery
)

func matchJDBCBraceAt(s string, pos int, allowDoubleBS bool) (byte, int, bool) {
	if pos >= len(s) {
		return 0, 0, false
	}
	if s[pos] == '{' || s[pos] == '}' {
		return s[pos], 1, true
	}
	if s[pos] != '\\' {
		return 0, 0, false
	}
	bs := 0
	for pos+bs < len(s) && s[pos+bs] == '\\' {
		bs++
	}
	validBS := bs == 1 || (allowDoubleBS && bs == 2)
	uPos := pos + bs
	if !validBS || uPos+5 > len(s) || (s[uPos] != 'u' && s[uPos] != 'U') || s[uPos+1] != '0' || s[uPos+2] != '0' || s[uPos+3] != '7' {
		return 0, 0, false
	}
	switch s[uPos+4] {
	case 'b', 'B':
		return '{', bs + 5, true
	case 'd', 'D':
		return '}', bs + 5, true
	default:
		return 0, 0, false
	}
}

func scanBracedJDBCPropEndInLine(line string, valStart, eol int) (int, bool) {
	if valStart >= eol || line[valStart] != '{' {
		return 0, false
	}
	p := valStart + 1
	closed := false
	for p < eol {
		c := line[p]
		if c == '"' || c == '\'' {
			return 0, false
		}
		if c == '}' {
			if p+1 < eol && line[p+1] == '}' {
				p += 2
				continue
			}
			p++
			closed = true
			break
		}
		p++
	}
	if !closed {
		return 0, false
	}
	for p < eol {
		c := line[p]
		if c == ';' || c == ' ' || c == '\t' || c == '"' || c == '\'' {
			break
		}
		p++
	}
	return p, true
}

func isSafeNonCredentialQueryParamKeyPlain(k string) bool {
	if k == "" || isSafeNonSecretTelemetryKey(k) {
		return true
	}
	low := strings.ToLower(k)
	if isSafeTraceCorrelationIDKeyLow(low) {
		return true
	}
	switch low {
	case "page_token", "page-token", "next_page_token", "next-page-token",
		"cursor_token", "cursor-token", "sync_token", "sync-token",
		"idempotency_key", "idempotency-key", "cache_key", "cache-key",
		"sort_key", "sort-key", "partition_key", "partition-key",
		"primary_key", "primary-key", "foreign_key", "foreign-key",
		"status_code", "status-code", "error_code", "error-code",
		"http_code", "http-code", "exit_code", "exit-code",
		"response_code", "response-code", "result_code", "result-code",
		"reason_code", "reason-code", "return_code", "return-code",
		"country_code", "country-code", "region_code", "region-code",
		"currency_code", "currency-code", "language_code", "language-code",
		"lang_code", "lang-code", "locale_code", "locale-code",
		"zip_code", "zip-code", "postal_code", "postal-code",
		"area_code", "area-code", "promo_code", "promo-code",
		"coupon_code", "coupon-code", "product_code", "product-code",
		"item_code", "item-code", "sku_code", "sku-code",
		"project_code", "project-code", "state",
		"page", "limit", "offset", "cursor", "sort", "filter", "q", "query",
		"component", "service",
		"app", "workload", "role", "job", "env", "tier",
		"retry_count", "status", "ok", "v", "version", "format", "lang", "locale":
		return true
	default:
		return false
	}
}

// isSafeNonCredentialQueryParamKey reports whether k is an explicitly safe
// non-credential URL query parameter name whose value should not be heuristically
// redacted by shape alone (unless it is a JWT or explicit secret prefix).
func isSafeNonCredentialQueryParamKey(k string) bool {
	k = decodePercentASCIIKey(k)
	if leaf, _, hasBrackets := extractBracketKeySegments(k); hasBrackets {
		return leaf != "" && isSafeNonCredentialQueryParamKeyPlain(leaf)
	}
	return isSafeNonCredentialQueryParamKeyPlain(k)
}

func isTimestampLikeURLQueryValue(v string) bool {
	// Pure numeric Unix epoch (seconds/millis/micros/nanos) or fractional epoch (e.g. 1700000000.123).
	allNumOrDot := true
	dots := 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '.' {
			dots++
			if dots > 1 || i == 0 || i == len(v)-1 {
				allNumOrDot = false
				break
			}
			continue
		}
		if c < '0' || c > '9' {
			allNumOrDot = false
			break
		}
	}
	if allNumOrDot && len(v) <= 24 {
		return true
	}
	// RFC 3339 / ISO-8601 timestamp (plain or with percent-encoded ':' / '+').
	if len(v) >= 19 && len(v) <= 40 &&
		v[4] == '-' && v[7] == '-' && (v[10] == 'T' || v[10] == 't' || v[10] == ' ') &&
		isAllASCIIDigitsStr(v[0:4]) && isAllASCIIDigitsStr(v[5:7]) && isAllASCIIDigitsStr(v[8:10]) {
		for i := 11; i < len(v); i++ {
			c := v[i]
			if (c >= '0' && c <= '9') || c == ':' || c == '.' || c == '+' || c == '-' || c == 'Z' || c == 'z' {
				continue
			}
			if c == '%' && i+2 < len(v) && (strings.EqualFold(v[i:i+3], "%3a") || strings.EqualFold(v[i:i+3], "%2b")) {
				i += 2
				continue
			}
			return false
		}
		return true
	}
	return false
}

func isDigestHexForAlgo(algo, hexPart string) bool {
	switch algo {
	case "md5":
		return len(hexPart) == 32 && isLowerHexToken(hexPart)
	case "sha1", "sha-1":
		return len(hexPart) == 40 && isLowerHexToken(hexPart)
	case "sha256", "sha-256":
		return len(hexPart) == 64 && isLowerHexToken(hexPart)
	case "sha384", "sha-384":
		return len(hexPart) == 96 && isLowerHexToken(hexPart)
	case "sha512", "sha-512":
		return len(hexPart) == 128 && isLowerHexToken(hexPart)
	default:
		return false
	}
}

func isSafeNamedChecksumQueryValue(k, vLow string) bool {
	k = decodePercentASCIIKey(k)
	if leaf, _, hasBrackets := extractBracketKeySegments(k); hasBrackets && leaf != "" {
		k = leaf
	}
	kLow := strings.ToLower(k)
	switch kLow {
	case "md5", "content_md5", "content-md5", "file_md5", "file-md5", "md5sum":
		return len(vLow) == 32 && isLowerHexToken(vLow)
	case "sha1", "sha-1", "content_sha1", "content-sha1", "file_sha1", "file-sha1", "sha1sum":
		return len(vLow) == 40 && isLowerHexToken(vLow)
	case "sha256", "sha-256", "content_sha256", "content-sha256", "file_sha256", "file-sha256", "sha256sum":
		return len(vLow) == 64 && isLowerHexToken(vLow)
	case "sha384", "sha-384", "content_sha384", "content-sha384", "file_sha384", "file-sha384", "sha384sum":
		return len(vLow) == 96 && isLowerHexToken(vLow)
	case "sha512", "sha-512", "content_sha512", "content-sha512", "file_sha512", "file-sha512", "sha512sum":
		return len(vLow) == 128 && isLowerHexToken(vLow)
	case "checksum", "digest", "etag":
		if colon := strings.IndexByte(vLow, ':'); colon > 0 {
			return isDigestHexForAlgo(vLow[:colon], vLow[colon+1:])
		}
		if idx := strings.Index(vLow, "%3a"); idx > 0 {
			return isDigestHexForAlgo(vLow[:idx], vLow[idx+3:])
		}
		switch len(vLow) {
		case 32, 40, 64, 96, 128:
			return isLowerHexToken(vLow)
		default:
			return false
		}
	default:
		return false
	}
}

// isCredentialShapedURLQueryValue fails closed on high-signal credential-shaped
// values (JWTs, secret prefixes, >=16-char hex tokens, or >=24-char opaque
// high-entropy/base64 tokens) in unlisted URL query/fragment parameters while
// preserving benign diagnostic parameters.
func isCredentialShapedURLQueryValue(k, v string) bool {
	if len(v) < 8 || v == "[REDACTED]" || v == "[REDACTED_PRIVATE_KEY]" {
		return false
	}
	vLow := strings.ToLower(v)
	if hasSecretTokenPrefix(vLow) || (strings.Count(v, ".") == 2 && strings.HasPrefix(v, "eyJ")) {
		return true
	}
	if isSafeNonCredentialQueryParamKey(k) || isTimestampLikeURLQueryValue(v) || isSafeNamedChecksumQueryValue(k, vLow) {
		return false
	}
	if len(v) >= 16 && isLowerHexToken(vLow) {
		return true
	}
	if len(v) < 24 || strings.HasPrefix(vLow, "http://") || strings.HasPrefix(vLow, "https://") || strings.HasPrefix(v, "/") ||
		strings.HasPrefix(vLow, "http%3a%2f%2f") || strings.HasPrefix(vLow, "https%3a%2f%2f") || strings.HasPrefix(vLow, "%2f") ||
		containsPercentEncodedURLMarker(v) {
		return false
	}
	if _, _, isInflux := classifyInfluxUserOrPassKey(k); !isInflux &&
		(isHumanDelimitedServiceLabel(v, '-') || isHumanDelimitedServiceLabel(v, '_')) {
		return false
	}
	hasUpper, hasLower, hasDigit, hasBase64Sym := false, false, false, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '=' || c == '+' || c == '/':
			hasBase64Sym = true
		}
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
	return classes >= 2 && (hasDigit || hasBase64Sym)
}

// appendSensitiveURLQueryParamSpans scans URL webhook paths, query, fragment,
// and RFC 3986 path/matrix parameters (e.g. uri="/v1/traces?access_token=secret",
// uri="/orders;jsessionid=ReviewSession42/items", InfluxDB v1 u=...&p=...,
// SAMLart=..., webhook URLs without '=', or JSON-escaped "\u0026" separators)
// inside a retained field value and emits redaction spans for credential-bearing
// portions only. Whitespace terminates URL parameter context so prose like
// `msg="Retry? code=503"` does not misclassify `code=503` as a query param.
func appendSensitiveURLQueryParamSpans(val string, baseOff int, appendSpan func(start, end int)) {
	appendSensitiveURLQueryParamSpansWithQuote(val, baseOff, 0, appendSpan)
}

func hasHTTPURLPrefixFold(s string) bool {
	if len(s) < 7 {
		return false
	}
	var head [12]byte
	n := min(len(s), len(head))
	if testURLQueryParamScanBytesHook != nil {
		testURLQueryParamScanBytesHook(n)
	}
	for i := range n {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		head[i] = c
	}
	h := head[:n]
	return bytes.HasPrefix(h, []byte("http://")) || bytes.HasPrefix(h, []byte("https://")) ||
		bytes.HasPrefix(h, []byte(`http:\/\/`)) || bytes.HasPrefix(h, []byte(`https:\/\/`)) ||
		bytes.HasPrefix(h, []byte(`http:\\/\\/`)) || bytes.HasPrefix(h, []byte(`https:\\/\\/`))
}

func hasPathURLPrefix(s string) bool {
	if s == "" {
		return false
	}
	return s[0] == '/' || strings.HasPrefix(s, `\/`) || strings.HasPrefix(s, `\\/`)
}

func startsWithQueryAssign(afterQ string) (key string, ok bool) {
	if afterQ == "" {
		return "", false
	}
	bound := afterQ
	if len(bound) > 256 {
		bound = bound[:256]
	}
	kEnd := scanURLQueryParamKeyEnd(bound, 0)
	if kEnd <= 0 || kEnd >= len(bound) {
		return "", false
	}
	hasEq := bound[kEnd] == '='
	if !hasEq && bound[kEnd] == '\\' {
		if d, prefixKeep, _, matched := matchJSONUnicodeURLSepAt(bound, kEnd, true); matched && d == '=' && prefixKeep == 0 {
			hasEq = true
		}
	}
	if !hasEq {
		return "", false
	}
	return bound[:kEnd], true
}

func startsWithSensitiveQueryAssign(afterQ string) bool {
	k, ok := startsWithQueryAssign(afterQ)
	return ok && isSensitiveURLQueryParamKey(k)
}

func shouldKeepQuestionMarkWithKeyKind(isSensKey, isInfluxP bool, valPrefix, afterQ string) bool {
	if valPrefix == "[REDACTED]" || valPrefix == "[REDACTED_PRIVATE_KEY]" {
		if isSensKey {
			return !hasEqBeforeNextQuerySep(afterQ)
		}
		return false
	}
	if isSensKey {
		return !hasHTTPURLPrefixFold(valPrefix)
	}
	if isInfluxP {
		if hasHTTPURLPrefixFold(valPrefix) {
			return false
		}
		if hasPathURLPrefix(valPrefix) {
			_, isAssign := startsWithQueryAssign(afterQ)
			return !isAssign
		}
		return !startsWithSensitiveQueryAssign(afterQ)
	}
	return false
}

func shouldKeepQuestionMarkInQueryValue(kPart, valPrefix, afterQ string) bool {
	isSensKey := isSensitiveURLQueryParamKey(kPart)
	isInfluxP := false
	if !isSensKey {
		_, isInfluxP, _ = classifyInfluxUserOrPassKey(kPart)
	}
	return shouldKeepQuestionMarkWithKeyKind(isSensKey, isInfluxP, valPrefix, afterQ)
}

func hasEqBeforeNextQuerySep(afterSemi string) bool {
	limit := min(len(afterSemi), 256)
	for i := 0; i < limit; i++ {
		c := afterSemi[i]
		if c == '=' {
			return i > 0
		}
		if c == '&' || c == '#' || c == ';' || c == ' ' || c == '\t' || c == '"' || c == '\'' || c == ')' || c == ']' || c == '}' {
			return false
		}
		if c == '\\' {
			if d, _, _, ok := matchJSONUnicodeURLSepAt(afterSemi, i, true); ok {
				return d == '=' && i > 0
			}
			if i+1 < limit && (afterSemi[i+1] == '"' || afterSemi[i+1] == 'n' || afterSemi[i+1] == 'r' || afterSemi[i+1] == 't') {
				return false
			}
		}
	}
	return false
}

func shouldKeepSemicolonInQueryValue(kPart, afterSemi string) bool {
	if isSensitiveURLQueryParamKey(kPart) {
		return !hasEqBeforeNextQuerySep(afterSemi)
	}
	if _, isInfluxP, ok := classifyInfluxUserOrPassKey(kPart); ok && isInfluxP {
		return !hasEqBeforeNextQuerySep(afterSemi)
	}
	return false
}

func containsPercentEncodedURLMarker(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		hi := hexNibble(s[i+1])
		lo := hexNibble(s[i+2])
		if hi < 0 || lo < 0 {
			continue
		}
		switch byte(hi<<4 | lo) {
		case '=', '?', '#', '&', ';', '/', '@', '%':
			return true
		}
	}
	return false
}

// decodePercentWithIndexMap performs one pass of printable-ASCII %XX decoding
// on s and returns (decoded, idxMap) where idxMap has length len(decoded)+1
// mapping each decoded byte offset back to its exact byte offset in s.
func decodePercentWithIndexMap(s string) (string, []int) {
	if strings.IndexByte(s, '%') < 0 {
		return s, nil
	}
	buf := make([]byte, 0, len(s))
	idxMap := make([]int, 0, len(s)+1)
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			hi := hexNibble(s[i+1])
			lo := hexNibble(s[i+2])
			if hi >= 0 && lo >= 0 {
				b := byte(hi<<4 | lo)
				if b >= 0x20 && b < 0x7f {
					buf = append(buf, b)
					idxMap = append(idxMap, i)
					i += 3
					changed = true
					continue
				}
			}
		}
		buf = append(buf, s[i])
		idxMap = append(idxMap, i)
		i++
	}
	if !changed {
		return s, nil
	}
	idxMap = append(idxMap, len(s))
	return string(buf), idxMap
}

func appendPercentEncodedInnerURLSpans(v string, vBaseOff, depth int, allowAmbiguousOpaque bool, appendSpan func(start, end int)) {
	if depth >= 2 || len(v) > 8192 || strings.IndexByte(v, '%') < 0 || !containsPercentEncodedURLMarker(v) {
		return
	}
	dec, idxMap := decodePercentWithIndexMap(v)
	if idxMap == nil {
		return
	}
	mapEmit := func(dStart, dEnd int) {
		if dStart < 0 || dEnd <= dStart || dEnd > len(dec) {
			return
		}
		origStart := idxMap[dStart]
		origEnd := idxMap[dEnd]
		if origEnd > origStart {
			appendSpan(vBaseOff+origStart, vBaseOff+origEnd)
		}
	}
	appendSensitiveURLQueryParamSpansWithOpts(dec, 0, 0, depth+1, allowAmbiguousOpaque, mapEmit)
	if depth+1 < 2 && !strings.ContainsAny(dec, "?#;") && containsPercentEncodedURLMarker(dec) {
		appendPercentEncodedInnerURLSpans(dec, 0, depth+1, allowAmbiguousOpaque, mapEmit)
	}
	for _, sp := range collectDSNUserinfoSpansInLine(dec, 0, nil) {
		mapEmit(sp.start, sp.end)
	}
}

func hasAtBeforeURITokenEnd(s string) bool {
	limit := min(len(s), 256)
	for i := 0; i < limit; i++ {
		if s[i] == '[' {
			switch {
			case strings.HasPrefix(s[i:], "[REDACTED_PRIVATE_KEY]"):
				i += len("[REDACTED_PRIVATE_KEY]") - 1
				continue
			case strings.HasPrefix(s[i:], "[REDACTED]"):
				i += len("[REDACTED]") - 1
				continue
			}
		}
		c := s[i]
		if c == '@' {
			return true
		}
		if c == '/' || c == '?' || c == '#' || c == ' ' || c == '\t' || c == '"' || c == '\'' || c == ')' || c == '}' || c == ']' || c == '\\' {
			return false
		}
	}
	return false
}

func startsWithJDBCPropAssign(s string, allowLeadingWS bool) (key string, ok bool) {
	if s == "" {
		return "", false
	}
	bound := s
	if len(bound) > 256 {
		bound = bound[:256]
	}
	start := 0
	if allowLeadingWS {
		for start < len(bound) && (bound[start] == ' ' || bound[start] == '\t') {
			start++
		}
	} else if bound[0] == ' ' || bound[0] == '\t' {
		return "", false
	}
	if start >= len(bound) {
		return "", false
	}
	kEnd := scanURLQueryParamKeyEnd(bound, start)
	if kEnd <= start || kEnd >= len(bound) {
		return "", false
	}
	eqPos := kEnd
	for eqPos < len(bound) && (bound[eqPos] == ' ' || bound[eqPos] == '\t') {
		eqPos++
	}
	if eqPos >= len(bound) {
		return "", false
	}
	hasEq := bound[eqPos] == '='
	if !hasEq && bound[eqPos] == '\\' {
		if d, prefixKeep, _, matched := matchJSONUnicodeURLSepAt(bound, eqPos, true); matched && d == '=' && prefixKeep == 0 {
			hasEq = true
		}
	}
	if !hasEq {
		return "", false
	}
	return bound[start:kEnd], true
}

func isJDBCColonPrefixAt(s string, colonPos int) bool {
	return colonPos >= 4 && strings.EqualFold(s[colonPos-4:colonPos+1], "jdbc:") &&
		(colonPos == 4 || !isURISchemeByte(s[colonPos-5]))
}

func isJDBCSchemePrefixAt(s string, slashPos int) bool {
	if slashPos <= 0 || s[slashPos-1] != ':' {
		return false
	}
	start := slashPos - 1
	minStart := max(0, slashPos-48)
	for start > minStart {
		b := s[start-1]
		if !isURISchemeByte(b) && b != ':' && b != '_' {
			break
		}
		start--
	}
	if start+5 <= slashPos && strings.EqualFold(s[start:start+5], "jdbc:") {
		return true
	}
	return strings.EqualFold(s[start:slashPos], "sqlserver:")
}

func isHostPortJDBCSemicolonPropStart(s string, sawAuthUserinfoSyntax, allowLeadingWS bool) bool {
	if _, ok := startsWithJDBCPropAssign(s, allowLeadingWS); !ok {
		return false
	}
	if sawAuthUserinfoSyntax {
		return !hasAtBeforeURITokenEnd(s)
	}
	return true
}

func isJDBCColonPropStart(s string) bool {
	if s == "" || ((s[0] < 'a' || s[0] > 'z') && (s[0] < 'A' || s[0] > 'Z')) {
		return false
	}
	_, ok := startsWithQueryAssign(s)
	return ok
}

func appendSensitiveURLQueryParamSpansWithQuote(val string, baseOff int, enclosingQuote byte, appendSpan func(start, end int)) {
	appendSensitiveURLQueryParamSpansWithOpts(val, baseOff, enclosingQuote, 0, false, appendSpan)
}

func isBackslashEscapedJDBCSemi(bsCount int, jsonEncodedBS, escapedJSON bool) bool {
	if bsCount <= 0 {
		return false
	}
	if !jsonEncodedBS {
		return bsCount%2 == 1
	}
	if escapedJSON {
		if bsCount%4 == 0 {
			return (bsCount/4)%2 == 1
		}
		if bsCount%2 == 0 {
			return (bsCount/2)%2 == 1
		}
		return true
	}
	if bsCount%2 == 0 {
		return (bsCount/2)%2 == 1
	}
	return true
}

func appendSensitiveURLQueryParamSpansWithOpts(val string, baseOff int, enclosingQuote byte, depth int, allowAmbiguousOpaque bool, appendSpan func(start, end int)) {
	appendSensitiveURLQueryParamSpansFull(val, baseOff, enclosingQuote, depth, allowAmbiguousOpaque, false, appendSpan)
}

func isStandaloneFormBoundaryByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' ||
		b == '"' || b == '\'' || b == '(' || b == ')' ||
		b == '{' || b == '}' || b == '[' || b == ']' ||
		b == '<' || b == '>' || b == ','
}

// appendStandaloneFormEncodedSecretSpans scans whitespace- and delimiter-free
// application/x-www-form-urlencoded `k1=v1&k2=v2` (including JSON `\u0026` /
// `\\u0026` separators) tokens without a leading `?`, `#`, or `;` and redacts
// values whose keys are explicit standalone credential keys (e.g. oauth_token,
// oauth_verifier, code_verifier, client_secret, access_token) while preserving
// JSON escapes, outer punctuation, and safe boolean metadata flags.
func appendStandaloneFormEncodedSecretSpans(val string, baseOff int, appendSpan func(start, end int)) {
	hasAmp := strings.IndexByte(val, '&') >= 0 || containsASCIIFold(val, `\u0026`)
	hasEq := strings.IndexByte(val, '=') >= 0 || containsASCIIFold(val, `\u003d`)
	if !hasAmp || !hasEq {
		return
	}
	for i := 0; i < len(val); {
		if isStandaloneFormBoundaryByte(val[i]) {
			i++
			continue
		}
		if val[i] == '\\' {
			if cp, _, totalLen, ok := matchJSONUnicodeEscapeAt(val, i); ok {
				if cp <= 0x20 || (cp < 0x80 && isStandaloneFormBoundaryByte(byte(cp))) {
					i += totalLen
					continue
				}
			} else {
				k := i
				for k < len(val) && val[k] == '\\' {
					k++
				}
				bs := k - i
				if k < len(val) && (val[k] == '"' || val[k] == '\'' || (bs%2 == 1 && (val[k] == 'n' || val[k] == 'r' || val[k] == 't'))) {
					i = k + 1
					continue
				}
			}
		}
		tokStart := i
		tokEnd := i
		for i < len(val) {
			c := val[i]
			if isStandaloneFormBoundaryByte(c) {
				tokEnd = i
				break
			}
			if c == '\\' {
				if cp, prefixKeep, totalLen, ok := matchJSONUnicodeEscapeAt(val, i); ok {
					if cp <= 0x20 || (cp < 0x80 && isStandaloneFormBoundaryByte(byte(cp))) {
						tokEnd = i + prefixKeep
						i += totalLen
						break
					}
					i += totalLen
					tokEnd = i
					continue
				}
				k := i
				for k < len(val) && val[k] == '\\' {
					k++
				}
				bs := k - i
				if k >= len(val) || val[k] == '"' || val[k] == '\'' || (bs%2 == 1 && (val[k] == 'n' || val[k] == 'r' || val[k] == 't')) {
					tokEnd = i
					if k < len(val) {
						i = k + 1
					} else {
						i = k
					}
					break
				}
				i = k
				tokEnd = i
				continue
			}
			i++
			tokEnd = i
		}
		tok := val[tokStart:tokEnd]
		if len(tok) < 5 || strings.ContainsAny(tok, "?#;") {
			continue
		}
		if (strings.IndexByte(tok, '&') < 0 && !containsASCIIFold(tok, `\u0026`)) ||
			(strings.IndexByte(tok, '=') < 0 && !containsASCIIFold(tok, `\u003d`)) {
			continue
		}
		for p := 0; p < len(tok); {
			segEnd := len(tok)
			nextP := len(tok)
			for q := p; q < len(tok); q++ {
				if tok[q] == '&' {
					segEnd = q
					nextP = q + 1
					break
				}
				if tok[q] == '\\' {
					if cp, prefixKeep, totalLen, ok := matchJSONUnicodeEscapeAt(tok, q); ok {
						if cp == '&' {
							segEnd = q + prefixKeep
							nextP = q + totalLen
							break
						}
						q += totalLen - 1
					} else if totalLen > 1 {
						q += totalLen - 1
					}
				}
			}
			segStart := p
			seg := tok[segStart:segEnd]
			if eqStart, eqEnd, ok := findQueryParamEqInSegWithOpts(seg, true, false); ok && eqStart > 0 && eqEnd < len(seg) {
				key := decodePercentASCIIKey(seg[:eqStart])
				if segStart == 0 && !isExplicitStandaloneCredentialLogfmtKey(key) && isSafeLogfmtKeyName(key) {
					rest := seg[eqEnd:]
					if eq2Start, eq2End, ok2 := findQueryParamEqInSegWithOpts(rest, true, false); ok2 && eq2Start > 0 && eq2End < len(rest) {
						segStart += eqEnd
						seg = rest
						eqStart = eq2Start
						eqEnd = eq2End
						key = decodePercentASCIIKey(seg[:eqStart])
					}
				}
				if isExplicitStandaloneCredentialLogfmtKey(key) {
					vEndRel := len(seg)
					// Never absorb a trailing odd backslash before an escaped delimiter.
					bsTrail := 0
					for vEndRel-1-bsTrail >= eqEnd && seg[vEndRel-1-bsTrail] == '\\' {
						bsTrail++
					}
					if bsTrail%2 == 1 {
						vEndRel--
					}
					if vEndRel > eqEnd {
						v := seg[eqEnd:vEndRel]
						if v != "[REDACTED]" && v != "[REDACTED_PRIVATE_KEY]" && !isSafeBooleanPasswordMetadataKV(key, v) {
							appendSpan(baseOff+tokStart+segStart+eqEnd, baseOff+tokStart+segStart+vEndRel)
						}
					}
				}
			}
			p = nextP
		}
	}
}

func isConnStringAnchorKeyLow(kLow string) bool {
	switch kLow {
	case "driver", "server", "data source", "datasource", "database", "initial catalog",
		"uid", "user id", "userid", "host", "hostaddr", "hostname", "endpoint",
		"accountendpoint", "account endpoint", "tableendpoint", "blobendpoint",
		"queueendpoint", "fileendpoint", "defaultendpointsprotocol",
		"accountname", "account name", "sharedaccesskeyname",
		"sharedaccesssignature", "shared access signature",
		"dsn", "provider", "network library",
		"port", "dbname", "user", "sslmode", "sslrootcert", "sslcert", "sslkey",
		"trusted_connection", "encrypt", "trustservercertificate", "connect_timeout",
		"application_name", "pgservice":
		return true
	default:
		return false
	}
}

type anchoredSemiConnRun struct {
	start            int
	end              int
	firstAnchorStart int
	standalone       bool
}

// collectAnchoredSemicolonConnStringRuns partitions line in a single O(N) pass
// into contiguous ';'-joined KV runs and returns only the runs that contain at
// least one genuine ';'-delimited connection-string anchor key, recording each
// run's first anchor offset and whether the line contains no other KV runs.
func collectAnchoredSemicolonConnStringRuns(line string) []anchoredSemiConnRun {
	if strings.IndexByte(line, ';') < 0 || strings.IndexByte(line, '=') < 0 {
		return nil
	}
	var runs []anchoredSemiConnRun
	totalKVRuns := 0
	runStart := -1
	runFirstAnchor := -1
	runHasSemi := false
	runHasEq := false
	precededBySemi := false
	flushRun := func(end int) {
		if runStart >= 0 && runHasEq && end > runStart {
			totalKVRuns++
			if runFirstAnchor >= 0 && runHasSemi {
				runs = append(runs, anchoredSemiConnRun{
					start:            runStart,
					end:              end,
					firstAnchorStart: runFirstAnchor,
				})
			}
		}
		runStart = -1
		runFirstAnchor = -1
		runHasSemi = false
		runHasEq = false
		precededBySemi = false
	}
	for i := 0; i < len(line); {
		for i < len(line) {
			switch line[i] {
			case ' ', '\t':
				i++
				continue
			case '\r', '\n':
				flushRun(i)
				i++
				continue
			case ';':
				precededBySemi = true
				if runStart >= 0 {
					runHasSemi = true
				}
				i++
				continue
			}
			break
		}
		if i >= len(line) {
			break
		}
		kStart := i
		if runStart < 0 {
			runStart = kStart
		}
		eqPos := -1
		semiPos := len(line)
		for p := i; p < len(line); p++ {
			if line[p] == '=' {
				eqPos = p
				break
			}
			if line[p] == ';' || line[p] == '\r' || line[p] == '\n' {
				semiPos = p
				break
			}
		}
		if eqPos <= kStart {
			if semiPos < len(line) && line[semiPos] == ';' {
				runHasSemi = true
				precededBySemi = true
				i = semiPos + 1
				continue
			}
			flushRun(semiPos)
			if semiPos < len(line) {
				i = semiPos + 1
			} else {
				break
			}
			continue
		}
		runHasEq = true
		rawKey := strings.TrimSpace(line[kStart:eqPos])
		if qRel := strings.LastIndexAny(rawKey, `"'`); qRel >= 0 && qRel+1 < len(rawKey) {
			rawKey = strings.TrimSpace(rawKey[qRel+1:])
		}
		isAnchor := isConnStringAnchorKeyLow(strings.ToLower(rawKey))
		vPos := eqPos + 1
		for vPos < len(line) && (line[vPos] == ' ' || line[vPos] == '\t') {
			vPos++
		}
		p := vPos
		nextKVStart := -1
		if p < len(line) {
			switch line[p] {
			case '{':
				p++
				for p < len(line) && line[p] != '\r' && line[p] != '\n' {
					if line[p] == '}' {
						if p+1 < len(line) && line[p+1] == '}' {
							p += 2
							continue
						}
						p++
						break
					}
					p++
				}
			case '"':
				p++
				for p < len(line) && line[p] != '\r' && line[p] != '\n' {
					if line[p] == '"' {
						if p+1 < len(line) && line[p+1] == '"' {
							p += 2
							continue
						}
						p++
						break
					}
					if line[p] == '\\' && p+1 < len(line) {
						p += 2
						continue
					}
					p++
				}
			case '\'':
				p++
				for p < len(line) && line[p] != '\r' && line[p] != '\n' {
					if line[p] == '\'' {
						if p+1 < len(line) && line[p+1] == '\'' {
							p += 2
							continue
						}
						p++
						break
					}
					if line[p] == '\\' && p+1 < len(line) {
						p += 2
						continue
					}
					p++
				}
			}
		}
		for p < len(line) && line[p] != ';' && line[p] != '\r' && line[p] != '\n' {
			if line[p] == ' ' || line[p] == '\t' {
				q := p + 1
				for q < len(line) && (line[q] == ' ' || line[q] == '\t') {
					q++
				}
				if q < len(line) && looksLikeFollowingLogfmtKV(line, q) {
					nextKVStart = q
					break
				}
				p = q
				continue
			}
			p++
		}
		terminatedBySemi := nextKVStart < 0 && p < len(line) && line[p] == ';'
		if terminatedBySemi {
			runHasSemi = true
		}
		if isAnchor && (precededBySemi || terminatedBySemi) && runFirstAnchor < 0 {
			runFirstAnchor = kStart
		}
		switch {
		case nextKVStart >= 0:
			// Unquoted whitespace boundary before the next space-separated logfmt pair ends the ';'-run.
			flushRun(p)
			i = nextKVStart
		case p < len(line) && line[p] == ';':
			precededBySemi = true
			i = p + 1
		default:
			flushRun(p)
			if p < len(line) {
				i = p + 1
			} else {
				for idx := range runs {
					runs[idx].standalone = totalKVRuns == 1
				}
				return runs
			}
		}
	}
	flushRun(len(line))
	for idx := range runs {
		runs[idx].standalone = totalKVRuns == 1
	}
	return runs
}

func isKnownMultiWordConnStringKeyLow(low string) bool {
	if isConnStringAnchorKeyLow(low) || isConnStringSecretKey(low) {
		return true
	}
	switch low {
	case "trust server certificate", "application intent", "multi subnet failover",
		"integrated security", "trusted connection", "connect timeout", "connection timeout",
		"command timeout", "packet size", "workstation id", "application name",
		"attach db filename", "multiple active result sets", "column encryption setting",
		"default endpoints protocol", "shared access key name",
		"min pool size", "max pool size", "connect retry count", "connect retry interval":
		return true
	default:
		return false
	}
}

func hasConnStringKVAfterSemicolon(line string, start int) bool {
	if start >= len(line) || isTrailingLineCR(line, start) {
		return false
	}
	first := line[start]
	if (first < 'a' || first > 'z') && (first < 'A' || first > 'Z') && first != '_' {
		return false
	}
	limit := min(len(line), start+48)
	sawSpace := false
	for p := start; p < limit; p++ {
		c := line[p]
		if c == '=' {
			if p <= start || isTrailingBase64PaddingEqAt(line, p) {
				return false
			}
			if !sawSpace {
				return true
			}
			keyTrim := strings.TrimSpace(line[start:p])
			if !strings.ContainsAny(keyTrim, " \t") {
				// Single-word key with optional spaces directly before '=' (e.g. "Encrypt = yes").
				return true
			}
			// Multi-word key is allowed only for known ODBC/ADO.NET/Azure multi-word keys.
			norm := strings.ToLower(strings.Join(strings.Fields(keyTrim), " "))
			return isKnownMultiWordConnStringKeyLow(norm)
		}
		if c == ' ' || c == '\t' {
			sawSpace = true
			continue
		}
		if c == ';' || c == '"' || c == '\'' || c == '\r' || c == '\n' || c == '{' || c == '}' {
			return false
		}
		if !isASCIIAlnum(c) && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return false
}

func isLibpqAnchorKeyLow(kLow string) bool {
	switch kLow {
	case "host", "hostaddr", "port", "dbname", "user", "sslmode",
		"sslrootcert", "sslcert", "sslkey", "connect_timeout",
		"application_name", "pgservice":
		return true
	default:
		return false
	}
}

func isConnStringSecretKey(key string) bool {
	low := strings.ToLower(strings.TrimSpace(key))
	if low == "" || isSafePasswordSuffixMetadataKeyLow(low) {
		return false
	}
	switch low {
	case "pwd", "pass", "password", "passwd", "sslpassword", "ssl_password", "ssl-password", "ssl password",
		"sharedaccesskey", "shared_access_key", "shared-access-key", "shared access key",
		"sharedaccesssignature", "shared_access_signature", "shared-access-signature", "shared access signature",
		"accountkey", "account_key", "account-key", "account key",
		"accesskey", "access_key", "access-key", "access key",
		"clientsecret", "client_secret", "client-secret", "client secret",
		"keystorepassword", "keystore password", "truststorepassword", "truststore password",
		"apikey", "api_key", "api-key", "api key",
		"token", "authtoken", "auth_token", "auth-token", "auth token",
		"accesstoken", "access_token", "access-token", "access token",
		"secret", "secretkey", "secret_key", "secret-key", "secret key",
		"privatekey", "private_key", "private-key", "private key":
		return true
	default:
		return strings.HasSuffix(low, "_password") || strings.HasSuffix(low, "-password") || strings.HasSuffix(low, " password") ||
			strings.HasSuffix(low, "_secret") || strings.HasSuffix(low, "-secret") || strings.HasSuffix(low, " secret") ||
			strings.HasSuffix(low, "_token") || strings.HasSuffix(low, "-token") || strings.HasSuffix(low, " token") ||
			strings.HasSuffix(low, "_api_key") || strings.HasSuffix(low, "-api-key") || strings.HasSuffix(low, " api key")
	}
}

func matchConnStringSemiAt(s string, pos int) int {
	if pos >= len(s) {
		return 0
	}
	if s[pos] == ';' {
		return 1
	}
	if s[pos] == '\\' {
		if cp, prefixKeep, totalLen, ok := matchJSONUnicodeEscapeAt(s, pos); ok && cp == ';' && prefixKeep == 0 {
			return totalLen
		}
	}
	return 0
}

func matchConnStringEqAt(s string, pos int) int {
	if pos >= len(s) {
		return 0
	}
	if s[pos] == '=' {
		return 1
	}
	if s[pos] == '\\' {
		if cp, prefixKeep, totalLen, ok := matchJSONUnicodeEscapeAt(s, pos); ok && cp == '=' && prefixKeep == 0 {
			return totalLen
		}
	}
	return 0
}

func findClosingConnStringEscapedQuoteWithBS(s string, quoteBS int) int {
	isCloseBS := func(bs int) bool {
		if quoteBS <= 1 {
			return bs%2 == 1
		}
		return bs == quoteBS || classifyJSONEscapedQuoteBS(bs, quoteBS) == jsonEscapedQuoteClose
	}
	for i := 0; i < len(s); {
		if s[i] == '\r' || s[i] == '\n' || s[i] == '"' {
			return -1
		}
		if s[i] == '\\' {
			j := i
			for j < len(s) && s[j] == '\\' {
				j++
			}
			if j < len(s) && s[j] == '"' {
				bs := j - i
				if isCloseBS(bs) {
					// Support ADO.NET doubled escaped quotes (e.g. `\"\"` or `\\\"\\\"`) inside a quoted password.
					if j+1 < len(s) && s[j+1] == '\\' {
						j2 := j + 1
						for j2 < len(s) && s[j2] == '\\' {
							j2++
						}
						if j2 < len(s) && s[j2] == '"' && isCloseBS(j2-(j+1)) {
							i = j2 + 1
							continue
						}
					}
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

func isConnStringEscapedQuoteClose(bs, outerQuoteBS int) bool {
	if bs%2 == 0 {
		return false
	}
	if outerQuoteBS <= 1 {
		return bs == 1 || classifyJSONEscapedQuoteBS(bs, outerQuoteBS) == jsonEscapedQuoteClose
	}
	return bs == outerQuoteBS || classifyJSONEscapedQuoteBS(bs, outerQuoteBS) == jsonEscapedQuoteClose
}

func startsWithLibpqKeyEq(s string, pos int) bool {
	kEnd := pos
	for kEnd < len(s) && (isASCIIAlnum(s[kEnd]) || s[kEnd] == '_' || s[kEnd] == '-') {
		kEnd++
	}
	if kEnd <= pos {
		return false
	}
	kLow := strings.ToLower(s[pos:kEnd])
	if !isLibpqAnchorKeyLow(kLow) && !isConnStringSecretKey(kLow) {
		return false
	}
	eqPos := kEnd
	for eqPos < len(s) && (s[eqPos] == ' ' || s[eqPos] == '\t') {
		eqPos++
	}
	return matchConnStringEqAt(s, eqPos) > 0
}

func hasLibpqAnchorHint(s string) bool {
	if strings.IndexByte(s, ' ') < 0 && strings.IndexByte(s, '\t') < 0 {
		return false
	}
	return containsASCIIFold(s, "host") ||
		containsASCIIFold(s, "dbname") ||
		containsASCIIFold(s, "sslmode") ||
		containsASCIIFold(s, "pgservice") ||
		containsASCIIFold(s, "connect_timeout")
}

func findClosingConnStringSingleQuote(s string) int {
	for i := 0; i < len(s); {
		switch s[i] {
		case '\\':
			if i+1 < len(s) && (s[i+1] == '\'' || s[i+1] == '\\') {
				i += 2
				continue
			}
			i++
		case '\'':
			if i+1 < len(s) && s[i+1] == '\'' {
				i += 2
				continue
			}
			return i
		case '\r', '\n':
			return -1
		default:
			i++
		}
	}
	return -1
}

// appendConnectionStringKVSecretSpansInLine scans connection-string credentials
// on a single log line without allowing Pass A/B to cross JSON string literal
// boundaries (for example, an empty `Password=` immediately before a JSON
// string's closing `"`).
func appendConnectionStringKVSecretSpansInLine(line string, lineOffset int, appendSpan func(start, end int)) {
	trimStart := 0
	for trimStart < len(line) && (line[trimStart] == ' ' || line[trimStart] == '\t') {
		trimStart++
	}
	if trimStart >= len(line) {
		return
	}
	scanJSONStrings := func(seg string, segOff int) {
		for i := 0; i < len(seg); {
			rel := strings.IndexByte(seg[i:], '"')
			if rel < 0 {
				break
			}
			strStart := i + rel + 1
			closeRel := findClosingDoubleQuoteOnLine(seg[strStart:])
			strEnd := len(seg)
			nextI := len(seg)
			if closeRel >= 0 {
				strEnd = strStart + closeRel
				nextI = strEnd + 1
			}
			inner := seg[strStart:strEnd]
			if (strings.IndexByte(inner, ';') >= 0 || containsASCIIFold(inner, `\u003b`) || hasLibpqAnchorHint(inner)) &&
				(strings.IndexByte(inner, '=') >= 0 || containsASCIIFold(inner, `\u003d`)) {
				appendConnectionStringKVSecretSpans(inner, segOff+strStart, appendSpan)
			}
			i = nextI
		}
	}
	if line[trimStart] == '{' || line[trimStart] == '[' {
		scanJSONStrings(line, lineOffset)
		return
	}
	// Check for an embedded JSON object on a non-JSON prefix line (e.g. `payload={"other":"..."}`).
	for search := 0; search < len(line); {
		rel := strings.Index(line[search:], `{"`)
		if rel < 0 {
			break
		}
		jIdx := search + rel
		search = jIdx + 2
		if jIdx > 0 {
			prev := line[jIdx-1]
			if prev != ' ' && prev != '\t' && prev != '=' && prev != ':' && prev != ',' && prev != '(' && prev != '[' {
				continue
			}
		}
		closeKey := findClosingDoubleQuoteOnLine(line[jIdx+2:])
		if closeKey <= 0 {
			continue
		}
		afterKey := jIdx + 2 + closeKey + 1
		for afterKey < len(line) && (line[afterKey] == ' ' || line[afterKey] == '\t') {
			afterKey++
		}
		if afterKey < len(line) && line[afterKey] == ':' {
			if jIdx > 0 {
				prefix := line[:jIdx]
				if (strings.IndexByte(prefix, ';') >= 0 || containsASCIIFold(prefix, `\u003b`) || hasLibpqAnchorHint(prefix)) &&
					(strings.IndexByte(prefix, '=') >= 0 || containsASCIIFold(prefix, `\u003d`)) {
					appendConnectionStringKVSecretSpans(prefix, lineOffset, appendSpan)
				}
			}
			scanJSONStrings(line[jIdx:], lineOffset+jIdx)
			return
		}
	}
	appendConnectionStringKVSecretSpans(line, lineOffset, appendSpan)
}

// appendConnectionStringKVSecretSpans masks passwords and secret keys inside
// semicolon-delimited ODBC/ADO.NET/Azure connection strings (e.g.
// `Driver={ODBC Driver 18};Server=db.example,1433;Uid=reader;PWD=Secret;`) and
// space-separated libpq keyword/value connection strings (e.g.
// `host=db.example port=5432 user=reader password=Secret sslmode=require` or
// `password='p a s s'`) when an explicit connection-string anchor key is present.
func appendConnectionStringKVSecretSpans(val string, baseOff int, appendSpan func(start, end int)) {
	if strings.IndexByte(val, '=') < 0 && !containsASCIIFold(val, `\u003d`) {
		return
	}
	type secretSpan struct {
		start int
		end   int
	}
	// Pass A: Semicolon-delimited ODBC / ADO.NET / Azure connection strings.
	var semiRuns []anchoredSemiConnRun
	semiRunsComputed := false
	classifySemiRunAt := func(pos int) semiConnRunMatch {
		if !semiRunsComputed {
			semiRuns = collectAnchoredSemicolonConnStringRuns(val)
			semiRunsComputed = true
		}
		return classifyPosInAnchoredSemiConnRuns(semiRuns, pos)
	}
	if strings.IndexByte(val, ';') >= 0 || containsASCIIFold(val, `\u003b`) {
		hasAnchor := false
		var pending []secretSpan
		var outerQuote byte
		outerQuoteBS := 0
		for i := 0; i < len(val); {
			for i < len(val) {
				if val[i] == ' ' || val[i] == '\t' || val[i] == '\r' || val[i] == '\n' {
					i++
					continue
				}
				if sLen := matchConnStringSemiAt(val, i); sLen > 0 {
					i += sLen
					continue
				}
				break
			}
			if i >= len(val) {
				break
			}
			// Scan key name (ODBC/ADO.NET allows spaces like `Data Source` or `User ID`).
			kStart := i
			eqPos := -1
			eqLen := 0
			stopPos := len(val)
			for p := i; p < len(val); p++ {
				if eLen := matchConnStringEqAt(val, p); eLen > 0 {
					eqPos = p
					eqLen = eLen
					break
				}
				if matchConnStringSemiAt(val, p) > 0 || val[p] == '\r' || val[p] == '\n' || val[p] == '{' || val[p] == '}' {
					stopPos = p
					break
				}
			}
			if eqPos <= kStart {
				if stopPos < len(val) {
					i = stopPos + 1
				} else {
					break
				}
				continue
			}
			rawKey := strings.TrimSpace(val[kStart:eqPos])
			// Strip outer quote or `uri=\"` prefix attached to first key inside JSON msg.
			if qRel := strings.LastIndexAny(rawKey, `"'`); qRel >= 0 && qRel+1 < len(rawKey) {
				if outerQuote == 0 {
					qCh := rawKey[qRel]
					bs := 0
					for qRel-1-bs >= 0 && rawKey[qRel-1-bs] == '\\' {
						bs++
					}
					switch {
					case qCh == '\'' && bs%2 == 0:
						outerQuote = '\''
						outerQuoteBS = 0
					case qCh == '"' && bs%2 == 1:
						outerQuote = '"'
						outerQuoteBS = bs
					case qCh == '"' && bs%2 == 0:
						outerQuote = '"'
						outerQuoteBS = 0
					}
				}
				rawKey = strings.TrimSpace(rawKey[qRel+1:])
			}
			kLow := strings.ToLower(rawKey)
			if isConnStringAnchorKeyLow(kLow) {
				hasAnchor = true
			}
			vPos := eqPos + eqLen
			for vPos < len(val) && (val[vPos] == ' ' || val[vPos] == '\t') {
				vPos++
			}
			// Unwrap non-secret outer field wrappers (`uri=\"Driver=...\"`, `dsn=\"Driver=...\"`,
			// `uri="Driver=..."`) when the wrapped value itself starts a connection-string KV pair.
			if !isConnStringSecretKey(rawKey) && vPos < len(val) {
				unwrapStart := -1
				var unwrapQ byte
				unwrapBS := 0
				switch val[vPos] {
				case '\\':
					bs := 0
					for vPos+bs < len(val) && val[vPos+bs] == '\\' {
						bs++
					}
					if bs%2 == 1 && vPos+bs < len(val) && val[vPos+bs] == '"' {
						unwrapStart = vPos + bs + 1
						unwrapQ = '"'
						unwrapBS = bs
					}
				case '"', '\'':
					unwrapStart = vPos + 1
					unwrapQ = val[vPos]
				}
				if unwrapStart >= 0 && unwrapStart < len(val) {
					hasInnerEq := false
					for p := unwrapStart; p < len(val) && p-unwrapStart < 64; p++ {
						if matchConnStringEqAt(val, p) > 0 {
							hasInnerEq = true
							break
						}
						if matchConnStringSemiAt(val, p) > 0 || val[p] == '"' || val[p] == '\'' || val[p] == '\r' || val[p] == '\n' {
							break
						}
					}
					if hasInnerEq {
						outerQuote = unwrapQ
						outerQuoteBS = unwrapBS
						i = unwrapStart
						continue
					}
				}
			}
			var vStart, vEnd, nextI int
			closingOuterEmpty := false
			if vPos < len(val) {
				switch {
				case val[vPos] == '"' && outerQuote == '"' && outerQuoteBS == 0:
					vStart, vEnd, nextI = vPos, vPos, vPos+1
					outerQuote = 0
					closingOuterEmpty = true
				case val[vPos] == '\'' && outerQuote == '\'' && (vPos+1 >= len(val) || val[vPos+1] != '\''):
					vStart, vEnd, nextI = vPos, vPos, vPos+1
					outerQuote = 0
					closingOuterEmpty = true
				case val[vPos] == '\\' && outerQuote == '"' && outerQuoteBS > 0:
					bs := 0
					for vPos+bs < len(val) && val[vPos+bs] == '\\' {
						bs++
					}
					if vPos+bs < len(val) && val[vPos+bs] == '"' && isConnStringEscapedQuoteClose(bs, outerQuoteBS) {
						vStart, vEnd, nextI = vPos, vPos, vPos+bs+1
						outerQuote = 0
						outerQuoteBS = 0
						closingOuterEmpty = true
					}
				}
			}
			escQuoteBS := 0
			if !closingOuterEmpty && vPos < len(val) && val[vPos] == '\\' {
				bs := 0
				for vPos+bs < len(val) && val[vPos+bs] == '\\' {
					bs++
				}
				if bs%2 == 1 && vPos+bs < len(val) && val[vPos+bs] == '"' {
					escQuoteBS = bs
				}
			}
			switch {
			case closingOuterEmpty:
			case vPos < len(val) && val[vPos] == '{':
				// ODBC braced value `{...}` with `}}` escaping a literal `}`.
				vStart = vPos + 1
				p := vStart
				for p < len(val) {
					if val[p] == '}' {
						if p+1 < len(val) && val[p+1] == '}' {
							p += 2
							continue
						}
						break
					}
					if val[p] == '\r' || val[p] == '\n' {
						break
					}
					p++
				}
				vEnd = p
				nextI = min(len(val), p+1)
				for nextI < len(val) && matchConnStringSemiAt(val, nextI) == 0 && val[nextI] != '\r' && val[nextI] != '\n' {
					nextI++
				}
			case vPos < len(val) && val[vPos] == '\'':
				if vPos+1 < len(val) && val[vPos+1] == '\'' &&
					vPos+2 < len(val) && matchConnStringSemiAt(val, vPos+2) == 0 &&
					val[vPos+2] != '\r' && val[vPos+2] != '\n' {
					// Escaped single-quoted value inside a single-quoted outer wrapper (`Password=''mysecret'';`).
					vStart = vPos + 2
					p := vStart
					for p < len(val) {
						if val[p] == '\'' && p+1 < len(val) && val[p+1] == '\'' {
							if p+3 < len(val) && val[p+2] == '\'' && val[p+3] == '\'' {
								p += 4
								continue
							}
							break
						}
						if val[p] == '\r' || val[p] == '\n' {
							break
						}
						p++
					}
					vEnd = p
					nextI = min(len(val), p+2)
				} else {
					vStart = vPos + 1
					p := vStart
					for p < len(val) {
						if val[p] == '\'' {
							if p+1 < len(val) && val[p+1] == '\'' {
								p += 2
								continue
							}
							break
						}
						if val[p] == '\r' || val[p] == '\n' {
							break
						}
						p++
					}
					vEnd = p
					nextI = min(len(val), p+1)
				}
			case vPos < len(val) && val[vPos] == '"':
				vStart = vPos + 1
				p := vStart
				for p < len(val) && val[p] != '\r' && val[p] != '\n' {
					if val[p] == '"' {
						if p+1 < len(val) && val[p+1] == '"' {
							p += 2
							continue
						}
						break
					}
					if val[p] == '\\' && p+1 < len(val) {
						p += 2
						continue
					}
					p++
				}
				vEnd = p
				nextI = min(len(val), p+1)
			case escQuoteBS > 0:
				vStart = vPos + escQuoteBS + 1
				if closeRel := findClosingConnStringEscapedQuoteWithBS(val[vStart:], escQuoteBS); closeRel >= 0 {
					vEnd = vStart + closeRel
					nextI = vEnd + escQuoteBS + 1
				} else {
					vEnd = len(val)
					nextI = len(val)
				}
			default:
				vStart = vPos
				p := vStart
				nextOverride := -1
				for p < len(val) {
					if val[p] == '\r' || val[p] == '\n' {
						break
					}
					if sLen := matchConnStringSemiAt(val, p); sLen > 0 {
						if !isConnStringSecretKey(rawKey) {
							break
						}
						afterSemi := p + sLen
						for afterSemi < len(val) && (val[afterSemi] == ' ' || val[afterSemi] == '\t') {
							afterSemi++
						}
						shouldBreakSemi := afterSemi >= len(val) ||
							val[afterSemi] == '\r' || val[afterSemi] == '\n' ||
							val[afterSemi] == '"' || val[afterSemi] == '\'' ||
							val[afterSemi] == '}' || val[afterSemi] == ']' ||
							matchConnStringSemiAt(val, afterSemi) > 0 ||
							hasConnStringKVAfterSemicolon(val, afterSemi)
						if !shouldBreakSemi && val[afterSemi] == '\\' && outerQuote == '"' && outerQuoteBS > 0 {
							bs := 0
							for afterSemi+bs < len(val) && val[afterSemi+bs] == '\\' {
								bs++
							}
							if afterSemi+bs < len(val) && val[afterSemi+bs] == '"' && isConnStringEscapedQuoteClose(bs, outerQuoteBS) {
								shouldBreakSemi = true
							}
						}
						if shouldBreakSemi {
							if hasConnStringKVAfterSemicolon(val, afterSemi) && classifySemiRunAt(kStart) == semiConnRunDisputedPostAnchor {
								// Space-separated logfmt line where the only anchor appears in the
								// disputed tail after ';': mask across ';' rather than splitting.
								hasAnchor = true
								p += sLen
								continue
							}
							break
						}
						p += sLen
						continue
					}
					if val[p] == '"' {
						if outerQuote == '"' && outerQuoteBS == 0 {
							nextOverride = p + 1
							outerQuote = 0
							break
						}
						if outerQuote == 0 &&
							(p+1 >= len(val) || val[p+1] == ' ' || val[p+1] == '\t' || val[p+1] == ',' || val[p+1] == '}' || val[p+1] == ']' || val[p+1] == '\r' || val[p+1] == '\n') &&
							strings.IndexByte(val[:kStart], '"') >= 0 {
							break
						}
					}
					if val[p] == '\'' {
						if outerQuote == '\'' {
							nextOverride = p + 1
							outerQuote = 0
							break
						}
						if outerQuote == 0 &&
							(p+1 >= len(val) || val[p+1] == ' ' || val[p+1] == '\t' || val[p+1] == '\r' || val[p+1] == '\n') &&
							strings.IndexByte(val[:kStart], '\'') >= 0 {
							break
						}
					}
					if val[p] == ' ' || val[p] == '\t' {
						q := p + 1
						for q < len(val) && (val[q] == ' ' || val[q] == '\t') {
							q++
						}
						if q < len(val) && looksLikeFollowingLogfmtKV(val, q) {
							break
						}
						p = q - 1
					}
					if val[p] == '\\' {
						cp, prefixKeep, totalLen, ok := matchJSONUnicodeEscapeAt(val, p)
						if ok {
							if cp == ';' || cp == '"' || cp == '\'' || cp <= 0x1f {
								p += prefixKeep
								break
							}
							p += totalLen
							continue
						}
						k := p + totalLen
						if k >= len(val) {
							p = k - (totalLen % 2)
							break
						}
						if val[k] == '"' {
							if outerQuote == '"' && outerQuoteBS > 0 && isConnStringEscapedQuoteClose(totalLen, outerQuoteBS) {
								p = k - (totalLen % 2)
								nextOverride = k + 1
								outerQuote = 0
								outerQuoteBS = 0
								break
							}
							p = k + 1
							continue
						}
						if val[k] == '\'' {
							if outerQuote == '\'' {
								p = k - (totalLen % 2)
								nextOverride = k + 1
								outerQuote = 0
								break
							}
							p = k + 1
							continue
						}
						if totalLen%2 == 1 && (val[k] == 'n' || val[k] == 'r' || val[k] == 't') {
							p = k - 1
							break
						}
						p = k
						continue
					}
					p++
				}
				vEnd = p
				for vEnd > vStart && (val[vEnd-1] == ' ' || val[vEnd-1] == '\t') {
					vEnd--
				}
				if nextOverride >= 0 {
					nextI = nextOverride
				} else {
					nextI = p
				}
			}
			if vEnd > vStart && isConnStringSecretKey(rawKey) {
				v := val[vStart:vEnd]
				if v != "[REDACTED]" && v != "[REDACTED_PRIVATE_KEY]" && !isSafeBooleanPasswordMetadataKV(rawKey, v) {
					pending = append(pending, secretSpan{start: vStart, end: vEnd})
				}
			}
			if nextI <= i {
				i++
			} else {
				i = nextI
			}
		}
		if hasAnchor {
			for _, sp := range pending {
				appendSpan(baseOff+sp.start, baseOff+sp.end)
			}
		}
	}
	// Pass B: Space-separated libpq keyword=value connection strings.
	hasLibpqAnchor := false
	var libpqPending []secretSpan
	var libpqOuterQuote byte
	libpqOuterQuoteBS := 0
	for i := 0; i < len(val); {
		for i < len(val) && (val[i] == ' ' || val[i] == '\t' || val[i] == '\r' || val[i] == '\n' || val[i] == '"' || val[i] == '\'') {
			i++
		}
		if i >= len(val) {
			break
		}
		if val[i] == '\\' {
			if i+1 < len(val) && (val[i+1] == '"' || val[i+1] == 'n' || val[i+1] == 'r' || val[i+1] == 't') {
				i += 2
				continue
			}
		}
		kStart := i
		kEnd := kStart
		for kEnd < len(val) && (isASCIIAlnum(val[kEnd]) || val[kEnd] == '_' || val[kEnd] == '-') {
			kEnd++
		}
		eqPos := kEnd
		for eqPos < len(val) && (val[eqPos] == ' ' || val[eqPos] == '\t') {
			eqPos++
		}
		eqLen := matchConnStringEqAt(val, eqPos)
		if kEnd <= kStart || eqLen == 0 {
			for i < len(val) && val[i] != ' ' && val[i] != '\t' && val[i] != '\r' && val[i] != '\n' {
				i++
			}
			continue
		}
		key := val[kStart:kEnd]
		kLow := strings.ToLower(key)
		vPos := eqPos + eqLen
		hadSpaceAfterEq := false
		for vPos < len(val) && (val[vPos] == ' ' || val[vPos] == '\t') {
			hadSpaceAfterEq = true
			vPos++
		}
		// Empty value followed by another KV pair (e.g. `password= sslmode=require` or `password = sslmode = require`).
		if hadSpaceAfterEq && vPos < len(val) &&
			((eqPos == kEnd && looksLikeFollowingLogfmtKV(val, vPos)) || startsWithLibpqKeyEq(val, vPos)) {
			if isLibpqAnchorKeyLow(kLow) {
				hasLibpqAnchor = true
			}
			i = vPos
			continue
		}
		// Handle outer wrapper `uri=\"host=db.example ...\"` or `uri="host=db.example ..."` where key is not a secret/anchor.
		if !isConnStringSecretKey(key) && !isLibpqAnchorKeyLow(kLow) && vPos < len(val) {
			switch val[vPos] {
			case '\\':
				bs := 0
				for vPos+bs < len(val) && val[vPos+bs] == '\\' {
					bs++
				}
				if bs%2 == 1 && vPos+bs < len(val) && val[vPos+bs] == '"' {
					libpqOuterQuote = '"'
					libpqOuterQuoteBS = bs
					i = vPos + bs + 1
					continue
				}
			case '"':
				libpqOuterQuote = '"'
				libpqOuterQuoteBS = 0
				i = vPos + 1
				continue
			case '\'':
				// Only unwrap single-quoted outer wrappers that contain an inner `=`.
				hasInnerEq := false
				for p := vPos + 1; p < len(val) && p-(vPos+1) < 64; p++ {
					if matchConnStringEqAt(val, p) > 0 {
						hasInnerEq = true
						break
					}
					if val[p] == '\'' || val[p] == '\r' || val[p] == '\n' {
						break
					}
				}
				if hasInnerEq {
					libpqOuterQuote = '\''
					libpqOuterQuoteBS = 0
					i = vPos + 1
					continue
				}
			}
		}
		if isLibpqAnchorKeyLow(kLow) {
			hasLibpqAnchor = true
		}
		// Guard against an empty value immediately before the closing outer quote.
		if vPos < len(val) {
			if val[vPos] == '"' && libpqOuterQuote == '"' && libpqOuterQuoteBS == 0 {
				libpqOuterQuote = 0
				i = vPos + 1
				continue
			}
			if val[vPos] == '\'' && libpqOuterQuote == '\'' {
				libpqOuterQuote = 0
				i = vPos + 1
				continue
			}
			if val[vPos] == '\\' && libpqOuterQuote == '"' && libpqOuterQuoteBS > 0 {
				bs := 0
				for vPos+bs < len(val) && val[vPos+bs] == '\\' {
					bs++
				}
				if vPos+bs < len(val) && val[vPos+bs] == '"' && isConnStringEscapedQuoteClose(bs, libpqOuterQuoteBS) {
					libpqOuterQuote = 0
					libpqOuterQuoteBS = 0
					i = vPos + bs + 1
					continue
				}
			}
		}
		var vStart, vEnd, nextI int
		escQuoteBS := 0
		escSingleQuote := false
		if vPos < len(val) && val[vPos] == '\\' {
			bs := 0
			for vPos+bs < len(val) && val[vPos+bs] == '\\' {
				bs++
			}
			if bs%2 == 1 && vPos+bs < len(val) {
				switch val[vPos+bs] {
				case '"':
					escQuoteBS = bs
				case '\'':
					if bs == 1 {
						escSingleQuote = true
					}
				}
			}
		}
		switch {
		case vPos < len(val) && val[vPos] == '\'':
			// libpq single-quoted value supporting \' and \\ escapes.
			vStart = vPos + 1
			p := vStart
			for p < len(val) {
				if val[p] == '\\' && p+1 < len(val) && (val[p+1] == '\'' || val[p+1] == '\\') {
					p += 2
					continue
				}
				if val[p] == '\'' || val[p] == '\r' || val[p] == '\n' {
					break
				}
				p++
			}
			vEnd = p
			nextI = min(len(val), p+1)
		case vPos < len(val) && val[vPos] == '"':
			vStart = vPos + 1
			p := vStart
			for p < len(val) && val[p] != '"' && val[p] != '\r' && val[p] != '\n' {
				if val[p] == '\\' && p+1 < len(val) {
					p += 2
					continue
				}
				p++
			}
			vEnd = p
			nextI = min(len(val), p+1)
		case escQuoteBS > 0:
			vStart = vPos + escQuoteBS + 1
			if closeRel := findClosingJSONEscapedQuoteWithBS(val[vStart:], escQuoteBS); closeRel >= 0 {
				vEnd = vStart + closeRel
				nextI = vEnd + escQuoteBS + 1
			} else {
				vEnd = len(val)
				nextI = len(val)
			}
		case escSingleQuote:
			vStart = vPos + 2
			p := vStart
			for p < len(val) {
				if val[p] == '\r' || val[p] == '\n' {
					break
				}
				if val[p] == '\\' && p+1 < len(val) {
					if val[p+1] == '\'' {
						after := p + 2
						if after >= len(val) || val[after] == ' ' || val[after] == '\t' ||
							val[after] == '\r' || val[after] == '\n' ||
							((libpqOuterQuote == '\'' || libpqOuterQuote == 0) && val[after] == '\'') {
							break
						}
						p += 2
						continue
					}
					if val[p+1] == '\\' {
						p += 2
						continue
					}
				}
				if val[p] == '\'' && (libpqOuterQuote == '\'' || libpqOuterQuote == 0) {
					break
				}
				p++
			}
			vEnd = p
			if p+1 < len(val) && val[p] == '\\' && val[p+1] == '\'' {
				nextI = p + 2
			} else {
				nextI = p
			}
		default:
			vStart = vPos
			p := vStart
			nextOverride := -1
			for p < len(val) {
				c := val[p]
				if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
					break
				}
				if c == '"' {
					if libpqOuterQuote != '\'' {
						if libpqOuterQuote == '"' && libpqOuterQuoteBS == 0 {
							nextOverride = p + 1
							libpqOuterQuote = 0
						}
						break
					}
				}
				if c == '\'' {
					if libpqOuterQuote != '"' {
						if libpqOuterQuote == '\'' {
							nextOverride = p + 1
							libpqOuterQuote = 0
						}
						break
					}
				}
				if c == ',' || c == ';' {
					if p+1 >= len(val) || val[p+1] == ' ' || val[p+1] == '\t' || val[p+1] == '\r' || val[p+1] == '\n' ||
						val[p+1] == '"' || val[p+1] == '\'' ||
						(looksLikeFollowingLogfmtKV(val, p+1) && (c != ';' || !isConnStringSecretKey(key) || classifySemiRunAt(kStart) != semiConnRunDisputedPostAnchor)) {
						break
					}
				}
				if c == '\\' {
					cp, prefixKeep, totalLen, ok := matchJSONUnicodeEscapeAt(val, p)
					if ok {
						if cp <= 0x20 || cp == '"' || cp == '\'' {
							p += prefixKeep
							break
						}
						p += totalLen
						continue
					}
					k := p + totalLen
					if k >= len(val) || val[k] == '"' || val[k] == '\'' {
						p = k - (totalLen % 2)
						if k < len(val) && val[k] == '"' && libpqOuterQuote == '"' && libpqOuterQuoteBS > 0 && isConnStringEscapedQuoteClose(totalLen, libpqOuterQuoteBS) {
							nextOverride = k + 1
							libpqOuterQuote = 0
							libpqOuterQuoteBS = 0
						}
						break
					}
					if totalLen%2 == 1 && (val[k] == 'n' || val[k] == 'r' || val[k] == 't') {
						p = k - 1
						break
					}
					p = k
					continue
				}
				p++
			}
			vEnd = p
			if nextOverride >= 0 {
				nextI = nextOverride
			} else {
				nextI = p
			}
		}
		if vEnd > vStart && isConnStringSecretKey(key) {
			v := val[vStart:vEnd]
			if v != "[REDACTED]" && v != "[REDACTED_PRIVATE_KEY]" && !isSafeBooleanPasswordMetadataKV(key, v) {
				libpqPending = append(libpqPending, secretSpan{start: vStart, end: vEnd})
			}
		}
		if nextI <= i {
			i++
		} else {
			i = nextI
		}
	}
	if hasLibpqAnchor {
		for _, sp := range libpqPending {
			appendSpan(baseOff+sp.start, baseOff+sp.end)
		}
	}
}

func appendSensitiveURLQueryParamSpansFull(val string, baseOff int, enclosingQuote byte, depth int, allowAmbiguousOpaque, jsonEncodedBS bool, appendSpan func(start, end int)) {
	appendSensitiveURLQueryParamSpansWithExempt(val, baseOff, enclosingQuote, depth, allowAmbiguousOpaque, jsonEncodedBS, false, nil, appendSpan)
}

func appendSensitiveURLQueryParamSpansWithExempt(val string, baseOff int, enclosingQuote byte, depth int, allowAmbiguousOpaque, jsonEncodedBS, exemptNonAuthBenignID bool, blockedMasks []diagSpan, appendSpan func(start, end int)) {
	appendSensitiveWebhookURLPathSpansWithExempt(val, baseOff, appendSpan, enclosingQuote, allowAmbiguousOpaque, exemptNonAuthBenignID, blockedMasks)
	appendStandaloneFormEncodedSecretSpans(val, baseOff, appendSpan)
	appendConnectionStringKVSecretSpans(val, baseOff, appendSpan)
	hasLiteralEq := strings.IndexByte(val, '=') >= 0 || strings.Contains(val, "u003d") || strings.Contains(val, "u003D")
	hasLiteralSep := strings.ContainsAny(val, "?#;") || strings.Contains(val, "u003") || strings.Contains(val, "U003") ||
		strings.Contains(val, "u002") || strings.Contains(val, "U002")
	if !hasLiteralEq || !hasLiteralSep {
		if depth == 0 && strings.IndexByte(val, '%') >= 0 {
			appendPercentEncodedInnerURLSpans(val, baseOff, 0, allowAmbiguousOpaque, appendSpan)
		}
		return
	}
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
				if sawInfluxUserScopes[p.scope] {
					appendSpan(p.start, p.end)
				}
			}
			clear(sawInfluxUserScopes)
		}
		pendingInfluxPasses = pendingInfluxPasses[:0]
	}
	scannedBytes := 0
	paramMode := urlParamModeNone
	sawSlashInToken := false
	sawSchemeDoubleSlash := false
	inJDBCScheme := false
	inOracleJDBCScheme := false
	sawAtInOracleJDBC := false
	sawAuthEqOrNonPortColon := false
	inAuthColonPort := false
	inAuthIPv6 := false
	tokenOpenQuote := enclosingQuote
	tokenOpenQuoteBS := 0
	tokenOpenParen := false
	outsideBS := 0
	resetTokenState := func(q byte) {
		flushInfluxPair()
		paramMode = urlParamModeNone
		sawSlashInToken = false
		sawSchemeDoubleSlash = false
		inJDBCScheme = false
		inOracleJDBCScheme = false
		sawAtInOracleJDBC = false
		sawAuthEqOrNonPortColon = false
		inAuthColonPort = false
		inAuthIPv6 = false
		tokenOpenQuote = q
		tokenOpenQuoteBS = 0
		tokenOpenParen = false
	}
	for pos := 0; pos < len(val); {
		if paramMode == urlParamModeNone {
			scannedBytes++
			c := val[pos]
			if c == '\\' {
				outsideBS++
				pos++
				continue
			}
			if outsideBS > 0 {
				bs := outsideBS
				outsideBS = 0
				if c == '"' || (bs%2 == 1 && (c == 'n' || c == 'r' || c == 't')) {
					prevQuoteBS := tokenOpenQuoteBS
					resetTokenState(enclosingQuote)
					if c == '"' && bs%2 == 1 && prevQuoteBS == 0 {
						tokenOpenQuote = '"'
						tokenOpenQuoteBS = bs
					}
					pos++
					continue
				}
				if c == 'u' || c == 'U' {
					if d, _, ok := matchJSONUnicodeURLSepWithBS(val, pos, bs, false); ok {
						switch d {
						case '?', '#':
							if d != '#' || !inOracleJDBCScheme || sawAtInOracleJDBC {
								paramMode = urlParamModeQuery
							}
						case ';':
							switch {
							case inJDBCScheme && isHostPortJDBCSemicolonPropStart(val[pos+5:], sawAuthEqOrNonPortColon, true):
								paramMode = urlParamModeJDBCMatrix
							case sawSlashInToken:
								paramMode = urlParamModeMatrix
							case sawSchemeDoubleSlash && isHostPortJDBCSemicolonPropStart(val[pos+5:], sawAuthEqOrNonPortColon, false):
								paramMode = urlParamModeJDBCMatrix
							}
						case '=':
							if sawSchemeDoubleSlash && !sawSlashInToken {
								sawAuthEqOrNonPortColon = true
							}
						}
						scannedBytes += 4
						pos += 5
						continue
					}
				}
				if inAuthColonPort {
					sawAuthEqOrNonPortColon = true
				}
			}
			switch c {
			case ' ', '\t':
				resetTokenState(enclosingQuote)
			case '"', '\'':
				resetTokenState(c)
			case '(':
				if !sawSlashInToken && !inJDBCScheme {
					tokenOpenParen = true
				}
			case '[':
				if sawSchemeDoubleSlash && !sawSlashInToken {
					inAuthIPv6 = true
				}
			case ']':
				if inAuthIPv6 {
					inAuthIPv6 = false
				}
			case '/':
				// Do not treat the "://" scheme authority separator as a URI path slash,
				// so semicolons inside URI userinfo (e.g. LDAP DN `ldap://cn=a;ou=b:pw@host`)
				// do not enter path matrix-parameter mode before the actual path begins.
				isFirstSchemeSlash := pos > 0 && val[pos-1] == ':' && pos+1 < len(val) && val[pos+1] == '/'
				isSecondSchemeSlash := pos >= 2 && val[pos-2] == ':' && val[pos-1] == '/'
				if isFirstSchemeSlash || isSecondSchemeSlash {
					sawSchemeDoubleSlash = true
					if isFirstSchemeSlash && isJDBCSchemePrefixAt(val, pos) {
						inJDBCScheme = true
					}
					sawAuthEqOrNonPortColon = false
					inAuthColonPort = false
					inAuthIPv6 = false
				} else {
					sawSlashInToken = true
					inAuthColonPort = false
					inAuthIPv6 = false
				}
			case '@':
				if inOracleJDBCScheme {
					sawAtInOracleJDBC = true
				}
			case '?', '#':
				if c != '#' || !inOracleJDBCScheme || sawAtInOracleJDBC {
					paramMode = urlParamModeQuery
				}
			case ';':
				switch {
				case inJDBCScheme && isHostPortJDBCSemicolonPropStart(val[pos+1:], sawAuthEqOrNonPortColon, true):
					paramMode = urlParamModeJDBCMatrix
				case sawSlashInToken:
					paramMode = urlParamModeMatrix
				case sawSchemeDoubleSlash && isHostPortJDBCSemicolonPropStart(val[pos+1:], sawAuthEqOrNonPortColon, false):
					paramMode = urlParamModeJDBCMatrix
				}
			case ':':
				switch {
				case !inJDBCScheme && isJDBCColonPrefixAt(val, pos):
					inJDBCScheme = true
					if pos+8 <= len(val) && strings.EqualFold(val[pos+1:pos+8], "oracle:") {
						inOracleJDBCScheme = true
						sawAtInOracleJDBC = false
					}
				case sawSlashInToken && sawSchemeDoubleSlash && isJDBCColonPropStart(val[pos+1:]):
					paramMode = urlParamModeJDBCMatrix
				case sawSchemeDoubleSlash && !sawSlashInToken && !inAuthIPv6:
					if inAuthColonPort {
						sawAuthEqOrNonPortColon = true
					} else {
						inAuthColonPort = true
					}
				}
			case '=':
				if sawSchemeDoubleSlash && !sawSlashInToken {
					sawAuthEqOrNonPortColon = true
				}
			default:
				if inAuthColonPort && (c < '0' || c > '9') {
					sawAuthEqOrNonPortColon = true
				}
			}
			pos++
			continue
		}
		for pos < len(val) {
			c := val[pos]
			switch c {
			case '?', '#':
				paramMode = urlParamModeQuery
				scannedBytes++
				pos++
				continue
			case '&', ';':
				scannedBytes++
				pos++
				continue
			case ' ', '\t':
				if paramMode == urlParamModeJDBCMatrix {
					p := pos
					for p < len(val) && (val[p] == ' ' || val[p] == '\t') {
						p++
					}
					if p < len(val) && (val[p] == ';' || func() bool {
						if val[p] == '\\' {
							d, prefixKeep, _, ok := matchJSONUnicodeURLSepAt(val, p, false)
							return ok && d == ';' && prefixKeep == 0
						}
						_, ok := startsWithJDBCPropAssign(val[p:], false)
						return ok
					}()) {
						scannedBytes += p - pos
						pos = p
						continue
					}
				}
			case '\\':
				if d, prefixKeep, n, ok := matchJSONUnicodeURLSepAt(val, pos, false); ok && d != '=' && prefixKeep == 0 {
					if d == '?' || d == '#' {
						paramMode = urlParamModeQuery
					}
					scannedBytes += n
					pos += n
					continue
				}
			}
			break
		}
		if pos >= len(val) {
			break
		}
		if val[pos] == ' ' || val[pos] == '\t' || (val[pos] == '"' && tokenOpenQuote != '\'') || (val[pos] == '\'' && tokenOpenQuote == '\'') || (val[pos] == ')' && tokenOpenParen) {
			scannedBytes++
			resetTokenState(enclosingQuote)
			outsideBS = 0
			pos++
			continue
		}
		if paramMode == urlParamModeMatrix && val[pos] == '/' {
			scannedBytes++
			paramMode = urlParamModeNone
			sawSlashInToken = true
			outsideBS = 0
			pos++
			continue
		}
		segEnd := pos
		bsRun := 0
		nextPos := -1
		exitQuery := false
		resumePath := false
		upgradeToQuery := false
		sawSegEq := false
		atJDBCValStart := false
		inJDBCBraces := false
		segKeyCached := false
		segEqEnd := 0
		segKeySens := false
		segKeyInfluxP := false
		resolveSegKey := func(curSeg string) bool {
			if segKeyCached {
				return true
			}
			eqS, eqE, hasEq := findQueryParamEqInSegWithOpts(curSeg, false, true)
			if !hasEq {
				return false
			}
			kPart := curSeg[:eqS]
			if paramMode == urlParamModeJDBCMatrix {
				kPart = strings.Trim(kPart, " \t")
			}
			segEqEnd = eqE
			segKeySens = isSensitiveURLQueryParamKey(kPart)
			if !segKeySens {
				_, segKeyInfluxP, _ = classifyInfluxUserOrPassKey(kPart)
			}
			segKeyCached = true
			return true
		}
		for segEnd < len(val) {
			scannedBytes++
			c := val[segEnd]
			if c == '\\' {
				bsRun++
				segEnd++
				continue
			}
			if bsRun > 0 {
				if c == '"' || (bsRun%2 == 1 && (c == 'n' || c == 'r' || c == 't')) {
					if c == '"' && inJDBCBraces && tokenOpenQuote == '"' && bsRun%2 == 1 && bsRun > tokenOpenQuoteBS {
						bsRun = 0
						segEnd++
						continue
					}
					nextPos = segEnd + 1
					segEnd -= bsRun
					exitQuery = true
					break
				}
				if c == 'u' || c == 'U' {
					if paramMode == urlParamModeJDBCMatrix {
						if atJDBCValStart {
							if b, bLen, ok := matchJDBCBraceAt(val, segEnd-bsRun, false); ok && b == '{' {
								inJDBCBraces = true
								atJDBCValStart = false
								scannedBytes += bLen - bsRun - 1
								segEnd = segEnd - bsRun + bLen
								bsRun = 0
								continue
							}
						}
						if inJDBCBraces {
							if b, bLen, ok := matchJDBCBraceAt(val, segEnd-bsRun, false); ok && b == '}' {
								nextIdx := segEnd - bsRun + bLen
								scannedBytes += bLen - bsRun - 1
								if nextB, nextLen, ok2 := matchJDBCBraceAt(val, nextIdx, false); ok2 && nextB == '}' {
									scannedBytes += nextLen
									segEnd = nextIdx + nextLen
								} else {
									inJDBCBraces = false
									segEnd = nextIdx
								}
								bsRun = 0
								continue
							}
						}
					}
					if !inJDBCBraces {
						if d, bsUsed, ok := matchJSONUnicodeURLSepWithBS(val, segEnd, bsRun, false); ok {
							if d == '=' {
								if !sawSegEq {
									sawSegEq = true
									if paramMode == urlParamModeJDBCMatrix {
										atJDBCValStart = true
									}
								}
								bsRun = 0
								scannedBytes += 4
								segEnd += 5
								continue
							}
							breakOnSep := true
							switch paramMode {
							case urlParamModeQuery:
								switch d {
								case '?':
									curSeg := val[pos : segEnd-bsUsed]
									if resolveSegKey(curSeg) && shouldKeepQuestionMarkWithKeyKind(segKeySens, segKeyInfluxP, curSeg[segEqEnd:], val[segEnd+5:]) {
										breakOnSep = false
									}
								case ';':
									curSeg := val[pos : segEnd-bsUsed]
									if resolveSegKey(curSeg) && (segKeySens || segKeyInfluxP) && !hasEqBeforeNextQuerySep(val[segEnd+5:]) {
										breakOnSep = false
									}
								}
							case urlParamModeJDBCMatrix:
								if d != ';' {
									curSeg := val[pos : segEnd-bsUsed]
									if resolveSegKey(curSeg) && (segKeySens || segKeyInfluxP) {
										breakOnSep = false
									}
								}
							}
							if breakOnSep {
								if d == '?' || d == '#' {
									upgradeToQuery = true
								}
								nextPos = segEnd + 5
								segEnd -= bsUsed
								scannedBytes += 4
								break
							}
						}
					}
				}
				if c == ';' && paramMode == urlParamModeJDBCMatrix && !inJDBCBraces && sawSegEq &&
					isBackslashEscapedJDBCSemi(bsRun, jsonEncodedBS || enclosingQuote == '"', false) {
					bsRun = 0
					atJDBCValStart = false
					segEnd++
					continue
				}
				bsRun = 0
				atJDBCValStart = false
			}
			if paramMode == urlParamModeJDBCMatrix {
				if !sawSegEq && (c == ' ' || c == '\t') {
					p := segEnd
					for p < len(val) && (val[p] == ' ' || val[p] == '\t') {
						p++
					}
					hasEqAhead := p < len(val) && (val[p] == '=' || func() bool {
						if val[p] == '\\' {
							d, prefixKeep, _, ok := matchJSONUnicodeURLSepAt(val, p, false)
							return ok && d == '=' && prefixKeep == 0
						}
						return false
					}())
					if hasEqAhead {
						scannedBytes += p - segEnd - 1
						segEnd = p
						continue
					}
				}
				if !sawSegEq && c == '=' {
					sawSegEq = true
					atJDBCValStart = true
					segEnd++
					continue
				}
				if atJDBCValStart {
					if c == ' ' || c == '\t' {
						segEnd++
						continue
					}
					atJDBCValStart = false
					if c == '{' {
						inJDBCBraces = true
						segEnd++
						continue
					}
				}
				if inJDBCBraces {
					if (c == '"' && tokenOpenQuote != '\'') || (c == '\'' && tokenOpenQuote == '\'') ||
						(tokenOpenQuote == 0 && (c == ' ' || c == '\t')) {
						exitQuery = true
						break
					}
					if c == '}' {
						if nextB, nextLen, ok2 := matchJDBCBraceAt(val, segEnd+1, false); ok2 && nextB == '}' {
							scannedBytes += nextLen
							segEnd += 1 + nextLen
							continue
						}
						inJDBCBraces = false
						segEnd++
						continue
					}
					segEnd++
					continue
				}
				if sawSegEq && (c == ' ' || c == '\t') {
					p := segEnd
					for p < len(val) && (val[p] == ' ' || val[p] == '\t') {
						p++
					}
					if p >= len(val) || val[p] == ';' || func() bool {
						if val[p] == '\\' {
							d, prefixKeep, _, ok := matchJSONUnicodeURLSepAt(val, p, false)
							return ok && d == ';' && prefixKeep == 0
						}
						return false
					}() {
						nextPos = p
						break
					}
					if tokenOpenQuote != 0 {
						if (val[p] == '"' && tokenOpenQuote != '\'') || (val[p] == '\'' && tokenOpenQuote == '\'') {
							nextPos = p
							exitQuery = true
							break
						}
						if val[p] == '\\' {
							k := p
							for k < len(val) && val[k] == '\\' {
								k++
							}
							if k < len(val) && (val[k] == '"' || ((k-p)%2 == 1 && (val[k] == 'n' || val[k] == 'r' || val[k] == 't'))) {
								nextPos = k + 1
								exitQuery = true
								break
							}
						}
						if enclosingQuote != 0 || !looksLikeFollowingLogfmtKV(val, p) {
							scannedBytes += p - segEnd - 1
							segEnd = p
							continue
						}
					}
				}
			}
			if paramMode == urlParamModeMatrix && c == '/' {
				resumePath = true
				nextPos = segEnd + 1
				break
			}
			if c == '#' {
				if paramMode == urlParamModeJDBCMatrix && resolveSegKey(val[pos:segEnd]) && (segKeySens || segKeyInfluxP) {
					segEnd++
					continue
				}
				upgradeToQuery = true
				break
			}
			if c == '?' {
				breakOnQ := true
				switch paramMode {
				case urlParamModeQuery:
					curSeg := val[pos:segEnd]
					if resolveSegKey(curSeg) && shouldKeepQuestionMarkWithKeyKind(segKeySens, segKeyInfluxP, curSeg[segEqEnd:], val[segEnd+1:]) {
						breakOnQ = false
					}
				case urlParamModeJDBCMatrix:
					if resolveSegKey(val[pos:segEnd]) && (segKeySens || segKeyInfluxP) {
						breakOnQ = false
					}
				}
				if breakOnQ {
					upgradeToQuery = true
					break
				}
			}
			if c == '&' {
				if paramMode == urlParamModeJDBCMatrix && resolveSegKey(val[pos:segEnd]) && (segKeySens || segKeyInfluxP) {
					segEnd++
					continue
				}
				break
			}
			if c == ';' {
				breakOnSemi := true
				if paramMode == urlParamModeQuery {
					curSeg := val[pos:segEnd]
					if resolveSegKey(curSeg) && (segKeySens || segKeyInfluxP) && !hasEqBeforeNextQuerySep(val[segEnd+1:]) {
						breakOnSemi = false
					}
				}
				if breakOnSemi {
					break
				}
			}
			if c == ',' && segEnd+1 < len(val) && (hasHTTPURLPrefixFold(val[segEnd+1:]) || strings.HasPrefix(val[segEnd+1:], "//")) {
				exitQuery = true
				break
			}
			if c == ' ' || c == '\t' || (c == '"' && tokenOpenQuote != '\'') || (c == '\'' && tokenOpenQuote == '\'') || (c == ')' && tokenOpenParen) {
				exitQuery = true
				break
			}
			segEnd++
		}
		seg := val[pos:segEnd]
		if eqStart, eqEnd, ok := findQueryParamEqInSeg(seg, false); ok {
			k := seg[:eqStart]
			vStartRel := eqEnd
			vEndRel := len(seg)
			if paramMode == urlParamModeJDBCMatrix {
				k = strings.Trim(k, " \t")
				for vStartRel < vEndRel && (seg[vStartRel] == ' ' || seg[vStartRel] == '\t') {
					vStartRel++
				}
				for vEndRel > vStartRel && (seg[vEndRel-1] == ' ' || seg[vEndRel-1] == '\t') {
					vEndRel--
				}
			}
			v := seg[vStartRel:vEndRel]
			influxScope, isInfluxPass, isInfluxUP := classifyInfluxUserOrPassKey(k)
			if isInfluxUP && !isInfluxPass && v != "" {
				markInfluxUserScope(influxScope)
			}
			if v != "" && v != "[REDACTED]" && v != "[REDACTED_PRIVATE_KEY]" {
				switch {
				case (isSensitiveURLQueryParamKey(k) && !isSafeBooleanPasswordMetadataKV(k, v)) || isCredentialShapedURLQueryValue(k, v):
					appendSpan(baseOff+pos+vStartRel, baseOff+pos+vEndRel)
				case isInfluxUP && isInfluxPass:
					pendingInfluxPasses = append(pendingInfluxPasses, pendingInfluxPass{
						scope: influxScope,
						start: baseOff + pos + vStartRel,
						end:   baseOff + pos + vEndRel,
					})
					appendPercentEncodedInnerURLSpans(v, baseOff+pos+vStartRel, depth, allowAmbiguousOpaque, appendSpan)
				default:
					appendPercentEncodedInnerURLSpans(v, baseOff+pos+vStartRel, depth, allowAmbiguousOpaque, appendSpan)
				}
			}
		}
		switch {
		case exitQuery:
			resetTokenState(enclosingQuote)
			outsideBS = 0
		case resumePath:
			paramMode = urlParamModeNone
			sawSlashInToken = true
			outsideBS = 0
		case upgradeToQuery:
			paramMode = urlParamModeQuery
		}
		if nextPos > pos {
			pos = nextPos
			continue
		}
		if segEnd == pos {
			pos++
			continue
		}
		pos = segEnd
	}
	flushInfluxPair()
	if testURLQueryParamScanBytesHook != nil {
		testURLQueryParamScanBytesHook(scannedBytes)
	}
}

func (s *logfmtCredEvalState) evalHardUnsafeSlice(key string, start, end int) {
	if end <= start {
		return
	}
	val := s.line[start:end]
	if end == stripSingleTrailingCR(s.line, len(s.line)) && isTrailingHTTPAuthBearerKey(key, s.credContext) && isTrailingBearerKeywordToEOL(s.line, start, end) {
		return
	}
	if !s.credContext {
		if isSafeBooleanPasswordMetadataKV(key, val) {
			return
		}
		if isExplicitStandaloneCredentialLogfmtKey(key) || isUnsafeStandaloneLoggerValue(key, val) {
			s.appendHardUnsafe(start, end)
		} else if strings.IndexByte(val, '/') >= 0 || strings.IndexByte(val, '%') >= 0 || strings.IndexByte(val, '=') >= 0 ||
			strings.Contains(val, "u003") || strings.Contains(val, "U003") || strings.Contains(val, "u002") || strings.Contains(val, "U002") {
			appendSensitiveURLQueryParamSpansWithOpts(val, start, 0, 0, s.hasAuthOrCapabilityContext(), s.appendHardUnsafe)
		}
		return
	}
	safeCaller := strings.EqualFold(key, "caller") && isSafeLogfmtCallerSourceLocation(key, val)
	unsafeCaller := strings.EqualFold(key, "caller") && !safeCaller
	hasRawPathPrefix := hasAnchoredLogfmtPathPrefixOrDrive(val) && !strings.HasPrefix(val, `\"`)
	if unsafeCaller || hasRawPathPrefix || isCredentialBearingLogfmtKey(key) {
		s.appendHardUnsafe(start, end)
		return
	}
	if mayContainDiagPathOpPrefix(val) {
		if opLoc := reDiagPathOpPrefix.FindStringIndex(val); opLoc != nil {
			prefix := strings.ReplaceAll(val[:opLoc[0]], `\"`, "")
			if isSafeLogfmtPathOpPrefix(prefix) {
				return
			}
		}
	}
	if isUnsafeLogfmtSiblingValue(key, val) {
		s.appendHardUnsafe(start, end)
	}
}

func (s *logfmtCredEvalState) evalQuotedField(key string, valStart, closeQ int) {
	val := s.line[valStart+1 : closeQ]
	if !s.credContext {
		if isSafeBooleanPasswordMetadataKV(key, val) {
			return
		}
		if isExplicitStandaloneCredentialLogfmtKey(key) || isUnsafeStandaloneLoggerValue(key, val) ||
			(strings.EqualFold(key, "response") && isDigestResponseHashValue(val) && s.hasDigestAuthContext()) {
			s.appendHardUnsafe(valStart+1, closeQ)
		} else if strings.IndexByte(val, '/') >= 0 || strings.IndexByte(val, '%') >= 0 || strings.IndexByte(val, '=') >= 0 ||
			strings.Contains(val, "u003") || strings.Contains(val, "U003") || strings.Contains(val, "u002") || strings.Contains(val, "U002") {
			appendSensitiveURLQueryParamSpansWithOpts(val, valStart+1, s.line[valStart], 0, s.hasAuthOrCapabilityContext(), s.appendHardUnsafe)
		}
		return
	}
	safeCaller := strings.EqualFold(key, "caller") && isSafeLogfmtCallerSourceLocation(key, val)
	unsafeCaller := strings.EqualFold(key, "caller") && !safeCaller
	failClosed := isFailClosedUnsafeLogfmtSibling(key, val) && !safeCaller
	if unsafeCaller || hasAnchoredLogfmtPathPrefixOrDrive(val) || isCredentialBearingLogfmtKey(key) {
		s.appendHardUnsafe(valStart+1, closeQ)
		return
	}
	isSafePrimaryStatus := isPrimaryStatusLogfmtKey(key) && isSafePrimaryCredentialsStatusProse(val)
	var opLocs [][]int
	if mayContainDiagPathOpPrefix(val) {
		opLocs = reDiagPathOpPrefix.FindAllStringIndex(val, -1)
	}
	switch {
	case len(opLocs) > 0:
		prefix := val[:opLocs[0][0]]
		prefixUnsafe := !isSafeLogfmtPathOpPrefix(prefix)
		isTarget, safeCredProse := isRealLogfmtPathErrorTarget(key, val, opLocs)
		hasExplicitPathOp := false
		for _, loc := range opLocs {
			if !strings.Contains(strings.ToLower(val[loc[0]:loc[1]]), "credentials") {
				hasExplicitPathOp = true
				break
			}
		}
		allowFailClosedTarget := failClosed && !strings.EqualFold(key, "caller") &&
			isPrimaryDiagErrorLogfmtKey(key) && hasExplicitPathOp &&
			strings.TrimSpace(prefix) == "" && isTarget && s.targetSpan == nil
		switch {
		case failClosed && !allowFailClosedTarget:
			if prefixUnsafe || !isTarget || isUnsafeLogfmtSiblingValue(key, val) {
				s.appendHardUnsafe(valStart+1, closeQ)
			} else {
				s.appendFramingUnsafe(valStart+1, closeQ)
			}
		case isSafePrimaryStatus && !failClosed:
			sp := lineJSONStringSpan{start: valStart, end: closeQ}
			s.framedSpans = append(s.framedSpans, sp)
			s.safeStatusSpans = append(s.safeStatusSpans, sp)
		case safeCredProse && !prefixUnsafe && !failClosed:
			s.framedSpans = append(s.framedSpans, lineJSONStringSpan{start: valStart, end: closeQ})
		case !prefixUnsafe && isTarget && s.targetSpan == nil:
			sp := lineJSONStringSpan{start: valStart, end: closeQ}
			s.targetSpan = &sp
			s.framedSpans = append(s.framedSpans, sp)
		default:
			if prefixUnsafe || !isTarget {
				s.appendHardUnsafe(valStart+1, closeQ)
			} else {
				s.failClosedCtx = true
				s.appendHardUnsafe(s.targetSpan.start+1, s.targetSpan.end)
				s.appendHardUnsafe(valStart+1, closeQ)
			}
		}
	case isSafePrimaryStatus:
		s.safeStatusSpans = append(s.safeStatusSpans, lineJSONStringSpan{start: valStart, end: closeQ})
	case isUnsafeLogfmtSiblingValue(key, val):
		s.appendHardUnsafe(valStart+1, closeQ)
	case failClosed:
		s.appendFramingUnsafe(valStart+1, closeQ)
	}
}

func isSafeTokensCounterNamespaceSegment(seg string) bool {
	switch seg {
	case "usage", "llm", "gen_ai", "genai", "metric", "metrics", "stat", "stats",
		"telemetry", "quota", "ratelimit", "rate_limit", "bucket", "billing", "cost",
		"prompt", "completion", "input", "output", "total", "cached", "reasoning", "thinking":
		return true
	default:
		return false
	}
}

func isUnsafeTokensCounterAncestorSegment(seg string) bool {
	switch seg {
	case "recovery", "backup", "auth", "authentication", "authorization", "secret", "secrets",
		"session", "refresh", "access", "api", "id", "user", "client", "oauth", "oauth2",
		"csrf", "xsrf", "security", "credential", "credentials", "header", "headers",
		"cookie", "mfa", "otp", "totp", "reset", "invite", "verify", "verification":
		return true
	default:
		return false
	}
}

// isBareTokensCounterLogfmtKey identifies pure-numeric token-counter logfmt keys
// (bare `tokens`, `quota_tokens`/`token_quota`, and safe namespaced `*.tokens`
// counters). Bare `tokens=<digits>` is only exempted when classifyBareTokensLineContext
// finds an explicit structured token-accounting field or token-measurement event
// on the line and no auth/OTP/verification/PIN veto words; non-numeric values
// and localized verification-code lines always fail closed.
func isBareTokensCounterLogfmtKey(key string) bool {
	if key == "" || strings.ContainsAny(key, "[]") {
		return false
	}
	low := strings.ToLower(key)
	switch low {
	case "tokens", "quota_tokens", "token_quota", "tokens_quota":
		return true
	}
	if !strings.HasSuffix(low, ".tokens") {
		return false
	}
	if _, isHdr := stripHTTPHeaderKeyPrefix(low); isHdr {
		return false
	}
	ns := low[:len(low)-len(".tokens")]
	if ns == "" {
		return false
	}
	var lastSeg string
	for rest := ns; ; {
		var seg string
		if dot := strings.IndexByte(rest, '.'); dot >= 0 {
			seg = rest[:dot]
			rest = rest[dot+1:]
		} else {
			seg = rest
			rest = ""
		}
		if seg == "" || isAllASCIIDigits(seg) || isUnsafeTokensCounterAncestorSegment(seg) {
			return false
		}
		lastSeg = seg
		if rest == "" {
			break
		}
	}
	return isSafeTokensCounterNamespaceSegment(lastSeg)
}

func isPureNumericLogfmtCounter(val string) bool {
	if len(val) == 0 || len(val) > 15 {
		return false
	}
	// Leading-zero multi-digit integers (e.g. "000042", "012345") are numeric
	// codes/OTPs rather than telemetry counters.
	if len(val) > 1 && val[0] == '0' && val[1] != '.' {
		return false
	}
	hasDigit := false
	hasDot := false
	for i := 0; i < len(val); i++ {
		b := val[i]
		switch {
		case b >= '0' && b <= '9':
			hasDigit = true
		case b == '.' && !hasDot && i > 0 && i+1 < len(val):
			hasDot = true
		default:
			return false
		}
	}
	return hasDigit
}

// testBareTokensContextScanBytesHook is an optional test-only hook invoked with
// len(line) each time classifyBareTokensLineContext scans a line. Nil in production.
var testBareTokensContextScanBytesHook func(int)

// classifyBareTokensLineContext fails closed for bare numeric `tokens=<num>`
// fields: it returns bareTokensCtxAllow ONLY when the line carries positive
// telemetry/usage/budget/rate-limit/LLM-counter context AND contains no
// sensitive auth, login, session, verification, reset, issuance, recovery,
// MFA, OTP, identity, password, credential, or secret wording.
func isSensitiveBareTokensWord(w string) bool {
	switch w {
	case "auth", "authn", "authz", "authentication", "authorization",
		"authenticate", "authenticated", "unauthenticated",
		"authorize", "authorized", "unauthorized", "reauth", "unauth",
		"login", "logout", "logon", "logoff", "signin", "signup", "signout",
		"session", "sessions",
		"verify", "verified", "verification",
		"reset", "issued", "issue", "issuance", "issuing",
		"access", "refresh", "csrf", "xsrf", "nonce",
		"created", "creation", "generated", "generate", "generating",
		"mint", "minted", "minting", "rotate", "rotated", "rotation",
		"revoke", "revoked", "revocation", "redeem", "redeemed", "redemption",
		"exchange", "exchanged", "sent", "sms", "emailed",
		"identity", "password", "passwd", "passphrase", "pwd", "amr",
		"secret", "secrets", "credential", "credentials",
		"mfa", "2fa", "totp", "hotp", "otp", "passcode", "passcodes",
		"pincode", "pincodes", "pinvalidation", "validatepin", "verifypin",
		"checkpin", "enterpin", "resetpin", "rotatepin", "sendpin",
		"issuepin", "generatepin", "createpin", "changepin", "updatepin",
		"confirmpin", "unlockpin", "setpin",
		"pinprompt", "pinaccepted", "pinrejected", "pindenied", "pinfailed",
		"pinexpired", "pinlocked", "pinmismatch", "pinattempt", "pinentry",
		"pinchallenge", "acceptpin", "rejectpin", "denypin", "promptpin",
		"tokenvalidation", "validatetoken", "validatingtoken", "checktoken", "tokencheck",
		"multifactor", "authenticator", "recovery",
		"recoverycode", "recoverycodes", "backupcode", "backupcodes",
		"verificationcode", "verificationcodes", "securitycode", "securitycodes",
		"devicecode", "devicecodes", "usercode", "usercodes",
		"activationcode", "activationcodes", "pairingcode", "pairingcodes",
		"onetime", "twofactor", "secondfactor", "mfacode", "mfacodes",
		"accesstoken", "refreshtoken", "idtoken", "csrftoken", "xsrftoken",
		"authtoken", "sessiontoken", "resettoken", "verifytoken",
		"invitetoken", "recoverytoken", "magiclink",
		"enroll", "enrollment", "challenge", "invite", "invitation",
		"oauth", "oauth2", "oidc", "saml", "jwt", "bearer", "apikey", "cookie",
		"passkey", "passkeys", "passwordless", "webauthn",
		"fido", "fido2", "stepup",
		"emailcode", "emailcodes", "smscode", "smscodes", "textcode", "textcodes",
		"voicecode", "voicecodes", "phonecode", "phonecodes",
		"logincode", "logincodes", "signincode", "signincodes",
		"authcode", "authcodes", "accesscode", "accesscodes",
		"resetcode", "resetcodes", "invitecode", "invitecodes",
		"onetimecode", "onetimecodes", "challengecode", "challengecodes",
		"monouso", "jednorazowy", "jednorazowego", "einmalcode", "einmalpasswort":
		return true
	default:
		return false
	}
}

func isPINFailureOrLifecycleWord(w string) bool {
	switch w {
	case "code", "codes", "token", "tokens",
		"validation", "validate", "validated", "validating",
		"verify", "verified", "verifying", "verification",
		"check", "checked", "checking", "entry", "enter", "entered",
		"submit", "submitted", "confirm", "confirmed", "confirmation",
		"attempt", "attempts", "retry", "retries", "retrying", "retried",
		"reset", "rotate", "rotated", "rotation",
		"send", "sent", "issue", "issued", "issuing",
		"generate", "generated", "create", "created",
		"change", "changed", "update", "updated", "unlock", "unlocked",
		"prompt", "prompted", "prompting", "accept", "accepted", "approve", "approved",
		"reject", "rejected", "deny", "denied", "granted", "allow", "allowed", "challenge", "challenged",
		"success", "succeeded", "succeed", "ok", "valid", "pass", "passed", "passing",
		"complete", "completed", "auth", "authenticated", "authorized",
		"revoke", "revoked", "revoking", "revocation",
		"hash", "hashed", "hashing", "digest", "checksum",
		"compare", "compared", "comparing", "comparison",
		"stored", "saved", "cleared", "deleted", "removed", "setup", "enrolled", "enrollment",
		"required", "missing", "lockout", "locked", "blocked", "block", "blocking",
		"throttle", "throttled", "throttling", "limited", "cooldown", "suspended", "disabled",
		"exceeded", "exceeds", "exceed", "exhausted", "reached",
		"mismatch", "match", "matched", "matching", "unmatched",
		"found", "set", "configured", "registered", "recognized", "known", "unknown",
		"unverified", "malformed", "corrupted", "canceled", "cancelled", "aborted",
		"error", "errors", "err", "fail", "fails", "failing", "fault", "exception", "timeout",
		"failed", "failure", "invalid", "incorrect", "wrong", "bad", "expired":
		return true
	default:
		return false
	}
}

func isPINPhraseBridgeWord(w string) bool {
	switch w {
	case "is", "was", "are", "were", "has", "have", "had", "be", "been",
		"does", "did", "do", "not", "no", "too", "already", "temporarily",
		"can", "cannot", "could", "must", "should", "will", "would",
		"to", "for", "of", "the", "a", "an", "still", "now",
		"you", "that", "which", "provided", "supplied", "given",
		"comparison", "compare", "comparing", "lookup", "hash", "digest", "checksum", "salt",
		"limit", "limits", "count", "many", "max", "maximum", "rate", "threshold",
		"your", "user", "account", "card", "device", "security",
		"value", "input", "number", "digit", "digits":
		return true
	default:
		return false
	}
}

func isBenignPINCompoundSuffix(w string) bool {
	switch w {
	case "count", "counts", "total", "totals", "usage", "limit", "limits",
		"max", "items", "board", "boards", "icon", "icons":
		return true
	default:
		return false
	}
}

func isBenignPINCompoundPrefix(w string) bool {
	switch w {
	case "cpu", "mem", "memory", "page", "thread", "numa", "core", "gpio":
		return true
	default:
		return false
	}
}

func hasLocalizedVerificationOrOTPCue(line string) bool {
	hasNonASCII := false
	for i := 0; i < len(line); i++ {
		if line[i] >= 0x80 {
			hasNonASCII = true
			break
		}
	}
	if !hasNonASCII {
		return false
	}
	low := strings.ToLower(line)
	for _, cue := range []string{
		"código", "vérification", "verificación", "verificação",
		"bestätigungscode", "à usage unique", "engångskod",
		"認証コード", "確認コード", "ワンタイム",
		"验证码", "驗證碼", "인증번호", "인증코드",
		"код подтверждения", "одноразовый",
	} {
		if strings.Contains(low, cue) {
			return true
		}
	}
	return false
}

func isCodePromptVerbWord(w string) bool {
	switch w {
	case "enter", "input", "type", "submit", "provide", "insert", "paste",
		"confirm", "verify", "prompt", "prompted", "prompting",
		"ask", "asked", "request", "requested",
		"use", "copy", "apply", "redeem", "check", "find", "retrieve",
		"resend", "resent", "sent", "emailed", "texted":
		return true
	default:
		return false
	}
}

func isCodePromptBridgeWord(w string) bool {
	switch w {
	case "your", "the", "an", "this", "that", "for", "of", "to", "my", "our",
		"new", "next", "latest", "sent", "received", "emailed", "texted",
		"sms", "email", "phone", "mobile", "app", "authenticator",
		"six", "four", "eight", "digit", "digits", "numeric", "short",
		"temp", "temporary", "one", "time", "single", "use", "unique",
		"secret", "security", "login", "signin", "signup", "auth",
		"verification", "verify", "confirmation", "confirm",
		"recovery", "backup", "reset", "access", "activation",
		"invite", "challenge", "mfa", "otp", "2fa", "totp", "pass":
		return true
	default:
		return false
	}
}

func isBenignCodeNounSuffix(w string) bool {
	switch w {
	case "diff", "diffs", "review", "reviews", "reviewer",
		"completion", "completions", "block", "blocks",
		"snippet", "snippets", "change", "changes",
		"fix", "fixes", "path", "paths", "base", "bases",
		"coverage", "style", "format", "formatter", "formatting",
		"lint", "linter", "linting", "quality", "analysis", "analyzer",
		"gen", "generation", "generator", "sample", "samples",
		"example", "examples", "editor", "highlighting", "search",
		"navigation", "folding", "comment", "comments",
		"owner", "owners", "freeze", "churn", "smell",
		"metric", "metrics", "point", "points":
		return true
	default:
		return false
	}
}

func isBenignCodeQualifierPrefix(prev string) bool {
	switch prev {
	case "error", "status", "exit", "http", "response", "return", "result", "reason",
		"source", "country", "currency", "postal", "zip", "area", "promo", "coupon",
		"product", "item", "sku", "lang", "language", "locale", "project", "region":
		return true
	default:
		return false
	}
}

func isCodeLifecycleBridgeWord(w string) bool {
	switch w {
	case "is", "was", "will", "be", "been", "has", "from", "to", "in", "for",
		"your", "the", "my", "our", "valid", "only", "still", "already":
		return true
	default:
		return false
	}
}

func classifyBareTokensLineContext(line string) bareTokensLineContext {
	if testBareTokensContextScanBytesHook != nil {
		testBareTokensContextScanBytesHook(len(line))
	}
	if hasLocalizedVerificationOrOTPCue(line) {
		return bareTokensCtxDisallow
	}
	var prevPrev, prev string
	prevWasLogLevelError := false
	sawCodeInClause := false
	codePromptSteps := 0
	pendingDirectCodePrompt := false
	codeLifecycleSteps := 0
	pendingPin := false
	pinPostSteps := 0
	pinPreSteps := 0
	runEnd := 0
	for i := 0; i < len(line); {
		gapStart := i
		for i < len(line) && !isASCIIAlnum(line[i]) {
			i++
		}
		if i >= len(line) {
			break
		}
		gap := line[gapStart:i]
		inSameIdent := gap == "" || gap == "_" || gap == "-"
		crossedFieldSep := strings.ContainsAny(gap, `=",;{}`)
		prevBeforeSep := prev
		if crossedFieldSep {
			if pendingPin || pendingDirectCodePrompt {
				return bareTokensCtxDisallow
			}
			if pinPostSteps > 0 && prev != "pin" && prev != "pins" {
				pinPostSteps = 0
			}
			pinPreSteps = 0
			sawCodeInClause = false
			codePromptSteps = 0
			codeLifecycleSteps = 0
			prevPrev = ""
			prev = ""
		}
		// At the start of each alphanumeric run, check the whole normalized
		// identifier before CamelCase splitting so mixed-case identifiers such
		// as OAuth2 or WebAuthn are caught directly without splitting into
		// fragments like O / Auth2.
		if i >= runEnd {
			runEnd = i
			for runEnd < len(line) && isASCIIAlnum(line[runEnd]) {
				runEnd++
			}
			runLen := runEnd - i
			if runLen >= 2 && runLen <= 48 {
				var runBuf [48]byte
				for k := range runLen {
					b := line[i+k]
					if b >= 'A' && b <= 'Z' {
						b += 'a' - 'A'
					}
					runBuf[k] = b
				}
				if isSensitiveBareTokensWord(string(runBuf[:runLen])) {
					return bareTokensCtxDisallow
				}
			}
		}
		// Advance one CamelCase / ACRONYM-aware sub-token so compound identifiers
		// like OTPIssued, AuthTokenIssued, SessionReset, PasswordVerification, and
		// MFAChallenge split into their constituent words in a single O(n) pass.
		start := i
		i++
		for i < runEnd {
			prevCh := line[i-1]
			curCh := line[i]
			prevLower := prevCh >= 'a' && prevCh <= 'z'
			prevUpper := prevCh >= 'A' && prevCh <= 'Z'
			prevDigit := prevCh >= '0' && prevCh <= '9'
			curUpper := curCh >= 'A' && curCh <= 'Z'
			// Split on lower->Upper (e.g. Auth|Token|Issued, 2fa|Code) and on
			// digit->Upper (e.g. v2|Access|Token, oauth2|Refresh, step2|Sign|In,
			// 1|Access|Token, 0|Sign|In, sha256|Secret) while keeping leading 2FA intact.
			isLeading2FA := i == start+1 && line[start] == '2' && curCh == 'F'
			if (prevLower || (prevDigit && !isLeading2FA)) && curUpper {
				break
			}
			// Split on ACRONYM->TitleCase (e.g. OTP|Issued, MFA|Challenge, 2FA|Code),
			// keeping OAuth / OAuth2 intact instead of splitting into O|Auth.
			isOAuthPrefix := i == start+1 && (line[start] == 'O' || line[start] == 'o') && curCh == 'A' &&
				start+5 <= runEnd && strings.EqualFold(line[start:start+5], "oauth")
			if prevUpper && curUpper && !isOAuthPrefix && i+1 < runEnd && line[i+1] >= 'a' && line[i+1] <= 'z' {
				break
			}
			i++
		}
		wLen := i - start
		if wLen < 2 || wLen > 48 {
			if pendingPin || pendingDirectCodePrompt {
				return bareTokensCtxDisallow
			}
			prevPrev = ""
			prev = ""
			prevWasLogLevelError = false
			if wLen == 1 {
				// Preserve short phrase bridge across single-char words like "a" or "6".
				if pinPostSteps > 0 {
					pinPostSteps--
				}
				if pinPreSteps > 0 {
					pinPreSteps--
				}
				if codePromptSteps > 0 {
					codePromptSteps--
				}
			}
			continue
		}
		var buf [48]byte
		for k := range wLen {
			b := line[start+k]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			buf[k] = b
		}
		w := string(buf[:wLen])
		// Sensitive auth/verification/reset/recovery/MFA/credential-lifecycle wording always fails closed.
		if isSensitiveBareTokensWord(w) || strings.HasPrefix(w, "verific") {
			return bareTokensCtxDisallow
		}
		if pendingPin {
			if inSameIdent && isBenignPINCompoundSuffix(w) {
				pendingPin = false
			} else {
				return bareTokensCtxDisallow
			}
		}
		if pinPostSteps > 0 {
			if isPINFailureOrLifecycleWord(w) || (prev == "rate" && w == "limit") {
				return bareTokensCtxDisallow
			}
			if isPINPhraseBridgeWord(w) {
				pinPostSteps--
			} else {
				pinPostSteps = 0
			}
		}
		kvAssignPrev := prev
		if crossedFieldSep && !strings.ContainsAny(gap, " \t,;{}") {
			kvAssignPrev = prevBeforeSep
		}
		isLogLevelErrorWord := (w == "error" || w == "errors" || w == "err") && (kvAssignPrev == "level" || kvAssignPrev == "lvl" || kvAssignPrev == "severity")
		isGenericNonPrePINWord := w == "code" || w == "codes" || w == "token" || w == "tokens" ||
			w == "prompt" || w == "match" || w == "ok" || w == "allow" || w == "allowed" ||
			w == "complete" || w == "completed" || w == "pass" || w == "passed" || w == "passing" ||
			w == "success" || w == "succeeded" || w == "succeed" || w == "valid" || w == "set" ||
			w == "found" || w == "known" || w == "configured" || w == "stored" || w == "saved"
		switch {
		case w == "pin" || w == "pins":
			if pinPreSteps > 0 {
				return bareTokensCtxDisallow
			}
			if !inSameIdent || !isBenignPINCompoundPrefix(prev) {
				pendingPin = true
				pinPostSteps = 5
			}
		case (w == "match" || w == "matched" || w == "matching") && (prev == "not" || prev == "no" || prev == "never"):
			pinPreSteps = 3
		case w == "many" && prev == "too":
			pinPreSteps = 3
		case isPINFailureOrLifecycleWord(w) && !isGenericNonPrePINWord && !isLogLevelErrorWord:
			pinPreSteps = 3
		case pinPreSteps > 0:
			if isPINPhraseBridgeWord(w) {
				pinPreSteps--
			} else {
				pinPreSteps = 0
			}
		}
		if w == "token" || w == "tokens" {
			switch prev {
			case "validate", "validated", "validating", "validation",
				"verify", "verified", "verifying", "verification",
				"exchange", "exchanged", "exchanging",
				"issue", "issued", "issuing", "issuance",
				"revoke", "revoked", "revoking", "revocation",
				"rotate", "rotated", "rotating", "rotation",
				"mint", "minted", "minting", "redeem", "redeemed", "redemption",
				"invalid", "expired", "rejected", "denied",
				"fail", "fails", "failing", "failed", "failure", "fault", "exception", "timeout",
				"malformed", "unknown", "unverified":
				return bareTokensCtxDisallow
			case "error", "errors", "err":
				if !prevWasLogLevelError {
					return bareTokensCtxDisallow
				}
			case "check", "checked", "checking",
				"request", "requested", "requesting",
				"enter", "entered", "entering",
				"input",
				"submit", "submitted", "submitting",
				"ask", "asked":
				if w == "token" {
					return bareTokensCtxDisallow
				}
			}
		}
		if w == "pin" || w == "pins" {
			switch kvAssignPrev {
			case "validate", "validated", "validating", "validation",
				"verify", "verified", "verifying", "verification",
				"check", "checked", "checking",
				"enter", "entered", "entering", "entry",
				"submit", "submitted", "submitting",
				"confirm", "confirmed", "confirming", "confirmation",
				"reset", "rotate", "rotated", "rotating", "rotation",
				"send", "sent", "sending", "issue", "issued", "issuing",
				"generate", "generated", "generating", "create", "created", "creating",
				"change", "changed", "changing", "update", "updated", "updating",
				"set", "unlock", "unlocked", "unlocking", "lock", "locked",
				"prompt", "prompted", "prompting", "accept", "accepted",
				"reject", "rejected", "deny", "denied", "challenge", "challenged",
				"invalid", "wrong", "incorrect", "bad", "failed", "expired",
				"unknown", "unverified", "unmatched", "malformed", "corrupted", "canceled", "cancelled", "aborted",
				"method", "amr", "factor", "factors", "type", "grant",
				"kind", "mode", "mechanism", "scheme", "strategy", "flow",
				"user", "account", "card", "device", "security", "auth", "login", "mfa", "2fa":
				return bareTokensCtxDisallow
			}
		}
		switch prev {
		case "sign":
			if w == "in" || w == "up" || w == "out" {
				return bareTokensCtxDisallow
			}
		case "log":
			if w == "in" || w == "out" || w == "on" || w == "off" {
				return bareTokensCtxDisallow
			}
		case "id":
			if w == "token" || w == "tokens" {
				return bareTokensCtxDisallow
			}
		case "magic":
			if w == "link" || w == "code" || w == "token" {
				return bareTokensCtxDisallow
			}
		case "backup":
			if w == "code" || w == "codes" || w == "token" || w == "tokens" || w == "key" || w == "keys" {
				return bareTokensCtxDisallow
			}
		case "token", "tokens":
			switch w {
			case "validate", "validated", "validating", "validation",
				"verify", "verified", "verifying", "verification",
				"check", "checked", "checking",
				"exchange", "exchanged", "exchanging",
				"issue", "issued", "issuing", "issuance",
				"deliver", "delivered", "delivering", "delivery",
				"dispatch", "dispatched", "resend", "resent",
				"revoke", "revoked", "revoking", "revocation",
				"rotate", "rotated", "rotating", "rotation",
				"mint", "minted", "minting", "redeem", "redeemed", "redemption",
				"invalid", "expired", "rejected", "denied",
				"fail", "fails", "failing", "failed", "failure", "fault", "exception", "timeout",
				"error", "errors", "err", "malformed", "unknown", "unverified",
				"accepted", "granted", "mismatch", "challenge":
				return bareTokensCtxDisallow
			case "used", "entered", "submitted", "requested", "required":
				if prev == "token" {
					return bareTokensCtxDisallow
				}
			}
		case "code", "codes":
			switch w {
			case "deliver", "delivered", "delivering", "delivery",
				"dispatch", "dispatched",
				"send", "sent", "sending",
				"resend", "resent",
				"issue", "issued", "issuing",
				"generate", "generated",
				"verify", "verified", "verification",
				"validate", "validated", "validation",
				"accept", "accepted",
				"reject", "rejected",
				"expired", "mismatch":
				return bareTokensCtxDisallow
			}
		case "pin", "pins":
			switch w {
			case "code", "codes", "token", "tokens",
				"validation", "validate", "validated", "validating",
				"verify", "verified", "verifying", "verification",
				"check", "checked", "checking", "entry", "enter", "entered",
				"submit", "submitted", "confirm", "confirmed", "confirmation",
				"attempt", "attempts", "reset", "rotate", "rotated", "rotation",
				"send", "sent", "issue", "issued", "issuing",
				"generate", "generated", "create", "created",
				"change", "changed", "update", "updated", "unlock", "unlocked",
				"prompt", "prompted", "prompting", "accept", "accepted",
				"reject", "rejected", "deny", "denied", "granted", "challenge", "challenged",
				"required", "missing", "lockout", "locked", "mismatch",
				"failed", "failure", "invalid", "expired":
				return bareTokensCtxDisallow
			}
		case "device", "user", "activation", "pairing", "security", "scratch", "confirmation",
			"email", "text", "voice", "phone", "mobile", "whatsapp", "push",
			"recovery", "login", "signin", "auth", "access", "reset", "invite",
			"onetime", "challenge", "confirm", "verify", "pass", "unlock",
			"digit", "digits", "temporary", "temp", "short", "numeric", "account":
			if w == "code" || w == "codes" || w == "token" || w == "tokens" {
				return bareTokensCtxDisallow
			}
		case "step":
			if w == "up" {
				return bareTokensCtxDisallow
			}
		case "api":
			if w == "key" || w == "keys" || w == "token" || w == "tokens" {
				return bareTokensCtxDisallow
			}
		case "one":
			if w == "time" {
				return bareTokensCtxDisallow
			}
		case "two", "multi", "second":
			if w == "factor" {
				return bareTokensCtxDisallow
			}
		case "usage":
			if w == "unique" && sawCodeInClause && !inSameIdent &&
				(i >= len(line) || (line[i] != '_' && line[i] != '-' && line[i] != '=' && line[i] != ':')) {
				return bareTokensCtxDisallow
			}
		}
		if pendingDirectCodePrompt {
			if isBenignCodeNounSuffix(w) {
				pendingDirectCodePrompt = false
			} else {
				return bareTokensCtxDisallow
			}
		}
		if codeLifecycleSteps > 0 {
			switch w {
			case "expires", "expiring", "expire", "expired",
				"inbox", "email", "emailed", "sms", "texted",
				"phone", "mobile", "authenticator", "sent", "resent",
				"delivered", "dispatched":
				return bareTokensCtxDisallow
			case "text":
				if prev == "via" || prev == "by" {
					return bareTokensCtxDisallow
				}
				codeLifecycleSteps = 0
			case "for":
				if prev == "valid" {
					return bareTokensCtxDisallow
				}
				codeLifecycleSteps--
			default:
				if isCodeLifecycleBridgeWord(w) {
					codeLifecycleSteps--
				} else {
					codeLifecycleSteps = 0
				}
			}
		}
		if codePromptSteps > 0 {
			switch {
			case (w == "code" || w == "codes" || w == "token") && !inSameIdent:
				if w == "token" {
					return bareTokensCtxDisallow
				}
				pendingDirectCodePrompt = true
				codePromptSteps = 0
			case isCodePromptBridgeWord(w):
				codePromptSteps--
			case !isCodePromptVerbWord(w):
				codePromptSteps = 0
			}
		}
		if !inSameIdent && !crossedFieldSep && prevPrev == "" && prev == "your" && (w == "code" || w == "codes") {
			pendingDirectCodePrompt = true
		}
		if !inSameIdent && (w == "code" || w == "codes") && !isBenignCodeQualifierPrefix(prev) {
			codeLifecycleSteps = 4
		}
		if !inSameIdent && isCodePromptVerbWord(w) {
			codePromptSteps = 4
		}
		if w == "code" || w == "codes" {
			sawCodeInClause = true
		}
		if !crossedFieldSep && prevPrev == "prompt" && prev == "for" && (w == "token" || w == "tokens" || w == "code" || w == "codes") {
			return bareTokensCtxDisallow
		}
		if !crossedFieldSep && (prev == "token" || prev == "tokens" || prev == "code" || prev == "codes") &&
			(w == "prompt" || w == "prompted" || w == "prompting") {
			return bareTokensCtxDisallow
		}
		prevPrev = prev
		prev = w
		prevWasLogLevelError = isLogLevelErrorWord
	}
	if pendingPin || pendingDirectCodePrompt {
		return bareTokensCtxDisallow
	}
	if hasStructuredTokenAccountingField(line) {
		return bareTokensCtxAllow
	}
	return bareTokensCtxDisallow
}

func isExplicitTokenAccountingKeyLow(kLow string) bool {
	if strings.HasPrefix(kLow, "x-") || strings.HasPrefix(kLow, "x_") {
		return false
	}
	if _, isHdr := stripHTTPHeaderKeyPrefix(kLow); isHdr {
		return false
	}
	switch kLow {
	case "prompt_tokens", "completion_tokens", "input_tokens", "output_tokens",
		"total_tokens", "cached_tokens", "cache_read_tokens", "cache_creation_tokens",
		"reasoning_tokens", "thinking_tokens", "thought_tokens",
		"audio_tokens", "image_tokens", "prediction_tokens",
		"accepted_prediction_tokens", "rejected_prediction_tokens",
		"usage_tokens", "tokens_used", "token_usage", "token_budget", "token_bucket",
		"bucket_tokens", "tokens_per_second", "token_bucket_capacity", "token_refill_rate",
		"quota_tokens",
		"token_count", "tokencount", "billing_tokens", "llm_tokens", "model_tokens",
		"prompt_usage", "token_quota", "tokens_budget", "tokens_quota",
		"usage.tokens", "gen_ai.usage.tokens", "llm.usage.tokens",
		"token.bucket", "token.budget", "token.usage":
		return true
	}
	if dot := strings.LastIndexByte(kLow, '.'); dot >= 0 && dot+1 < len(kLow) {
		leaf := kLow[dot+1:]
		prefix := kLow[:dot]
		if leaf == "tokens" && (prefix == "usage" || strings.HasSuffix(prefix, ".usage") ||
			prefix == "billing" || strings.HasSuffix(prefix, ".billing") ||
			prefix == "quota" || strings.HasSuffix(prefix, ".quota") ||
			prefix == "budget" || strings.HasSuffix(prefix, ".budget")) {
			return true
		}
		return isExplicitTokenAccountingKeyLow(leaf)
	}
	return false
}

func isStructuredAccountingEventKeyLow(kLow string) bool {
	switch kLow {
	case "event", "action", "type", "kind", "metric", "operation", "op":
		return true
	default:
		return false
	}
}

func isExplicitTokenAccountingEventValue(val string) bool {
	hasTokenWord := false
	hasLLMOrPromptWord := false
	hasAccountingWord := false
	hasRateWord := false
	hasLimitWord := false
	hasBudgetOrBucketWord := false
	n := len(val)
	for i := 0; i < n; {
		for i < n && !isASCIIAlnum(val[i]) {
			i++
		}
		if i >= n {
			break
		}
		runEnd := i
		for runEnd < n && isASCIIAlnum(val[runEnd]) {
			runEnd++
		}
		for i < runEnd {
			start := i
			i++
			for i < runEnd {
				prevCh := val[i-1]
				curCh := val[i]
				if ((prevCh >= 'a' && prevCh <= 'z') || (prevCh >= '0' && prevCh <= '9')) && curCh >= 'A' && curCh <= 'Z' {
					break
				}
				if prevCh >= 'A' && prevCh <= 'Z' && curCh >= 'A' && curCh <= 'Z' && i+1 < runEnd && val[i+1] >= 'a' && val[i+1] <= 'z' {
					break
				}
				i++
			}
			wLen := i - start
			if wLen < 3 || wLen > 24 {
				continue
			}
			var buf [24]byte
			for k := range wLen {
				b := val[start+k]
				if b >= 'A' && b <= 'Z' {
					b += 'a' - 'A'
				}
				buf[k] = b
			}
			switch string(buf[:wLen]) {
			case "tokencount":
				return true
			case "token", "tokens":
				hasTokenWord = true
			case "prompt", "completion", "llm", "genai", "model", "inference":
				hasLLMOrPromptWord = true
			case "usage", "meter", "metering", "billing", "billed",
				"count", "counts", "counted", "counting", "quota",
				"throughput", "metric", "metrics", "stats", "accounting", "consumption":
				hasAccountingWord = true
			case "budget", "bucket":
				hasAccountingWord = true
				hasBudgetOrBucketWord = true
			case "rate":
				hasRateWord = true
			case "limit":
				hasLimitWord = true
			}
		}
	}
	return (hasTokenWord && hasAccountingWord) ||
		(hasLLMOrPromptWord && hasAccountingWord) ||
		(hasRateWord && hasLimitWord && hasBudgetOrBucketWord)
}

// isDisallowedBareTokensEventValue reports whether a structured event/action/op
// value describes a credential-prompt, verification, auth, or non-accounting
// token/code lifecycle event that must veto sibling counters (such as
// tokens_remaining) from exempting bare numeric `tokens=`.
func isDisallowedBareTokensEventValue(val string) bool {
	if isExplicitTokenAccountingEventValue(val) {
		return false
	}
	hasPromptWord := false
	hasPromptTargetWord := false
	n := len(val)
	for i := 0; i < n; {
		for i < n && !isASCIIAlnum(val[i]) {
			i++
		}
		if i >= n {
			break
		}
		runEnd := i
		for runEnd < n && isASCIIAlnum(val[runEnd]) {
			runEnd++
		}
		for i < runEnd {
			start := i
			i++
			for i < runEnd {
				prevCh := val[i-1]
				curCh := val[i]
				if ((prevCh >= 'a' && prevCh <= 'z') || (prevCh >= '0' && prevCh <= '9')) && curCh >= 'A' && curCh <= 'Z' {
					break
				}
				if prevCh >= 'A' && prevCh <= 'Z' && curCh >= 'A' && curCh <= 'Z' && i+1 < runEnd && val[i+1] >= 'a' && val[i+1] <= 'z' {
					break
				}
				i++
			}
			wLen := i - start
			if wLen < 2 || wLen > 24 {
				continue
			}
			var buf [24]byte
			for k := range wLen {
				b := val[start+k]
				if b >= 'A' && b <= 'Z' {
					b += 'a' - 'A'
				}
				buf[k] = b
			}
			switch string(buf[:wLen]) {
			case "token", "tokens", "code", "codes",
				"verify", "verified", "verifying", "verification", "verif",
				"confirm", "confirmation", "challenge", "challenged",
				"auth", "authn", "authz", "authenticate", "authenticated",
				"login", "signin", "signup",
				"otp", "mfa", "2fa", "totp", "hotp", "pin", "passcode", "passcodes",
				"reset", "recover", "recovery", "unlock", "enroll", "enrollment",
				"invite", "invitation", "credential", "credentials",
				"secret", "secrets", "password", "passwd", "session",
				"oauth", "oauth2", "oidc", "saml":
				return true
			case "prompt", "prompted", "prompting", "ask", "asked",
				"request", "requested", "enter", "entered", "input", "submit", "submitted":
				hasPromptWord = true
			case "for", "user", "factor", "factors", "pass", "key":
				hasPromptTargetWord = true
			}
		}
	}
	return hasPromptWord && hasPromptTargetWord
}

// hasDisallowedEmbeddedEventInMessage scans an embedded message string (from
// JSON "msg"/"message" or logfmt msg="..."/'...') for structured event/action/
// type/kind/op logfmt assignments whose value is a disallowed credential/prompt
// or non-accounting token event.
func hasDisallowedEmbeddedEventInMessage(inner string) bool {
	eol := len(inner)
	for i := 0; i < eol; {
		c := inner[i]
		if (i == 0 || inner[i-1] == ' ' || inner[i-1] == '\t' || inner[i-1] == ',' || inner[i-1] == ';') && (isASCIIAlnum(c) || c == '_') {
			kEnd, _ := scanLogfmtKeyEnd(inner, i, eol)
			if kEnd > i && kEnd < eol && inner[kEnd] == '=' && !isTrailingBase64PaddingEqAt(inner, kEnd) {
				kLow := strings.ToLower(inner[i:kEnd])
				valStart := kEnd + 1
				var val string
				var nextI int
				switch {
				case valStart < eol && inner[valStart] == '\\' && valStart+1 < eol && inner[valStart+1] == '"':
					vStart := valStart + 2
					vEnd := vStart
					for vEnd < eol {
						if inner[vEnd] == '\\' && vEnd+1 < eol && inner[vEnd+1] == '"' {
							break
						}
						vEnd++
					}
					val = inner[vStart:vEnd]
					nextI = min(eol, vEnd+2)
				case valStart < eol && (inner[valStart] == '"' || inner[valStart] == '\''):
					q := inner[valStart]
					vStart := valStart + 1
					vEnd := vStart
					for vEnd < eol {
						if inner[vEnd] == '\\' && vEnd+1 < eol {
							vEnd += 2
							continue
						}
						if inner[vEnd] == q {
							break
						}
						vEnd++
					}
					val = inner[vStart:vEnd]
					nextI = min(eol, vEnd+1)
				default:
					vEnd := valStart
					for vEnd < eol && inner[vEnd] != ' ' && inner[vEnd] != '\t' && inner[vEnd] != ',' && inner[vEnd] != ';' {
						vEnd++
					}
					val = inner[valStart:vEnd]
					nextI = vEnd
				}
				if isStructuredAccountingEventKeyLow(kLow) && isDisallowedBareTokensEventValue(val) {
					return true
				}
				i = nextI
				continue
			}
		}
		i++
	}
	return false
}

// hasStructuredTokenAccountingField reports whether line contains an explicit
// parsed accounting key (e.g. prompt_tokens=, usage.tokens=, token_bucket=,
// quota_tokens=, tokens_remaining=) or an explicit accounting event/metric
// value on a structured event key (e.g. event=prompt_usage, event=RateLimitBudget,
// {"event":"prompt_usage"}), ignoring logger names and free-text message bodies,
// while allowing explicit credential-prompt/verification/non-accounting-token
// events to veto sibling counters.
func hasStructuredTokenAccountingField(line string) bool {
	eol := stripSingleTrailingCR(line, len(line))
	foundAccounting := false
	for i := 0; i < eol; {
		c := line[i]
		// JSON key: "key": value
		if c == '"' {
			kStart := i + 1
			closeRel := findClosingDoubleQuoteOnLine(line[kStart:eol])
			if closeRel < 0 {
				break
			}
			kEnd := kStart + closeRel
			p := kEnd + 1
			for p < eol && (line[p] == ' ' || line[p] == '\t') {
				p++
			}
			if p >= eol || line[p] != ':' {
				i = kEnd + 1
				continue
			}
			key := line[kStart:kEnd]
			kLow := strings.ToLower(key)
			p++
			for p < eol && (line[p] == ' ' || line[p] == '\t') {
				p++
			}
			if p >= eol {
				break
			}
			if isExplicitTokenAccountingKeyLow(kLow) {
				foundAccounting = true
			}
			if line[p] == '"' {
				vStart := p + 1
				vRel := findClosingDoubleQuoteOnLine(line[vStart:eol])
				if vRel < 0 {
					break
				}
				vEnd := vStart + vRel
				if isStructuredAccountingEventKeyLow(kLow) {
					val := line[vStart:vEnd]
					if isDisallowedBareTokensEventValue(val) {
						return false
					}
					if isExplicitTokenAccountingEventValue(val) {
						foundAccounting = true
					}
				} else if (kLow == "msg" || kLow == "message") && hasDisallowedEmbeddedEventInMessage(line[vStart:vEnd]) {
					return false
				}
				i = vEnd + 1
				continue
			}
			i = p
			continue
		}
		// Logfmt key=value
		if (i == 0 || line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == ',') && (isASCIIAlnum(c) || c == '_') {
			kEnd, _ := scanLogfmtKeyEnd(line, i, eol)
			if kEnd > i && kEnd < eol && line[kEnd] == '=' && !isTrailingBase64PaddingEqAt(line, kEnd) {
				key := line[i:kEnd]
				kLow := strings.ToLower(key)
				valStart := kEnd + 1
				if isExplicitTokenAccountingKeyLow(kLow) {
					foundAccounting = true
				}
				if valStart < eol && (line[valStart] == '"' || line[valStart] == '\'') {
					var vEnd int
					if line[valStart] == '"' {
						rel := scanUnescapedQuoteOrEOL(line[valStart+1 : eol])
						vEnd = min(eol, valStart+1+rel)
					} else {
						vEnd = valStart + 1
						for vEnd < eol {
							if line[vEnd] == '\\' && vEnd+1 < eol {
								vEnd += 2
								continue
							}
							if line[vEnd] == '\'' {
								break
							}
							vEnd++
						}
					}
					if isStructuredAccountingEventKeyLow(kLow) {
						val := line[valStart+1 : vEnd]
						if isDisallowedBareTokensEventValue(val) {
							return false
						}
						if isExplicitTokenAccountingEventValue(val) {
							foundAccounting = true
						}
					} else if (kLow == "msg" || kLow == "message") && hasDisallowedEmbeddedEventInMessage(line[valStart+1:vEnd]) {
						return false
					}
					i = min(eol, vEnd+1)
					continue
				}
				vEnd := valStart
				for vEnd < eol && line[vEnd] != ' ' && line[vEnd] != '\t' && line[vEnd] != ',' {
					vEnd++
				}
				if isStructuredAccountingEventKeyLow(kLow) {
					val := line[valStart:vEnd]
					if isDisallowedBareTokensEventValue(val) {
						return false
					}
					if isExplicitTokenAccountingEventValue(val) {
						foundAccounting = true
					}
				}
				i = vEnd
				continue
			}
		}
		i++
	}
	return foundAccounting
}

func isExemptNumericTokensCounterCached(line string, cache *bareTokensLineContext, key, val string) bool {
	if !isBareTokensCounterLogfmtKey(key) || !isPureNumericLogfmtCounter(val) {
		return false
	}
	if !strings.EqualFold(key, "tokens") {
		return true
	}
	if cache != nil {
		if *cache == bareTokensCtxUncomputed {
			*cache = classifyBareTokensLineContext(line)
		}
		return *cache == bareTokensCtxAllow
	}
	return classifyBareTokensLineContext(line) == bareTokensCtxAllow
}

func (s *logfmtCredEvalState) evalUnquotedField(key string, valStart, vEnd int, keyFlags logfmtKeyClassFlags) {
	val := s.line[valStart:vEnd]
	trailingBearer := keyFlags&logfmtKeyTrailingHTTPAuthBearer != 0 && isTrailingBearerKeywordToEOL(s.line, valStart, vEnd)
	if !s.credContext {
		if (keyFlags&logfmtKeyBareTokensCounter != 0 && isExemptNumericTokensCounterCached(s.line, &s.bareTokensCtx, key, val)) ||
			(keyFlags&logfmtKeySafePassMetaKey != 0 && isSafeBooleanPasswordMetadataKV(key, val)) {
			return
		}
		if (keyFlags&logfmtKeyExplicitCred != 0 && !trailingBearer) ||
			(keyFlags&logfmtKeyLogger != 0 && isUnsafeStandaloneLoggerValue(key, val)) ||
			(keyFlags&logfmtKeyResponse != 0 && isDigestResponseHashValue(val) && s.hasDigestAuthContext()) {
			s.appendHardUnsafe(valStart, vEnd)
		} else if strings.IndexByte(val, '/') >= 0 || strings.IndexByte(val, '%') >= 0 || strings.IndexByte(val, '=') >= 0 ||
			(len(val) >= 4 && (strings.Contains(val, "u003") || strings.Contains(val, "U003") || strings.Contains(val, "u002") || strings.Contains(val, "U002"))) {
			appendSensitiveURLQueryParamSpansWithOpts(val, valStart, 0, 0, s.hasAuthOrCapabilityContext(), s.appendHardUnsafe)
		}
		return
	}
	safeCaller := strings.EqualFold(key, "caller") && isSafeLogfmtCallerSourceLocation(key, val)
	unsafeCaller := strings.EqualFold(key, "caller") && !safeCaller
	failClosed := isFailClosedUnsafeLogfmtSibling(key, val) && !safeCaller
	if unsafeCaller || keyFlags&logfmtKeyCredBearing != 0 || isUnsafeLogfmtSiblingValue(key, val) {
		if !trailingBearer {
			s.appendHardUnsafe(valStart, vEnd)
		}
	} else if failClosed {
		s.appendFramingUnsafe(valStart, vEnd)
	}
}

func buildLineLogfmtContextWithSiblingSpans(line string) (*lineLogfmtContext, []diagSpan) {
	ctx, spans, _ := buildLineLogfmtContextWithSiblingSpansAndContainer(line)
	return ctx, spans
}

func buildLineLogfmtContextWithSiblingSpansAndContainer(line string) (*lineLogfmtContext, []diagSpan, diagCredContainerState) {
	return buildLineLogfmtContextAndCredentialSpansWithContainer(line, true)
}

func collectStandaloneLogfmtCredentialSpansWithContainerAndEnclosingMasks(line string, lineOffset int, enclosingMasks []diagSpan, allowZeroObjStart bool) ([]diagSpan, diagCredContainerState) {
	_, spans, exitContainer := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, lineOffset, false, enclosingMasks, allowZeroObjStart)
	if len(spans) == 0 {
		return nil, exitContainer
	}
	if lineOffset == 0 {
		return spans, exitContainer
	}
	for i := range spans {
		spans[i].start += lineOffset
		spans[i].end += lineOffset
	}
	return spans, exitContainer
}

func buildLineLogfmtContextAndCredentialSpansWithContainer(line string, credContext bool) (*lineLogfmtContext, []diagSpan, diagCredContainerState) {
	return buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, credContext, nil, true)
}

func coveringSortedSpanBinary(masks []diagSpan, pos int) (diagSpan, bool) {
	if len(masks) == 0 {
		return diagSpan{}, false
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
	if !found || idx >= len(masks) {
		return diagSpan{}, false
	}
	return masks[idx], true
}

// testLogfmtCloseDelimScanHook is an optional test-only hook invoked once per
// lazy lastCloseDelimIdx line scan with the scanned prefix length (eol) in
// buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks. Nil
// in production.
var testLogfmtCloseDelimScanHook func(int)

func buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line string, lineOffset int, credContext bool, enclosingMasks []diagSpan, allowZeroObjStart bool) (*lineLogfmtContext, []diagSpan, diagCredContainerState) {
	if !strings.ContainsRune(line, '=') {
		return nil, nil, diagCredContainerState{}
	}
	eol := stripSingleTrailingCR(line, len(line))
	st := logfmtCredEvalState{
		line:        line,
		credContext: credContext,
	}
	invalidLogfmt := false
	afterField := false
	noMoreClosingQuote := false
	containerFailBudget := 4096
	jsonScanFailBudget := 4096
	linePEMChecked := false
	linePEMSpansComputed := false
	lastPEMDashIdx := -1
	lineCloseDelimChecked := false
	lastCloseDelimIdx := -1
	var cachedLinePEMMasks []diagSpan
	var exitCredContainer diagCredContainerState
	for i := 0; i < len(line); {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if afterField && i < len(line) && line[i] == ',' {
			if !isValidLogfmtTrailingSeparatorAfterComma(line, i) {
				invalidLogfmt = true
				i = advancePastMalformedLogfmtTokenWithBudgetAndQuoteHint(line, i, lineOffset, enclosingMasks, &noMoreClosingQuote, &jsonScanFailBudget, allowZeroObjStart)
				afterField = false
				continue
			}
			i++
			afterField = false
			for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
				i++
			}
		}
		if i >= len(line) || isTrailingLineCR(line, i) {
			break
		}
		if cov, covered := coveringSortedSpanBinary(enclosingMasks, lineOffset+i); covered {
			nextI := min(len(line), cov.end-lineOffset)
			if nextI <= i {
				nextI = i + 1
			}
			i = nextI
			afterField = false
			continue
		}
		kEnd, _ := scanLogfmtKeyEnd(line, i, len(line))
		if kEnd <= i || kEnd >= len(line) || line[kEnd] != '=' || isTrailingBase64PaddingEqAt(line, kEnd) {
			if _, ok := scanDataURIHeaderComma(line, i); ok {
				vEnd, nextIdx, commaConsumed := scanDataURITokenEnd(line, i)
				if credContext {
					st.appendHardUnsafe(i, vEnd)
				}
				i = nextIdx
				afterField = !commaConsumed
				continue
			}
			if markerLen, ok := matchRedactedTokenLenAt(line, i); ok {
				i += markerLen
				afterField = true
				continue
			}
			invalidLogfmt = true
			i = advancePastMalformedLogfmtTokenWithBudgetAndQuoteHint(line, i, lineOffset, enclosingMasks, &noMoreClosingQuote, &jsonScanFailBudget, allowZeroObjStart)
			afterField = false
			continue
		}
		key := line[i:kEnd]
		valStart := kEnd + 1
		keyFlags := st.classifyKey(key)
		if valStart < len(line) && keyFlags&(logfmtKeyExplicitCred|logfmtKeyCredBearing) == 0 {
			if cov, covered := coveringSortedSpanBinary(enclosingMasks, lineOffset+valStart); covered {
				nextI := min(len(line), cov.end-lineOffset)
				if nextI <= valStart {
					nextI = valStart + 1
				}
				i = nextI
				afterField = true
				continue
			}
		}
		if valStart < len(line) && line[valStart] == '"' {
			rel := scanUnescapedQuoteOrEOL(line[valStart+1:])
			closeQ := valStart + 1 + rel
			if closeQ < len(line) && closeQ+1 < len(line) && (line[closeQ+1] == '"' || line[closeQ+1] == ';') && st.inSemicolonConnStringRun(i) {
				// Support ADO.NET doubled quotes (`Password="my""secret";Encrypt=yes`) in standalone semicolon connection strings.
				for closeQ < len(line) && closeQ+1 < len(line) && line[closeQ+1] == '"' {
					nextRel := scanUnescapedQuoteOrEOL(line[closeQ+2:])
					closeQ = closeQ + 2 + nextRel
				}
				if closeQ < len(line) && (closeQ+1 >= len(line) || line[closeQ+1] == ';' || line[closeQ+1] == ' ' || line[closeQ+1] == '\t' || isTrailingLineCR(line, closeQ+1)) {
					st.evalQuotedField(key, valStart, closeQ)
					if closeQ+1 < len(line) && line[closeQ+1] == ';' {
						i = closeQ + 2
					} else {
						i = closeQ + 1
					}
					afterField = true
					continue
				}
			}
			if closeQ >= len(line) {
				st.evalHardUnsafeSlice(key, valStart+1, stripSingleTrailingCR(line, len(line)))
				invalidLogfmt = true
				break
			}
			if closeQ+1 < len(line) && line[closeQ+1] != ' ' && line[closeQ+1] != '\t' && !isTrailingLineCR(line, closeQ+1) {
				if line[closeQ+1] != ',' || !isValidLogfmtTrailingSeparatorAfterComma(line, closeQ+1) {
					st.evalHardUnsafeSlice(key, valStart+1, closeQ)
					invalidLogfmt = true
					i = advancePastMalformedLogfmtTokenWithBudgetAndQuoteHint(line, closeQ+1, lineOffset, enclosingMasks, &noMoreClosingQuote, &jsonScanFailBudget, allowZeroObjStart)
					afterField = false
					continue
				}
			} else if closeQ+1 < len(line) && (line[closeQ+1] == ' ' || line[closeQ+1] == '\t') {
				nextNS := closeQ + 1
				for nextNS < len(line) && (line[nextNS] == ' ' || line[nextNS] == '\t') {
					nextNS++
				}
				if nextNS < len(line) && line[nextNS] == ',' && !isValidLogfmtTrailingSeparatorAfterComma(line, nextNS) {
					st.evalHardUnsafeSlice(key, valStart+1, closeQ)
					invalidLogfmt = true
					i = advancePastMalformedLogfmtTokenWithBudgetAndQuoteHint(line, nextNS, lineOffset, enclosingMasks, &noMoreClosingQuote, &jsonScanFailBudget, allowZeroObjStart)
					afterField = false
					continue
				}
			}
			st.evalQuotedField(key, valStart, closeQ)
			i = closeQ + 1
			afterField = true
			continue
		}
		if valStart < len(line) && line[valStart] == '\'' {
			if rel := findClosingConnStringSingleQuote(line[valStart+1 : eol]); rel >= 0 {
				closeQ := valStart + 1 + rel
				innerSQ := line[valStart+1 : closeQ]
				isJDBCOrSQLServer := (valStart+6 <= len(line) && strings.EqualFold(line[valStart+1:valStart+6], "jdbc:")) ||
					(valStart+13 <= len(line) && strings.EqualFold(line[valStart+1:valStart+13], "sqlserver://"))
				isSingleQuotedConnStr := keyFlags&(logfmtKeyExplicitCred|logfmtKeyCredBearing) == 0 &&
					(closeQ+1 >= eol || line[closeQ+1] == ' ' || line[closeQ+1] == '\t' || line[closeQ+1] == ',') &&
					(strings.IndexByte(innerSQ, ';') >= 0 || hasLibpqAnchorHint(innerSQ)) && strings.IndexByte(innerSQ, '=') >= 0
				isSingleQuotedCredVal := keyFlags&(logfmtKeyExplicitCred|logfmtKeyCredBearing) != 0 &&
					(closeQ+1 >= eol || line[closeQ+1] == ' ' || line[closeQ+1] == '\t' || line[closeQ+1] == ',' || line[closeQ+1] == ';')
				if isJDBCOrSQLServer || isSingleQuotedConnStr || isSingleQuotedCredVal {
					st.evalQuotedField(key, valStart, closeQ)
					if isSingleQuotedCredVal && closeQ+1 < eol && line[closeQ+1] == ';' && st.inSemicolonConnStringRun(i) {
						i = min(eol, closeQ+2)
					} else {
						i = min(eol, closeQ+1)
					}
					afterField = true
					continue
				}
			}
		}
		if mLen, ok := matchRedactedTokenLenWithDelimAt(line, valStart, true); ok {
			endPos := valStart + mLen
			if endPos >= len(line) || isLogfmtContainerTrailingDelim(line[endPos]) {
				i = endPos
				afterField = true
				continue
			}
		}
		if valStart < len(line) && (line[valStart] == '{' || line[valStart] == '[') {
			isCredKey := keyFlags&(logfmtKeyExplicitCred|logfmtKeyCredBearing) != 0
			if isCredKey && !isPosCoveredBySortedMasks(lineOffset+valStart, enclosingMasks) {
				if line[valStart] == '{' && i > 0 && line[i-1] == ';' {
					if end, ok := scanBracedJDBCPropEndInLine(line, valStart, eol); ok {
						st.evalUnquotedField(key, valStart, end, keyFlags)
						i = end
						afterField = true
						continue
					}
				}
				tryBalancedContainer := func(end int) bool {
					if (line[valStart] == '{' || end >= eol || isLogfmtContainerTrailingDelim(line[end])) &&
						strings.ContainsAny(line[valStart:end], " \t,\"{}\\\r\n") {
						st.evalUnquotedField(key, valStart, end, keyFlags)
						i = end
						afterField = true
						return true
					}
					return false
				}
				savedFailBudget := containerFailBudget
				if !linePEMChecked {
					linePEMChecked = true
					lastPEMDashIdx = strings.LastIndex(line[:eol], "-----")
				}
				var linePEMMasks []diagSpan
				if valStart <= lastPEMDashIdx {
					if !linePEMSpansComputed {
						linePEMSpansComputed = true
						if ps, _ := collectPEMLineSpans(line); len(ps) > 0 {
							merged := mergeSortedDiagIntervals(ps)
							cachedLinePEMMasks = merged[:len(merged):len(merged)]
						}
					}
					linePEMMasks = cachedLinePEMMasks
				}
				if end, ok, exitState, reachedEOL := findBalancedLogfmtContainerEndWithState(line, valStart, &containerFailBudget, linePEMMasks); ok {
					if tryBalancedContainer(end) {
						continue
					}
					if strings.ContainsAny(line[valStart:end], " \t,\r\n") {
						if containerFailBudget > end-valStart {
							containerFailBudget -= end - valStart
						} else {
							containerFailBudget = 0
						}
					}
				} else {
					trailingUnclosed := false
					if savedFailBudget <= 0 {
						// Lazily locate the last closing delimiter on the line once in O(N) with 0 allocs.
						// When no ']' or '}' follows valStart, the unclosed container fails closed and
						// breaks out of the line scan. If a later ']' or '}' appears anywhere in
						// line[valStart+1:eol] (including inside quotes or a rejected ]x token), non-auth
						// containers fall back to single-token scanning once the budget is exhausted to
						// avoid O(N^2) rescans, while HTTP auth-array intros still scan for a matching
						// close delimiter (consuming any rejected unquoted field tail through unquoted
						// field-end scanning in O(N) so trailing fields and later container carry-over
						// survive) and otherwise fail closed through EOL without carry-over.
						if !lineCloseDelimChecked {
							lineCloseDelimChecked = true
							if testLogfmtCloseDelimScanHook != nil {
								testLogfmtCloseDelimScanHook(eol)
							}
							lastCloseDelimIdx = max(strings.LastIndexByte(line[:eol], ']'), strings.LastIndexByte(line[:eol], '}'))
						}
						trailingUnclosed = valStart > lastCloseDelimIdx
					}
					scanContainer := savedFailBudget > 0 || trailingUnclosed
					isAuthArrayIntro := line[valStart] == '[' && keyFlags&logfmtKeyHTTPAuthScheme != 0
					if isAuthArrayIntro {
						if !scanContainer && valStart+1 < eol {
							maskEnd, stepExit := stepDiagCredContainerLineWithMasks(line[valStart+1:eol], valStart+1, diagCredContainerState{active: true, depth: 1}, linePEMMasks)
							if !stepExit.active {
								end := min(eol, valStart+1+maskEnd)
								if tryBalancedContainer(end) {
									continue
								}
								vEnd, nextIdx, commaConsumed := scanLogfmtUnquotedFieldEndWithFlagsAndAnchor(line, i, end-1, keyFlags&^logfmtKeyHTTPAuthScheme, &st)
								val := line[valStart:vEnd]
								st.evalUnquotedField(key, valStart, vEnd, keyFlags)
								if strings.ContainsAny(val, `"{}\`) {
									invalidLogfmt = true
								}
								i = nextIdx
								afterField = !commaConsumed
								continue
							}
						}
						if valStart+1 < eol && strings.TrimSpace(line[valStart+1:eol]) != "" {
							st.appendHardUnsafe(valStart, eol)
							break
						}
					} else if scanContainer {
						if !reachedEOL {
							if valStart+1 < eol {
								maskEnd, stepExit := stepDiagCredContainerLineWithMasks(line[valStart+1:eol], valStart+1, diagCredContainerState{active: true, depth: 1}, linePEMMasks)
								exitState = stepExit
								if !exitState.active {
									end := min(eol, valStart+1+maskEnd)
									if tryBalancedContainer(end) {
										containerFailBudget = savedFailBudget
										continue
									}
									if savedFailBudget > end-valStart {
										containerFailBudget = savedFailBudget - (end - valStart)
									} else {
										containerFailBudget = 0
									}
								}
							} else {
								exitState = diagCredContainerState{active: true, depth: 1}
							}
						}
						if reachedEOL || exitState.active {
							// Mask unclosed credential JSON/array values through EOL and carry container
							// depth onto continuation lines without discarding preceding framing.
							st.appendHardUnsafe(valStart, eol)
							if exitState.active {
								exitCredContainer = exitState
							}
							break
						}
					}
				}
			} else if !isCredKey &&
				isLikelyJSONContainerPrefix(line[valStart:]) {
				invalidLogfmt = true
				i = advancePastMalformedLogfmtTokenWithBudgetAndQuoteHint(line, valStart, lineOffset, enclosingMasks, &noMoreClosingQuote, &jsonScanFailBudget, allowZeroObjStart)
				afterField = false
				continue
			}
		}
		vEnd, nextIdx, commaConsumed := scanLogfmtUnquotedFieldEndWithFlagsAndAnchor(line, i, valStart, keyFlags, &st)
		val := line[valStart:vEnd]
		st.evalUnquotedField(key, valStart, vEnd, keyFlags)
		if strings.ContainsAny(val, `"{}\`) {
			invalidLogfmt = true
		}
		i = nextIdx
		afterField = !commaConsumed
	}
	if !credContext {
		return nil, st.hardUnsafeSpans, exitCredContainer
	}
	if invalidLogfmt {
		return nil, st.hardUnsafeSpans, exitCredContainer
	}
	st.hardUnsafeSpans = append(st.hardUnsafeSpans, st.framingOnlyUnsafeSpans...)
	if st.failClosedCtx || (len(st.framedSpans) == 0 && len(st.safeStatusSpans) == 0) {
		return nil, st.hardUnsafeSpans, exitCredContainer
	}
	return &lineLogfmtContext{
		line:            line,
		strSpans:        st.framedSpans,
		safeStatusSpans: st.safeStatusSpans,
	}, st.hardUnsafeSpans, exitCredContainer
}

func (c *lineLogfmtContext) isSafeStatusString(opStart int) bool {
	if c == nil || len(c.safeStatusSpans) == 0 {
		return false
	}
	idx, found := slices.BinarySearchFunc(c.safeStatusSpans, opStart, func(sp lineJSONStringSpan, target int) int {
		if sp.end < target {
			return -1
		}
		if sp.start >= target {
			return 1
		}
		return 0
	})
	if !found {
		return false
	}
	sp := c.safeStatusSpans[idx]
	return sp.start < opStart && opStart < sp.end
}

func (c *lineLogfmtContext) containingString(opStart, pathStart int) (lineJSONStringSpan, bool) {
	if c == nil || len(c.strSpans) == 0 {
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

func stripSingleTrailingCR(line string, end int) int {
	if end == len(line) && strings.HasSuffix(line, "\r") {
		return end - 1
	}
	return end
}

func isSafeShortLowercaseIdentifier(v string) bool {
	if len(v) == 0 || len(v) > 32 || v[0] < 'a' || v[0] > 'z' {
		return false
	}
	hasSep := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '-' || c == '_' || c == '.' {
			hasSep = true
			continue
		}
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	if !hasSep && len(v) > 16 {
		return false
	}
	if strings.Contains(v, "..") || hasDisallowedCredentialFileExt(v) || hasSecretTokenPrefix(v) ||
		strings.Contains(v, "secret") || strings.Contains(v, "passwd") || strings.Contains(v, "password") ||
		strings.Contains(v, "passphrase") || strings.Contains(v, "token") || strings.Contains(v, "apikey") ||
		strings.Contains(v, "privatekey") || strings.Contains(v, "credential") || strings.Contains(v, "cred") ||
		strings.Contains(v, "pwd") || strings.Contains(v, "auth") || strings.Contains(v, "cookie") ||
		strings.Contains(v, "bearer") {
		return false
	}
	return len(v) < 8 || !isLowerHexToken(v)
}

// isSafePathErrorTrailingLogfmtKV reports whether a trailing logfmt key=value
// pair after a credential path error matches the closed allowlist of benign
// diagnostic fields and value shapes. Unknown keys and values fail closed by
// default; add new benign metadata fields here as needed.
func isSafePathErrorTrailingLogfmtKV(k, v string) bool {
	if v == "" || v[0] == '"' || v[0] == '\'' {
		return false
	}
	if isExplicitStandaloneCredentialLogfmtKey(k) || isCredentialBearingLogfmtKey(k) ||
		isUnsafeLogfmtSiblingValue(k, v) || isFailClosedUnsafeLogfmtSibling(k, v) {
		return false
	}
	kLow := strings.ToLower(k)
	switch kLow {
	case "component", "exporter", "receiver", "processor", "extension", "connector", "pipeline",
		"otelcol.component.id", "otelcol.pipeline.id":
		return isSafeLogfmtComponentIdentifier(k, v) || isSafeShortLowercaseIdentifier(v)
	case "service", "subsystem", "module", "logger", "stage", "env", "kind",
		"source", "target", "sink", "namespace", "region", "zone", "project", "dataset", "table":
		return isSafeShortLowercaseIdentifier(v)
	case "level", "lvl", "severity":
		switch strings.ToLower(v) {
		case "trace", "debug", "info", "warn", "warning", "error", "fatal", "panic":
			return true
		default:
			return false
		}
	case "status", "code", "http_status", "status_code", "grpc_code",
		"retry", "retries", "retry_count", "attempt", "attempts":
		if isSafeStatusOrRetryDigits(v) {
			return true
		}
		switch strings.ToLower(v) {
		case "ok", "denied", "failed", "timeout", "canceled", "cancelled",
			"unavailable", "permission_denied", "unauthenticated",
			"invalid_argument", "not_found", "internal", "retryable":
			return true
		default:
			return false
		}
	case "caller":
		return isSafeLogfmtCallerSourceLocation(k, v)
	default:
		return false
	}
}

func trimPathErrorUnsafeTailBeforeSafeLogfmtKV(line string, opStart, tailStart, segEnd int, jsonCtx *lineJSONObjectContext, logfmtCtx *lineLogfmtContext) int {
	if tailStart >= segEnd {
		return segEnd
	}
	if _, inJSON := jsonCtx.containingString(opStart, tailStart); inJSON {
		return segEnd
	}
	if _, inLogfmt := logfmtCtx.containingString(opStart, tailStart); inLogfmt {
		return segEnd
	}
	firstValidSuffixCut := -1
	for p := tailStart; p < segEnd; {
		if line[p] != ' ' && line[p] != '\t' {
			p++
			continue
		}
		q := p + 1
		for q < segEnd && (line[q] == ' ' || line[q] == '\t') {
			q++
		}
		if q >= segEnd {
			break
		}
		tokEnd := q
		for tokEnd < segEnd && line[tokEnd] != ' ' && line[tokEnd] != '\t' && !isTrailingLineCR(line, tokEnd) {
			tokEnd++
		}
		if tokEnd <= q {
			p = q
			continue
		}
		kEnd, incomplete := scanLogfmtKeyEnd(line, q, tokEnd)
		if incomplete || kEnd <= q || kEnd >= tokEnd || line[kEnd] != '=' {
			firstValidSuffixCut = -1
			p = tokEnd
			continue
		}
		k := line[q:kEnd]
		v := line[kEnd+1 : tokEnd]
		switch {
		case isSafePathErrorTrailingLogfmtKV(k, v):
			if firstValidSuffixCut < 0 {
				firstValidSuffixCut = p
			}
		case firstValidSuffixCut >= 0 && v != "" && v[0] != '"' && v[0] != '\'' && isExplicitStandaloneCredentialLogfmtKey(k):
			// Explicit unquoted credential KV after a safe framing KV will be masked by
			// the logfmt hard-unsafe pass, so keep the cut before the framing KV.
		default:
			firstValidSuffixCut = -1
		}
		p = tokEnd
	}
	if firstValidSuffixCut >= 0 {
		return firstValidSuffixCut
	}
	return segEnd
}

func scanCredentialPathSegEndWithBase(line string, opStart, pathStart int, jsonCtx *lineJSONObjectContext, logfmtCtx *lineLogfmtContext) (int, int) {
	if sp, ok := jsonCtx.containingString(opStart, pathStart); ok {
		return max(0, sp.start), max(pathStart, sp.end)
	}
	if sp, ok := logfmtCtx.containingString(opStart, pathStart); ok {
		return max(0, sp.start), max(pathStart, sp.end)
	}
	return 0, max(pathStart, stripSingleTrailingCR(line, len(line)))
}

type pathErrorErrnoCacheKey struct {
	scanBase int
	segEnd   int
}

type pathErrorPartialErrno struct {
	colonAbs           int
	unsafeTailStartAbs int
}

type pathErrorErrnoSegCache struct {
	colons              []int
	recColons           []int
	osErrnoPartial      []pathErrorPartialErrno
	tailNonOSErrnoColon int
}

func buildPathErrorErrnoSegCache(line string, scanBase, segEnd int) *pathErrorErrnoSegCache {
	scanBase = max(0, min(scanBase, segEnd))
	if segEnd-scanBase < 2 || !strings.Contains(line[scanBase:segEnd], ": ") {
		return &pathErrorErrnoSegCache{tailNonOSErrnoColon: -1}
	}
	var colons []int
	for off := scanBase; off < segEnd; {
		rel := strings.Index(line[off:segEnd], ": ")
		if rel < 0 {
			break
		}
		abs := off + rel
		colons = append(colons, abs)
		off = abs + 2
	}
	if len(colons) == 0 {
		return &pathErrorErrnoSegCache{tailNonOSErrnoColon: -1}
	}
	var recDesc []int
	var partialDesc []pathErrorPartialErrno
	tailNonOSErrnoColon := -1
	m := len(colons)
	tail := line[colons[m-1]+2 : segEnd]
	if tail != "" && isRecognizedErrnoSuffix(tail) {
		recDesc = append(recDesc, colons[m-1])
		tailLow := strings.ToLower(strings.Join(strings.Fields(strings.TrimRight(tail, ".;!")), " "))
		if !isRecognizedOSSyscallErrno(tailLow) {
			tailNonOSErrnoColon = colons[m-1]
		}
	}
	nextUnsafeColon := -1
	if !isSafeWrappedAfterOSSyscallErrno(tail) {
		nextUnsafeColon = colons[m-1]
	}
	for k := m - 2; k >= 0; k-- {
		seg := line[colons[k]+2 : colons[k+1]]
		isOSErrno := false
		if seg != "" && ((seg[0] >= 'a' && seg[0] <= 'z') || (seg[0] >= 'A' && seg[0] <= 'Z')) && strings.IndexByte(seg, ':') < 0 {
			segLow := strings.ToLower(strings.Join(strings.Fields(strings.TrimRight(seg, ".;!")), " "))
			isOSErrno = isRecognizedOSSyscallErrno(segLow)
		}
		if isOSErrno {
			if nextUnsafeColon < 0 {
				recDesc = append(recDesc, colons[k])
			} else {
				partialDesc = append(partialDesc, pathErrorPartialErrno{
					colonAbs:           colons[k],
					unsafeTailStartAbs: nextUnsafeColon + 2,
				})
			}
		}
		if !isSafeWrappedAfterOSSyscallErrno(seg) {
			nextUnsafeColon = colons[k]
		}
	}
	slices.Reverse(recDesc)
	slices.Reverse(partialDesc)
	return &pathErrorErrnoSegCache{
		colons:              colons,
		recColons:           recDesc,
		osErrnoPartial:      partialDesc,
		tailNonOSErrnoColon: tailNonOSErrnoColon,
	}
}

func (c *pathErrorErrnoSegCache) queryWithPartialTail(line string, pathStart int) (errnoColonRel, unsafeTailStartRel int, ok bool) {
	if c == nil || (len(c.recColons) == 0 && len(c.osErrnoPartial) == 0) {
		return -1, -1, false
	}
	cIdx, _ := slices.BinarySearch(c.colons, pathStart)
	if cIdx >= len(c.colons) {
		return -1, -1, false
	}
	firstAbs := c.colons[cIdx]
	firstLHSNorm := strings.Join(strings.Fields(strings.ToLower(strings.TrimRight(line[pathStart:firstAbs], ".;!"))), " ")
	if firstLHSNorm != "" && reCredProseActionPrefix.MatchString(firstLHSNorm) {
		return -1, -1, false
	}
	rIdx, _ := slices.BinarySearch(c.recColons, firstAbs)
	pIdx, _ := slices.BinarySearchFunc(c.osErrnoPartial, firstAbs, func(e pathErrorPartialErrno, target int) int {
		return cmp.Compare(e.colonAbs, target)
	})
	hasRec := rIdx < len(c.recColons)
	hasPartial := pIdx < len(c.osErrnoPartial)
	if hasPartial && (!hasRec || (c.osErrnoPartial[pIdx].colonAbs < c.recColons[rIdx] && c.recColons[rIdx] == c.tailNonOSErrnoColon)) {
		ent := c.osErrnoPartial[pIdx]
		return ent.colonAbs - pathStart, ent.unsafeTailStartAbs - pathStart, true
	}
	if hasRec {
		return c.recColons[rIdx] - pathStart, -1, true
	}
	return -1, -1, false
}

func looksLikePathOrQuoteOperandInLine(line string, opStart, pathStart int, jsonCtx *lineJSONObjectContext, logfmtCtx *lineLogfmtContext) bool {
	s := line[pathStart:]
	if startsWithInnerPathOp(s) {
		return false
	}
	if s == "" || s[0] == '"' || s[0] == '\'' || strings.HasPrefix(s, `\"`) ||
		strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) ||
		strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) ||
		strings.HasPrefix(s, "./") || strings.HasPrefix(s, `.\`) ||
		strings.HasPrefix(s, "../") || strings.HasPrefix(s, `..\`) {
		return true
	}
	sp, inValidJSON := jsonCtx.containingString(opStart, pathStart)
	if !inValidJSON {
		if lSp, inLogfmt := logfmtCtx.containingString(opStart, pathStart); inLogfmt {
			return looksLikePathOrQuoteOperand(line[pathStart:lSp.end])
		}
		qRel := scanUnescapedQuoteOrEOL(s)
		if qRel < len(s) {
			if strings.TrimSpace(s[qRel+1:]) != "" {
				return true
			}
			if findClosingJSONEscapedQuote(s[:qRel]) >= 0 {
				return true
			}
			return looksLikePathOrQuoteOperand(s[:qRel])
		}
		if findClosingJSONEscapedQuote(s) >= 0 {
			return true
		}
		return looksLikePathOrQuoteOperand(s)
	}
	op := line[pathStart:sp.end]
	endEsc := findClosingJSONEscapedQuote(op)
	if endEsc < 0 {
		return looksLikePathOrQuoteOperand(op)
	}
	innerCtx, innerOffsets := jsonCtx.innerContext(sp)
	if innerCtx == nil {
		return true
	}
	innerOpStart, ok1 := resolveInnerJSONStringOffset(jsonCtx, sp, innerOffsets, opStart)
	innerPathStart, ok2 := resolveInnerJSONStringOffset(jsonCtx, sp, innerOffsets, pathStart)
	if !ok1 || !ok2 {
		return true
	}
	if _, innerOK := innerCtx.containingString(innerOpStart, innerPathStart); !innerOK {
		return true
	}
	trimmed := strings.TrimSpace(op[:endEsc])
	return trimmed == "" || !isCredentialsProseOperand(trimmed)
}

func sortAndMergeOverlappingSpans(spans []diagSpan) []diagSpan {
	if len(spans) <= 1 {
		return spans
	}
	slices.SortFunc(spans, func(a, b diagSpan) int {
		if a.start != b.start {
			return cmp.Compare(a.start, b.start)
		}
		return cmp.Compare(b.end, a.end)
	})
	out := spans[:1]
	for _, next := range spans[1:] {
		cur := &out[len(out)-1]
		if next.start < cur.end && cur.kind == next.kind && cur.repl == next.repl {
			if next.end > cur.end {
				cur.end = next.end
			}
			continue
		}
		out = append(out, next)
	}
	return out
}

func coveringSortedSpanAt(sortedSpans []diagSpan, idx *int, pos int) (diagSpan, bool) {
	for *idx < len(sortedSpans) && sortedSpans[*idx].end <= pos {
		*idx++
	}
	if *idx < len(sortedSpans) {
		sp := sortedSpans[*idx]
		if pos >= sp.start && pos < sp.end {
			return sp, true
		}
	}
	return diagSpan{}, false
}

func trimTrailingJSONSuffixLabel(prefix string) string {
	trimmed := strings.TrimRight(prefix, " \t")
	if !strings.HasSuffix(trimmed, ":") {
		return prefix
	}
	labelEnd := len(trimmed) - 1
	labelStart := labelEnd
	for labelStart > 0 && trimmed[labelStart-1] != ' ' && trimmed[labelStart-1] != '\t' {
		labelStart--
	}
	label := trimmed[labelStart:labelEnd]
	if label == "" || !isSafeLogfmtKeyName(label) || isUnsafeLoggerSegmentName(label) ||
		strings.ContainsAny(label, `="'/\:`) || hasDisallowedCredentialFileExt(label) {
		return prefix
	}
	if reDiagPathOpPrefix.MatchString(label + ": ") {
		return prefix
	}
	for i := 0; i < len(label); i++ {
		if !isLogfmtKeyByte(label[i]) {
			return prefix
		}
	}
	return strings.TrimRight(trimmed[:labelStart], " \t")
}
