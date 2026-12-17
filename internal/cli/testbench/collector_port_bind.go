// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
)

const (
	collectorPortBindMaxAttempts = 5
	collectorPortBindRetryDelay  = 15 * time.Millisecond
)

func reserveLoopbackAddr(ctx context.Context) (net.Listener, string, error) {
	var lc net.ListenConfig
	lis, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", fmt.Errorf("reserving loopback TCP port: %w", err)
	}
	return lis, lis.Addr().String(), nil
}

const (
	maxBindClauseLookbackBytes = 512
	collectorPOSIXBindPhrase   = "address already in use"
	collectorWinBindPhrase     = "only one usage of each socket address"
)

var collectorBindClausePattern = regexp.MustCompile(`(?i)(?:listen\s+(?:tcp4|tcp6|tcp|udp4|udp6|udp)\s+|bind\s+to\s+address\s+)(?:\\?["'])?([^\s,;"'\\]+)(?:\\?["'])?:(?:\s|$)`)

func indexFoldASCIICounted(s, lowerSub string) (int, int) {
	if len(s) < len(lowerSub) || len(lowerSub) == 0 {
		return -1, 0
	}
	first := lowerSub[0]
	firstUpper := first - ('a' - 'A')
	limit := len(s) - len(lowerSub)
	comparisons := 0
	for i := 0; i <= limit; i++ {
		c := s[i]
		comparisons++
		if c != first && c != firstUpper {
			continue
		}
		matched := true
		for j := 1; j < len(lowerSub); j++ {
			comparisons++
			sc := s[i+j]
			if sc >= 'A' && sc <= 'Z' {
				sc += 'a' - 'A'
			}
			if sc != lowerSub[j] {
				matched = false
				break
			}
		}
		if matched {
			return i, comparisons
		}
	}
	return -1, comparisons
}

func indexFoldASCII(s, lowerSub string) int {
	idx, _ := indexFoldASCIICounted(s, lowerSub)
	return idx
}

func containsFoldASCII(s, lowerSub string) bool {
	return indexFoldASCII(s, lowerSub) >= 0
}

func hasCollectorBindPhrase(s string) bool {
	return containsFoldASCII(s, collectorPOSIXBindPhrase) || containsFoldASCII(s, collectorWinBindPhrase)
}

type bindClauseScanState struct {
	inQuote               bool
	escaped               bool
	openQuoteAttrBoundary bool
	prevByte              byte
}

func stepBindClauseScanState(st bindClauseScanState, data []byte) bindClauseScanState {
	for _, ch := range data {
		if st.escaped {
			st.escaped = false
			st.prevByte = ch
			continue
		}
		if ch == '\\' {
			st.escaped = true
			st.prevByte = ch
			continue
		}
		switch ch {
		case ';', ',', '{', '}':
			if !st.inQuote {
				st.openQuoteAttrBoundary = false
			}
		case '"':
			if !st.inQuote {
				st.inQuote = true
				st.openQuoteAttrBoundary = st.prevByte == '=' || st.prevByte == ':'
			} else {
				st.inQuote = false
				st.openQuoteAttrBoundary = false
			}
		}
		st.prevByte = ch
	}
	return st
}

func extractBindClauseAddrsCountedWithEntry(line string, entry bindClauseScanState) ([]string, int) {
	var addrs []string
	inspected := 0
	scanPos := 0
	structStart := 0
	inQuote := entry.inQuote
	escaped := entry.escaped
	lastOpenQuotePos := -1
	openQuoteAttrBoundary := entry.openQuoteAttrBoundary
	prevPhraseEnd := 0
	nextP := -1
	nextW := -1
	noMorePOSIX := false
	noMoreWin := false

	for from := 0; from < len(line); {
		if nextP < from {
			nextP = -1
			if !noMorePOSIX {
				idx, scanned := indexFoldASCIICounted(line[from:], collectorPOSIXBindPhrase)
				inspected += scanned
				if idx >= 0 {
					nextP = from + idx
				} else {
					noMorePOSIX = true
				}
			}
		}
		if nextW < from {
			nextW = -1
			if !noMoreWin && nextP != from {
				idx, scanned := indexFoldASCIICounted(line[from:], collectorWinBindPhrase)
				inspected += scanned
				if idx >= 0 {
					nextW = from + idx
				} else {
					noMoreWin = true
				}
			}
		}

		var phraseStart, phraseEnd int
		switch {
		case nextP < 0 && nextW < 0:
			return addrs, inspected
		case nextW < 0 || (nextP >= 0 && nextP <= nextW):
			phraseStart = nextP
			phraseEnd = phraseStart + len(collectorPOSIXBindPhrase)
		default:
			phraseStart = nextW
			phraseEnd = phraseStart + len(collectorWinBindPhrase)
		}

		for ; scanPos < phraseStart; scanPos++ {
			inspected++
			ch := line[scanPos]
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			switch ch {
			case ';', ',':
				if !inQuote {
					structStart = scanPos + 1
					lastOpenQuotePos = -1
					openQuoteAttrBoundary = false
				} else {
					lastOpenQuotePos = scanPos
				}
			case '{', '}':
				if !inQuote {
					structStart = scanPos + 1
					lastOpenQuotePos = -1
					openQuoteAttrBoundary = false
				}
			case '"':
				if !inQuote {
					inQuote = true
					lastOpenQuotePos = scanPos
					if scanPos > 0 {
						openQuoteAttrBoundary = scanPos > structStart && (line[scanPos-1] == '=' || line[scanPos-1] == ':')
					} else {
						openQuoteAttrBoundary = entry.prevByte == '=' || entry.prevByte == ':'
					}
				} else {
					inQuote = false
					if openQuoteAttrBoundary {
						structStart = scanPos + 1
					}
					openQuoteAttrBoundary = false
				}
			}
		}

		clauseStart := structStart
		if inQuote && lastOpenQuotePos >= structStart {
			clauseStart = lastOpenQuotePos + 1
		}
		searchStart := max(clauseStart, max(prevPhraseEnd, phraseStart-maxBindClauseLookbackBytes))
		if searchStart < phraseStart {
			seg := line[searchStart:phraseStart]
			if len(seg) >= 12 && strings.IndexByte(seg, ':') >= 0 {
				lIdx, lScanned := indexFoldASCIICounted(seg, "listen")
				inspected += lScanned
				hasKeyword := lIdx >= 0
				if !hasKeyword {
					bIdx, bScanned := indexFoldASCIICounted(seg, "bind")
					inspected += bScanned
					hasKeyword = bIdx >= 0
				}
				if hasKeyword {
					inspected += len(seg)
					matches := collectorBindClausePattern.FindAllStringSubmatch(seg, -1)
					if len(matches) > 0 {
						lastMatch := matches[len(matches)-1]
						if len(lastMatch) >= 2 && lastMatch[1] != "" {
							addrs = append(addrs, lastMatch[1])
						}
					}
				}
			}
		}
		prevPhraseEnd = phraseEnd
		from = phraseEnd
	}
	return addrs, inspected
}

func isNumericPort(port string) bool {
	if port == "" {
		return false
	}
	for i := range len(port) {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	return true
}

func isCanonicalLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	return addr == netip.AddrFrom4([4]byte{127, 0, 0, 1}) || addr == netip.IPv6Loopback()
}

func isWildcardHost(host string) bool {
	if host == "" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return false
	}
	return addr.IsUnspecified()
}

func hostsCompatibleForBindMatch(clauseHost, reservedHost string) bool {
	if isWildcardHost(clauseHost) {
		return true
	}
	if strings.EqualFold(clauseHost, reservedHost) {
		return true
	}
	if cAddr, cErr := netip.ParseAddr(clauseHost); cErr == nil && cAddr.Zone() == "" {
		if rAddr, rErr := netip.ParseAddr(reservedHost); rErr == nil && rAddr.Zone() == "" && cAddr.Unmap() == rAddr.Unmap() {
			return true
		}
	}
	if (reservedHost == "" || isCanonicalLoopbackHost(reservedHost)) && isCanonicalLoopbackHost(clauseHost) {
		return true
	}
	return false
}

func bindAddrMatchesReserved(clauseAddr string, reservedAddrs []string) bool {
	cHost, cPort, err := net.SplitHostPort(clauseAddr)
	if err != nil || !isNumericPort(cPort) {
		return false
	}
	for _, reserved := range reservedAddrs {
		if reserved == "" {
			continue
		}
		rHost, rPort, rErr := net.SplitHostPort(reserved)
		if rErr != nil || !isNumericPort(rPort) || cPort != rPort {
			continue
		}
		if hostsCompatibleForBindMatch(cHost, rHost) {
			return true
		}
	}
	return false
}

func lineMatchesReservedAddrCounted(line string, reservedAddrs []string) (bool, int) {
	return lineMatchesReservedAddrCountedWithEntry(line, reservedAddrs, bindClauseScanState{})
}

func lineMatchesReservedAddrCountedWithEntry(line string, reservedAddrs []string, entry bindClauseScanState) (bool, int) {
	addrs, inspected := extractBindClauseAddrsCountedWithEntry(line, entry)
	for _, clauseAddr := range addrs {
		if bindAddrMatchesReserved(clauseAddr, reservedAddrs) {
			return true, inspected
		}
	}
	return false, inspected
}

func isCollectorEarlyExitErr(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "collector exited before becoming ready")
}

func crRecordsMatchReservedAddrCounted(s string, reservedAddrs []string) (bool, int) {
	totalInspected := 0
	for rec := range strings.SplitSeq(s, "\r") {
		if rec == "" {
			continue
		}
		matched, inspected := lineMatchesReservedAddrCounted(rec, reservedAddrs)
		totalInspected += inspected
		if matched {
			return true, totalInspected
		}
	}
	return false, totalInspected
}

func isCollectorStartupPortBindTextCounted(text string, reservedAddrs []string) (bool, int) {
	if text == "" || len(reservedAddrs) == 0 {
		return false, 0
	}
	totalInspected := 0
	for line := range strings.SplitSeq(text, "\n") {
		matched, inspected := crRecordsMatchReservedAddrCounted(line, reservedAddrs)
		totalInspected += inspected
		if matched {
			return true, totalInspected
		}
	}
	return false, totalInspected
}

func isCollectorStartupPortBindText(text string, reservedAddrs []string) bool {
	matched, _ := isCollectorStartupPortBindTextCounted(text, reservedAddrs)
	return matched
}

func isCollectorStartupPortBindErr(err error, reservedAddrs []string) bool {
	if !isCollectorEarlyExitErr(err) {
		return false
	}
	return isCollectorStartupPortBindText(err.Error(), reservedAddrs)
}

func shouldRetryCollectorStartupMatched(ctxErr, readyErr error, earlyExit, bindMatched bool) bool {
	return ctxErr == nil && readyErr != nil && earlyExit && bindMatched
}

const maxBindLatchOverlongTailBytes = 2048

type collectorPortBindLatch struct {
	mu                     sync.Mutex
	reservedAddrs          []string
	maxLineBytes           int
	pending                bytes.Buffer
	droppingLine           bool
	overlongTail           []byte
	overlongEntry          bindClauseScanState
	overlongBytesSinceScan int
	overlongFeedSteps      int
	overlongCRScanBytes    int64
	matched                bool
}

func newCollectorPortBindLatch(reservedAddrs []string) *collectorPortBindLatch {
	return &collectorPortBindLatch{
		reservedAddrs: reservedAddrs,
		maxLineBytes:  diagredact.MaxPendingDiagLineBytes,
	}
}

func (l *collectorPortBindLatch) effectiveMaxLineBytesLocked() int {
	if l.maxLineBytes <= 0 {
		return diagredact.MaxPendingDiagLineBytes
	}
	return l.maxLineBytes
}

func (l *collectorPortBindLatch) checkOverlongTailLocked() bool {
	if len(l.overlongTail) == 0 || len(l.reservedAddrs) == 0 {
		return false
	}
	tail := strings.TrimSuffix(string(l.overlongTail), "\r")
	if !hasCollectorBindPhrase(tail) {
		return false
	}
	ok, _ := lineMatchesReservedAddrCountedWithEntry(tail, l.reservedAddrs, l.overlongEntry)
	return ok
}

func (l *collectorPortBindLatch) resetOverlongStateLocked() {
	l.overlongTail = l.overlongTail[:0]
	l.overlongEntry = bindClauseScanState{}
	l.overlongBytesSinceScan = 0
}

func (l *collectorPortBindLatch) appendOverlongTailBytesLocked(data []byte) {
	if len(data) == 0 {
		return
	}
	if len(data) >= maxBindLatchOverlongTailBytes {
		l.overlongEntry = stepBindClauseScanState(l.overlongEntry, l.overlongTail)
		evict := len(data) - maxBindLatchOverlongTailBytes
		if evict > 0 {
			l.overlongEntry = stepBindClauseScanState(l.overlongEntry, data[:evict])
		}
		l.overlongTail = append(l.overlongTail[:0], data[evict:]...)
		return
	}
	if len(l.overlongTail)+len(data) > maxBindLatchOverlongTailBytes {
		drop := len(l.overlongTail) + len(data) - maxBindLatchOverlongTailBytes
		l.overlongEntry = stepBindClauseScanState(l.overlongEntry, l.overlongTail[:drop])
		copy(l.overlongTail, l.overlongTail[drop:])
		l.overlongTail = l.overlongTail[:len(l.overlongTail)-drop]
	}
	l.overlongTail = append(l.overlongTail, data...)
}

func (l *collectorPortBindLatch) indexByteCRLocked(s []byte) int {
	idx := bytes.IndexByte(s, '\r')
	if idx >= 0 {
		l.overlongCRScanBytes += int64(idx + 1)
	} else {
		l.overlongCRScanBytes += int64(len(s))
	}
	return idx
}

func (l *collectorPortBindLatch) feedOverlongLocked(data []byte, endOfLine bool) bool {
	const stepMax = 512
	for len(data) > 0 {
		l.overlongFeedSteps++
		if len(l.overlongTail) == 0 && data[0] == '\r' {
			i := 1
			for i < len(data) && data[i] == '\r' {
				i++
			}
			l.overlongCRScanBytes += int64(min(len(data), i+1))
			data = data[i:]
			l.overlongEntry = bindClauseScanState{}
			l.overlongBytesSinceScan = 0
			continue
		}
		budget := stepMax - l.overlongBytesSinceScan
		if budget <= 0 {
			budget = stepMax
		}
		crIdx := l.indexByteCRLocked(data[:min(len(data), budget)])
		if crIdx >= 0 {
			if crIdx > 0 {
				l.appendOverlongTailBytesLocked(data[:crIdx])
			}
			if l.checkOverlongTailLocked() {
				l.matched = true
				return true
			}
			l.resetOverlongStateLocked()
			data = data[crIdx+1:]
			continue
		}
		n := min(len(data), budget)
		l.appendOverlongTailBytesLocked(data[:n])
		l.overlongBytesSinceScan += n
		data = data[n:]
		if l.overlongBytesSinceScan >= stepMax {
			if l.checkOverlongTailLocked() {
				l.matched = true
				return true
			}
			l.overlongBytesSinceScan = 0
		}
	}
	if endOfLine && len(l.overlongTail) > 0 {
		if l.checkOverlongTailLocked() {
			l.matched = true
			return true
		}
		l.overlongBytesSinceScan = 0
	}
	return false
}

func (l *collectorPortBindLatch) Write(p []byte) (int, error) {
	origLen := len(p)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.matched || len(l.reservedAddrs) == 0 || origLen == 0 {
		return origLen, nil
	}
	maxLine := l.effectiveMaxLineBytesLocked()
	for len(p) > 0 && !l.matched {
		nl := bytes.IndexByte(p, '\n')
		if l.droppingLine {
			if nl < 0 {
				_ = l.feedOverlongLocked(p, false)
				return origLen, nil
			}
			if l.feedOverlongLocked(p[:nl], true) {
				return origLen, nil
			}
			l.droppingLine = false
			l.resetOverlongStateLocked()
			p = p[nl+1:]
			continue
		}
		var chunk []byte
		hasNL := nl >= 0
		if hasNL {
			chunk = p[:nl]
			p = p[nl+1:]
		} else {
			chunk = p
			p = nil
		}
		if l.pending.Len()+len(chunk) > maxLine {
			l.resetOverlongStateLocked()
			if l.pending.Len() > 0 {
				pendingBytes := l.pending.Bytes()
				pendingTail := pendingBytes
				if lastCR := bytes.LastIndexByte(pendingBytes, '\r'); lastCR >= 0 {
					for seg := range bytes.SplitSeq(pendingBytes[:lastCR], []byte{'\r'}) {
						if len(seg) > 0 && hasCollectorBindPhrase(string(seg)) {
							if ok, _ := lineMatchesReservedAddrCounted(string(seg), l.reservedAddrs); ok {
								l.matched = true
								l.pending.Reset()
								return origLen, nil
							}
						}
					}
					pendingTail = pendingBytes[lastCR+1:]
					if len(pendingTail) > 0 && hasCollectorBindPhrase(string(pendingTail)) {
						if ok, _ := lineMatchesReservedAddrCounted(string(pendingTail), l.reservedAddrs); ok {
							l.matched = true
							l.pending.Reset()
							return origLen, nil
						}
					}
				} else if ok, _ := lineMatchesReservedAddrCounted(string(pendingBytes), l.reservedAddrs); ok {
					l.matched = true
					l.pending.Reset()
					return origLen, nil
				}
				l.appendOverlongTailBytesLocked(pendingTail)
				l.pending.Reset()
			}
			if l.feedOverlongLocked(chunk, hasNL) {
				return origLen, nil
			}
			if hasNL {
				l.resetOverlongStateLocked()
			} else {
				l.droppingLine = true
			}
			continue
		}
		if l.pending.Len() == 0 && hasNL {
			if ok, _ := crRecordsMatchReservedAddrCounted(string(chunk), l.reservedAddrs); ok {
				l.matched = true
				return origLen, nil
			}
			continue
		}
		if len(chunk) > 0 {
			_, _ = l.pending.Write(chunk)
		}
		if hasNL {
			line := l.pending.String()
			l.pending.Reset()
			if ok, _ := crRecordsMatchReservedAddrCounted(line, l.reservedAddrs); ok {
				l.matched = true
				return origLen, nil
			}
		}
	}
	return origLen, nil
}

func (l *collectorPortBindLatch) flushLocked() {
	if !l.matched && len(l.reservedAddrs) > 0 {
		switch {
		case l.droppingLine:
			if l.checkOverlongTailLocked() {
				l.matched = true
			}
		case l.pending.Len() > 0:
			if ok, _ := crRecordsMatchReservedAddrCounted(l.pending.String(), l.reservedAddrs); ok {
				l.matched = true
			}
		}
	}
	l.pending.Reset()
	l.droppingLine = false
	l.resetOverlongStateLocked()
	l.overlongTail = nil
}

func (l *collectorPortBindLatch) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.flushLocked()
	return nil
}

func (l *collectorPortBindLatch) Matched() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.matched && len(l.reservedAddrs) > 0 {
		switch {
		case l.droppingLine:
			if l.checkOverlongTailLocked() {
				l.matched = true
			}
		case l.pending.Len() > 0:
			if ok, _ := crRecordsMatchReservedAddrCounted(l.pending.String(), l.reservedAddrs); ok {
				l.matched = true
			}
		}
	}
	return l.matched
}
