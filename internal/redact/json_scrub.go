// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Bounds for Config.MaxJSONParseBytes and Config.MaxJSONParseDepth.
const (
	// DefaultMaxJSONParseBytes is the default maximum byte length of a string
	// that ParseJSONStrings attempts to decode as JSON.
	DefaultMaxJSONParseBytes = 65536
	// MaxAllowedJSONParseBytes is the upper bound accepted for
	// Config.MaxJSONParseBytes.
	MaxAllowedJSONParseBytes = 1048576
	// DefaultMaxJSONParseDepth is the default maximum container nesting depth
	// decoded by ParseJSONStrings.
	DefaultMaxJSONParseDepth = 16
	// MaxAllowedJSONParseDepth is the upper bound accepted for
	// Config.MaxJSONParseDepth.
	MaxAllowedJSONParseDepth = 64
)

// checkJSONScrub validates MaxJSONParseBytes and MaxJSONParseDepth regardless
// of whether ParseJSONStrings is enabled so configuration errors surface
// immediately.
func checkJSONScrub(cfg Config) error {
	if cfg.MaxJSONParseBytes < 0 || cfg.MaxJSONParseBytes > MaxAllowedJSONParseBytes {
		return fmt.Errorf("max_json_parse_bytes must be between 0 and %d (got %d)",
			MaxAllowedJSONParseBytes, cfg.MaxJSONParseBytes)
	}
	if cfg.MaxJSONParseDepth < 0 || cfg.MaxJSONParseDepth > MaxAllowedJSONParseDepth {
		return fmt.Errorf("max_json_parse_depth must be between 0 and %d (got %d)",
			MaxAllowedJSONParseDepth, cfg.MaxJSONParseDepth)
	}
	return nil
}

func (r *Redactor) maxJSONBytes() int {
	if r == nil || r.maxJSONParseBytes <= 0 {
		return DefaultMaxJSONParseBytes
	}
	return r.maxJSONParseBytes
}

func (r *Redactor) maxJSONDepth() int {
	if r == nil || r.maxJSONParseDepth <= 0 {
		return DefaultMaxJSONParseDepth
	}
	return r.maxJSONParseDepth
}

type jsonKind uint8

const (
	jsonObject jsonKind = iota
	jsonArray
	jsonString
	jsonNumber
	jsonBool
	jsonNull
)

// jsonNode is a single RFC 8259 value stored in a flat arena with exact byte
// offsets into its source string. Offsets and arena indices fit in int32
// because MaxAllowedJSONParseBytes is 1 MiB.
type jsonNode struct {
	str        string // decoded string for jsonString (zero-copy slice when !hasEscape)
	start      int32
	end        int32
	firstChild int32 // head member index (jsonObject) or head node index (jsonArray); -1 if empty
	nextElem   int32 // next sibling node index inside an array; -1 if last
	kind       jsonKind
	hasEscape  bool
}

// jsonMember is an ordered key/value member of a jsonObject in source order.
type jsonMember struct {
	keyDecoded string
	keyStart   int32
	keyEnd     int32
	valIdx     int32
	nextMember int32 // next sibling member index inside the same object; -1 if last
	keyEscaped bool
}

type jsonSpanEdit struct {
	start int
	end   int
	repl  string
}

type targetEditState uint8

const (
	targetUnedited targetEditState = iota
	targetPartial
	targetFullMask
)

// intRange is a half-open [lo, hi) byte interval in decoded or source string
// coordinates (offsets fit in int32 because MaxAllowedJSONParseBytes is 1 MiB).
type intRange struct {
	lo int32
	hi int32
}

// jsonSpanTarget is an unprotected leaf or object-key span recorded in source
// order during Pass A so Pass B can run a single O(M + T) two-pointer sweep
// against raw-text value-pattern matches without re-walking or sorting.
type jsonSpanTarget struct {
	start        int32
	end          int32
	editIdx      int32
	deltaKeys    int32
	deltaVals    int32
	covStart     int32
	covEnd       int32
	rawCur       int32
	decCur       int32
	covCur       int32
	editState    targetEditState
	isString     bool
	hasEscape    bool
	hasCov       bool
	protectedKey bool
}

// jsonParseArena holds flat slices reused across nested JSON string parses
// within a single root scrubJSON call so nested string arrays avoid per-leaf
// decoder allocations.
type jsonParseArena struct {
	nodes   []jsonNode
	members []jsonMember
	scratch []byte
}

// scrubJSON tries to parse s as a bounded JSON object or array and apply
// blocked-key masking, pseudonymization, and value-pattern scrubbing inside
// it. handled is true only when s parsed as valid bounded JSON; when handled
// is false, the caller falls back to BlockedValuePatterns regex scrubbing on
// the raw string.
func (r *Redactor) scrubJSON(s string, apply bool, c *counts) (out string, changed, handled bool) {
	if len(s) > r.maxJSONBytes() {
		return "", false, false
	}
	trimmedStart, trimmedEnd, ok := jsonContainerBounds(s)
	if !ok {
		return "", false, false
	}
	var arena jsonParseArena
	out, changed, handled, _ = r.scrubJSONWithArena(s, trimmedStart, trimmedEnd, r.maxJSONDepth(), apply, false, c, &arena)
	return out, changed, handled
}

func (r *Redactor) scrubJSONAtDepth(s string, remDepth int, apply, needInnerCov bool, c *counts, arena *jsonParseArena) (out string, changed, handled bool, innerCov []intRange) {
	if remDepth <= 0 || len(s) > r.maxJSONBytes() {
		return "", false, false, nil
	}
	trimmedStart, trimmedEnd, ok := jsonContainerBounds(s)
	if !ok {
		return "", false, false, nil
	}
	return r.scrubJSONWithArena(s, trimmedStart, trimmedEnd, remDepth, apply, needInnerCov, c, arena)
}

// jsonContainerBounds returns the trimmed start/end byte offsets of s when its
// trimmed form starts and ends with matching '{'...'}' or '['...']' delimiters.
func jsonContainerBounds(s string) (start, end int, ok bool) {
	start = 0
	for start < len(s) && isJSONSpace(s[start]) {
		start++
	}
	end = len(s)
	for end > start && isJSONSpace(s[end-1]) {
		end--
	}
	if end-start < 2 {
		return 0, 0, false
	}
	first, last := s[start], s[end-1]
	if (first != '{' || last != '}') && (first != '[' || last != ']') {
		return 0, 0, false
	}
	return start, end, true
}

func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func (r *Redactor) scrubJSONWithArena(s string, start, end, remDepth int, apply, needInnerCov bool, c *counts, arena *jsonParseArena) (out string, changed, handled bool, innerCov []intRange) {
	// Zero-allocation fast path for empty containers "{}" / "[]" and
	// quote-free JSON containers (no object keys, no string leaves, no escapes).
	if end-start == 2 {
		return "", false, true, nil
	}
	if strings.IndexByte(s[start:end], '"') < 0 {
		if r.valuePattern == nil || (r.valuePatternAnchorFree && !r.valuePatternMatches(s)) {
			// Verify valid syntax before claiming handled=true so malformed
			// inputs like "[1, 2,]" still fall back cleanly.
			nodeMark, memberMark := len(arena.nodes), len(arena.members)
			p := jsonParser{s: s, pos: start, end: end, maxDepth: remDepth, arena: arena}
			_, ok := p.parseRoot()
			arena.nodes = arena.nodes[:nodeMark]
			arena.members = arena.members[:memberMark]
			return "", false, ok, nil
		}
	}

	nodeMark, memberMark := len(arena.nodes), len(arena.members)
	p := jsonParser{s: s, pos: start, end: end, maxDepth: remDepth, arena: arena}
	rootIdx, ok := p.parseRoot()
	if !ok {
		arena.nodes = arena.nodes[:nodeMark]
		arena.members = arena.members[:memberMark]
		return "", false, false, nil
	}

	skipValuePattern := r.valuePattern == nil
	rawNoMatch := skipValuePattern
	var rawMatches [][]int
	if !skipValuePattern {
		rawMatches = r.findValuePatternMatches(s)
		if len(rawMatches) == 0 {
			rawNoMatch = true
			if r.valuePatternAnchorFree && !p.hasEscapes {
				skipValuePattern = true
			}
		}
	}

	ctx := jsonScrubCtx{
		r:                r,
		s:                s,
		apply:            apply,
		counts:           c,
		arena:            arena,
		jsonMask:         r.jsonMaskText(),
		skipValuePattern: skipValuePattern,
		rawNoMatch:       rawNoMatch,
		canSkipUnescaped: !rawNoMatch && r.valuePatternAnchorFree && !r.valuePatternMatchesEmpty,
		rawMatches:       rawMatches,
		collectTargets:   apply && (!rawNoMatch || needInnerCov),
		needInnerCov:     apply && needInnerCov,
	}

	// Pass A: single O(N) AST walk applying BlockedKeys, PseudonymizeKeys,
	// leaf regex / nested JSON scrubbing, and Unicode-escaped scalar member
	// checks, while collecting unprotected leaf/key spans in source order.
	modified := ctx.scrubNode(rootIdx, remDepth)
	if !apply {
		if modified {
			arena.nodes = arena.nodes[:nodeMark]
			arena.members = arena.members[:memberMark]
			return "", true, true, nil
		}
		if !ctx.rawNoMatch && len(ctx.rawMatches) > 0 {
			if ctx.hasRawCoverageHit(rootIdx) {
				arena.nodes = arena.nodes[:nodeMark]
				arena.members = arena.members[:memberMark]
				return "", true, true, nil
			}
		}
		arena.nodes = arena.nodes[:nodeMark]
		arena.members = arena.members[:memberMark]
		return "", false, true, nil
	}

	// Pass B: single O(N + M + T) raw-text coverage sweep over original s.
	// Every unprotected leaf or key overlapped by a raw match (other than
	// decoded byte spans already fully covered by Pass A) is upgraded to
	// ctx.jsonMask while BlockedKeys masks and PseudonymizeKeys HMAC digests
	// remain protected.
	if !ctx.rawNoMatch && len(ctx.targets) > 0 && len(ctx.rawMatches) > 0 {
		if ctx.applyRawCoverageSweep() {
			modified = true
		}
	}

	arena.nodes = arena.nodes[:nodeMark]
	arena.members = arena.members[:memberMark]
	if !modified {
		return "", false, true, nil
	}
	if ctx.needInnerCov {
		innerCov = ctx.collectInnerCovered()
	}
	return applySpanEdits(s, ctx.edits), true, true, innerCov
}

// jsonParser is a single-pass RFC 8259 recursive-descent parser over s[pos:end].
type jsonParser struct {
	s          string
	pos        int
	end        int
	maxDepth   int
	hasEscapes bool
	arena      *jsonParseArena
}

func (p *jsonParser) skipWS() {
	for p.pos < p.end && isJSONSpace(p.s[p.pos]) {
		p.pos++
	}
}

func (p *jsonParser) parseRoot() (int, bool) {
	idx, ok := p.parseValue(0)
	if !ok {
		return -1, false
	}
	p.skipWS()
	if p.pos != p.end {
		return -1, false
	}
	return idx, true
}

func (p *jsonParser) parseValue(depth int) (int, bool) {
	p.skipWS()
	if p.pos >= p.end {
		return -1, false
	}
	switch p.s[p.pos] {
	case '{':
		return p.parseObject(depth + 1)
	case '[':
		return p.parseArray(depth + 1)
	case '"':
		return p.parseStringNode()
	case 't':
		if p.pos+4 <= p.end && p.s[p.pos:p.pos+4] == "true" {
			start := p.pos
			p.pos += 4
			return p.addNode(jsonNode{kind: jsonBool, start: int32(start), end: int32(p.pos), firstChild: -1, nextElem: -1}), true
		}
		return -1, false
	case 'f':
		if p.pos+5 <= p.end && p.s[p.pos:p.pos+5] == "false" {
			start := p.pos
			p.pos += 5
			return p.addNode(jsonNode{kind: jsonBool, start: int32(start), end: int32(p.pos), firstChild: -1, nextElem: -1}), true
		}
		return -1, false
	case 'n':
		if p.pos+4 <= p.end && p.s[p.pos:p.pos+4] == "null" {
			start := p.pos
			p.pos += 4
			return p.addNode(jsonNode{kind: jsonNull, start: int32(start), end: int32(p.pos), firstChild: -1, nextElem: -1}), true
		}
		return -1, false
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return p.parseNumber()
	default:
		return -1, false
	}
}

func (p *jsonParser) addNode(n jsonNode) int {
	idx := len(p.arena.nodes)
	p.arena.nodes = append(p.arena.nodes, n)
	return idx
}

func (p *jsonParser) parseObject(depth int) (int, bool) {
	if depth > p.maxDepth {
		return -1, false
	}
	start := p.pos
	p.pos++ // consume '{'
	objIdx := p.addNode(jsonNode{kind: jsonObject, start: int32(start), firstChild: -1, nextElem: -1})

	p.skipWS()
	if p.pos < p.end && p.s[p.pos] == '}' {
		p.pos++
		p.arena.nodes[objIdx].end = int32(p.pos)
		return objIdx, true
	}

	firstMember := -1
	lastMember := -1
	for {
		p.skipWS()
		if p.pos >= p.end || p.s[p.pos] != '"' {
			return -1, false
		}
		keyStart, keyEnd, keyDecoded, keyEscaped, ok := p.scanString()
		if !ok {
			return -1, false
		}
		p.skipWS()
		if p.pos >= p.end || p.s[p.pos] != ':' {
			return -1, false
		}
		p.pos++ // consume ':'
		valIdx, ok := p.parseValue(depth)
		if !ok {
			return -1, false
		}

		mIdx := len(p.arena.members)
		p.arena.members = append(p.arena.members, jsonMember{
			keyStart:   int32(keyStart),
			keyEnd:     int32(keyEnd),
			keyDecoded: keyDecoded,
			keyEscaped: keyEscaped,
			valIdx:     int32(valIdx),
			nextMember: -1,
		})
		if firstMember == -1 {
			firstMember = mIdx
		} else {
			p.arena.members[lastMember].nextMember = int32(mIdx)
		}
		lastMember = mIdx

		p.skipWS()
		if p.pos >= p.end {
			return -1, false
		}
		switch p.s[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			p.arena.nodes[objIdx].end = int32(p.pos)
			p.arena.nodes[objIdx].firstChild = int32(firstMember)
			return objIdx, true
		default:
			return -1, false
		}
	}
}

func (p *jsonParser) parseArray(depth int) (int, bool) {
	if depth > p.maxDepth {
		return -1, false
	}
	start := p.pos
	p.pos++ // consume '['
	arrIdx := p.addNode(jsonNode{kind: jsonArray, start: int32(start), firstChild: -1, nextElem: -1})

	p.skipWS()
	if p.pos < p.end && p.s[p.pos] == ']' {
		p.pos++
		p.arena.nodes[arrIdx].end = int32(p.pos)
		return arrIdx, true
	}

	firstElem := -1
	lastElem := -1
	for {
		elIdx, ok := p.parseValue(depth)
		if !ok {
			return -1, false
		}
		if firstElem == -1 {
			firstElem = elIdx
		} else {
			p.arena.nodes[lastElem].nextElem = int32(elIdx)
		}
		lastElem = elIdx

		p.skipWS()
		if p.pos >= p.end {
			return -1, false
		}
		switch p.s[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			p.arena.nodes[arrIdx].end = int32(p.pos)
			p.arena.nodes[arrIdx].firstChild = int32(firstElem)
			return arrIdx, true
		default:
			return -1, false
		}
	}
}

func (p *jsonParser) parseStringNode() (int, bool) {
	start, end, decoded, hasEsc, ok := p.scanString()
	if !ok {
		return -1, false
	}
	return p.addNode(jsonNode{
		kind:       jsonString,
		start:      int32(start),
		end:        int32(end),
		str:        decoded,
		hasEscape:  hasEsc,
		firstChild: -1,
		nextElem:   -1,
	}), true
}

func (p *jsonParser) scanString() (start, end int, decoded string, hasEsc, ok bool) {
	start = p.pos
	p.pos++ // consume opening '"'
	for p.pos < p.end {
		b := p.s[p.pos]
		if b == '"' {
			p.pos++
			end = p.pos
			if !hasEsc {
				return start, end, p.s[start+1 : end-1], false, true
			}
			out, valid := unescapeJSONString(p.s[start+1:end-1], &p.arena.scratch)
			if !valid {
				return 0, 0, "", false, false
			}
			p.hasEscapes = true
			return start, end, out, true, true
		}
		if b == '\\' {
			hasEsc = true
			p.pos++
			if p.pos >= p.end {
				return 0, 0, "", false, false
			}
			switch p.s[p.pos] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				p.pos++
			case 'u':
				if p.pos+4 >= p.end {
					return 0, 0, "", false, false
				}
				if _, ok := parseHex4(p.s[p.pos+1 : p.pos+5]); !ok {
					return 0, 0, "", false, false
				}
				p.pos += 5
			default:
				return 0, 0, "", false, false
			}
			continue
		}
		if b < 0x20 {
			return 0, 0, "", false, false
		}
		p.pos++
	}
	return 0, 0, "", false, false
}

func (p *jsonParser) parseNumber() (int, bool) {
	start := p.pos
	if p.pos < p.end && p.s[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= p.end {
		return -1, false
	}
	switch {
	case p.s[p.pos] == '0':
		p.pos++
		// Leading zeros (e.g. 01) are invalid in RFC 8259.
		if p.pos < p.end && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
			return -1, false
		}
	case p.s[p.pos] >= '1' && p.s[p.pos] <= '9':
		p.pos++
		for p.pos < p.end && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
			p.pos++
		}
	default:
		return -1, false
	}
	if p.pos < p.end && p.s[p.pos] == '.' {
		p.pos++
		if p.pos >= p.end || p.s[p.pos] < '0' || p.s[p.pos] > '9' {
			return -1, false
		}
		for p.pos < p.end && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < p.end && (p.s[p.pos] == 'e' || p.s[p.pos] == 'E') {
		p.pos++
		if p.pos < p.end && (p.s[p.pos] == '+' || p.s[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= p.end || p.s[p.pos] < '0' || p.s[p.pos] > '9' {
			return -1, false
		}
		for p.pos < p.end && p.s[p.pos] >= '0' && p.s[p.pos] <= '9' {
			p.pos++
		}
	}
	return p.addNode(jsonNode{kind: jsonNumber, start: int32(start), end: int32(p.pos), firstChild: -1, nextElem: -1}), true
}

func parseHex4(s string) (rune, bool) {
	if len(s) != 4 {
		return 0, false
	}
	var v rune
	for i := 0; i < 4; i++ {
		c := s[i]
		v <<= 4
		switch {
		case '0' <= c && c <= '9':
			v |= rune(c - '0')
		case 'a' <= c && c <= 'f':
			v |= rune(c - 'a' + 10)
		case 'A' <= c && c <= 'F':
			v |= rune(c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return v, true
}

func unescapeJSONString(raw string, scratch *[]byte) (string, bool) {
	buf := (*scratch)[:0]
	if cap(buf) < len(raw) {
		buf = make([]byte, 0, len(raw))
	}
	for i := 0; i < len(raw); {
		b := raw[i]
		if b != '\\' {
			buf = append(buf, b)
			i++
			continue
		}
		i++
		if i >= len(raw) {
			return "", false
		}
		switch raw[i] {
		case '"', '\\', '/':
			buf = append(buf, raw[i])
			i++
		case 'b':
			buf = append(buf, '\b')
			i++
		case 'f':
			buf = append(buf, '\f')
			i++
		case 'n':
			buf = append(buf, '\n')
			i++
		case 'r':
			buf = append(buf, '\r')
			i++
		case 't':
			buf = append(buf, '\t')
			i++
		case 'u':
			if i+5 > len(raw) {
				return "", false
			}
			r1, ok := parseHex4(raw[i+1 : i+5])
			if !ok {
				return "", false
			}
			i += 5
			if utf16.IsSurrogate(r1) {
				if 0xD800 <= r1 && r1 <= 0xDBFF && i+6 <= len(raw) && raw[i] == '\\' && raw[i+1] == 'u' {
					if r2, ok := parseHex4(raw[i+2 : i+6]); ok && 0xDC00 <= r2 && r2 <= 0xDFFF {
						buf = utf8.AppendRune(buf, utf16.DecodeRune(r1, r2))
						i += 6
						continue
					}
				}
				buf = utf8.AppendRune(buf, utf8.RuneError)
				continue
			}
			buf = utf8.AppendRune(buf, r1)
		default:
			return "", false
		}
	}
	*scratch = buf
	return string(buf), true
}

// encodeJSONString formats s as a compact RFC 8259 JSON string literal without
// HTML escaping (matching json.Encoder with SetEscapeHTML(false)).
func encodeJSONString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	start := 0
	for i := 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
			if c >= 0x20 && c != '"' && c != '\\' {
				i++
				continue
			}
			if start < i {
				b.WriteString(s[start:i])
			}
			switch c {
			case '"':
				b.WriteString(`\"`)
			case '\\':
				b.WriteString(`\\`)
			case '\b':
				b.WriteString(`\b`)
			case '\f':
				b.WriteString(`\f`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				const hex = "0123456789abcdef"
				b.WriteString(`\u00`)
				b.WriteByte(hex[c>>4])
				b.WriteByte(hex[c&0x0f])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			if start < i {
				b.WriteString(s[start:i])
			}
			b.WriteString(`\ufffd`)
			i++
			start = i
			continue
		}
		if r == '\u2028' || r == '\u2029' {
			if start < i {
				b.WriteString(s[start:i])
			}
			if r == '\u2028' {
				b.WriteString(`\u2028`)
			} else {
				b.WriteString(`\u2029`)
			}
			i += size
			start = i
			continue
		}
		i += size
	}
	if start < len(s) {
		b.WriteString(s[start:])
	}
	b.WriteByte('"')
	return b.String()
}

type jsonScrubCtx struct {
	r                *Redactor
	s                string
	apply            bool
	counts           *counts
	arena            *jsonParseArena
	jsonMask         string
	skipValuePattern bool
	rawNoMatch       bool
	canSkipUnescaped bool
	rawMatches       [][]int
	rawMatchIdx      int
	collectTargets   bool
	needInnerCov     bool
	edits            []jsonSpanEdit
	targets          []jsonSpanTarget
	covered          []intRange
	protectedSpans   []intRange
}

// mayMatchUnescapedSpan reports whether any precomputed raw-text match in
// ctx.rawMatches overlaps [start, end). Safe only when ctx.canSkipUnescaped is
// true (anchor-free, non-empty-matching pattern) and called in strictly
// non-decreasing span order during Pass A.
func (ctx *jsonScrubCtx) mayMatchUnescapedSpan(start, end int) bool {
	if !ctx.canSkipUnescaped {
		return true
	}
	return spanOverlapsMatches(start, end, ctx.rawMatches, &ctx.rawMatchIdx)
}

func (ctx *jsonScrubCtx) addEdit(start, end int, repl string) int {
	idx := len(ctx.edits)
	ctx.edits = append(ctx.edits, jsonSpanEdit{start: start, end: end, repl: repl})
	return idx
}

func (ctx *jsonScrubCtx) appendCoveredMatches(matches [][]int) (int32, int32) {
	start := int32(len(ctx.covered))
	for _, m := range matches {
		lo, hi := int32(m[0]), int32(m[1])
		if hi <= lo {
			continue
		}
		if int32(len(ctx.covered)) > start && lo <= ctx.covered[len(ctx.covered)-1].hi {
			if hi > ctx.covered[len(ctx.covered)-1].hi {
				ctx.covered[len(ctx.covered)-1].hi = hi
			}
			continue
		}
		ctx.covered = append(ctx.covered, intRange{lo: lo, hi: hi})
	}
	return start, int32(len(ctx.covered))
}

func (ctx *jsonScrubCtx) appendCoveredRanges(ranges []intRange) (int32, int32) {
	start := int32(len(ctx.covered))
	ctx.covered = append(ctx.covered, ranges...)
	return start, int32(len(ctx.covered))
}

func (ctx *jsonScrubCtx) recordTarget(start, end int, isString, hasEscape, protectedKey bool, state targetEditState, editIdx, dk, dv int) int {
	return ctx.recordTargetWithCov(start, end, isString, hasEscape, protectedKey, false, 0, 0, state, editIdx, dk, dv)
}

func (ctx *jsonScrubCtx) recordTargetWithCov(start, end int, isString, hasEscape, protectedKey, hasCov bool, covStart, covEnd int32, state targetEditState, editIdx, dk, dv int) int {
	if !ctx.collectTargets {
		return -1
	}
	rawCur := int32(start)
	if isString {
		rawCur = int32(start + 1)
	}
	idx := len(ctx.targets)
	ctx.targets = append(ctx.targets, jsonSpanTarget{
		start:        int32(start),
		end:          int32(end),
		editIdx:      int32(editIdx),
		deltaKeys:    int32(dk),
		deltaVals:    int32(dv),
		covStart:     covStart,
		covEnd:       covEnd,
		rawCur:       rawCur,
		editState:    state,
		isString:     isString,
		hasEscape:    hasEscape,
		hasCov:       hasCov,
		protectedKey: protectedKey,
	})
	return idx
}

func (ctx *jsonScrubCtx) upgradeTargetToFullMask(targetIdx int) bool {
	if targetIdx < 0 {
		return false
	}
	t := &ctx.targets[targetIdx]
	if t.editState == targetFullMask {
		return false
	}
	if t.editState == targetPartial {
		if ctx.counts != nil {
			ctx.counts.keys -= int(t.deltaKeys)
			ctx.counts.values -= int(t.deltaVals)
		}
		ctx.edits[t.editIdx].repl = ctx.jsonMask
	} else {
		t.editIdx = int32(ctx.addEdit(int(t.start), int(t.end), ctx.jsonMask))
	}
	t.editState = targetFullMask
	t.deltaKeys = 0
	t.deltaVals = 0
	return true
}

func (ctx *jsonScrubCtx) scrubNode(nodeIdx, remDepth int) bool {
	n := ctx.arena.nodes[nodeIdx]
	switch n.kind {
	case jsonObject:
		if n.firstChild == -1 {
			ctx.recordTarget(int(n.start), int(n.end), false, false, false, targetUnedited, -1, 0, 0)
			return false
		}
		return ctx.scrubObject(nodeIdx, remDepth-1)
	case jsonArray:
		if n.firstChild == -1 {
			ctx.recordTarget(int(n.start), int(n.end), false, false, false, targetUnedited, -1, 0, 0)
			return false
		}
		changed := false
		for elIdx := int(n.firstChild); elIdx != -1; elIdx = int(ctx.arena.nodes[elIdx].nextElem) {
			if ctx.scrubNode(elIdx, remDepth-1) {
				if !ctx.apply {
					return true
				}
				changed = true
			}
		}
		return changed
	case jsonString:
		changed, _, _ := ctx.scrubStringNode(n, remDepth, false)
		return changed
	case jsonNumber, jsonBool, jsonNull:
		changed, _, _ := ctx.scrubScalarToken(n, false)
		return changed
	default:
		return false
	}
}

func snapshotCounts(c *counts) (keys, values int) {
	if c == nil {
		return 0, 0
	}
	return c.keys, c.values
}

func countDelta(c *counts, preKeys, preVals int) (dk, dv int) {
	if c == nil {
		return 0, 0
	}
	return c.keys - preKeys, c.values - preVals
}

func rangesFromMatches(matches [][]int) []intRange {
	if len(matches) == 0 {
		return nil
	}
	out := make([]intRange, 0, len(matches))
	for _, m := range matches {
		lo, hi := int32(m[0]), int32(m[1])
		if hi <= lo {
			continue
		}
		if n := len(out); n > 0 && lo <= out[n-1].hi {
			if hi > out[n-1].hi {
				out[n-1].hi = hi
			}
			continue
		}
		out = append(out, intRange{lo: lo, hi: hi})
	}
	return out
}

func (ctx *jsonScrubCtx) scrubScalarToken(n jsonNode, wantCov bool) (changed, fullMask bool, cov []intRange) {
	if ctx.skipValuePattern {
		return false, false, nil
	}
	start, end := int(n.start), int(n.end)
	if !ctx.mayMatchUnescapedSpan(start, end) {
		ctx.recordTarget(start, end, false, false, false, targetUnedited, -1, 0, 0)
		return false, false, nil
	}
	raw := ctx.s[start:end]
	needTargetCov := ctx.collectTargets && (!ctx.r.valuePatternAnchorFree || ctx.needInnerCov)
	needMatches := needTargetCov || (wantCov && ctx.apply)
	preKeys, preVals := snapshotCounts(ctx.counts)
	out, ok, matches := ctx.r.scrubStringRegexMatches(raw, ctx.apply, needMatches, ctx.counts)
	if !ok {
		ctx.recordTarget(start, end, false, false, false, targetUnedited, -1, 0, 0)
		return false, false, nil
	}
	if !ctx.apply {
		return true, false, nil
	}
	editIdx := ctx.addEdit(start, end, encodeJSONString(out))
	state := targetPartial
	if out == ctx.r.maskText() {
		state = targetFullMask
		fullMask = true
	}
	dk, dv := countDelta(ctx.counts, preKeys, preVals)
	var covStart, covEnd int32
	hasCov := false
	if state == targetPartial {
		if needTargetCov {
			covStart, covEnd = ctx.appendCoveredMatches(matches)
			hasCov = true
			if wantCov {
				cov = ctx.covered[covStart:covEnd]
			}
		} else if wantCov {
			cov = rangesFromMatches(matches)
		}
	}
	ctx.recordTargetWithCov(start, end, false, false, false, hasCov, covStart, covEnd, state, editIdx, dk, dv)
	return true, fullMask, cov
}

func (ctx *jsonScrubCtx) scrubStringNode(n jsonNode, remDepth int, wantCov bool) (changed, fullMask bool, cov []intRange) {
	start, end := int(n.start), int(n.end)
	// Attempt bounded recursive JSON scrubbing for double-encoded JSON strings
	// (for example tool-call arguments or container log envelopes) using the
	// remaining container depth budget.
	if remDepth >= 1 {
		preKeys, preVals := snapshotCounts(ctx.counts)
		needInner := ctx.collectTargets || (wantCov && ctx.apply)
		if out, innerChanged, handled, innerCov := ctx.r.scrubJSONAtDepth(n.str, remDepth, ctx.apply, needInner, ctx.counts, ctx.arena); handled {
			if innerChanged {
				if !ctx.apply {
					return true, false, nil
				}
				editIdx := ctx.addEdit(start, end, encodeJSONString(out))
				dk, dv := countDelta(ctx.counts, preKeys, preVals)
				var covStart, covEnd int32
				hasCov := false
				if ctx.collectTargets {
					covStart, covEnd = ctx.appendCoveredRanges(innerCov)
					hasCov = true
				}
				ctx.recordTargetWithCov(start, end, true, n.hasEscape, false, hasCov, covStart, covEnd, targetPartial, editIdx, dk, dv)
				if wantCov {
					cov = innerCov
				}
				return true, false, cov
			}
			ctx.recordTarget(start, end, true, n.hasEscape, false, targetUnedited, -1, 0, 0)
			return false, false, nil
		}
	}

	if ctx.skipValuePattern {
		return false, false, nil
	}
	if !n.hasEscape && !ctx.mayMatchUnescapedSpan(start, end) {
		ctx.recordTarget(start, end, true, false, false, targetUnedited, -1, 0, 0)
		return false, false, nil
	}
	needTargetCov := ctx.collectTargets && (n.hasEscape || !ctx.r.valuePatternAnchorFree || ctx.needInnerCov)
	needMatches := needTargetCov || (wantCov && ctx.apply)
	preKeys, preVals := snapshotCounts(ctx.counts)
	if out, ok, matches := ctx.r.scrubStringRegexMatches(n.str, ctx.apply, needMatches, ctx.counts); ok {
		if !ctx.apply {
			return true, false, nil
		}
		editIdx := ctx.addEdit(start, end, encodeJSONString(out))
		state := targetPartial
		if out == ctx.r.maskText() {
			state = targetFullMask
			fullMask = true
		}
		dk, dv := countDelta(ctx.counts, preKeys, preVals)
		var covStart, covEnd int32
		hasCov := false
		if state == targetPartial {
			if needTargetCov {
				covStart, covEnd = ctx.appendCoveredMatches(matches)
				hasCov = true
				if wantCov {
					cov = ctx.covered[covStart:covEnd]
				}
			} else if wantCov {
				cov = rangesFromMatches(matches)
			}
		}
		ctx.recordTargetWithCov(start, end, true, n.hasEscape, false, hasCov, covStart, covEnd, state, editIdx, dk, dv)
		return true, fullMask, cov
	}
	ctx.recordTarget(start, end, true, n.hasEscape, false, targetUnedited, -1, 0, 0)
	return false, false, nil
}

// jsonEscapeStep parses one RFC 8259 escape sequence starting at s[pos] == '\\'
// within string literal body ending at litEnd and returns its raw byte length
// and UTF-8 decoded byte length.
func jsonEscapeStep(s string, pos, litEnd int) (rawLen, decLen int, ok bool) {
	if pos+1 >= litEnd {
		return 0, 0, false
	}
	switch s[pos+1] {
	case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		return 2, 1, true
	case 'u':
		if pos+6 > litEnd {
			return 0, 0, false
		}
		r1, valid := parseHex4(s[pos+2 : pos+6])
		if !valid {
			return 0, 0, false
		}
		if utf16.IsSurrogate(r1) {
			if 0xD800 <= r1 && r1 <= 0xDBFF && pos+12 <= litEnd && s[pos+6] == '\\' && s[pos+7] == 'u' {
				if r2, valid2 := parseHex4(s[pos+8 : pos+12]); valid2 && 0xDC00 <= r2 && r2 <= 0xDFFF {
					return 12, utf8.RuneLen(utf16.DecodeRune(r1, r2)), true
				}
			}
			return 6, utf8.RuneLen(utf8.RuneError), true
		}
		return 6, utf8.RuneLen(r1), true
	default:
		return 0, 0, false
	}
}

// advanceEscapedCursor advances the monotonic (rawCur, decCur) cursor over a
// JSON string body ending at litEnd until *rawCur reaches target, returning the
// corresponding decoded byte offset. Returns ok=false if target lands inside an
// escape sequence or precedes *rawCur.
func advanceEscapedCursor(s string, litEnd int, rawCur, decCur *int32, target int) (int, bool) {
	if target < int(*rawCur) || target > litEnd {
		return 0, false
	}
	for int(*rawCur) < target {
		pos := int(*rawCur)
		if s[pos] != '\\' {
			idx := strings.IndexByte(s[pos:target], '\\')
			if idx < 0 {
				*decCur += int32(target - pos)
				*rawCur = int32(target)
				break
			}
			*decCur += int32(idx)
			*rawCur += int32(idx)
			continue
		}
		rawLen, decLen, ok := jsonEscapeStep(s, pos, litEnd)
		if !ok || pos+rawLen > target {
			return 0, false
		}
		*rawCur += int32(rawLen)
		*decCur += int32(decLen)
	}
	return int(*decCur), true
}

// appendMappedEscapedCovered maps decoded covered intervals cov inside an
// escaped JSON string body s[litStart:litEnd] back to source byte intervals in
// s in a single O(litEnd - litStart) pass.
func appendMappedEscapedCovered(s string, litStart, litEnd int, cov []intRange, out *[]intRange) {
	if len(cov) == 0 {
		return
	}
	ci := 0
	rawPos := litStart
	decPos := 0
	for rawPos < litEnd && ci < len(cov) {
		var rawLen, decLen int
		if s[rawPos] == '\\' {
			var ok bool
			rawLen, decLen, ok = jsonEscapeStep(s, rawPos, litEnd)
			if !ok {
				return
			}
		} else {
			rawLen = 1
			decLen = 1
		}
		for ci < len(cov) && int(cov[ci].hi) <= decPos {
			ci++
		}
		if ci < len(cov) && int(cov[ci].lo) <= decPos && decPos+decLen <= int(cov[ci].hi) {
			lo, hi := int32(rawPos), int32(rawPos+rawLen)
			if n := len(*out); n > 0 && (*out)[n-1].hi == lo {
				(*out)[n-1].hi = hi
			} else {
				*out = append(*out, intRange{lo: lo, hi: hi})
			}
		}
		rawPos += rawLen
		decPos += decLen
	}
}

// collectInnerCovered builds the merged source-byte intervals of ctx.s that
// were actually masked or pseudonymized during Pass A + Pass B, so an enclosing
// double-encoded JSON string only exempts outer raw matches whose decoded bytes
// were completely covered by inner redactions.
func (ctx *jsonScrubCtx) collectInnerCovered() []intRange {
	out := make([]intRange, 0, len(ctx.protectedSpans)+len(ctx.targets))
	out = append(out, ctx.protectedSpans...)
	for i := range ctx.targets {
		t := ctx.targets[i]
		switch t.editState {
		case targetFullMask:
			out = append(out, intRange{lo: t.start, hi: t.end})
		case targetPartial:
			cov := ctx.covered[t.covStart:t.covEnd]
			switch {
			case !t.isString:
				for _, r := range cov {
					out = append(out, intRange{lo: t.start + r.lo, hi: t.start + r.hi})
				}
			case !t.hasEscape:
				base := t.start + 1
				for _, r := range cov {
					out = append(out, intRange{lo: base + r.lo, hi: base + r.hi})
				}
			default:
				appendMappedEscapedCovered(ctx.s, int(t.start)+1, int(t.end)-1, cov, &out)
			}
		}
	}
	if len(out) <= 1 {
		return out
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].lo != out[j].lo {
			return out[i].lo < out[j].lo
		}
		return out[i].hi < out[j].hi
	})
	merged := out[:1]
	for _, r := range out[1:] {
		last := &merged[len(merged)-1]
		if r.lo <= last.hi {
			if r.hi > last.hi {
				last.hi = r.hi
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

func (ctx *jsonScrubCtx) scrubKeyTarget(m jsonMember, protectedKey, wantCov bool) (keyTargetIdx, keyEditIdx int, keyChanged, keyFullMask bool, keyCov []intRange, dryHit bool) {
	keyStart, keyEnd := int(m.keyStart), int(m.keyEnd)
	if ctx.skipValuePattern {
		return -1, -1, false, false, nil, false
	}
	if !m.keyEscaped && !ctx.mayMatchUnescapedSpan(keyStart, keyEnd) {
		idx := ctx.recordTarget(keyStart, keyEnd, true, false, protectedKey, targetUnedited, -1, 0, 0)
		return idx, -1, false, false, nil, false
	}
	needTargetCov := ctx.collectTargets && (m.keyEscaped || !ctx.r.valuePatternAnchorFree || ctx.needInnerCov)
	needMatches := needTargetCov || (wantCov && ctx.apply)
	preKeys, preVals := snapshotCounts(ctx.counts)
	scrubbedKey, keyHit, matches := ctx.r.scrubStringRegexMatches(m.keyDecoded, ctx.apply, needMatches, ctx.counts)
	if !keyHit {
		idx := ctx.recordTarget(keyStart, keyEnd, true, m.keyEscaped, protectedKey, targetUnedited, -1, 0, 0)
		return idx, -1, false, false, nil, false
	}
	if !ctx.apply {
		return -1, -1, false, false, nil, true
	}
	editIdx := ctx.addEdit(keyStart, keyEnd, encodeJSONString(scrubbedKey))
	state := targetPartial
	if scrubbedKey == ctx.r.maskText() {
		state = targetFullMask
		keyFullMask = true
	}
	dk, dv := countDelta(ctx.counts, preKeys, preVals)
	var covStart, covEnd int32
	hasCov := false
	if state == targetPartial {
		if needTargetCov {
			covStart, covEnd = ctx.appendCoveredMatches(matches)
			hasCov = true
			if wantCov {
				keyCov = ctx.covered[covStart:covEnd]
			}
		} else if wantCov {
			keyCov = rangesFromMatches(matches)
		}
	}
	idx := ctx.recordTargetWithCov(keyStart, keyEnd, true, m.keyEscaped, protectedKey, hasCov, covStart, covEnd, state, editIdx, dk, dv)
	return idx, editIdx, true, keyFullMask, keyCov, false
}

func (ctx *jsonScrubCtx) scrubObject(objIdx, childDepth int) bool {
	changed := false
	for mIdx := int(ctx.arena.nodes[objIdx].firstChild); mIdx != -1; mIdx = int(ctx.arena.members[mIdx].nextMember) {
		m := ctx.arena.members[mIdx]
		keyStart, keyEnd := int(m.keyStart), int(m.keyEnd)
		valIdx := int(m.valIdx)
		val := ctx.arena.nodes[valIdx]
		valStart, valEnd := int(val.start), int(val.end)

		// Evaluate key rules on the original decoded key name first so a key
		// like "Bearer tok_token" masks both key and value.
		action := ctx.r.actionFor(m.keyDecoded)

		if action != keepKey {
			if !ctx.apply {
				return true
			}
			// Scrub the key name and emit a Pass B key target so raw/escaped or
			// cross-member value patterns touching the key cannot leak, while
			// emitting no Pass B target for the value span so BlockedKeys masks
			// and PseudonymizeKeys HMAC digests remain strictly protected.
			// Only exact (non-glob) configured key names may be preserved when
			// a member-scoped regex spans from the key into its protected value.
			ctx.scrubKeyTarget(m, ctx.r.isExactProtectedKey(m.keyDecoded, action), false)

			if action == maskKey {
				ctx.addEdit(valStart, valEnd, ctx.jsonMask)
			} else {
				ctx.addEdit(valStart, valEnd, encodeJSONString(ctx.r.pseudonymJSONNode(ctx.s, ctx.arena, valIdx)))
			}
			if ctx.needInnerCov {
				ctx.protectedSpans = append(ctx.protectedSpans, intRange{lo: int32(valStart), hi: int32(valEnd)})
			}
			if ctx.counts != nil {
				ctx.counts.keys++
			}
			changed = true
			continue
		}

		escapedMember := !ctx.skipValuePattern && (m.keyEscaped || (val.kind == jsonString && val.hasEscape))

		// Kept key: scrub key, record its source-ordered target, then recurse.
		preKeyKeys, preKeyVals := snapshotCounts(ctx.counts)
		keyTargetIdx, keyEditIdx, keyChanged, keyFullMask, keyCov, dryHit := ctx.scrubKeyTarget(m, false, escapedMember)
		if dryHit {
			return true
		}
		if keyChanged {
			changed = true
		}
		keyDK, keyDV := countDelta(ctx.counts, preKeyKeys, preKeyVals)

		preValTargetLen := len(ctx.targets)
		preValEditLen := len(ctx.edits)
		preValKeys, preValVals := snapshotCounts(ctx.counts)
		var valChanged, valFullMask bool
		var valCov []intRange
		switch val.kind {
		case jsonString:
			valChanged, valFullMask, valCov = ctx.scrubStringNode(val, childDepth, escapedMember)
		case jsonNumber, jsonBool, jsonNull:
			valChanged, valFullMask, valCov = ctx.scrubScalarToken(val, escapedMember)
		default:
			valChanged = ctx.scrubNode(valIdx, childDepth)
		}
		if valChanged {
			if !ctx.apply {
				return true
			}
			changed = true
		}

		// Escaped member check (strictly O(N): matches the original decoded
		// key and leaf/stub value before partial leaf edits, and upgrades only
		// the key and/or leaf value spans overlapped by an uncovered match).
		// Using the original pre-edit decoded value ensures narrower leaf
		// patterns cannot blind broader member patterns (such as escaped URLs
		// or angle-bracketed emails) while inner HMAC expansion on nested JSON
		// strings cannot trigger outer length-based member patterns.
		if escapedMember {
			maskKey, maskVal := ctx.checkEscapedMember(m, val, keyFullMask, keyCov, valFullMask, valCov)
			if maskKey || maskVal {
				if !ctx.apply {
					return true
				}
				upgraded := false
				if maskVal {
					valTargetIdx := -1
					if ctx.collectTargets && preValTargetLen < len(ctx.targets) {
						valTargetIdx = preValTargetLen
					}
					valEditIdx := -1
					if len(ctx.edits) > preValEditLen {
						valEditIdx = len(ctx.edits) - 1
					}
					valDK, valDV := countDelta(ctx.counts, preValKeys, preValVals)
					if ctx.upgradeSpan(valTargetIdx, valEditIdx, valStart, valEnd, valDK, valDV) {
						upgraded = true
					}
				}
				if maskKey {
					if ctx.upgradeSpan(keyTargetIdx, keyEditIdx, keyStart, keyEnd, keyDK, keyDV) {
						upgraded = true
					}
				}
				if upgraded && ctx.counts != nil {
					ctx.counts.values++
				}
				changed = true
			}
		}
	}
	return changed
}

// upgradeSpan upgrades a leaf or key span to ctx.jsonMask whether or not Pass B
// target collection is active (when rawNoMatch is true, ctx.targets is skipped
// to avoid unnecessary slice allocations).
func (ctx *jsonScrubCtx) upgradeSpan(targetIdx, editIdx, start, end, dk, dv int) bool {
	if targetIdx >= 0 {
		return ctx.upgradeTargetToFullMask(targetIdx)
	}
	if editIdx >= 0 {
		if ctx.edits[editIdx].repl == ctx.jsonMask {
			return false
		}
		if ctx.counts != nil {
			ctx.counts.keys -= dk
			ctx.counts.values -= dv
		}
		ctx.edits[editIdx].repl = ctx.jsonMask
		return true
	}
	ctx.addEdit(start, end, ctx.jsonMask)
	return true
}

// canonCovCursor tracks monotonic (rawCur, decCur, covCur) positions across
// sorted, non-overlapping regex matches inside a single canonicalized JSON
// literal scan so checkEscapedMember runs in strict O(N + M) time.
type canonCovCursor struct {
	rawCur int32
	decCur int32
	covCur int
}

func (c *canonCovCursor) intervalCovered(cov []intRange, lo, hi int) bool {
	cur := c.covCur
	for cur < len(cov) && (int(cov[cur].hi) < lo || (hi > lo && int(cov[cur].hi) == lo)) {
		cur++
	}
	c.covCur = cur
	if cur >= len(cov) {
		return false
	}
	return int(cov[cur].lo) <= lo && hi <= int(cov[cur].hi)
}

func canonStringSubspanCovered(lit string, hasBackslash, validUTF8 bool, mStart, mEnd int, cov []intRange, cur *canonCovCursor) bool {
	if mStart <= 0 || mEnd >= len(lit) || len(cov) == 0 || !validUTF8 {
		return false
	}
	if !hasBackslash {
		return cur.intervalCovered(cov, mStart-1, mEnd-1)
	}
	dStart, ok := advanceEscapedCursor(lit, len(lit)-1, &cur.rawCur, &cur.decCur, mStart)
	if !ok {
		return false
	}
	dEnd, ok := advanceEscapedCursor(lit, len(lit)-1, &cur.rawCur, &cur.decCur, mEnd)
	if !ok {
		return false
	}
	return cur.intervalCovered(cov, dStart, dEnd)
}

func (ctx *jsonScrubCtx) checkEscapedMember(m jsonMember, val jsonNode, keyFullMask bool, keyCov []intRange, valFullMask bool, valCov []intRange) (maskKey, maskVal bool) {
	keyCanon := ctx.s[m.keyStart:m.keyEnd]
	keyValidUTF8 := true
	if m.keyEscaped {
		keyCanon = encodeJSONString(m.keyDecoded)
		// Conservatively reject coverage checks if invalid UTF-8 caused
		// encodeJSONString to expand raw bytes into \ufffd (+2 decoded bytes).
		keyValidUTF8 = utf8.ValidString(m.keyDecoded)
	}
	keyHasBackslash := strings.IndexByte(keyCanon, '\\') >= 0
	var valCanon string
	valIsLeaf := true
	valHasBackslash := false
	valValidUTF8 := true
	switch val.kind {
	case jsonObject:
		// Use an O(1) empty container stub so escaped-key member checks stay
		// strictly O(N) across arbitrary nesting depths rather than rescanning
		// nested container text O(depth * N). Only the escaped key is masked
		// here; children are scrubbed independently by Pass A, and any raw-text
		// container match is covered in O(M + T) by Pass B applyRawCoverageSweep.
		valCanon = "{}"
		valIsLeaf = false
	case jsonArray:
		valCanon = "[]"
		valIsLeaf = false
	case jsonString:
		if val.hasEscape {
			valCanon = encodeJSONString(val.str)
			valValidUTF8 = utf8.ValidString(val.str)
		} else {
			valCanon = ctx.s[val.start:val.end]
		}
		valHasBackslash = strings.IndexByte(valCanon, '\\') >= 0
	default:
		valCanon = ctx.s[val.start:val.end]
	}
	sep := ctx.s[m.keyEnd:val.start]
	scan := func(s string) {
		member := keyCanon + s + valCanon
		matches := ctx.r.findValuePatternMatches(member)
		if len(matches) == 0 {
			return
		}
		keyEnd := len(keyCanon)
		valStart := keyEnd + len(s)
		valEnd := valStart + len(valCanon)
		keyCur := canonCovCursor{rawCur: 1}
		valCur := canonCovCursor{rawCur: 1}
		for _, hit := range matches {
			mStart, mEnd := hit[0], hit[1]
			if !keyFullMask && !maskKey && mStart < keyEnd && mEnd > 0 {
				if mStart <= 0 || mEnd >= keyEnd || !canonStringSubspanCovered(keyCanon, keyHasBackslash, keyValidUTF8, mStart, mEnd, keyCov, &keyCur) {
					maskKey = true
				}
			}
			if valIsLeaf && !valFullMask && !maskVal && mStart < valEnd && mEnd > valStart {
				covered := false
				if val.kind == jsonString {
					covered = mStart > valStart && mEnd < valEnd && canonStringSubspanCovered(valCanon, valHasBackslash, valValidUTF8, mStart-valStart, mEnd-valStart, valCov, &valCur)
				} else if mStart >= valStart && mEnd <= valEnd {
					covered = valCur.intervalCovered(valCov, mStart-valStart, mEnd-valStart)
				}
				if !covered {
					maskVal = true
				}
			}
			if (keyFullMask || maskKey) && (!valIsLeaf || valFullMask || maskVal) {
				return
			}
		}
	}
	scan(sep)
	needKey := !keyFullMask && !maskKey
	needVal := valIsLeaf && !valFullMask && !maskVal
	if sep != ":" && (needKey || needVal) {
		scan(":")
	}
	return maskKey, maskVal
}

// intervalCovered reports whether decoded byte range [dStart, dEnd) is fully
// contained in one of target t's merged Pass A covered intervals, advancing
// t.covCur monotonically in O(1) amortized time.
func (ctx *jsonScrubCtx) intervalCovered(t *jsonSpanTarget, dStart, dEnd int) bool {
	cov := ctx.covered[t.covStart:t.covEnd]
	cur := int(t.covCur)
	for cur < len(cov) && (int(cov[cur].hi) < dStart || (dEnd > dStart && int(cov[cur].hi) == dStart)) {
		cur++
	}
	t.covCur = int32(cur)
	if cur >= len(cov) {
		return false
	}
	return int(cov[cur].lo) <= dStart && dEnd <= int(cov[cur].hi)
}

// targetMatchHandledByPassA reports whether every decoded byte of raw match
// s[mStart:mEnd] inside target t was already masked or pseudonymized during
// Pass A. Uses exact O(N + M + T) monotonic cursor and interval coverage checks
// whenever escapes, anchors, or nested JSON strings are present.
func (ctx *jsonScrubCtx) targetMatchHandledByPassA(t *jsonSpanTarget, mStart, mEnd int) bool {
	tStart, tEnd := int(t.start), int(t.end)
	if t.isString {
		if mStart <= tStart || mEnd >= tEnd {
			return false
		}
		if !t.hasCov {
			return true
		}
		var dStart, dEnd int
		if t.hasEscape {
			var ok bool
			dStart, ok = advanceEscapedCursor(ctx.s, tEnd-1, &t.rawCur, &t.decCur, mStart)
			if !ok {
				return false
			}
			dEnd, ok = advanceEscapedCursor(ctx.s, tEnd-1, &t.rawCur, &t.decCur, mEnd)
			if !ok {
				return false
			}
		} else {
			dStart = mStart - (tStart + 1)
			dEnd = mEnd - (tStart + 1)
		}
		return ctx.intervalCovered(t, dStart, dEnd)
	}
	if mStart < tStart || mEnd > tEnd {
		return false
	}
	if !t.hasCov {
		return true
	}
	return ctx.intervalCovered(t, mStart-tStart, mEnd-tStart)
}

// applyRawCoverageSweep runs a single O(M + T) two-pointer sweep over the
// precomputed raw-text matches and source-ordered AST leaf/key targets,
// upgrading every newly covered target to ctx.jsonMask while preserving
// protected BlockedKeys/PseudonymizeKeys value spans.
func (ctx *jsonScrubCtx) applyRawCoverageSweep() bool {
	matches := ctx.rawMatches
	if len(matches) == 0 {
		return false
	}
	modified := false
	ti := 0
	for _, m := range matches {
		mStart, mEnd := m[0], m[1]
		for ti < len(ctx.targets) && int(ctx.targets[ti].end) <= mStart {
			ti++
		}
		upgraded := false
		for j := ti; j < len(ctx.targets) && int(ctx.targets[j].start) < mEnd; j++ {
			t := &ctx.targets[j]
			if t.editState == targetFullMask {
				continue
			}
			if t.protectedKey && t.editState == targetUnedited && !t.hasEscape &&
				(mStart == int(t.start) || mStart == int(t.start)+1) && mEnd > int(t.end) &&
				!ctx.r.valuePatternMatches(ctx.s[t.start:t.end]) {
				continue
			}
			if t.editState == targetPartial && ctx.targetMatchHandledByPassA(t, mStart, mEnd) {
				continue
			}
			if ctx.upgradeTargetToFullMask(j) {
				upgraded = true
			}
		}
		if upgraded {
			modified = true
			if ctx.counts != nil {
				ctx.counts.values++
			}
		}
	}
	return modified
}

// hasRawCoverageHit is the zero-allocation dry-run equivalent of
// applyRawCoverageSweep when Pass A found zero edits (so every AST leaf/key is
// unprotected and unedited).
func (ctx *jsonScrubCtx) hasRawCoverageHit(rootIdx int) bool {
	if len(ctx.rawMatches) == 0 {
		return false
	}
	mi := 0
	return ctx.walkDryRunOverlap(rootIdx, ctx.rawMatches, &mi)
}

func (ctx *jsonScrubCtx) walkDryRunOverlap(nodeIdx int, matches [][]int, mi *int) bool {
	n := ctx.arena.nodes[nodeIdx]
	switch n.kind {
	case jsonObject:
		if n.firstChild == -1 {
			return spanOverlapsMatches(int(n.start), int(n.end), matches, mi)
		}
		for mIdx := int(n.firstChild); mIdx != -1; mIdx = int(ctx.arena.members[mIdx].nextMember) {
			m := ctx.arena.members[mIdx]
			if spanOverlapsMatches(int(m.keyStart), int(m.keyEnd), matches, mi) {
				return true
			}
			if ctx.walkDryRunOverlap(int(m.valIdx), matches, mi) {
				return true
			}
		}
		return false
	case jsonArray:
		if n.firstChild == -1 {
			return spanOverlapsMatches(int(n.start), int(n.end), matches, mi)
		}
		for elIdx := int(n.firstChild); elIdx != -1; elIdx = int(ctx.arena.nodes[elIdx].nextElem) {
			if ctx.walkDryRunOverlap(elIdx, matches, mi) {
				return true
			}
		}
		return false
	default:
		return spanOverlapsMatches(int(n.start), int(n.end), matches, mi)
	}
}

func spanOverlapsMatches(start, end int, matches [][]int, mi *int) bool {
	for *mi < len(matches) && matches[*mi][1] <= start {
		*mi++
	}
	return *mi < len(matches) && matches[*mi][0] < end
}

func applySpanEdits(s string, edits []jsonSpanEdit) string {
	if len(edits) == 0 {
		return s
	}
	cp := make([]jsonSpanEdit, len(edits))
	copy(cp, edits)
	sort.SliceStable(cp, func(i, j int) bool {
		if cp[i].start != cp[j].start {
			return cp[i].start < cp[j].start
		}
		return cp[i].end > cp[j].end
	})
	dedup := cp[:0]
	pos := 0
	delta := 0
	for _, e := range cp {
		if len(dedup) > 0 && e.start == dedup[len(dedup)-1].start && e.end == dedup[len(dedup)-1].end {
			prev := &dedup[len(dedup)-1]
			delta += len(e.repl) - len(prev.repl)
			prev.repl = e.repl
			continue
		}
		if e.start < pos {
			continue
		}
		dedup = append(dedup, e)
		delta += len(e.repl) - (e.end - e.start)
		pos = e.end
	}
	var b strings.Builder
	if total := len(s) + delta; total > 0 {
		b.Grow(total)
	}
	pos = 0
	for _, e := range dedup {
		b.WriteString(s[pos:e.start])
		b.WriteString(e.repl)
		pos = e.end
	}
	b.WriteString(s[pos:])
	return b.String()
}

// pseudonymJSONNode computes the keyed HMAC-SHA256 pseudonym for a parsed JSON
// AST node with digest parity against pdata values in hmac.go.
func (r *Redactor) pseudonymJSONNode(s string, arena *jsonParseArena, nodeIdx int) string {
	input, err := r.digestJSONNodeInput(s, arena, nodeIdx)
	if err != nil {
		return r.maskText()
	}
	return r.hmacDigest(input)
}

func (r *Redactor) digestJSONNodeInput(s string, arena *jsonParseArena, nodeIdx int) ([]byte, error) {
	n := arena.nodes[nodeIdx]
	switch n.kind {
	case jsonString:
		return []byte(n.str), nil
	case jsonNumber:
		return canonicalizeJSONNumber(json.Number(s[n.start:n.end])), nil
	case jsonBool:
		return []byte(s[n.start:n.end]), nil
	case jsonNull:
		return nil, nil
	case jsonObject, jsonArray:
		return json.Marshal(r.digestJSONNodeTree(s, arena, nodeIdx))
	default:
		return nil, nil
	}
}

// canonicalizeJSONNumber normalizes a JSON number token to match hmac.go's
// scalar and nested-tree number encoding: exact int64/uint64 integers preserve
// full precision without float rounding, finite floats/exponents (such as
// 42.0, 1e6, 1.50) normalize via appendNumber, and values overflowing float64
// fall back to the raw JSON token.
func canonicalizeJSONNumber(n json.Number) []byte {
	s := string(n)
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return strconv.AppendInt(nil, i, 10)
	}
	if u, err := strconv.ParseUint(s, 10, 64); err == nil {
		return strconv.AppendUint(nil, u, 10)
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		return appendNumber(nil, f)
	}
	return []byte(s)
}

func (r *Redactor) digestJSONNodeTree(s string, arena *jsonParseArena, nodeIdx int) any {
	n := arena.nodes[nodeIdx]
	switch n.kind {
	case jsonObject:
		out := make(map[string]any)
		for mIdx := int(n.firstChild); mIdx != -1; mIdx = int(arena.members[mIdx].nextMember) {
			m := arena.members[mIdx]
			if _, dup := out[m.keyDecoded]; dup {
				continue
			}
			if r.KeyBlocked(m.keyDecoded) {
				out[m.keyDecoded] = r.maskText()
				continue
			}
			out[m.keyDecoded] = r.digestJSONNodeTree(s, arena, int(m.valIdx))
		}
		return out
	case jsonArray:
		out := []any{}
		for elIdx := int(n.firstChild); elIdx != -1; elIdx = int(arena.nodes[elIdx].nextElem) {
			out = append(out, r.digestJSONNodeTree(s, arena, elIdx))
		}
		return out
	case jsonString:
		return n.str
	case jsonNumber:
		return json.Number(canonicalizeJSONNumber(json.Number(s[n.start:n.end])))
	case jsonBool:
		return s[n.start] == 't'
	default:
		return nil
	}
}
