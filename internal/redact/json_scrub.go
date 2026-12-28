// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"math"
	"regexp/syntax"
	"slices"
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

// jsonOutputBudgets computes (rootMaxOut, nestedMaxOut) for a root JSON string
// of length rootLen so recursive nested JSON-string re-encoding cannot amplify
// input bytes exponentially into megabytes or gigabytes of output.
//   - rootMaxOut caps total serialized output at 8x MaxJSONParseBytes (512 KiB
//     at the 64 KiB default; 8 MiB at the 1 MiB ceiling), with a 4 KiB floor
//     above rootLen so small payloads with HMAC pseudonyms or custom masks
//     never trip spuriously.
//   - nestedMaxOut additionally bounds output produced through nested
//     JSON-string re-encoding at 8x rootLen (minimum 16 KiB), clamped to
//     rootMaxOut, so small deeply-nested inputs fail closed early.
func (r *Redactor) jsonOutputBudgets(rootLen int) (rootMaxOut, nestedMaxOut int) {
	rootMaxOut = r.maxJSONBytes() * 8
	if floor := rootLen + 4096; rootMaxOut < floor {
		rootMaxOut = floor
	}
	nestedMaxOut = rootLen * 8
	if nestedMaxOut < 16384 {
		nestedMaxOut = 16384
	}
	if nestedMaxOut > rootMaxOut {
		nestedMaxOut = rootMaxOut
	}
	return rootMaxOut, nestedMaxOut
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
	str            string // decoded string for jsonString (zero-copy slice when !hasEscape)
	start          int32
	end            int32
	firstChild     int32 // head member index (jsonObject) or head node index (jsonArray); -1 if empty
	nextElem       int32 // next sibling node index inside an array; -1 if last
	kind           jsonKind
	hasEscape      bool
	nonCanonEscape bool
}

// jsonMember is an ordered key/value member of a jsonObject in source order.
type jsonMember struct {
	keyDecoded        string
	keyStart          int32
	keyEnd            int32
	valIdx            int32
	nextMember        int32 // next sibling member index inside the same object; -1 if last
	keyEscaped        bool
	keyNonCanonEscape bool
}

type jsonSpanEdit struct {
	repl  string
	start int32
	end   int32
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

// innerJSONCoverage carries decoded byte intervals from a parsed nested JSON
// string to its enclosing outer string literal:
//   - data holds spans whose content was actually redacted (protected key
//     values, full masks, or partial regex redactions);
//   - allow holds data plus verified JSON structural syntax outside unprotected
//     tokens (delimiters, inter-token whitespace, exact protected keys, and
//     string delimiters of redacted leaves).
//
// An outer match is covered only when every byte lies inside one interval of
// allow AND the match overlaps at least one byte of data.
type innerJSONCoverage struct {
	data  []intRange
	allow []intRange
}

// jsonSpanTarget is an unprotected leaf or object-key span recorded in source
// order during Pass A so Pass B/C can run a single O(M + T) two-pointer sweep
// against value-pattern matches without re-walking or sorting.
type jsonSpanTarget struct {
	start        int32
	end          int32
	editIdx      int32
	deltaKeys    int32
	deltaVals    int32
	covStart     int32
	covEnd       int32
	allowStart   int32
	allowEnd     int32
	editState    targetEditState
	isString     bool
	hasEscape    bool
	hasCov       bool
	protectedKey bool
}

const (
	// jsonMatchAllocBytes charges each regexp match interval against
	// jsonParseArena. Go's regexp.FindAllStringIndex allocates a [2]int per
	// match plus amortized [][]int slice growth (~112-140 B/match total).
	jsonMatchAllocBytes = 128
	// jsonSingleMatchAllocBytes charges a single regexp.FindStringIndex result
	// ([2]int) against jsonParseArena without FindAllStringIndex's [][]int
	// slice allocation.
	jsonSingleMatchAllocBytes = 16
	// jsonSparsePrecomputeMaxMatches bounds the optional pre-Pass-A raw match
	// probe on anchor-free patterns so sparse-match arrays keep O(1) Pass A
	// skips without allocating megabytes of [][]int upfront on dense arrays.
	jsonSparsePrecomputeMaxMatches = 256
	// jsonNodeAllocBytes charges each parsed AST node or object member and its
	// corresponding Pass B/C target metadata against jsonParseArena.
	jsonNodeAllocBytes = 32
	// jsonRangeAllocBytes charges each intRange coverage or canonical span entry
	// (2 x int32) against jsonParseArena.
	jsonRangeAllocBytes = 8
	// jsonRegexNoMatchCacheSize is the direct-mapped slot count for the
	// per-scrubJSON short-string negative regex cache (power of two).
	jsonRegexNoMatchCacheSize = 64
	// jsonRegexNoMatchCacheMaxLen caps cached non-matching token lengths so
	// large payload slices are never retained in the direct-mapped table.
	jsonRegexNoMatchCacheMaxLen = 64
	// jsonRegexNoMatchCacheThreshold defers allocating the 64-slot table until
	// a scrubJSON call sees enough non-matching short strings to benefit.
	jsonRegexNoMatchCacheThreshold = 4
)

// jsonScrubFrame holds the per-recursion-depth slices used by one active
// scrubJSONWithArena call. Indexing frames by active recursion depth lets
// sibling nested JSON strings reuse slice backing arrays without aliasing an
// enclosing parent frame's live state.
type jsonScrubFrame struct {
	targets        []jsonSpanTarget
	edits          []jsonSpanEdit
	covered        []intRange
	allowCovered   []intRange
	protectedSpans []intRange
}

// jsonParseArena holds flat slices reused across nested JSON string parses
// within a single root scrubJSON call so nested string arrays avoid per-leaf
// decoder and frame allocations, plus a cumulative allocation budget covering
// decoded strings, AST/target metadata, bounded regex matches, canonical
// copies, coverage slices, and nested re-encodes.
type jsonParseArena struct {
	nodes               []jsonNode
	members             []jsonMember
	scratch             []byte
	rawCovScratch       []intRange
	rawAllowScratch     []intRange
	innerDataScratch    []intRange
	innerAllowScratch   []intRange
	nestedOutScratch    []byte
	frames              []jsonScrubFrame
	frameDepth          int
	mac                 hash.Hash
	noMatchCache        []string
	noMatchMisses       int
	wordBoundaryChecked bool
	noWordBoundary      bool
	allocBytes          int
	maxAllocBytes       int
	exhausted           bool
}

func (a *jsonParseArena) acquireFrame() (int, *jsonScrubFrame) {
	idx := a.frameDepth
	a.frameDepth++
	if idx >= len(a.frames) {
		a.frames = append(a.frames, jsonScrubFrame{})
	}
	f := &a.frames[idx]
	f.targets = f.targets[:0]
	f.edits = f.edits[:0]
	f.covered = f.covered[:0]
	f.allowCovered = f.allowCovered[:0]
	f.protectedSpans = f.protectedSpans[:0]
	return idx, f
}

func (a *jsonParseArena) releaseFrame(idx int, ctx *jsonScrubCtx) {
	clear(ctx.edits)
	a.frames[idx] = jsonScrubFrame{
		targets:        ctx.targets[:0],
		edits:          ctx.edits[:0],
		covered:        ctx.covered[:0],
		allowCovered:   ctx.allowCovered[:0],
		protectedSpans: ctx.protectedSpans[:0],
	}
	a.frameDepth = idx
}

// jsonSafeASCII marks printable ASCII bytes that require no JSON string
// escaping and are valid unescaped bytes inside RFC 8259 string literals.
var jsonSafeASCII = func() [256]bool {
	var t [256]bool
	for c := 0x20; c < utf8.RuneSelf; c++ {
		if c != '"' && c != '\\' {
			t[c] = true
		}
	}
	return t
}()

func hashShortString(s string) uint32 {
	n := len(s)
	h := (uint32(2166136261) ^ uint32(n)) * 16777619
	i := 0
	for ; i+4 <= n; i += 4 {
		chunk := uint32(s[i]) | uint32(s[i+1])<<8 | uint32(s[i+2])<<16 | uint32(s[i+3])<<24
		h = (h ^ chunk) * 16777619
	}
	switch n - i {
	case 3:
		h = (h ^ (uint32(s[i]) | uint32(s[i+1])<<8 | uint32(s[i+2])<<16)) * 16777619
	case 2:
		h = (h ^ (uint32(s[i]) | uint32(s[i+1])<<8)) * 16777619
	case 1:
		h = (h ^ uint32(s[i])) * 16777619
	}
	return h ^ (h >> 16)
}

func (a *jsonParseArena) isKnownNoMatch(s string) bool {
	if a == nil || len(a.noMatchCache) == 0 || len(s) == 0 || len(s) > jsonRegexNoMatchCacheMaxLen {
		return false
	}
	return a.noMatchCache[hashShortString(s)&(jsonRegexNoMatchCacheSize-1)] == s
}

func (a *jsonParseArena) recordNoMatch(s string) {
	if a == nil || len(s) == 0 || len(s) > jsonRegexNoMatchCacheMaxLen {
		return
	}
	if len(a.noMatchCache) == 0 {
		a.noMatchMisses++
		if a.noMatchMisses < jsonRegexNoMatchCacheThreshold {
			return
		}
		a.noMatchCache = make([]string, jsonRegexNoMatchCacheSize)
	}
	a.noMatchCache[hashShortString(s)&(jsonRegexNoMatchCacheSize-1)] = s
}

// canCheckSuffixNoMatch reports whether checking s[hi:] for a second match
// after a non-empty leftmost match [lo, hi) has zero false negatives for r's
// valuePattern. Anchor-free patterns always qualify; patterns using only
// begin/end-of-text or begin/end-of-line anchors (no \b/\B word boundaries)
// also qualify because slicing off s[:hi] can only make ^/\A more permissive
// at index 0 while preserving $/z identically, so a non-match on s[hi:] proves
// no second match exists in s.
func (a *jsonParseArena) canCheckSuffixNoMatch(r *Redactor) bool {
	if r.valuePatternAnchorFree {
		return true
	}
	if a == nil || r.valuePattern == nil {
		return false
	}
	if !a.wordBoundaryChecked {
		a.wordBoundaryChecked = true
		a.noWordBoundary = regexHasNoWordBoundary(r.valuePattern.String())
	}
	return a.noWordBoundary
}

func regexHasNoWordBoundary(expr string) bool {
	parsed, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return false
	}
	return !regexHasWordBoundaryOp(parsed)
}

func regexHasWordBoundaryOp(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}
	for _, sub := range re.Sub {
		if regexHasWordBoundaryOp(sub) {
			return true
		}
	}
	return false
}

func (r *Redactor) valuePatternMatchesCached(s string, arena *jsonParseArena) bool {
	if r.valuePattern == nil || s == "" || !r.hasValuePrefix(s) {
		return false
	}
	if arena.isKnownNoMatch(s) {
		return false
	}
	if r.valuePattern.MatchString(s) {
		return true
	}
	arena.recordNoMatch(s)
	return false
}

func (a *jsonParseArena) remainingAlloc() int {
	if a == nil || a.maxAllocBytes <= 0 {
		return math.MaxInt
	}
	if a.exhausted || a.allocBytes >= a.maxAllocBytes {
		return 0
	}
	return a.maxAllocBytes - a.allocBytes
}

func (a *jsonParseArena) reserveAlloc(n int) bool {
	if a == nil || a.maxAllocBytes <= 0 || n <= 0 {
		return true
	}
	if a.exhausted || n > a.maxAllocBytes-a.allocBytes {
		a.exhausted = true
		return false
	}
	a.allocBytes += n
	return true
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
	rootMaxOut, nestedMaxOut := r.jsonOutputBudgets(len(s))
	arena := jsonParseArena{maxAllocBytes: rootMaxOut * 4}
	preKeys, preVals := snapshotCounts(c)
	var budgetExceeded bool
	out, changed, handled, _, budgetExceeded = r.scrubJSONWithArena(s, trimmedStart, trimmedEnd, r.maxJSONDepth(), apply, false, false, rootMaxOut, nestedMaxOut, c, &arena)
	if budgetExceeded {
		if !apply {
			return "", true, true
		}
		if c != nil {
			dk, dv := countDelta(c, preKeys, preVals)
			c.keys -= dk
			c.values -= dv
			if dk > 0 && dv == 0 {
				c.keys++
			} else {
				c.values++
			}
		}
		return r.jsonMaskText(), true, true
	}
	return out, changed, handled
}

func (r *Redactor) scrubJSONAtDepth(
	s string,
	remDepth int,
	apply, needInnerCov bool,
	maxOutBytes, nestedMaxOut int,
	c *counts,
	arena *jsonParseArena,
) (out []byte, changed, handled bool, innerCov innerJSONCoverage, budgetExceeded bool) {
	if remDepth <= 0 || len(s) > r.maxJSONBytes() {
		return nil, false, false, innerJSONCoverage{}, false
	}
	trimmedStart, trimmedEnd, ok := jsonContainerBounds(s)
	if !ok {
		return nil, false, false, innerJSONCoverage{}, false
	}
	_, changed, handled, innerCov, budgetExceeded = r.scrubJSONWithArena(
		s, trimmedStart, trimmedEnd, remDepth, apply, needInnerCov, true, maxOutBytes, nestedMaxOut, c, arena,
	)
	if changed && handled && !budgetExceeded && apply {
		out = arena.nestedOutScratch
	}
	return out, changed, handled, innerCov, budgetExceeded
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

func (r *Redactor) scrubJSONWithArena(s string, start, end, remDepth int, apply, needInnerCov, isNested bool, maxOutBytes, nestedMaxOut int, c *counts, arena *jsonParseArena) (out string, changed, handled bool, innerCov innerJSONCoverage, budgetExceeded bool) {
	if arena != nil && arena.exhausted {
		return "", true, true, innerJSONCoverage{}, true
	}
	// Zero-allocation fast path for empty containers "{}" / "[]" (only when no
	// value pattern matches them) and quote-free JSON containers (no object
	// keys, no string leaves, no escapes).
	if end-start == 2 && (r.valuePattern == nil || !r.valuePatternMatches(s)) {
		return "", false, true, innerJSONCoverage{}, false
	}
	if strings.IndexByte(s[start:end], '"') < 0 {
		if r.valuePattern == nil || !r.valuePatternMatches(s) {
			// Verify valid RFC 8259 syntax and depth bounds without allocating
			// an AST node tree, so malformed or over-depth inputs still fall
			// back cleanly while large numeric arrays allocate zero nodes.
			// When valuePattern uses anchors or word boundaries, also check
			// each primitive token span inline and fall through to AST
			// scrubbing if any scalar matches.
			p := jsonParser{s: s, pos: start, end: end, maxDepth: remDepth, validateOnly: true}
			if r.valuePattern != nil && !r.valuePatternAnchorFree {
				p.checkScalarRedactor = r
			}
			_, ok := p.parseRoot()
			if !ok {
				return "", false, false, innerJSONCoverage{}, false
			}
			if !p.scalarMatched {
				return "", false, true, innerJSONCoverage{}, false
			}
		}
	}

	nodeMark, memberMark := len(arena.nodes), len(arena.members)
	p := jsonParser{s: s, pos: start, end: end, maxDepth: remDepth, arena: arena}
	rootIdx, ok := p.parseRoot()
	if !ok {
		arena.nodes = arena.nodes[:nodeMark]
		arena.members = arena.members[:memberMark]
		if p.budgetExceeded {
			return "", true, true, innerJSONCoverage{}, true
		}
		return "", false, false, innerJSONCoverage{}, false
	}
	astEntries := (len(arena.nodes) - nodeMark) + (len(arena.members) - memberMark)
	if !arena.reserveAlloc(astEntries * jsonNodeAllocBytes) {
		arena.nodes = arena.nodes[:nodeMark]
		arena.members = arena.members[:memberMark]
		return "", true, true, innerJSONCoverage{}, true
	}

	skipValuePattern := r.valuePattern == nil
	rawNoMatch := skipValuePattern
	var rawMatches [][]int
	var rawProbePrefix [][]int
	var firstRawMatch intRange
	hasFirstRawMatch := false
	rawMatchesComputed := skipValuePattern
	if !skipValuePattern {
		useSparseProbe := r.valuePatternAnchorFree && !r.valuePatternMatchesEmpty && p.unescapedTokens >= 16
		if useSparseProbe {
			if !r.valuePatternMatchesCached(s, arena) {
				rawNoMatch = true
				rawMatchesComputed = true
				if !p.hasEscapes {
					skipValuePattern = true
				}
			} else {
				// Probe up to jsonSparsePrecomputeMaxMatches raw matches so sparse
				// arrays (e.g. a single match in thousands of numeric tokens) keep
				// O(1) skip checks in Pass A while dense flat arrays avoid
				// allocating megabytes of [][]int upfront before Pass A masks
				// leaves in place. Only run the speculative probe when its worst-
				// case charge is a small share (<= 1/8) of remaining arena budget,
				// so tight budgets (small max_json_parse_bytes or deep nested
				// levels) never starve Pass A. If the probe overflows, retain the
				// charged prefix in rawProbePrefix so Pass C (or dry-run) continues
				// from its end without double-charging. Wrapper containers (< 16
				// unescaped tokens) defer rawMatches until Pass C so ancestor match
				// slices never accumulate across nested recursion.
				probeBudget := (jsonSparsePrecomputeMaxMatches + 1) * jsonMatchAllocBytes
				if arena.remainingAlloc() >= probeBudget*8 {
					matches := r.valuePattern.FindAllStringIndex(s, jsonSparsePrecomputeMaxMatches+1)
					if len(matches) > 0 && !arena.reserveAlloc(len(matches)*jsonMatchAllocBytes) {
						arena.nodes = arena.nodes[:nodeMark]
						arena.members = arena.members[:memberMark]
						return "", true, true, innerJSONCoverage{}, true
					}
					if len(matches) <= jsonSparsePrecomputeMaxMatches {
						rawMatches = matches
						rawMatchesComputed = true
						if len(rawMatches) == 0 {
							rawNoMatch = true
							if !p.hasEscapes {
								skipValuePattern = true
							}
						}
					} else {
						rawProbePrefix = matches
					}
				}
			}
		} else if s == "" || !r.hasValuePrefix(s) || arena.isKnownNoMatch(s) {
			rawNoMatch = true
			rawMatchesComputed = true
			if r.valuePatternAnchorFree && !p.hasEscapes {
				skipValuePattern = true
			}
		} else if loc := r.valuePattern.FindStringIndex(s); loc == nil {
			arena.recordNoMatch(s)
			rawNoMatch = true
			rawMatchesComputed = true
			if r.valuePatternAnchorFree && !p.hasEscapes {
				skipValuePattern = true
			}
		} else {
			firstRawMatch = intRange{lo: int32(loc[0]), hi: int32(loc[1])}
			hasFirstRawMatch = true
		}
	}

	collectTargets := apply && (!rawNoMatch || p.hasNonCanonEscapes || needInnerCov)
	frameIdx, frame := arena.acquireFrame()
	targets := frame.targets[:0]
	if collectTargets && astEntries > 0 && cap(targets) < astEntries {
		targets = make([]jsonSpanTarget, 0, astEntries)
	}
	ctx := jsonScrubCtx{
		r:                  r,
		s:                  s,
		apply:              apply,
		counts:             c,
		arena:              arena,
		jsonMask:           r.jsonMaskText(),
		skipValuePattern:   skipValuePattern,
		rawNoMatch:         rawNoMatch,
		canSkipUnescaped:   !rawNoMatch && rawMatchesComputed && r.valuePatternAnchorFree && !r.valuePatternMatchesEmpty,
		rawMatches:         rawMatches,
		rawProbePrefix:     rawProbePrefix,
		firstRawMatch:      firstRawMatch,
		hasFirstRawMatch:   hasFirstRawMatch,
		rawMatchesComputed: rawMatchesComputed,
		collectTargets:     collectTargets,
		needInnerCov:       apply && needInnerCov,
		maxOutBytes:        maxOutBytes,
		nestedMaxOut:       nestedMaxOut,
		projectedLen:       len(s),
		edits:              frame.edits[:0],
		targets:            targets,
		covered:            frame.covered[:0],
		allowCovered:       frame.allowCovered[:0],
		protectedSpans:     frame.protectedSpans[:0],
	}
	rawMatches = nil
	rawProbePrefix = nil

	// Pass A: single O(N) AST walk applying BlockedKeys, PseudonymizeKeys,
	// leaf regex / nested JSON scrubbing, while collecting unprotected leaf,
	// key, and empty-container spans in source order.
	modified := ctx.scrubNode(rootIdx, remDepth)
	if !apply {
		if ctx.budgetExceeded || arena.exhausted {
			ctx.release(nodeMark, memberMark, frameIdx)
			return "", true, true, innerJSONCoverage{}, true
		}
		if modified {
			ctx.release(nodeMark, memberMark, frameIdx)
			return "", true, true, innerJSONCoverage{}, false
		}
		if !ctx.rawNoMatch {
			hasRaw, exceeded := ctx.ensureRawMatches()
			if exceeded {
				ctx.release(nodeMark, memberMark, frameIdx)
				return "", true, true, innerJSONCoverage{}, true
			}
			if hasRaw && ctx.hasRawCoverageHit(rootIdx) {
				ctx.release(nodeMark, memberMark, frameIdx)
				return "", true, true, innerJSONCoverage{}, false
			}
		}
		ctx.clearRawMatches()
		if !ctx.skipValuePattern && p.hasNonCanonEscapes {
			if !arena.reserveAlloc(len(ctx.s) + astEntries*jsonRangeAllocBytes) {
				ctx.release(nodeMark, memberMark, frameIdx)
				return "", true, true, innerJSONCoverage{}, true
			}
			canon, canonSpans, _, canonChanged := ctx.buildCanonicalJSON(rootIdx, false)
			if len(canon) > len(ctx.s) && !arena.reserveAlloc(len(canon)-len(ctx.s)) {
				ctx.release(nodeMark, memberMark, frameIdx)
				return "", true, true, innerJSONCoverage{}, true
			}
			if canonChanged {
				canonMatches, exceeded := r.findValuePatternMatchesBounded(canon, arena)
				if exceeded {
					ctx.release(nodeMark, memberMark, frameIdx)
					return "", true, true, innerJSONCoverage{}, true
				}
				if len(canonMatches) > 0 && spansOverlapMatches(canonSpans, canonMatches) {
					ctx.release(nodeMark, memberMark, frameIdx)
					return "", true, true, innerJSONCoverage{}, false
				}
			}
		}
		ctx.release(nodeMark, memberMark, frameIdx)
		return "", false, true, innerJSONCoverage{}, false
	}

	if ctx.budgetExceeded || arena.exhausted {
		ctx.release(nodeMark, memberMark, frameIdx)
		return "", true, true, innerJSONCoverage{}, true
	}

	hasActiveTarget := ctx.hasActiveTarget()

	// Pass B: single O(N + M + T) canonical decoded JSON coverage sweep when s
	// contains non-canonical escapes (such as \uXXXX or \/), catching patterns
	// spanning escaped keys, sibling members, or container bodies. Running this
	// before the raw sweep lets a wider canonical match subsume narrower raw
	// escape-artifact matches without double-counting counts.values.
	if !ctx.skipValuePattern && p.hasNonCanonEscapes && hasActiveTarget {
		if !arena.reserveAlloc(len(ctx.s) + astEntries*jsonRangeAllocBytes) {
			ctx.release(nodeMark, memberMark, frameIdx)
			return "", true, true, innerJSONCoverage{}, true
		}
		canon, canonSpans, canonValid, canonChanged := ctx.buildCanonicalJSON(rootIdx, true)
		if len(canon) > len(ctx.s) && !arena.reserveAlloc(len(canon)-len(ctx.s)) {
			ctx.release(nodeMark, memberMark, frameIdx)
			return "", true, true, innerJSONCoverage{}, true
		}
		if canonChanged {
			canonMatches, exceeded := r.findValuePatternMatchesBounded(canon, arena)
			if exceeded {
				ctx.release(nodeMark, memberMark, frameIdx)
				return "", true, true, innerJSONCoverage{}, true
			}
			if len(canonMatches) > 0 {
				if ctx.applyCoverageSweep(canon, canonMatches, canonSpans, canonValid) {
					modified = true
					hasActiveTarget = ctx.hasActiveTarget()
				}
			}
		}
	}

	// Pass C: single O(N + M + T) raw-text coverage sweep over original s.
	// Every unprotected leaf or key overlapped by a raw match (other than
	// spans already fully covered by Pass A or Pass B) is upgraded to
	// ctx.jsonMask while BlockedKeys masks and PseudonymizeKeys HMAC digests
	// remain protected.
	if !ctx.rawNoMatch && hasActiveTarget {
		hasRaw, exceeded := ctx.ensureRawMatches()
		if exceeded {
			ctx.release(nodeMark, memberMark, frameIdx)
			return "", true, true, innerJSONCoverage{}, true
		}
		if hasRaw {
			var sweepModified bool
			if ctx.hasSingleRawMatch {
				pair := [2]int{int(ctx.firstRawMatch.lo), int(ctx.firstRawMatch.hi)}
				single := [1][]int{pair[:]}
				sweepModified = ctx.applyCoverageSweep(ctx.s, single[:], nil, nil)
			} else {
				sweepModified = ctx.applyCoverageSweep(ctx.s, ctx.rawMatches, nil, nil)
			}
			if sweepModified {
				modified = true
			}
		}
	}
	ctx.clearRawMatches()

	arena.nodes = arena.nodes[:nodeMark]
	arena.members = arena.members[:memberMark]
	if ctx.budgetExceeded || arena.exhausted {
		arena.releaseFrame(frameIdx, &ctx)
		return "", true, true, innerJSONCoverage{}, true
	}
	if ctx.needInnerCov {
		var covOK bool
		innerCov, covOK = ctx.collectInnerCovered()
		if !covOK {
			arena.releaseFrame(frameIdx, &ctx)
			return "", true, true, innerJSONCoverage{}, true
		}
	}
	if !modified {
		arena.releaseFrame(frameIdx, &ctx)
		return "", false, true, innerCov, false
	}
	if isNested {
		_, ok := applySpanEditsBytes(s, ctx.edits, ctx.maxOutBytes, arena)
		arena.releaseFrame(frameIdx, &ctx)
		if !ok {
			return "", true, true, innerJSONCoverage{}, true
		}
		return "", true, true, innerCov, false
	}
	res, ok := applySpanEdits(s, ctx.edits, ctx.maxOutBytes)
	arena.releaseFrame(frameIdx, &ctx)
	if !ok {
		return "", true, true, innerJSONCoverage{}, true
	}
	return res, true, true, innerCov, false
}

// jsonParser is a single-pass RFC 8259 recursive-descent parser over s[pos:end].
type jsonParser struct {
	s                   string
	pos                 int
	end                 int
	maxDepth            int
	unescapedTokens     int
	hasEscapes          bool
	hasNonCanonEscapes  bool
	validateOnly        bool
	scalarMatched       bool
	budgetExceeded      bool
	checkScalarRedactor *Redactor
	arena               *jsonParseArena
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
	if p.validateOnly {
		if p.checkScalarRedactor != nil && !p.scalarMatched &&
			(n.kind == jsonNumber || n.kind == jsonBool || n.kind == jsonNull) &&
			p.checkScalarRedactor.valuePatternMatches(p.s[n.start:n.end]) {
			p.scalarMatched = true
		}
		return 0
	}
	if n.kind == jsonNumber || n.kind == jsonBool || n.kind == jsonNull || (n.kind == jsonString && !n.hasEscape) {
		p.unescapedTokens++
	}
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
		if !p.validateOnly {
			p.arena.nodes[objIdx].end = int32(p.pos)
		}
		return objIdx, true
	}

	firstMember := -1
	lastMember := -1
	for {
		p.skipWS()
		if p.pos >= p.end || p.s[p.pos] != '"' {
			return -1, false
		}
		keyStart, keyEnd, keyDecoded, keyEscaped, keyNonCanon, ok := p.scanString()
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

		if !p.validateOnly {
			if !keyEscaped {
				p.unescapedTokens++
			}
			mIdx := len(p.arena.members)
			p.arena.members = append(p.arena.members, jsonMember{
				keyStart:          int32(keyStart),
				keyEnd:            int32(keyEnd),
				keyDecoded:        keyDecoded,
				keyEscaped:        keyEscaped,
				keyNonCanonEscape: keyNonCanon,
				valIdx:            int32(valIdx),
				nextMember:        -1,
			})
			if firstMember == -1 {
				firstMember = mIdx
			} else {
				p.arena.members[lastMember].nextMember = int32(mIdx)
			}
			lastMember = mIdx
		}

		p.skipWS()
		if p.pos >= p.end {
			return -1, false
		}
		switch p.s[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			if !p.validateOnly {
				p.arena.nodes[objIdx].end = int32(p.pos)
				p.arena.nodes[objIdx].firstChild = int32(firstMember)
			}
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
		if !p.validateOnly {
			p.arena.nodes[arrIdx].end = int32(p.pos)
		}
		return arrIdx, true
	}

	firstElem := -1
	lastElem := -1
	for {
		elIdx, ok := p.parseValue(depth)
		if !ok {
			return -1, false
		}
		if !p.validateOnly {
			if firstElem == -1 {
				firstElem = elIdx
			} else {
				p.arena.nodes[lastElem].nextElem = int32(elIdx)
			}
			lastElem = elIdx
		}

		p.skipWS()
		if p.pos >= p.end {
			return -1, false
		}
		switch p.s[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			if !p.validateOnly {
				p.arena.nodes[arrIdx].end = int32(p.pos)
				p.arena.nodes[arrIdx].firstChild = int32(firstElem)
			}
			return arrIdx, true
		default:
			return -1, false
		}
	}
}

func (p *jsonParser) parseStringNode() (int, bool) {
	start, end, decoded, hasEsc, nonCanonEsc, ok := p.scanString()
	if !ok {
		return -1, false
	}
	return p.addNode(jsonNode{
		kind:           jsonString,
		start:          int32(start),
		end:            int32(end),
		str:            decoded,
		hasEscape:      hasEsc,
		nonCanonEscape: nonCanonEsc,
		firstChild:     -1,
		nextElem:       -1,
	}), true
}

func (p *jsonParser) scanString() (start, end int, decoded string, hasEsc, nonCanonEsc, ok bool) {
	start = p.pos
	p.pos++ // consume opening '"'
	hasNonASCII := false
	for p.pos < p.end {
		for p.pos+4 <= p.end &&
			jsonSafeASCII[p.s[p.pos]] &&
			jsonSafeASCII[p.s[p.pos+1]] &&
			jsonSafeASCII[p.s[p.pos+2]] &&
			jsonSafeASCII[p.s[p.pos+3]] {
			p.pos += 4
		}
		if p.pos >= p.end {
			break
		}
		b := p.s[p.pos]
		if b == '"' {
			p.pos++
			end = p.pos
			if !hasEsc {
				return start, end, p.s[start+1 : end-1], false, false, true
			}
			if p.validateOnly {
				p.hasEscapes = true
				if hasNonASCII {
					nonCanonEsc = true
				}
				if nonCanonEsc {
					p.hasNonCanonEscapes = true
				}
				return start, end, "", true, nonCanonEsc, true
			}
			if p.arena != nil && !p.arena.reserveAlloc(end-start-2) {
				p.budgetExceeded = true
				return 0, 0, "", false, false, false
			}
			var scratch *[]byte
			if p.arena != nil {
				scratch = &p.arena.scratch
			} else {
				var local []byte
				scratch = &local
			}
			out, valid := unescapeJSONString(p.s[start+1:end-1], scratch)
			if !valid {
				return 0, 0, "", false, false, false
			}
			p.hasEscapes = true
			if hasNonASCII {
				nonCanonEsc = true
			}
			if nonCanonEsc {
				p.hasNonCanonEscapes = true
			}
			return start, end, out, true, nonCanonEsc, true
		}
		if b == '\\' {
			hasEsc = true
			p.pos++
			if p.pos >= p.end {
				return 0, 0, "", false, false, false
			}
			switch p.s[p.pos] {
			case '"', '\\', 'b', 'f', 'n', 'r', 't':
				p.pos++
			case '/':
				nonCanonEsc = true
				p.pos++
			case 'u':
				nonCanonEsc = true
				if p.pos+4 >= p.end {
					return 0, 0, "", false, false, false
				}
				if _, ok := parseHex4(p.s[p.pos+1 : p.pos+5]); !ok {
					return 0, 0, "", false, false, false
				}
				p.pos += 5
			default:
				return 0, 0, "", false, false, false
			}
			continue
		}
		if b < 0x20 {
			return 0, 0, "", false, false, false
		}
		if b >= utf8.RuneSelf {
			hasNonASCII = true
		}
		p.pos++
	}
	return 0, 0, "", false, false, false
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
		slash := strings.IndexByte(raw[i:], '\\')
		if slash < 0 {
			buf = append(buf, raw[i:]...)
			break
		}
		if slash > 0 {
			buf = append(buf, raw[i:i+slash]...)
			i += slash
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
// HTML escaping, emitting U+2028/U+2029 and invalid-UTF-8 U+FFFD replacements
// as raw UTF-8 so nested re-encoding does not introduce extra backslashes.
func encodeJSONString(s string) string {
	return encodeJSONStringWithCap(s, len(s)+2)
}

func encodeJSONStringWithCap(s string, capHint int) string {
	var b strings.Builder
	b.Grow(capHint)
	writeEncodedJSONString(&b, s)
	return b.String()
}

func writeEncodedJSONString(b *strings.Builder, s string) {
	b.WriteByte('"')
	start := 0
	for i := 0; i < len(s); {
		for i+4 <= len(s) &&
			jsonSafeASCII[s[i]] &&
			jsonSafeASCII[s[i+1]] &&
			jsonSafeASCII[s[i+2]] &&
			jsonSafeASCII[s[i+3]] {
			i += 4
		}
		for i < len(s) && jsonSafeASCII[s[i]] {
			i++
		}
		if i >= len(s) {
			break
		}
		if c := s[i]; c < utf8.RuneSelf {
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
				const hexDigits = "0123456789abcdef"
				b.WriteString(`\u00`)
				b.WriteByte(hexDigits[c>>4])
				b.WriteByte(hexDigits[c&0x0f])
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
			// Emit raw 3-byte UTF-8 U+FFFD rather than \ufffd so nested
			// JSON-string re-encoding never introduces backslashes that double
			// exponentially across nesting levels.
			b.WriteRune(utf8.RuneError)
			i++
			start = i
			continue
		}
		i += size
	}
	if start < len(s) {
		b.WriteString(s[start:])
	}
	b.WriteByte('"')
}

// encodedJSONStringLen returns the exact byte length encodeJSONString(s) would
// produce without allocating, enabling pre-allocation output-budget checks.
func encodedJSONStringLen(s string) int {
	n := 2 // surrounding quotes
	for i := 0; i < len(s); {
		j := i
		for i+4 <= len(s) &&
			jsonSafeASCII[s[i]] &&
			jsonSafeASCII[s[i+1]] &&
			jsonSafeASCII[s[i+2]] &&
			jsonSafeASCII[s[i+3]] {
			i += 4
		}
		for i < len(s) && jsonSafeASCII[s[i]] {
			i++
		}
		n += i - j
		if i >= len(s) {
			break
		}
		if c := s[i]; c < utf8.RuneSelf {
			switch c {
			case '"', '\\', '\b', '\f', '\n', '\r', '\t':
				n += 2
			default:
				n += 6 // \u00XX
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			n += utf8.RuneLen(utf8.RuneError)
		} else {
			n += size
		}
		i += size
	}
	return n
}

func encodeJSONStringBytesWithCap(s []byte, capHint int) string {
	var b strings.Builder
	b.Grow(capHint)
	writeEncodedJSONStringBytes(&b, s)
	return b.String()
}

func writeEncodedJSONStringBytes(b *strings.Builder, s []byte) {
	b.WriteByte('"')
	start := 0
	for i := 0; i < len(s); {
		for i+4 <= len(s) &&
			jsonSafeASCII[s[i]] &&
			jsonSafeASCII[s[i+1]] &&
			jsonSafeASCII[s[i+2]] &&
			jsonSafeASCII[s[i+3]] {
			i += 4
		}
		for i < len(s) && jsonSafeASCII[s[i]] {
			i++
		}
		if i >= len(s) {
			break
		}
		if c := s[i]; c < utf8.RuneSelf {
			if start < i {
				b.Write(s[start:i])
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
				const hexDigits = "0123456789abcdef"
				b.WriteString(`\u00`)
				b.WriteByte(hexDigits[c>>4])
				b.WriteByte(hexDigits[c&0x0f])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRune(s[i:])
		if r == utf8.RuneError && size == 1 {
			if start < i {
				b.Write(s[start:i])
			}
			b.WriteRune(utf8.RuneError)
			i++
			start = i
			continue
		}
		i += size
	}
	if start < len(s) {
		b.Write(s[start:])
	}
	b.WriteByte('"')
}

func encodedJSONStringLenBytes(s []byte) int {
	n := 2 // surrounding quotes
	for i := 0; i < len(s); {
		j := i
		for i+4 <= len(s) &&
			jsonSafeASCII[s[i]] &&
			jsonSafeASCII[s[i+1]] &&
			jsonSafeASCII[s[i+2]] &&
			jsonSafeASCII[s[i+3]] {
			i += 4
		}
		for i < len(s) && jsonSafeASCII[s[i]] {
			i++
		}
		n += i - j
		if i >= len(s) {
			break
		}
		if c := s[i]; c < utf8.RuneSelf {
			switch c {
			case '"', '\\', '\b', '\f', '\n', '\r', '\t':
				n += 2
			default:
				n += 6 // \u00XX
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(s[i:])
		if r == utf8.RuneError && size == 1 {
			n += utf8.RuneLen(utf8.RuneError)
		} else {
			n += size
		}
		i += size
	}
	return n
}

type jsonScrubCtx struct {
	r                  *Redactor
	s                  string
	apply              bool
	counts             *counts
	arena              *jsonParseArena
	jsonMask           string
	skipValuePattern   bool
	rawNoMatch         bool
	canSkipUnescaped   bool
	rawMatches         [][]int
	rawProbePrefix     [][]int
	firstRawMatch      intRange
	hasFirstRawMatch   bool
	hasSingleRawMatch  bool
	rawMatchesComputed bool
	rawMatchIdx        int
	collectTargets     bool
	needInnerCov       bool
	maxOutBytes        int
	nestedMaxOut       int
	projectedLen       int
	budgetExceeded     bool
	edits              []jsonSpanEdit
	targets            []jsonSpanTarget
	covered            []intRange
	allowCovered       []intRange
	protectedSpans     []intRange
}

func (ctx *jsonScrubCtx) clearRawMatches() {
	ctx.rawMatches = nil
	ctx.rawProbePrefix = nil
}

func (ctx *jsonScrubCtx) release(nodeMark, memberMark, frameIdx int) {
	ctx.clearRawMatches()
	ctx.arena.nodes = ctx.arena.nodes[:nodeMark]
	ctx.arena.members = ctx.arena.members[:memberMark]
	ctx.arena.releaseFrame(frameIdx, ctx)
}

func (ctx *jsonScrubCtx) hasActiveTarget() bool {
	for i := range ctx.targets {
		if ctx.targets[i].editState != targetFullMask {
			return true
		}
	}
	return false
}

func (ctx *jsonScrubCtx) ensureRawMatches() (hasMatches, budgetExceeded bool) {
	if ctx.rawNoMatch {
		return false, false
	}
	if !ctx.rawMatchesComputed {
		if len(ctx.rawProbePrefix) > 0 {
			// rawProbePrefix is only populated for anchor-free, non-empty
			// patterns, so continuing from the end of the last probed match on
			// ctx.s[lastEnd:] with +lastEnd offset adjustment matches
			// FindAllStringIndex(ctx.s, -1) without double-charging the prefix.
			prefix := ctx.rawProbePrefix
			ctx.rawProbePrefix = nil
			lastEnd := prefix[len(prefix)-1][1]
			if lastEnd >= len(ctx.s) {
				ctx.rawMatches = prefix
				ctx.rawMatchesComputed = true
				return len(ctx.rawMatches) > 0, false
			}
			suffix, exceeded := ctx.r.findValuePatternMatchesBounded(ctx.s[lastEnd:], ctx.arena)
			ctx.rawMatchesComputed = true
			if exceeded {
				ctx.budgetExceeded = true
				return false, true
			}
			if len(suffix) == 0 {
				ctx.rawMatches = prefix
				return true, false
			}
			for i := range suffix {
				suffix[i][0] += lastEnd
				suffix[i][1] += lastEnd
			}
			combined := make([][]int, len(prefix)+len(suffix))
			copy(combined, prefix)
			copy(combined[len(prefix):], suffix)
			ctx.rawMatches = combined
			return true, false
		}
		if ctx.hasFirstRawMatch {
			hi := int(ctx.firstRawMatch.hi)
			if !ctx.r.valuePatternMatchesEmpty && hi > int(ctx.firstRawMatch.lo) &&
				(hi == len(ctx.s) || (ctx.arena.canCheckSuffixNoMatch(ctx.r) &&
					!ctx.r.valuePatternMatchesCached(ctx.s[hi:], ctx.arena))) {
				ctx.rawMatchesComputed = true
				if !ctx.arena.reserveAlloc(jsonSingleMatchAllocBytes) {
					ctx.budgetExceeded = true
					return false, true
				}
				ctx.hasSingleRawMatch = true
				return true, false
			}
		}
		matches, exceeded := ctx.r.findValuePatternMatchesBounded(ctx.s, ctx.arena)
		ctx.rawMatchesComputed = true
		if exceeded {
			ctx.budgetExceeded = true
			return false, true
		}
		ctx.rawMatches = matches
	}
	return ctx.hasSingleRawMatch || len(ctx.rawMatches) > 0, false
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
	ctx.edits = append(ctx.edits, jsonSpanEdit{start: int32(start), end: int32(end), repl: repl})
	ctx.projectedLen += len(repl) - (end - start)
	if ctx.apply && ctx.projectedLen > ctx.maxOutBytes {
		ctx.budgetExceeded = true
	}
	return idx
}

func (ctx *jsonScrubCtx) rollbackAndCountMask(preKeys, preVals int) {
	if ctx.counts == nil {
		return
	}
	dk, dv := countDelta(ctx.counts, preKeys, preVals)
	ctx.counts.keys -= dk
	ctx.counts.values -= dv
	if dk > 0 && dv == 0 {
		ctx.counts.keys++
	} else {
		ctx.counts.values++
	}
}

func (ctx *jsonScrubCtx) encodeWithinBudget(start, end int, out string) (string, bool) {
	if out == ctx.r.maskText() {
		encLen := len(ctx.jsonMask)
		if encLen > ctx.maxOutBytes || ctx.projectedLen-(end-start)+encLen > ctx.maxOutBytes {
			return ctx.jsonMask, true
		}
		return ctx.jsonMask, false
	}
	encLen := encodedJSONStringLen(out)
	if encLen > ctx.maxOutBytes || ctx.projectedLen-(end-start)+encLen > ctx.maxOutBytes {
		return ctx.jsonMask, true
	}
	if !ctx.arena.reserveAlloc(encLen) {
		ctx.budgetExceeded = true
		return ctx.jsonMask, true
	}
	return encodeJSONStringWithCap(out, encLen), false
}

// jsonRegexMatches holds non-overlapping regex match intervals returned by
// scrubStringRegexMatches, avoiding [][]int slice allocations for the common
// single-match leaf case.
type jsonRegexMatches struct {
	single    intRange
	hasSingle bool
	multi     [][]int
}

func (ctx *jsonScrubCtx) appendCoveredMatches(matches jsonRegexMatches) (int32, int32) {
	if matches.hasSingle {
		if matches.single.hi <= matches.single.lo {
			return int32(len(ctx.covered)), int32(len(ctx.covered))
		}
		if !ctx.arena.reserveAlloc(jsonRangeAllocBytes) {
			ctx.budgetExceeded = true
			return 0, 0
		}
		start := int32(len(ctx.covered))
		ctx.covered = append(ctx.covered, matches.single)
		return start, int32(len(ctx.covered))
	}
	if len(matches.multi) > 0 && !ctx.arena.reserveAlloc(len(matches.multi)*jsonRangeAllocBytes) {
		ctx.budgetExceeded = true
		return 0, 0
	}
	start := int32(len(ctx.covered))
	for _, m := range matches.multi {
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
	if len(ranges) > 0 && !ctx.arena.reserveAlloc(len(ranges)*jsonRangeAllocBytes) {
		ctx.budgetExceeded = true
		return 0, 0
	}
	start := int32(len(ctx.covered))
	ctx.covered = append(ctx.covered, ranges...)
	return start, int32(len(ctx.covered))
}

func (ctx *jsonScrubCtx) appendAllowRanges(ranges []intRange) (int32, int32) {
	if len(ranges) > 0 && !ctx.arena.reserveAlloc(len(ranges)*jsonRangeAllocBytes) {
		ctx.budgetExceeded = true
		return 0, 0
	}
	start := int32(len(ctx.allowCovered))
	ctx.allowCovered = append(ctx.allowCovered, ranges...)
	return start, int32(len(ctx.allowCovered))
}

func (ctx *jsonScrubCtx) recordTarget(start, end int, isString, hasEscape, protectedKey bool, state targetEditState, editIdx, dk, dv int) int {
	return ctx.recordTargetWithCov(start, end, isString, hasEscape, protectedKey, false, 0, 0, state, editIdx, dk, dv)
}

func (ctx *jsonScrubCtx) recordTargetWithCov(start, end int, isString, hasEscape, protectedKey, hasCov bool, covStart, covEnd int32, state targetEditState, editIdx, dk, dv int) int {
	return ctx.recordTargetWithAllow(start, end, isString, hasEscape, protectedKey, hasCov, covStart, covEnd, 0, 0, state, editIdx, dk, dv)
}

func (ctx *jsonScrubCtx) recordTargetWithAllow(start, end int, isString, hasEscape, protectedKey, hasCov bool, covStart, covEnd, allowStart, allowEnd int32, state targetEditState, editIdx, dk, dv int) int {
	if !ctx.collectTargets {
		return -1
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
		allowStart:   allowStart,
		allowEnd:     allowEnd,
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
	if t.editState == targetPartial && t.editIdx >= 0 {
		if ctx.counts != nil {
			ctx.counts.keys -= int(t.deltaKeys)
			ctx.counts.values -= int(t.deltaVals)
		}
		ctx.projectedLen += len(ctx.jsonMask) - len(ctx.edits[t.editIdx].repl)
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
				if !ctx.apply || ctx.budgetExceeded {
					return true
				}
				changed = true
			}
		}
		return changed
	case jsonString:
		return ctx.scrubStringNode(n, remDepth)
	case jsonNumber, jsonBool, jsonNull:
		return ctx.scrubScalarToken(n)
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

func (ctx *jsonScrubCtx) scrubScalarToken(n jsonNode) bool {
	start, end := int(n.start), int(n.end)
	if ctx.skipValuePattern {
		if ctx.needInnerCov {
			ctx.recordTarget(start, end, false, false, false, targetUnedited, -1, 0, 0)
		}
		return false
	}
	if !ctx.mayMatchUnescapedSpan(start, end) {
		ctx.recordTarget(start, end, false, false, false, targetUnedited, -1, 0, 0)
		return false
	}
	raw := ctx.s[start:end]
	if ctx.arena.isKnownNoMatch(raw) {
		ctx.recordTarget(start, end, false, false, false, targetUnedited, -1, 0, 0)
		return false
	}
	needTargetCov := ctx.collectTargets
	preKeys, preVals := snapshotCounts(ctx.counts)
	out, changed, matched, matches, exceeded := ctx.r.scrubStringRegexMatches(raw, ctx.apply, needTargetCov, ctx.counts, ctx.arena)
	if exceeded {
		ctx.budgetExceeded = true
		return true
	}
	if !matched {
		ctx.arena.recordNoMatch(raw)
		ctx.recordTarget(start, end, false, false, false, targetUnedited, -1, 0, 0)
		return false
	}
	if !ctx.apply {
		return true
	}
	if !changed {
		// Idempotent replacement (e.g. mask already equals token): record
		// already-covered spans without emitting an edit or counting a change.
		if raw == ctx.r.maskText() {
			ctx.recordTarget(start, end, false, false, false, targetFullMask, -1, 0, 0)
			return false
		}
		var covStart, covEnd int32
		hasCov := false
		if needTargetCov {
			covStart, covEnd = ctx.appendCoveredMatches(matches)
			if ctx.budgetExceeded {
				return true
			}
			hasCov = true
		}
		ctx.recordTargetWithCov(start, end, false, false, false, hasCov, covStart, covEnd, targetPartial, -1, 0, 0)
		return false
	}
	repl, budgetMasked := ctx.encodeWithinBudget(start, end, out)
	if ctx.budgetExceeded {
		return true
	}
	if budgetMasked {
		ctx.rollbackAndCountMask(preKeys, preVals)
	}
	editIdx := ctx.addEdit(start, end, repl)
	state := targetPartial
	if budgetMasked || out == ctx.r.maskText() {
		state = targetFullMask
	}
	dk, dv := countDelta(ctx.counts, preKeys, preVals)
	var covStart, covEnd int32
	hasCov := false
	if state == targetPartial && needTargetCov {
		covStart, covEnd = ctx.appendCoveredMatches(matches)
		if ctx.budgetExceeded {
			return true
		}
		hasCov = true
	}
	ctx.recordTargetWithCov(start, end, false, false, false, hasCov, covStart, covEnd, state, editIdx, dk, dv)
	return true
}

func (ctx *jsonScrubCtx) scrubStringNode(n jsonNode, remDepth int) bool {
	start, end := int(n.start), int(n.end)
	// Attempt bounded recursive JSON scrubbing for double-encoded JSON strings
	// (for example tool-call arguments or container log envelopes) using the
	// remaining container depth budget.
	if remDepth >= 1 {
		preKeys, preVals := snapshotCounts(ctx.counts)
		capLimit := ctx.nestedMaxOut
		if ctx.maxOutBytes < capLimit {
			capLimit = ctx.maxOutBytes
		}
		childMaxOut := capLimit - (ctx.projectedLen - (end - start))
		if childMaxOut < 0 {
			childMaxOut = 0
		}
		if out, innerChanged, handled, innerCov, childExceeded := ctx.r.scrubJSONAtDepth(n.str, remDepth, ctx.apply, ctx.collectTargets, childMaxOut, ctx.nestedMaxOut, ctx.counts, ctx.arena); handled {
			if childExceeded {
				if ctx.arena != nil && ctx.arena.exhausted {
					ctx.budgetExceeded = true
					return true
				}
				if !ctx.apply {
					return true
				}
				ctx.rollbackAndCountMask(preKeys, preVals)
				editIdx := ctx.addEdit(start, end, ctx.jsonMask)
				ctx.recordTarget(start, end, true, n.hasEscape, false, targetFullMask, editIdx, 0, 0)
				return true
			}
			if innerChanged {
				if !ctx.apply {
					return true
				}
				encLen := encodedJSONStringLenBytes(out)
				if encLen > capLimit || ctx.projectedLen-(end-start)+encLen > capLimit || !ctx.arena.reserveAlloc(encLen) {
					if ctx.arena != nil && ctx.arena.exhausted {
						ctx.budgetExceeded = true
						return true
					}
					ctx.rollbackAndCountMask(preKeys, preVals)
					editIdx := ctx.addEdit(start, end, ctx.jsonMask)
					ctx.recordTarget(start, end, true, n.hasEscape, false, targetFullMask, editIdx, 0, 0)
					return true
				}
				editIdx := ctx.addEdit(start, end, encodeJSONStringBytesWithCap(out, encLen))
				dk, dv := countDelta(ctx.counts, preKeys, preVals)
				var covStart, covEnd, allowStart, allowEnd int32
				hasCov := false
				if ctx.collectTargets {
					covStart, covEnd = ctx.appendCoveredRanges(innerCov.data)
					allowStart, allowEnd = ctx.appendAllowRanges(innerCov.allow)
					if ctx.budgetExceeded {
						return true
					}
					hasCov = true
				}
				ctx.recordTargetWithAllow(start, end, true, n.hasEscape, false, hasCov, covStart, covEnd, allowStart, allowEnd, targetPartial, editIdx, dk, dv)
				return true
			}
			if ctx.collectTargets && len(innerCov.data) > 0 {
				covStart, covEnd := ctx.appendCoveredRanges(innerCov.data)
				allowStart, allowEnd := ctx.appendAllowRanges(innerCov.allow)
				if ctx.budgetExceeded {
					return true
				}
				ctx.recordTargetWithAllow(start, end, true, n.hasEscape, false, true, covStart, covEnd, allowStart, allowEnd, targetPartial, -1, 0, 0)
				return false
			}
			ctx.recordTarget(start, end, true, n.hasEscape, false, targetUnedited, -1, 0, 0)
			return false
		}
	}

	if ctx.skipValuePattern {
		if ctx.needInnerCov {
			ctx.recordTarget(start, end, true, n.hasEscape, false, targetUnedited, -1, 0, 0)
		}
		return false
	}
	if !n.hasEscape && !ctx.mayMatchUnescapedSpan(start, end) {
		ctx.recordTarget(start, end, true, false, false, targetUnedited, -1, 0, 0)
		return false
	}
	if ctx.arena.isKnownNoMatch(n.str) {
		ctx.recordTarget(start, end, true, n.hasEscape, false, targetUnedited, -1, 0, 0)
		return false
	}
	needTargetCov := ctx.collectTargets
	preKeys, preVals := snapshotCounts(ctx.counts)
	out, changed, matched, matches, exceeded := ctx.r.scrubStringRegexMatches(n.str, ctx.apply, needTargetCov, ctx.counts, ctx.arena)
	if exceeded {
		ctx.budgetExceeded = true
		return true
	}
	if !matched {
		ctx.arena.recordNoMatch(n.str)
		ctx.recordTarget(start, end, true, n.hasEscape, false, targetUnedited, -1, 0, 0)
		return false
	}
	if !ctx.apply {
		return true
	}
	if !changed {
		// Idempotent match (already equal to mask replacement): preserve
		// surrounding text in Pass B/C without counting a new redaction.
		if n.str == ctx.r.maskText() {
			ctx.recordTarget(start, end, true, n.hasEscape, false, targetFullMask, -1, 0, 0)
			return false
		}
		var covStart, covEnd int32
		hasCov := false
		if needTargetCov {
			covStart, covEnd = ctx.appendCoveredMatches(matches)
			if ctx.budgetExceeded {
				return true
			}
			hasCov = true
		}
		ctx.recordTargetWithCov(start, end, true, n.hasEscape, false, hasCov, covStart, covEnd, targetPartial, -1, 0, 0)
		return false
	}
	repl, budgetMasked := ctx.encodeWithinBudget(start, end, out)
	if ctx.budgetExceeded {
		return true
	}
	if budgetMasked {
		ctx.rollbackAndCountMask(preKeys, preVals)
	}
	editIdx := ctx.addEdit(start, end, repl)
	state := targetPartial
	if budgetMasked || out == ctx.r.maskText() {
		state = targetFullMask
	}
	dk, dv := countDelta(ctx.counts, preKeys, preVals)
	var covStart, covEnd int32
	hasCov := false
	if state == targetPartial && needTargetCov {
		covStart, covEnd = ctx.appendCoveredMatches(matches)
		if ctx.budgetExceeded {
			return true
		}
		hasCov = true
	}
	ctx.recordTargetWithCov(start, end, true, n.hasEscape, false, hasCov, covStart, covEnd, state, editIdx, dk, dv)
	return true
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

// appendMappedEscapedCovered maps decoded covered intervals cov inside an
// escaped JSON string body s[litStart:litEnd] back to complete source byte
// intervals in s in a single O(litEnd - litStart) pass.
func appendMappedEscapedCovered(s string, litStart, litEnd int, cov []intRange, out *[]intRange) {
	if len(cov) == 0 {
		return
	}
	ci := 0
	rawPos := litStart
	decPos := 0
	for rawPos < litEnd && ci < len(cov) {
		if s[rawPos] == '\\' {
			rawLen, decLen, ok := jsonEscapeStep(s, rawPos, litEnd)
			if !ok {
				return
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
			continue
		}
		// Unescaped bytes map 1-for-1 between raw and decoded coordinates, so
		// jump to the next backslash in one SIMD scan and intersect all
		// overlapping covered intervals against the whole run at once.
		runLen := strings.IndexByte(s[rawPos:litEnd], '\\')
		if runLen < 0 {
			runLen = litEnd - rawPos
		}
		runDecEnd := decPos + runLen
		for ci < len(cov) && int(cov[ci].hi) <= decPos {
			ci++
		}
		for ci < len(cov) && int(cov[ci].lo) < runDecEnd {
			segLo := decPos
			if int(cov[ci].lo) > segLo {
				segLo = int(cov[ci].lo)
			}
			segHi := runDecEnd
			if int(cov[ci].hi) < segHi {
				segHi = int(cov[ci].hi)
			}
			if segHi > segLo {
				lo := int32(rawPos + (segLo - decPos))
				hi := int32(rawPos + (segHi - decPos))
				if n := len(*out); n > 0 && (*out)[n-1].hi == lo {
					(*out)[n-1].hi = hi
				} else {
					*out = append(*out, intRange{lo: lo, hi: hi})
				}
			}
			if int(cov[ci].hi) > runDecEnd {
				break
			}
			ci++
		}
		rawPos += runLen
		decPos = runDecEnd
	}
}

func appendMergedRange(out *[]intRange, lo, hi int32) {
	if hi <= lo {
		return
	}
	if n := len(*out); n > 0 && lo <= (*out)[n-1].hi {
		if hi > (*out)[n-1].hi {
			(*out)[n-1].hi = hi
		}
		return
	}
	*out = append(*out, intRange{lo: lo, hi: hi})
}

// collectInnerCovered builds the merged source-byte intervals of ctx.s for an
// enclosing double-encoded JSON string:
//   - data holds spans whose bytes were actually redacted (protected key
//     values, full masks, or partial regex redactions);
//   - allow holds data plus verified JSON structural syntax outside unprotected
//     tokens (delimiters, whitespace, exact protected keys, and delimiters of
//     partially-redacted string leaves).
func (ctx *jsonScrubCtx) collectInnerCovered() (innerJSONCoverage, bool) {
	hasData := len(ctx.protectedSpans) > 0
	if !hasData {
		for i := range ctx.targets {
			if ctx.targets[i].editState != targetUnedited {
				hasData = true
				break
			}
		}
	}
	if !hasData {
		return innerJSONCoverage{}, true
	}
	estRanges := len(ctx.protectedSpans) + 2*len(ctx.targets) + len(ctx.covered) + len(ctx.allowCovered) + 2
	if !ctx.arena.reserveAlloc(estRanges * jsonRangeAllocBytes) {
		return innerJSONCoverage{}, false
	}

	dataCap := len(ctx.protectedSpans) + len(ctx.targets) + len(ctx.covered)
	allowCap := len(ctx.targets) + len(ctx.allowCovered) + 2
	data := ctx.arena.innerDataScratch[:0]
	if cap(data) < dataCap {
		data = make([]intRange, 0, dataCap)
	}
	allow := ctx.arena.innerAllowScratch[:0]
	if cap(allow) < allowCap {
		allow = make([]intRange, 0, allowCap)
	}
	cursor := int32(0)

	for i := range ctx.targets {
		t := ctx.targets[i]
		// Every byte in [cursor, t.start) is either a protected key value
		// (masked or pseudonymized) or verified JSON structural syntax.
		appendMergedRange(&allow, cursor, t.start)
		switch t.editState {
		case targetFullMask:
			appendMergedRange(&data, t.start, t.end)
			appendMergedRange(&allow, t.start, t.end)
		case targetUnedited:
			if t.protectedKey && !t.hasEscape {
				appendMergedRange(&allow, t.start, t.end)
			}
		case targetPartial:
			cov := ctx.covered[t.covStart:t.covEnd]
			tAllow := cov
			if t.allowEnd > t.allowStart {
				tAllow = ctx.allowCovered[t.allowStart:t.allowEnd]
			}
			switch {
			case !t.isString:
				for _, r := range cov {
					appendMergedRange(&data, t.start+r.lo, t.start+r.hi)
					appendMergedRange(&allow, t.start+r.lo, t.start+r.hi)
				}
			case !t.hasEscape:
				appendMergedRange(&allow, t.start, t.start+1)
				base := t.start + 1
				for _, r := range cov {
					appendMergedRange(&data, base+r.lo, base+r.hi)
				}
				for _, r := range tAllow {
					appendMergedRange(&allow, base+r.lo, base+r.hi)
				}
				appendMergedRange(&allow, t.end-1, t.end)
			default:
				appendMergedRange(&allow, t.start, t.start+1)
				appendMappedEscapedCovered(ctx.s, int(t.start)+1, int(t.end)-1, cov, &data)
				appendMappedEscapedCovered(ctx.s, int(t.start)+1, int(t.end)-1, tAllow, &allow)
				appendMergedRange(&allow, t.end-1, t.end)
			}
		}
		cursor = t.end
	}
	appendMergedRange(&allow, cursor, int32(len(ctx.s)))

	data = append(data, ctx.protectedSpans...)
	if len(data) > 1 {
		sorted := true
		for i := 1; i < len(data); i++ {
			if data[i].lo < data[i-1].lo || (data[i].lo == data[i-1].lo && data[i].hi < data[i-1].hi) {
				sorted = false
				break
			}
		}
		if !sorted {
			slices.SortFunc(data, compareIntRange)
		}
		merged := data[:1]
		for _, r := range data[1:] {
			last := &merged[len(merged)-1]
			if r.lo <= last.hi {
				if r.hi > last.hi {
					last.hi = r.hi
				}
				continue
			}
			merged = append(merged, r)
		}
		data = merged
	}
	ctx.arena.innerDataScratch = data
	ctx.arena.innerAllowScratch = allow
	return innerJSONCoverage{data: data, allow: allow}, true
}

func compareIntRange(a, b intRange) int {
	if a.lo != b.lo {
		if a.lo < b.lo {
			return -1
		}
		return 1
	}
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	return 0
}

func (ctx *jsonScrubCtx) scrubKeyTarget(m jsonMember, protectedKey bool) (keyChanged, dryHit bool) {
	keyStart, keyEnd := int(m.keyStart), int(m.keyEnd)
	if ctx.skipValuePattern {
		if ctx.needInnerCov {
			ctx.recordTarget(keyStart, keyEnd, true, m.keyEscaped, protectedKey, targetUnedited, -1, 0, 0)
		}
		return false, false
	}
	if !m.keyEscaped && !ctx.mayMatchUnescapedSpan(keyStart, keyEnd) {
		ctx.recordTarget(keyStart, keyEnd, true, false, protectedKey, targetUnedited, -1, 0, 0)
		return false, false
	}
	if ctx.arena.isKnownNoMatch(m.keyDecoded) {
		ctx.recordTarget(keyStart, keyEnd, true, m.keyEscaped, protectedKey, targetUnedited, -1, 0, 0)
		return false, false
	}
	needTargetCov := ctx.collectTargets
	preKeys, preVals := snapshotCounts(ctx.counts)
	scrubbedKey, changed, matched, matches, exceeded := ctx.r.scrubStringRegexMatches(m.keyDecoded, ctx.apply, needTargetCov, ctx.counts, ctx.arena)
	if exceeded {
		ctx.budgetExceeded = true
		return false, true
	}
	if !matched {
		ctx.arena.recordNoMatch(m.keyDecoded)
		ctx.recordTarget(keyStart, keyEnd, true, m.keyEscaped, protectedKey, targetUnedited, -1, 0, 0)
		return false, false
	}
	if !ctx.apply {
		return false, true
	}
	if !changed {
		if m.keyDecoded == ctx.r.maskText() {
			ctx.recordTarget(keyStart, keyEnd, true, m.keyEscaped, protectedKey, targetFullMask, -1, 0, 0)
			return false, false
		}
		var covStart, covEnd int32
		hasCov := false
		if needTargetCov {
			covStart, covEnd = ctx.appendCoveredMatches(matches)
			if ctx.budgetExceeded {
				return false, true
			}
			hasCov = true
		}
		ctx.recordTargetWithCov(keyStart, keyEnd, true, m.keyEscaped, protectedKey, hasCov, covStart, covEnd, targetPartial, -1, 0, 0)
		return false, false
	}
	repl, budgetMasked := ctx.encodeWithinBudget(keyStart, keyEnd, scrubbedKey)
	if ctx.budgetExceeded {
		return false, true
	}
	if budgetMasked {
		ctx.rollbackAndCountMask(preKeys, preVals)
	}
	editIdx := ctx.addEdit(keyStart, keyEnd, repl)
	state := targetPartial
	if budgetMasked || scrubbedKey == ctx.r.maskText() {
		state = targetFullMask
	}
	dk, dv := countDelta(ctx.counts, preKeys, preVals)
	var covStart, covEnd int32
	hasCov := false
	if state == targetPartial && needTargetCov {
		covStart, covEnd = ctx.appendCoveredMatches(matches)
		if ctx.budgetExceeded {
			return false, true
		}
		hasCov = true
	}
	ctx.recordTargetWithCov(keyStart, keyEnd, true, m.keyEscaped, protectedKey, hasCov, covStart, covEnd, state, editIdx, dk, dv)
	return true, false
}

func (ctx *jsonScrubCtx) scrubObject(objIdx, childDepth int) bool {
	changed := false
	for mIdx := int(ctx.arena.nodes[objIdx].firstChild); mIdx != -1; mIdx = int(ctx.arena.members[mIdx].nextMember) {
		m := ctx.arena.members[mIdx]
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
			// Scrub the key name and emit a Pass B/C key target so raw/escaped
			// or cross-member value patterns touching the key cannot leak,
			// while emitting no target for the value span so BlockedKeys masks
			// and PseudonymizeKeys HMAC digests remain strictly protected.
			// Only exact (non-glob) configured key names may be preserved when
			// a member-scoped regex spans from the key into its protected value.
			ctx.scrubKeyTarget(m, ctx.r.isExactProtectedKey(m.keyDecoded, action))
			if ctx.budgetExceeded {
				return true
			}

			if action == maskKey {
				ctx.addEdit(valStart, valEnd, ctx.jsonMask)
			} else {
				ctx.addEdit(valStart, valEnd, ctx.r.pseudonymJSONNodeEncoded(ctx.s, ctx.arena, valIdx))
			}
			if ctx.needInnerCov {
				ctx.protectedSpans = append(ctx.protectedSpans, intRange{lo: int32(valStart), hi: int32(valEnd)})
			}
			if ctx.counts != nil {
				ctx.counts.keys++
			}
			changed = true
			if ctx.budgetExceeded {
				return true
			}
			continue
		}

		// Kept key: scrub key, record its source-ordered target, then recurse.
		keyChanged, dryHit := ctx.scrubKeyTarget(m, false)
		if dryHit || ctx.budgetExceeded {
			return true
		}
		if keyChanged {
			changed = true
		}

		if ctx.scrubNode(valIdx, childDepth) {
			if !ctx.apply || ctx.budgetExceeded {
				return true
			}
			changed = true
		}
	}
	return changed
}

// buildCanonicalJSON constructs a decoded canonical JSON string in a single
// O(N) pass over the parsed AST, replacing escaped string literals (keys and
// values) with encodeJSONString(decoded) while preserving all surrounding
// punctuation, whitespace, numbers, and unescaped literals verbatim.
//
// When mapTargets is true (apply mode), spans and validUTF8 are indexed 1-to-1
// with ctx.targets; when false (dry-run), spans holds every leaf, key, and
// empty-container span in source order. canonChanged reports whether any
// escaped literal differed from its raw source bytes.
func (ctx *jsonScrubCtx) buildCanonicalJSON(rootIdx int, mapTargets bool) (canon string, spans []intRange, validUTF8 []bool, canonChanged bool) {
	var b strings.Builder
	b.Grow(len(ctx.s))
	if mapTargets {
		spans = make([]intRange, len(ctx.targets))
		validUTF8 = make([]bool, len(ctx.targets))
	}
	pos := 0
	ti := 0

	recordSpan := func(rStart, rEnd, cStart, cEnd int, valid bool) {
		if mapTargets {
			if ti < len(ctx.targets) && int(ctx.targets[ti].start) == rStart && int(ctx.targets[ti].end) == rEnd {
				spans[ti] = intRange{lo: int32(cStart), hi: int32(cEnd)}
				validUTF8[ti] = valid
				ti++
			}
			return
		}
		spans = append(spans, intRange{lo: int32(cStart), hi: int32(cEnd)})
	}

	var walk func(nodeIdx int)
	walk = func(nodeIdx int) {
		n := ctx.arena.nodes[nodeIdx]
		switch n.kind {
		case jsonObject:
			if n.firstChild == -1 {
				b.WriteString(ctx.s[pos:n.start])
				cStart := b.Len()
				b.WriteString(ctx.s[n.start:n.end])
				cEnd := b.Len()
				pos = int(n.end)
				recordSpan(int(n.start), int(n.end), cStart, cEnd, true)
				return
			}
			for mIdx := int(n.firstChild); mIdx != -1; mIdx = int(ctx.arena.members[mIdx].nextMember) {
				m := ctx.arena.members[mIdx]
				b.WriteString(ctx.s[pos:m.keyStart])
				cStart := b.Len()
				valid := true
				if m.keyNonCanonEscape {
					writeEncodedJSONString(&b, m.keyDecoded)
					raw := ctx.s[m.keyStart:m.keyEnd]
					if !canonChanged && (b.Len()-cStart != len(raw) || b.String()[cStart:] != raw) {
						canonChanged = true
					}
					valid = utf8.ValidString(m.keyDecoded)
				} else {
					b.WriteString(ctx.s[m.keyStart:m.keyEnd])
				}
				cEnd := b.Len()
				pos = int(m.keyEnd)
				recordSpan(int(m.keyStart), int(m.keyEnd), cStart, cEnd, valid)
				walk(int(m.valIdx))
			}
		case jsonArray:
			if n.firstChild == -1 {
				b.WriteString(ctx.s[pos:n.start])
				cStart := b.Len()
				b.WriteString(ctx.s[n.start:n.end])
				cEnd := b.Len()
				pos = int(n.end)
				recordSpan(int(n.start), int(n.end), cStart, cEnd, true)
				return
			}
			for elIdx := int(n.firstChild); elIdx != -1; elIdx = int(ctx.arena.nodes[elIdx].nextElem) {
				walk(elIdx)
			}
		case jsonString:
			b.WriteString(ctx.s[pos:n.start])
			cStart := b.Len()
			valid := true
			if n.nonCanonEscape {
				writeEncodedJSONString(&b, n.str)
				raw := ctx.s[n.start:n.end]
				if !canonChanged && (b.Len()-cStart != len(raw) || b.String()[cStart:] != raw) {
					canonChanged = true
				}
				valid = utf8.ValidString(n.str)
			} else {
				b.WriteString(ctx.s[n.start:n.end])
			}
			cEnd := b.Len()
			pos = int(n.end)
			recordSpan(int(n.start), int(n.end), cStart, cEnd, valid)
		default:
			b.WriteString(ctx.s[pos:n.start])
			cStart := b.Len()
			b.WriteString(ctx.s[n.start:n.end])
			cEnd := b.Len()
			pos = int(n.end)
			recordSpan(int(n.start), int(n.end), cStart, cEnd, true)
		}
	}

	walk(rootIdx)
	b.WriteString(ctx.s[pos:])
	return b.String(), spans, validUTF8, canonChanged
}

func spansOverlapMatches(spans []intRange, matches [][]int) bool {
	mi := 0
	for _, sp := range spans {
		if spanOverlapsMatches(int(sp.lo), int(sp.hi), matches, &mi) {
			return true
		}
	}
	return false
}

// leadingOuterSyntaxEnd returns the first offset in [mStart, limit] after a
// leading run of verified RFC 8259 JSON structural delimiters and whitespace
// ('{', '}', '[', ']', ',', ':', and JSON spaces). Computing it at most once
// per match via *cache preserves strict O(N + M + T) time.
func leadingOuterSyntaxEnd(text string, mStart, limit int, cache *int) int {
	if *cache < 0 {
		i := mStart
		for i < limit {
			switch text[i] {
			case '{', '}', '[', ']', ',', ':', ' ', '\t', '\r', '\n':
				i++
			default:
				*cache = i
				return i
			}
		}
		*cache = i
	}
	return *cache
}

func intervalOverlapsAt(cov []intRange, cur *int, lo, hi int) bool {
	i := *cur
	for i < len(cov) && int(cov[i].hi) <= lo {
		i++
	}
	*cur = i
	if i >= len(cov) {
		return false
	}
	if lo == hi {
		return int(cov[i].lo) <= lo
	}
	return int(cov[i].lo) < hi
}

func intervalCoveredAt(cov []intRange, cur *int, lo, hi int) bool {
	i := *cur
	for i < len(cov) && (int(cov[i].hi) < lo || (hi > lo && int(cov[i].hi) == lo)) {
		i++
	}
	*cur = i
	if i >= len(cov) {
		return false
	}
	return int(cov[i].lo) <= lo && hi <= int(cov[i].hi)
}

func escapedIntervalCoveredAt(text string, litEnd int, rawCov []intRange, cur *int, mStart, mEnd int) bool {
	i := *cur
	for i < len(rawCov) && (int(rawCov[i].hi) < mStart || (mEnd > mStart && int(rawCov[i].hi) == mStart)) {
		i++
	}
	*cur = i
	if i >= len(rawCov) || int(rawCov[i].lo) > mStart {
		return false
	}
	if mEnd <= int(rawCov[i].hi) {
		return true
	}
	// If the match ends right between '\' and '"' of an escaped quote '\"'
	// (e.g. [^\s"]+@[^\s"]+ matching `a@example.org\` inside a nested JSON
	// string) and every preceding byte of the match is already covered, the
	// trailing syntax backslash carries no content bytes and is also covered.
	return mEnd-1 > mStart && mEnd < litEnd && text[mEnd-1] == '\\' && text[mEnd] == '"' && mEnd-1 <= int(rawCov[i].hi)
}

type sweepTargetCache struct {
	idx          int
	cur          int
	allowCur     int
	hasBackslash bool
	rawCov       []intRange
	rawAllow     []intRange
}

func targetSpanAt(targets []jsonSpanTarget, spans []intRange, idx int) (int, int) {
	if spans != nil {
		return int(spans[idx].lo), int(spans[idx].hi)
	}
	return int(targets[idx].start), int(targets[idx].end)
}

func (ctx *jsonScrubCtx) sweepTargetHandled(
	text string,
	validUTF8 []bool,
	sc *sweepTargetCache,
	j int,
	t *jsonSpanTarget,
	cStart, cEnd, mStart, mEnd int,
) bool {
	if t.isString {
		litStart, litEnd := cStart+1, cEnd-1
		// Evaluate each overlapped string target on its interior
		// intersection [max(mStart, litStart), min(mEnd, litEnd)): a
		// cross-boundary match (such as Bearer\s+\S+ extending onto
		// closing quotes or into a sibling) preserves an already-scrubbed
		// nested JSON or partial leaf whenever every intersecting content
		// byte is covered, while uncovered sibling targets are masked
		// independently by the sweep loop. Matches touching only outer
		// quotes (effStart >= effEnd) fail closed.
		effStart := mStart
		if effStart < litStart {
			effStart = litStart
		}
		effEnd := mEnd
		if effEnd > litEnd {
			effEnd = litEnd
		}
		if effStart >= effEnd {
			return false
		}
		if !t.hasCov {
			return false
		}
		hasAllow := t.allowEnd > t.allowStart
		if j != sc.idx {
			sc.idx = j
			sc.cur = 0
			sc.allowCur = 0
			sc.hasBackslash = strings.IndexByte(text[litStart:litEnd], '\\') >= 0
			if sc.hasBackslash {
				sc.rawCov = sc.rawCov[:0]
				sc.rawAllow = sc.rawAllow[:0]
				if validUTF8 == nil || validUTF8[j] {
					appendMappedEscapedCovered(text, litStart, litEnd, ctx.covered[t.covStart:t.covEnd], &sc.rawCov)
					if hasAllow {
						appendMappedEscapedCovered(
							text, litStart, litEnd, ctx.allowCovered[t.allowStart:t.allowEnd], &sc.rawAllow,
						)
					}
				}
			}
		}
		if sc.hasBackslash {
			if hasAllow {
				return escapedIntervalCoveredAt(text, litEnd, sc.rawAllow, &sc.allowCur, effStart, effEnd) &&
					intervalOverlapsAt(sc.rawCov, &sc.cur, effStart, effEnd)
			}
			return escapedIntervalCoveredAt(text, litEnd, sc.rawCov, &sc.cur, effStart, effEnd)
		}
		if validUTF8 != nil && !validUTF8[j] {
			return false
		}
		if hasAllow {
			return intervalCoveredAt(
				ctx.allowCovered[t.allowStart:t.allowEnd], &sc.allowCur, effStart-litStart, effEnd-litStart,
			) && intervalOverlapsAt(
				ctx.covered[t.covStart:t.covEnd], &sc.cur, effStart-litStart, effEnd-litStart,
			)
		}
		return intervalCoveredAt(ctx.covered[t.covStart:t.covEnd], &sc.cur, effStart-litStart, effEnd-litStart)
	}
	effStart := mStart
	if effStart < cStart {
		effStart = cStart
	}
	effEnd := mEnd
	if effEnd > cEnd {
		effEnd = cEnd
	}
	if effStart >= effEnd {
		return false
	}
	if !t.hasCov {
		return false
	}
	if j != sc.idx {
		sc.idx = j
		sc.cur = 0
		sc.allowCur = 0
	}
	return intervalCoveredAt(ctx.covered[t.covStart:t.covEnd], &sc.cur, effStart-cStart, effEnd-cStart)
}

// applyCoverageSweep runs a single O(N + M + T) two-pointer sweep over matches
// in text (either raw ctx.s when spans == nil, or canonical decoded JSON when
// spans != nil) and source-ordered AST leaf/key targets, upgrading every
// uncovered overlapped target to ctx.jsonMask while preserving protected
// BlockedKeys/PseudonymizeKeys value spans and exact configured key names.
func (ctx *jsonScrubCtx) applyCoverageSweep(text string, matches [][]int, spans []intRange, validUTF8 []bool) bool {
	if len(matches) == 0 {
		return false
	}
	modified := false
	ti := 0
	// Cache the mapped coverage state for the most recently visited target.
	// Because matches and targets are both sorted and non-overlapping, only
	// the last target visited by match k can be revisited by match k+1, so
	// lazy mapping runs at most once per target (strict O(N + M + T) total).
	sc := sweepTargetCache{
		idx:      -1,
		rawCov:   ctx.arena.rawCovScratch[:0],
		rawAllow: ctx.arena.rawAllowScratch[:0],
	}

	for _, m := range matches {
		mStart, mEnd := m[0], m[1]
		prefixEnd := -1
		for ti < len(ctx.targets) {
			_, tEnd := targetSpanAt(ctx.targets, spans, ti)
			if tEnd > mStart {
				break
			}
			ti++
		}
		upgraded := false
		for j := ti; j < len(ctx.targets); j++ {
			cStart, cEnd := targetSpanAt(ctx.targets, spans, j)
			if cStart >= mEnd {
				break
			}
			t := &ctx.targets[j]
			if t.editState == targetFullMask {
				continue
			}
			if t.protectedKey && t.editState == targetUnedited &&
				strings.IndexByte(text[cStart:cEnd], '\\') < 0 &&
				mEnd > cEnd &&
				!ctx.r.valuePatternMatchesCached(text[cStart:cEnd], ctx.arena) {
				if mStart == cStart+1 {
					continue
				}
				if mStart <= cStart {
					noPriorTarget := true
					if j > 0 {
						_, prevEnd := targetSpanAt(ctx.targets, spans, j-1)
						noPriorTarget = mStart >= prevEnd
					}
					if noPriorTarget && cStart <= leadingOuterSyntaxEnd(text, mStart, mEnd, &prefixEnd) {
						continue
					}
				}
			}
			if t.editState == targetPartial &&
				ctx.sweepTargetHandled(text, validUTF8, &sc, j, t, cStart, cEnd, mStart, mEnd) {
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
	ctx.arena.rawCovScratch = sc.rawCov[:0]
	ctx.arena.rawAllowScratch = sc.rawAllow[:0]
	return modified
}

// hasRawCoverageHit is the zero-allocation dry-run equivalent of
// applyRawCoverageSweep when Pass A found zero edits (so every AST leaf/key is
// unprotected and unedited).
func (ctx *jsonScrubCtx) hasRawCoverageHit(rootIdx int) bool {
	if ctx.hasSingleRawMatch {
		pair := [2]int{int(ctx.firstRawMatch.lo), int(ctx.firstRawMatch.hi)}
		single := [1][]int{pair[:]}
		mi := 0
		return ctx.walkDryRunOverlap(rootIdx, single[:], &mi)
	}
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

func compareSpanEdit(a, b jsonSpanEdit) int {
	if a.start != b.start {
		if a.start < b.start {
			return -1
		}
		return 1
	}
	if a.end > b.end {
		return -1
	}
	if a.end < b.end {
		return 1
	}
	return 0
}

func prepareSpanEdits(s string, edits []jsonSpanEdit, maxOutBytes int) ([]jsonSpanEdit, int, bool) {
	sorted := true
	for i := 1; i < len(edits); i++ {
		if edits[i].start < edits[i-1].start ||
			(edits[i].start == edits[i-1].start && edits[i].end > edits[i-1].end) {
			sorted = false
			break
		}
	}
	if !sorted {
		slices.SortStableFunc(edits, compareSpanEdit)
	}
	dedup := edits[:0]
	pos := 0
	delta := 0
	for _, e := range edits {
		eStart, eEnd := int(e.start), int(e.end)
		if len(dedup) > 0 && e.start == dedup[len(dedup)-1].start && e.end == dedup[len(dedup)-1].end {
			prev := &dedup[len(dedup)-1]
			delta += len(e.repl) - len(prev.repl)
			prev.repl = e.repl
			continue
		}
		if eStart < pos {
			continue
		}
		dedup = append(dedup, e)
		delta += len(e.repl) - (eEnd - eStart)
		pos = eEnd
	}
	total := len(s) + delta
	if total > maxOutBytes {
		return nil, 0, false
	}
	return dedup, total, true
}

func applySpanEdits(s string, edits []jsonSpanEdit, maxOutBytes int) (string, bool) {
	if len(edits) == 0 {
		return s, true
	}
	dedup, total, ok := prepareSpanEdits(s, edits, maxOutBytes)
	if !ok {
		return "", false
	}
	var b strings.Builder
	if total > 0 {
		b.Grow(total)
	}
	pos := 0
	for _, e := range dedup {
		b.WriteString(s[pos:e.start])
		b.WriteString(e.repl)
		pos = int(e.end)
	}
	b.WriteString(s[pos:])
	return b.String(), true
}

func applySpanEditsBytes(s string, edits []jsonSpanEdit, maxOutBytes int, arena *jsonParseArena) ([]byte, bool) {
	if len(edits) == 0 {
		if !arena.reserveAlloc(len(s)) {
			return nil, false
		}
		arena.nestedOutScratch = append(arena.nestedOutScratch[:0], s...)
		return arena.nestedOutScratch, true
	}
	dedup, total, ok := prepareSpanEdits(s, edits, maxOutBytes)
	if !ok {
		return nil, false
	}
	if !arena.reserveAlloc(total) {
		return nil, false
	}
	buf := arena.nestedOutScratch[:0]
	if cap(buf) < total {
		buf = make([]byte, 0, total)
	}
	pos := 0
	for _, e := range dedup {
		buf = append(buf, s[pos:e.start]...)
		buf = append(buf, e.repl...)
		pos = int(e.end)
	}
	buf = append(buf, s[pos:]...)
	arena.nestedOutScratch = buf
	return buf, true
}

// pseudonymJSONNodeEncoded computes the JSON-quoted keyed HMAC-SHA256 pseudonym
// for a parsed JSON AST node with digest parity against pdata values in
// hmac.go, reusing the single-goroutine arena's HMAC state and scratch buffer.
func (r *Redactor) pseudonymJSONNodeEncoded(s string, arena *jsonParseArena, nodeIdx int) string {
	input, err := r.digestJSONNodeInputInto(s, arena, nodeIdx)
	if err != nil {
		return r.jsonMaskText()
	}
	var mac hash.Hash
	if arena != nil {
		if arena.mac == nil {
			arena.mac = r.newMAC()
		} else {
			arena.mac.Reset()
		}
		mac = arena.mac
	} else {
		mac = r.newMAC()
	}
	mac.Write(input)
	var sum [sha256.Size]byte
	digest := mac.Sum(sum[:0])
	// pseudonymPrefix is always "hmac-sha256:" plus an optional validated
	// [A-Za-z0-9_-]{1,32} key ID and ":", so it contains no JSON-escapable
	// characters and the quoted pseudonym fits in 128 bytes.
	const maxQuotedPseudonymLen = len(pseudonymScheme) + maxHMACKeyIDLen + 1 + sha256.Size*2 + 2
	var buf [maxQuotedPseudonymLen]byte
	if len(r.pseudonymPrefix)+hex.EncodedLen(sha256.Size)+2 <= len(buf) {
		buf[0] = '"'
		n := 1 + copy(buf[1:], r.pseudonymPrefix)
		n += hex.Encode(buf[n:], digest)
		buf[n] = '"'
		return string(buf[:n+1])
	}
	out := make([]byte, 0, len(r.pseudonymPrefix)+hex.EncodedLen(sha256.Size))
	out = append(out, r.pseudonymPrefix...)
	out = hex.AppendEncode(out, digest)
	return encodeJSONString(string(out))
}

func (r *Redactor) digestJSONNodeInputInto(s string, arena *jsonParseArena, nodeIdx int) ([]byte, error) {
	n := arena.nodes[nodeIdx]
	switch n.kind {
	case jsonString:
		arena.scratch = append(arena.scratch[:0], n.str...)
		return arena.scratch, nil
	case jsonNumber:
		arena.scratch = canonicalizeJSONNumberInto(arena.scratch[:0], s[n.start:n.end])
		return arena.scratch, nil
	case jsonBool:
		arena.scratch = append(arena.scratch[:0], s[n.start:n.end]...)
		return arena.scratch, nil
	case jsonNull:
		return nil, nil
	case jsonObject, jsonArray:
		return json.Marshal(r.digestJSONNodeTree(s, arena, nodeIdx))
	default:
		return nil, nil
	}
}

// canonicalizeJSONNumberInto appends the canonical digest representation of a
// JSON number token to dst, matching hmac.go's scalar and nested-tree number
// encoding: exact int64/uint64 integers preserve full precision without float
// rounding, decimal integers wider than 64 bits hash their validated RFC 8259
// decimal lexeme (matching Str rather than float64 Double rounding), finite
// floats/exponents (such as 42.0, 1e6, 1.50, -0.0) and "-0" normalize via
// appendNumber, and values overflowing float64 fall back to the raw JSON token.
func canonicalizeJSONNumberInto(dst []byte, s string) []byte {
	if s != "-0" {
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return strconv.AppendInt(dst, i, 10)
		}
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			return strconv.AppendUint(dst, u, 10)
		}
		if !strings.ContainsAny(s, ".eE") {
			return append(dst, s...)
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		return appendNumber(dst, f)
	}
	return append(dst, s...)
}

func canonicalizeJSONNumber(n json.Number) []byte {
	return canonicalizeJSONNumberInto(nil, string(n))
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
