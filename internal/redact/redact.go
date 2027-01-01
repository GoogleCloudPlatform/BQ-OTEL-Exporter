// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package redact scrubs sensitive attribute keys and string values from
// OTLP telemetry before the exporter offloads, size-checks, fingerprints,
// or serializes it. A key can also be pseudonymized instead of masked: its
// value is replaced by a keyed HMAC-SHA256 digest, so equal values still
// group and join without the value itself being stored.
//
// The ordering matters more than the matching. GCS object keys and the
// synthesized insert_id / point_fingerprint columns are content-addressed, so a
// secret that is only masked at JSON-encoding time would still be uploaded in
// cleartext and would still leak through its digest. Callers therefore run a
// Redactor as step 0 of every transform and feed the redacted copy to every
// later stage.
//
// Redaction never mutates the batch it is given. Traces, Logs, and Metrics
// scan first and return the input untouched when nothing matches and no value
// exceeds MaxNestingDepth; only when a key, value, or over-depth node triggers
// redaction is the batch copied and redacted in a single depth-bounded pass,
// replacing blocked keys and over-depth subtrees without recursing deeper.
// That keeps the no-match hot path allocation-free (with opt-in
// ParseJSONStrings allocating only when parsing quoted JSON string payloads),
// and a matching batch costs one bounded copy rather than one per record. Resource and
// InstrumentationScope attributes are shared by every record in their group,
// so they are scanned and masked once per group, not once per record.
//
// The Redactor that Remembering returns keeps the batch that Logs or Metrics
// returned, so the retry-peer step of the same attempt reuses that batch
// through CloneLogs or CloneMetrics instead of redacting the input again.
package redact // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"

import (
	"errors"
	"fmt"
	"hash"
	"io"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/xpdata/entity"
)

// Match types reported to OnRedact. They are the only two values the
// redacted_values metric's match_type label ever takes. MatchKey counts
// values replaced because of their key, whether masked or pseudonymized, as
// well as fail-closed masks when redaction.parse_json_strings exhausts its
// output-size or arena allocation budget after at least one rolled-back hit
// in that JSON string, all from key rules. MatchValue counts value-pattern
// matches, values masked for nesting beyond MaxNestingDepth
// (limits.max_nesting_depth), and all other redaction.parse_json_strings
// budget-exhaustion fail-closed masks (including zero-hit exhaustion).
const (
	MatchKey   = "key"
	MatchValue = "value"
)

// DefaultMaskReplacement replaces a blocked key's value or a matched value
// substring when the configuration names no replacement.
const DefaultMaskReplacement = "[REDACTED]"

// DefaultMaxNestingDepth is the default recursion depth ceiling applied when
// Config.MaxNestingDepth is unset (<= 0). It matches
// transform.DefaultLimits().MaxNestingDepth (depth 1 is a scalar attribute
// value or top-level log body).
const DefaultMaxNestingDepth = 16

// DefaultBlockedKeys returns the key names and globs that are blocked unless
// the configuration disables them. Matching is case-insensitive; a name
// containing '*' is a glob.
//
// The list is the exact names credentials travel under (headers, query
// parameters, SDK option names) plus globs for the words that name a secret:
// "secret", "password", "passwd", "passphrase", "credential", "api.key", and
// "private_key" / "private-key" / "private.key" / "privatekey" anywhere in a
// key, and "token" at the end of one. Masking too much costs a column of
// "[REDACTED]"; masking too little leaks, so these globs are deliberately
// broad.
//
// Token is the one word that is not matched in the middle of a key. A
// "*token*" glob would also mask gen_ai.usage.input_tokens,
// gen_ai.usage.output_tokens, and gen_ai.token.type, which are counts and
// enums rather than credentials. The GenAI views read the counts with
// LAX_INT64, so a masked count turns those view columns to NULL. Keys are
// compared lower-cased, so "*token" still covers access_token,
// session_token, x-auth-token, and camelCase forms such as accessToken. A
// key that puts the word first or in the middle, such as token_value or a
// plural "tokens", is not matched; operators add those to blocked_keys.
func DefaultBlockedKeys() []string {
	return []string{
		// Exact header, parameter, and field names.
		"authorization",
		"proxy-authorization",
		"cookie",
		"set-cookie",
		"x-api-key",
		"api_key",
		"api-key",
		"api.key",
		"apikey",
		"client_secret",
		"access_token",
		"refresh_token",
		"id_token",
		"token",
		"password",
		"passwd",
		"passphrase",
		"secret",
		"private_key",
		"private-key",
		"private.key",
		"privatekey",
		"credential",
		"credentials",
		// Broad globs: these words name a secret wherever they appear.
		"*secret*",
		"*password*",
		"*passwd*",
		"*passphrase*",
		"*private_key*",
		"*private-key*",
		"*private.key*",
		"*privatekey*",
		"*credential*",
		"*api.key*",
		// End-anchored on purpose; see above.
		"*token",
		// Suffix forms of the exact names above, including the semconv
		// http.request.header.* shapes such as ...header.authorization.
		"*_api_key",
		"*-api-key",
		"*.api_key",
		"*.api-key",
		"*apikey",
		"*.authorization",
		"*-authorization",
		"*_authorization",
		"*cookie",
	}
}

// Config builds a Redactor.
type Config struct {
	// BlockedKeys are attribute keys whose entire value is replaced by
	// MaskReplacement. A key is matched case-insensitively; a key containing
	// '*' is a glob where '*' matches any run of characters.
	BlockedKeys []string
	// BlockedValuePatterns are RE2 regular expressions. Every match inside a
	// string attribute value, span name, span status message, span event name,
	// log event name, log severity text, or (when RedactLogBody is set)
	// string log body is replaced by MaskReplacement.
	BlockedValuePatterns []string
	// MaskReplacement is the replacement text. Empty means
	// DefaultMaskReplacement.
	MaskReplacement string
	// RedactLogBody applies value patterns (and, for map bodies, key
	// matching) to plog.LogRecord.Body as well as to attributes. Regardless of
	// this flag, values in plog.LogRecord.Body nested beyond MaxNestingDepth
	// are still scrubbed to MaskReplacement without recursing deeper.
	RedactLogBody bool
	// HMACKey is the secret key of the pseudonym digest. It must be at least
	// MinHMACKeyBytes long when PseudonymizeKeys is set, and it must not hold
	// a NUL byte or start or end with whitespace (see HMACKeyMalformed).
	// Formatting a Config with fmt prints [REDACTED] in its place.
	HMACKey string
	// HMACKeyID, when set, labels every pseudonym with the key that made it
	// so a key rotation is visible in the data: 1 to 32 ASCII letters,
	// digits, '_', or '-'.
	HMACKeyID string
	// PseudonymizeKeys are attribute keys whose whole value is replaced by a
	// keyed digest: "hmac-sha256:", then HMACKeyID and ':' when it is set,
	// then the lowercase hex HMAC-SHA256 of the value under HMACKey. Equal
	// values get equal pseudonyms, so they still group and join without
	// exposing the value. Keys match like BlockedKeys, and a key that both
	// lists match is masked, never digested.
	PseudonymizeKeys []string
	// MaxNestingDepth bounds recursive map/slice traversal during redaction,
	// using the same depth model as transform.Limits.MaxNestingDepth (depth 1
	// is a scalar attribute value or top-level log body). Values <= 0 default
	// to DefaultMaxNestingDepth. Any value nested beyond MaxNestingDepth is
	// replaced with MaskReplacement without recursing deeper so adversarial
	// nesting cannot overflow the stack or leak deep cleartext while still
	// preserving the depth > MaxNestingDepth violation for downstream Limits.
	MaxNestingDepth int
	// ParseJSONStrings enables bounded JSON parsing of string attribute values,
	// span/event/log string fields, and (when RedactLogBody is set) string log
	// bodies whose trimmed content starts with '{' or '[' and ends with the
	// matching '}' or ']'. BlockedKeys, PseudonymizeKeys, and
	// BlockedValuePatterns are applied inside decoded JSON trees (including
	// nested JSON strings within the remaining depth budget); oversized,
	// over-depth, or malformed inputs fall back to BlockedValuePatterns regex
	// scrubbing on the raw string.
	ParseJSONStrings bool
	// MaxJSONParseBytes bounds the raw byte length of strings decoded when
	// ParseJSONStrings is enabled. Zero defaults to DefaultMaxJSONParseBytes;
	// negative values and values above MaxAllowedJSONParseBytes are rejected.
	MaxJSONParseBytes int
	// MaxJSONParseDepth bounds the container nesting depth decoded when
	// ParseJSONStrings is enabled. Zero defaults to DefaultMaxJSONParseDepth;
	// negative values and values above MaxAllowedJSONParseDepth are rejected.
	MaxJSONParseDepth int
	// OnRedact, when set, is called once per redacted batch and match type
	// with the number of keys or values replaced. It never receives key names
	// or values.
	OnRedact func(matchType string, n int)
}

// Redactor applies a compiled Config. The zero value and a nil *Redactor are
// both no-ops, so callers can hold one unconditionally.
type Redactor struct {
	blocked      keyMatcher
	pseudonymize keyMatcher
	// newMAC and pseudonymPrefix are set only when pseudonymize is not
	// empty. newMAC returns an HMAC-SHA256 hash keyed with a private copy of
	// Config.HMACKey that only the closure holds. fmt prints a func as its
	// address whatever the verb, so even a Redactor value, which lacks the
	// formatting methods of *Redactor, cannot print the key.
	newMAC          func() hash.Hash
	pseudonymPrefix string
	// valuePattern is every configured value pattern folded into one
	// alternation, so each string value is scanned once however many
	// patterns are configured. Nil when there are none.
	valuePattern               *regexp.Regexp
	valuePatternAnchorFree     bool
	valuePatternNoWordBoundary bool
	valuePatternMatchesEmpty   bool
	valuePrefixes              []string
	mask                       string
	jsonMask                   string
	logBody                    bool
	maxNestingDepth            int
	parseJSONStrings           bool
	maxJSONParseBytes          int
	maxJSONParseDepth          int
	onRedact                   func(matchType string, n int)
	// memo is set only on a Redactor that Remembering returned.
	memo *memo
}

// memo holds, for logs and for metrics, the latest batch a remembering
// Redactor redacted.
type memo struct {
	logs    pass[plog.Logs]
	metrics pass[pmetric.Metrics]
}

// pass is one call of Logs or Metrics: the batch it was given and the batch
// it returned, which is the same batch when nothing matched.
type pass[B comparable] struct {
	mu      sync.Mutex
	in, out B
	done    bool
}

func (p *pass[B]) store(in, out B) {
	p.mu.Lock()
	p.in, p.out, p.done = in, out, true
	p.mu.Unlock()
}

// load returns the batch stored for in, if in is the batch of the latest
// call.
func (p *pass[B]) load(in B) (out B, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.done && p.in == in {
		return p.out, true
	}
	return out, false
}

// redactedHMACKey stands in for a set HMAC key wherever a Config or a
// Redactor is formatted.
const redactedHMACKey = "[REDACTED]"

// configFields is Config without its methods, so formatting it prints the
// fields instead of calling Config.Format again.
type configFields Config

// masked returns the fields of c with redactedHMACKey in place of HMACKey
// when it is set.
func (c Config) masked() configFields {
	f := configFields(c)
	if f.HMACKey != "" {
		f.HMACKey = redactedHMACKey
	}
	return f
}

// String returns the fields of c as %+v prints them, with [REDACTED] in
// place of HMACKey when it is set, so logging a Config never prints the key.
func (c Config) String() string {
	return fmt.Sprintf("%+v", c.masked())
}

// GoString returns c in Go syntax, with "[REDACTED]" in place of HMACKey
// when it is set.
func (c Config) GoString() string {
	return "redact.Config" + strings.TrimPrefix(fmt.Sprintf("%#v", c.masked()), "redact.configFields")
}

// Format writes GoString for %#v and String for every other verb, so no verb
// or flag prints HMACKey.
func (c Config) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, c.GoString())
		return
	}
	_, _ = io.WriteString(f, c.String())
}

// String describes r without its key: the number of entries in each key
// list, whether it has value patterns, its other settings, and [REDACTED] in
// place of the HMAC key when it holds one.
func (r *Redactor) String() string {
	if r == nil {
		return "<nil>"
	}
	key := `""`
	if r.newMAC != nil {
		key = redactedHMACKey
	}
	return fmt.Sprintf(
		"redact.Redactor{blocked_keys:%d pseudonymize_keys:%d value_patterns:%t mask:%q redact_log_body:%t max_nesting_depth:%d parse_json_strings:%t max_json_parse_bytes:%d max_json_parse_depth:%d pseudonym_prefix:%q hmac_key:%s}",
		r.blocked.size(), r.pseudonymize.size(), r.valuePattern != nil, r.mask, r.logBody, r.maxNestingDepth,
		r.parseJSONStrings, r.maxJSONParseBytes, r.maxJSONParseDepth, r.pseudonymPrefix, key)
}

// GoString returns String prefixed with &, so %#v does not print the key
// either.
func (r *Redactor) GoString() string {
	if r == nil {
		return "(*redact.Redactor)(nil)"
	}
	return "&" + r.String()
}

// Format writes GoString for %#v and String for every other verb, so no verb
// or flag prints the key.
func (r *Redactor) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, r.GoString())
		return
	}
	_, _ = io.WriteString(f, r.String())
}

// CompilePatterns compiles RE2 value patterns, reporting the first invalid
// one by position so a configuration error names the offending entry.
func CompilePatterns(patterns []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for i, p := range patterns {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("blocked_value_patterns[%d] is empty", i)
		}
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("blocked_value_patterns[%d] %q is not a valid RE2 regular expression: %w", i, p, err)
		}
		if re.MatchString("") {
			return nil, fmt.Errorf("blocked_value_patterns[%d] %q matches empty strings", i, p)
		}
		out = append(out, re)
	}
	return out, nil
}

// New compiles cfg. It fails on an invalid value pattern, an empty blocked
// or pseudonymize key, an invalid HMACKeyID, an HMACKey shorter than
// MinHMACKeyBytes or one that HMACKeyMalformed reports, or a pseudonymize
// entry that overlaps the blocked list, all of which Config validation is
// expected to have rejected already.
func New(cfg Config) (*Redactor, error) {
	// Compile individually first so an invalid entry is reported by position,
	// then fold them into one alternation for execution.
	compiledPatterns, err := CompilePatterns(cfg.BlockedValuePatterns)
	if err != nil {
		return nil, err
	}
	blocked, err := newKeyMatcher("blocked_keys", cfg.BlockedKeys)
	if err != nil {
		return nil, err
	}
	pseudonymize, err := newKeyMatcher("pseudonymize_keys", cfg.PseudonymizeKeys)
	if err != nil {
		return nil, err
	}
	if err := checkPseudonymization(cfg); err != nil {
		return nil, err
	}
	if err := checkJSONScrub(cfg); err != nil {
		return nil, err
	}
	maxDepth := cfg.MaxNestingDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxNestingDepth
	}
	maxJSONBytes := cfg.MaxJSONParseBytes
	if maxJSONBytes == 0 {
		maxJSONBytes = DefaultMaxJSONParseBytes
	}
	maxJSONDepth := cfg.MaxJSONParseDepth
	if maxJSONDepth == 0 {
		maxJSONDepth = DefaultMaxJSONParseDepth
	}
	r := &Redactor{
		blocked:           blocked,
		pseudonymize:      pseudonymize,
		mask:              cfg.MaskReplacement,
		logBody:           cfg.RedactLogBody,
		maxNestingDepth:   maxDepth,
		parseJSONStrings:  cfg.ParseJSONStrings,
		maxJSONParseBytes: maxJSONBytes,
		maxJSONParseDepth: maxJSONDepth,
		onRedact:          cfg.OnRedact,
	}
	if len(cfg.BlockedValuePatterns) > 0 {
		parts := make([]string, 0, len(cfg.BlockedValuePatterns))
		prefixes := make([]string, 0, len(compiledPatterns))
		allHavePrefix := true
		for i, p := range cfg.BlockedValuePatterns {
			parts = append(parts, "(?:"+p+")")
			if pre, _ := compiledPatterns[i].LiteralPrefix(); pre != "" {
				prefixes = append(prefixes, pre)
			} else {
				allHavePrefix = false
			}
		}
		combinedExpr := strings.Join(parts, "|")
		combined, err := regexp.Compile(combinedExpr)
		if err != nil {
			return nil, fmt.Errorf("blocked_value_patterns cannot be combined: %w", err)
		}
		r.valuePattern = combined
		r.valuePatternAnchorFree, r.valuePatternNoWordBoundary = analyzeRegexAssertions(combinedExpr)
		r.valuePatternMatchesEmpty = combined.MatchString("")
		if allHavePrefix {
			r.valuePrefixes = prefixes
		}
	}
	if r.mask == "" {
		r.mask = DefaultMaskReplacement
	}
	r.jsonMask = encodeJSONString(r.mask)
	if !pseudonymize.empty() {
		r.newMAC = keyedMAC(cfg.HMACKey)
		r.pseudonymPrefix = pseudonymScheme
		if cfg.HMACKeyID != "" {
			r.pseudonymPrefix += cfg.HMACKeyID + ":"
		}
	}
	if blocked.empty() && pseudonymize.empty() && r.valuePattern == nil && cfg.MaxNestingDepth <= 0 {
		return nil, errors.New("redaction has no blocked keys, no pseudonymize keys, and no value patterns")
	}
	return r, nil
}

func normalizeKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	if !strings.Contains(k, "**") {
		return k
	}
	var b strings.Builder
	b.Grow(len(k))
	prevStar := false
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c == '*' {
			if prevStar {
				continue
			}
			prevStar = true
		} else {
			prevStar = false
		}
		b.WriteByte(c)
	}
	return b.String()
}

// keyMatcher matches normalized attribute keys against one key list. Globs
// are split by shape so a single-star suffix or prefix form, such as
// "*token" or "x-*", is a HasSuffix / HasPrefix instead of a wildcard walk.
type keyMatcher struct {
	exact    map[string]struct{}
	suffixes []string
	prefixes []string
	globs    []string
}

// newKeyMatcher compiles keys, naming an empty entry by field and position.
func newKeyMatcher(field string, keys []string) (keyMatcher, error) {
	m := keyMatcher{exact: make(map[string]struct{}, len(keys))}
	for i, k := range keys {
		k = normalizeKey(k)
		if k == "" {
			return keyMatcher{}, fmt.Errorf("%s[%d] is empty", field, i)
		}
		stars := strings.Count(k, "*")
		switch {
		case stars == 0:
			m.exact[k] = struct{}{}
		case stars == 1 && strings.HasPrefix(k, "*"):
			m.suffixes = append(m.suffixes, k[1:])
		case stars == 1 && strings.HasSuffix(k, "*"):
			m.prefixes = append(m.prefixes, k[:len(k)-1])
		default:
			m.globs = append(m.globs, k)
		}
	}
	return m, nil
}

func (m *keyMatcher) empty() bool {
	return len(m.exact) == 0 && len(m.suffixes) == 0 && len(m.prefixes) == 0 && len(m.globs) == 0
}

// size returns how many entries the list holds; a repeated exact name counts
// once.
func (m *keyMatcher) size() int {
	return len(m.exact) + len(m.suffixes) + len(m.prefixes) + len(m.globs)
}

// match reports whether the normalized key k is on the list.
func (m *keyMatcher) match(k string) bool {
	if _, ok := m.exact[k]; ok {
		return true
	}
	for _, s := range m.suffixes {
		if strings.HasSuffix(k, s) {
			return true
		}
	}
	for _, p := range m.prefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	for _, g := range m.globs {
		if wildcardMatch(g, k) {
			return true
		}
	}
	return false
}

// keyAction is what redaction does to the value of an attribute key.
type keyAction uint8

const (
	keepKey keyAction = iota
	maskKey
	pseudonymizeKey
)

// actionFor normalizes key once and matches it against both lists. The
// blocked list wins, so a key that both lists match is masked.
func (r *Redactor) actionFor(key string) keyAction {
	if r == nil || (r.blocked.empty() && r.pseudonymize.empty()) {
		return keepKey
	}
	k := normalizeKey(key)
	switch {
	case r.blocked.match(k):
		return maskKey
	case r.pseudonymize.match(k):
		return pseudonymizeKey
	}
	return keepKey
}

// KeyBlocked reports whether an attribute key would have its value masked.
func (r *Redactor) KeyBlocked(key string) bool {
	if r == nil || r.blocked.empty() {
		return false
	}
	return r.blocked.match(normalizeKey(key))
}

// isExactProtectedKey reports whether key matches an exact (non-glob) entry in
// the configured BlockedKeys or PseudonymizeKeys list corresponding to action.
func (r *Redactor) isExactProtectedKey(key string, action keyAction) bool {
	if r == nil {
		return false
	}
	k := normalizeKey(key)
	switch action {
	case maskKey:
		_, ok := r.blocked.exact[k]
		return ok
	case pseudonymizeKey:
		_, ok := r.pseudonymize.exact[k]
		return ok
	default:
		return false
	}
}

// wildcardMatch reports whether s matches pattern, where '*' matches any
// (possibly empty) run of bytes and every other byte matches itself. Both
// arguments are expected to be lower-cased already.
func wildcardMatch(pattern, s string) bool {
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && pattern[p] == s[i]:
			p++
			i++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// counts accumulates replacements made by one apply pass.
type counts struct {
	keys, values int
}

func (r *Redactor) report(c counts) {
	if r == nil || r.onRedact == nil {
		return
	}
	if c.keys > 0 {
		r.onRedact(MatchKey, c.keys)
	}
	if c.values > 0 {
		r.onRedact(MatchValue, c.values)
	}
}

func (r *Redactor) isNoOp() bool {
	return r == nil || (!r.hasContentRules() && r.maxNestingDepth <= 0)
}

func (r *Redactor) hasContentRules() bool {
	return r != nil && (!r.blocked.empty() || !r.pseudonymize.empty() || r.valuePattern != nil)
}

func (r *Redactor) canScrubStrings() bool {
	return r != nil && (r.valuePattern != nil || (r.parseJSONStrings && r.hasContentRules()))
}

func (r *Redactor) maskText() string {
	if r == nil || r.mask == "" {
		return DefaultMaskReplacement
	}
	return r.mask
}

func (r *Redactor) maxDepth() int {
	if r == nil || r.maxNestingDepth <= 0 {
		return DefaultMaxNestingDepth
	}
	return r.maxNestingDepth
}

// MaxNestingDepth returns the effective recursion depth ceiling enforced by r,
// or 0 when r is nil or a zero-value no-op Redactor that enforces no limit.
func (r *Redactor) MaxNestingDepth() int {
	if r.isNoOp() {
		return 0
	}
	return r.maxDepth()
}

// Traces returns td unchanged when nothing in it matches, and otherwise a
// depth-bounded redacted deep copy. The input is never mutated.
func (r *Redactor) Traces(td ptrace.Traces) ptrace.Traces {
	if r.isNoOp() || !r.walkTraces(td, false, nil) {
		return td
	}
	out := ptrace.NewTraces()
	var c counts
	r.copyTraces(out, td, &c)
	r.report(c)
	return out
}

// Logs returns ld unchanged when nothing in it matches, and otherwise a
// depth-bounded redacted deep copy. The input is never mutated.
func (r *Redactor) Logs(ld plog.Logs) plog.Logs {
	if r.isNoOp() {
		return ld
	}
	out := ld
	if r.walkLogs(ld, false, nil) {
		out = plog.NewLogs()
		var c counts
		r.copyLogs(out, ld, &c)
		r.report(c)
	}
	if r.memo != nil {
		r.memo.logs.store(ld, out)
	}
	return out
}

// Metrics returns md unchanged when nothing in it matches, and otherwise a
// depth-bounded redacted deep copy. The input is never mutated.
func (r *Redactor) Metrics(md pmetric.Metrics) pmetric.Metrics {
	if r.isNoOp() {
		return md
	}
	out := md
	if r.walkMetrics(md, false, nil) {
		out = pmetric.NewMetrics()
		var c counts
		r.copyMetrics(out, md, &c)
		r.report(c)
	}
	if r.memo != nil {
		r.memo.metrics.store(md, out)
	}
	return out
}

// Remembering returns a Redactor that works like r and also keeps the batch
// that its latest Logs call and its latest Metrics call returned. CloneLogs
// and CloneMetrics return that batch when they are given the same input, so
// the retry-peer step reuses that batch instead of redacting the input again.
//
// Make one for each export attempt and drop it when the attempt ends. Two
// things follow from keeping the batch:
//
//   - Live-heap retention: when at least one value matches redaction (or
//     exceeds MaxNestingDepth), the memo retains the full step-0 redacted copy
//     of the batch until the push returns, so for the duration of the single
//     in-flight Storage Write Append call (including any in-call
//     transport/stream wait). That scales with sending_queue.num_consumers
//     concurrent in-flight pushes and counts against memory_limiter. When
//     nothing in the batch matches redaction, Logs and Metrics return the
//     input untouched (in == out), so no extra copy is held. Once the push
//     returns and the remembering Redactor goes out of scope, all references
//     become GC-eligible immediately, before exporterhelper's retry_on_failure
//     backoff begins (which holds only the unredacted retry subset; the next
//     attempt redacts that subset with a new remembering Redactor). New
//     therefore returns a Redactor that does not remember: shared by every
//     push, it would hold on to a batch long after the push had returned.
//   - The batch shows the input as Logs or Metrics saw it. The input must
//     not change between that call and CloneLogs or CloneMetrics.
//
// A nil or zero-value Redactor is returned as it is.
func (r *Redactor) Remembering() *Redactor {
	if r.isNoOp() {
		return r
	}
	c := *r
	c.memo = &memo{}
	return &c
}

// CloneLogs returns what Logs returns for ld, without calling OnRedact: ld
// itself when nothing matches, and otherwise a depth-bounded redacted copy.
// It is meant for secondary passes such as retry-peer fingerprinting whose
// matches were already counted by Logs. The result is for reading only.
//
// On a Redactor from Remembering whose latest Logs call was for ld, the
// result is the batch that call returned, and ld is not looked at again.
func (r *Redactor) CloneLogs(ld plog.Logs) plog.Logs {
	if r.isNoOp() {
		return ld
	}
	if r.memo != nil {
		if out, ok := r.memo.logs.load(ld); ok {
			return out
		}
	}
	if !r.walkLogs(ld, false, nil) {
		return ld
	}
	out := plog.NewLogs()
	r.copyLogs(out, ld, nil)
	return out
}

// CloneMetrics is CloneLogs for metrics.
func (r *Redactor) CloneMetrics(md pmetric.Metrics) pmetric.Metrics {
	if r.isNoOp() {
		return md
	}
	if r.memo != nil {
		if out, ok := r.memo.metrics.load(md); ok {
			return out
		}
	}
	if !r.walkMetrics(md, false, nil) {
		return md
	}
	out := pmetric.NewMetrics()
	r.copyMetrics(out, md, nil)
	return out
}

// CopyResource overwrites dst with src while redacting and depth-capping its
// attributes in a single bounded pass, without calling OnRedact. When r is nil
// or a no-op, it falls back to src.CopyTo(dst). If dst aliases src (dst == src),
// dst is redacted and depth-capped in place; dst must not otherwise overlap src.
// Callers typically pass a fresh dst (from AppendEmpty or New*).
func (r *Redactor) CopyResource(dst, src pcommon.Resource) {
	if r.isNoOp() {
		if dst == src {
			return
		}
		src.CopyTo(dst)
		return
	}
	r.copyResource(dst, src, nil)
}

// CopyScope overwrites dst with src while redacting and depth-capping its
// attributes in a single bounded pass, without calling OnRedact. When r is nil
// or a no-op, it falls back to src.CopyTo(dst). If dst aliases src (dst == src),
// dst is redacted and depth-capped in place; dst must not otherwise overlap src.
// Callers typically pass a fresh dst (from AppendEmpty or New*).
func (r *Redactor) CopyScope(dst, src pcommon.InstrumentationScope) {
	if r.isNoOp() {
		if dst == src {
			return
		}
		src.CopyTo(dst)
		return
	}
	r.copyScope(dst, src, nil)
}

// CopyMap overwrites dst with src while redacting and depth-capping entries in
// a single bounded pass, without calling OnRedact. When r is nil or a no-op, it
// falls back to src.CopyTo(dst). If dst aliases src (dst == src), dst is
// redacted and depth-capped in place; dst must not otherwise overlap src.
// Callers typically pass a fresh dst.
func (r *Redactor) CopyMap(dst, src pcommon.Map) {
	if r.isNoOp() {
		if dst == src {
			return
		}
		src.CopyTo(dst)
		return
	}
	r.copyMapRedacted(dst, src, 1, true, nil)
}

// CopySpan overwrites dst with src while scrubbing span name, status message,
// and event names and redacting and depth-capping span, event, and link
// attributes in a single bounded pass, without calling OnRedact. When r is nil
// or a no-op, it falls back to src.CopyTo(dst). If dst aliases src (dst == src),
// dst is redacted and depth-capped in place; dst must not otherwise overlap src.
// Callers typically pass a fresh dst (from AppendEmpty or NewSpan).
func (r *Redactor) CopySpan(dst, src ptrace.Span) {
	if r.isNoOp() {
		if dst == src {
			return
		}
		src.CopyTo(dst)
		return
	}
	r.copySpan(dst, src, nil)
}

// CopyLogRecord overwrites dst with src while scrubbing event name and
// severity text and redacting and depth-capping its attributes and body in a
// single bounded pass, without calling OnRedact. When r is nil or a no-op, it
// falls back to src.CopyTo(dst). If dst aliases src (dst == src), dst is
// redacted and depth-capped in place; dst must not otherwise overlap src.
// Callers typically pass a fresh dst (from AppendEmpty or NewLogRecord).
func (r *Redactor) CopyLogRecord(dst, src plog.LogRecord) {
	if r.isNoOp() {
		if dst == src {
			return
		}
		src.CopyTo(dst)
		return
	}
	r.copyLogRecord(dst, src, nil)
}

// CopyNumberDataPoint overwrites dst with src while redacting and depth-capping
// data-point and exemplar attributes in a single bounded pass, without calling
// OnRedact. When r is nil or a no-op, it falls back to src.CopyTo(dst). If dst
// aliases src (dst == src), dst is redacted and depth-capped in place; dst must
// not otherwise overlap src. Callers typically pass a fresh dst (from
// AppendEmpty or NewNumberDataPoint).
func (r *Redactor) CopyNumberDataPoint(dst, src pmetric.NumberDataPoint) {
	if r.isNoOp() {
		if dst == src {
			return
		}
		src.CopyTo(dst)
		return
	}
	r.copyNumberDataPoint(dst, src, nil)
}

// CopyHistogramDataPoint is CopyNumberDataPoint for histogram data points.
func (r *Redactor) CopyHistogramDataPoint(dst, src pmetric.HistogramDataPoint) {
	if r.isNoOp() {
		if dst == src {
			return
		}
		src.CopyTo(dst)
		return
	}
	r.copyHistogramDataPoint(dst, src, nil)
}

// CopyExponentialHistogramDataPoint is CopyNumberDataPoint for exponential
// histogram data points.
func (r *Redactor) CopyExponentialHistogramDataPoint(dst, src pmetric.ExponentialHistogramDataPoint) {
	if r.isNoOp() {
		if dst == src {
			return
		}
		src.CopyTo(dst)
		return
	}
	r.copyExponentialHistogramDataPoint(dst, src, nil)
}

// CopySummaryDataPoint is CopyNumberDataPoint for summary data points.
func (r *Redactor) CopySummaryDataPoint(dst, src pmetric.SummaryDataPoint) {
	if r.isNoOp() {
		if dst == src {
			return
		}
		src.CopyTo(dst)
		return
	}
	r.copySummaryDataPoint(dst, src, nil)
}

// RedactTraces redacts td in place and returns how many keys and values were
// replaced. It does not call OnRedact: it is meant for copies the caller has
// already made, such as the single-record payload of a quarantine row, whose
// matches were counted when the batch went through Traces.
func (r *Redactor) RedactTraces(td ptrace.Traces) (keys, values int) {
	if r.isNoOp() {
		return 0, 0
	}
	var c counts
	r.walkTraces(td, true, &c)
	return c.keys, c.values
}

// RedactLogs is RedactTraces for logs.
func (r *Redactor) RedactLogs(ld plog.Logs) (keys, values int) {
	if r.isNoOp() {
		return 0, 0
	}
	var c counts
	r.walkLogs(ld, true, &c)
	return c.keys, c.values
}

// RedactMetrics is RedactTraces for metrics.
func (r *Redactor) RedactMetrics(md pmetric.Metrics) (keys, values int) {
	if r.isNoOp() {
		return 0, 0
	}
	var c counts
	r.walkMetrics(md, true, &c)
	return c.keys, c.values
}

// RedactMap redacts one attribute map in place and returns how many keys and
// values were replaced. It does not call OnRedact.
func (r *Redactor) RedactMap(m pcommon.Map) (keys, values int) {
	if r.isNoOp() {
		return 0, 0
	}
	var c counts
	r.walkMap(m, true, &c)
	return c.keys, c.values
}

// The walk functions share one traversal for the dry-run scan and the apply
// pass. With apply false they return at the first match and never touch c;
// with apply true they visit everything, replace, and count into c.

func (r *Redactor) walkTraces(td ptrace.Traces, apply bool, c *counts) (hit bool) {
	for _, rs := range td.ResourceSpans().All() {
		if r.walkMap(rs.Resource().Attributes(), apply, c) {
			if !apply {
				return true
			}
			hit = true
		}
		for _, ss := range rs.ScopeSpans().All() {
			if r.walkMap(ss.Scope().Attributes(), apply, c) {
				if !apply {
					return true
				}
				hit = true
			}
			for _, span := range ss.Spans().All() {
				if r.walkSpan(span, apply, c) {
					if !apply {
						return true
					}
					hit = true
				}
			}
		}
	}
	return hit
}

func (r *Redactor) walkSpan(span ptrace.Span, apply bool, c *counts) (hit bool) {
	if r.canScrubStrings() {
		if out, ok := r.scrubString(span.Name(), apply, c); ok {
			if !apply {
				return true
			}
			span.SetName(out)
			hit = true
		}
		if out, ok := r.scrubString(span.Status().Message(), apply, c); ok {
			if !apply {
				return true
			}
			span.Status().SetMessage(out)
			hit = true
		}
	}
	if r.walkMap(span.Attributes(), apply, c) {
		if !apply {
			return true
		}
		hit = true
	}
	for _, ev := range span.Events().All() {
		if r.canScrubStrings() {
			if out, ok := r.scrubString(ev.Name(), apply, c); ok {
				if !apply {
					return true
				}
				ev.SetName(out)
				hit = true
			}
		}
		if r.walkMap(ev.Attributes(), apply, c) {
			if !apply {
				return true
			}
			hit = true
		}
	}
	for _, ln := range span.Links().All() {
		if r.walkMap(ln.Attributes(), apply, c) {
			if !apply {
				return true
			}
			hit = true
		}
	}
	return hit
}

func (r *Redactor) walkLogs(ld plog.Logs, apply bool, c *counts) (hit bool) {
	for _, rl := range ld.ResourceLogs().All() {
		if r.walkMap(rl.Resource().Attributes(), apply, c) {
			if !apply {
				return true
			}
			hit = true
		}
		for _, sl := range rl.ScopeLogs().All() {
			if r.walkMap(sl.Scope().Attributes(), apply, c) {
				if !apply {
					return true
				}
				hit = true
			}
			for _, lr := range sl.LogRecords().All() {
				if r.walkLogRecord(lr, apply, c) {
					if !apply {
						return true
					}
					hit = true
				}
			}
		}
	}
	return hit
}

func (r *Redactor) walkLogRecord(lr plog.LogRecord, apply bool, c *counts) (hit bool) {
	if r.canScrubStrings() {
		if out, ok := r.scrubString(lr.EventName(), apply, c); ok {
			if !apply {
				return true
			}
			lr.SetEventName(out)
			hit = true
		}
		if out, ok := r.scrubString(lr.SeverityText(), apply, c); ok {
			if !apply {
				return true
			}
			lr.SetSeverityText(out)
			hit = true
		}
	}
	if r.walkMap(lr.Attributes(), apply, c) {
		if !apply {
			return true
		}
		hit = true
	}
	if r.walkValueAtDepth(lr.Body(), 1, r.logBody, apply, c) {
		if !apply {
			return true
		}
		hit = true
	}
	return hit
}

func (r *Redactor) walkMetrics(md pmetric.Metrics, apply bool, c *counts) (hit bool) {
	for _, rm := range md.ResourceMetrics().All() {
		if r.walkMap(rm.Resource().Attributes(), apply, c) {
			if !apply {
				return true
			}
			hit = true
		}
		for _, sm := range rm.ScopeMetrics().All() {
			if r.walkMap(sm.Scope().Attributes(), apply, c) {
				if !apply {
					return true
				}
				hit = true
			}
			for _, m := range sm.Metrics().All() {
				if r.walkMetric(m, apply, c) {
					if !apply {
						return true
					}
					hit = true
				}
			}
		}
	}
	return hit
}

func (r *Redactor) walkMetric(m pmetric.Metric, apply bool, c *counts) (hit bool) {
	if r.walkMap(m.Metadata(), apply, c) {
		if !apply {
			return true
		}
		hit = true
	}
	point := func(attrs pcommon.Map, exemplars pmetric.ExemplarSlice) bool {
		if r.walkMap(attrs, apply, c) {
			if !apply {
				return true
			}
			hit = true
		}
		for _, ex := range exemplars.All() {
			if r.walkMap(ex.FilteredAttributes(), apply, c) {
				if !apply {
					return true
				}
				hit = true
			}
		}
		return false
	}
	switch m.Type() {
	case pmetric.MetricTypeGauge:
		for _, dp := range m.Gauge().DataPoints().All() {
			if point(dp.Attributes(), dp.Exemplars()) {
				return true
			}
		}
	case pmetric.MetricTypeSum:
		for _, dp := range m.Sum().DataPoints().All() {
			if point(dp.Attributes(), dp.Exemplars()) {
				return true
			}
		}
	case pmetric.MetricTypeHistogram:
		for _, dp := range m.Histogram().DataPoints().All() {
			if point(dp.Attributes(), dp.Exemplars()) {
				return true
			}
		}
	case pmetric.MetricTypeExponentialHistogram:
		for _, dp := range m.ExponentialHistogram().DataPoints().All() {
			if point(dp.Attributes(), dp.Exemplars()) {
				return true
			}
		}
	case pmetric.MetricTypeSummary:
		for _, dp := range m.Summary().DataPoints().All() {
			if point(dp.Attributes(), pmetric.NewExemplarSlice()) {
				return true
			}
		}
	}
	return hit
}

// walkMap matches keys first: a blocked or pseudonymized key has its whole
// value replaced, whatever its type, so a nested map under such a key is not
// descended into. Other values are scanned for value patterns up to
// r.maxDepth().
func (r *Redactor) walkMap(m pcommon.Map, apply bool, c *counts) bool {
	return r.walkMapAtDepth(m, 1, true, apply, c)
}

func (r *Redactor) walkMapAtDepth(m pcommon.Map, valueDepth int, redactContent, apply bool, c *counts) (hit bool) {
	maxDepth := r.maxDepth()
	mask := r.maskText()
	for k, v := range m.All() {
		if redactContent {
			if action := r.actionFor(k); action != keepKey {
				if !apply {
					return true
				}
				if action == maskKey {
					v.SetStr(mask)
				} else {
					v.SetStr(r.pseudonym(v, valueDepth))
				}
				if c != nil {
					c.keys++
				}
				hit = true
				continue
			}
		}
		if valueDepth > maxDepth {
			if !apply {
				return true
			}
			v.SetStr(mask)
			if c != nil {
				c.values++
			}
			hit = true
			continue
		}
		if r.walkValueAtDepth(v, valueDepth, redactContent, apply, c) {
			if !apply {
				return true
			}
			hit = true
		}
	}
	return hit
}

func (r *Redactor) scrubString(s string, apply bool, c *counts) (string, bool) {
	if s == "" {
		return "", false
	}
	if r.parseJSONStrings && r.hasContentRules() {
		if out, ok, handled := r.scrubJSON(s, apply, c); handled {
			return out, ok
		}
	}
	return r.scrubStringRegex(s, apply, c)
}

func (r *Redactor) jsonMaskText() string {
	if r != nil && r.jsonMask != "" {
		return r.jsonMask
	}
	return encodeJSONString(r.maskText())
}

func (r *Redactor) hasValuePrefix(s string) bool {
	if len(r.valuePrefixes) == 0 {
		return true
	}
	for _, pre := range r.valuePrefixes {
		if strings.Contains(s, pre) {
			return true
		}
	}
	return false
}

func (r *Redactor) valuePatternMatches(s string) bool {
	if r.valuePattern == nil || s == "" || !r.hasValuePrefix(s) {
		return false
	}
	return r.valuePattern.MatchString(s)
}

func (r *Redactor) findValuePatternMatchesBounded(s string, arena *jsonParseArena) ([][]int, bool) {
	return r.findValuePatternMatchesBoundedWithCredit(s, arena, 0)
}

// findValuePatternMatchesBoundedWithCredit runs a bounded FindAllStringIndex
// scan on s, crediting precharged bytes (already reserved from arena for an
// earlier probe on the same leaf) against the conservative jsonMatchAllocBytes
// per-match charge so fallback rescans do not double-charge arena budget.
func (r *Redactor) findValuePatternMatchesBoundedWithCredit(s string, arena *jsonParseArena, precharged int) ([][]int, bool) {
	if r.valuePattern == nil || s == "" || !r.hasValuePrefix(s) {
		return nil, false
	}
	if arena == nil || arena.maxAllocBytes <= 0 {
		return r.valuePattern.FindAllStringIndex(s, -1), false
	}
	if arena.exhausted {
		return nil, true
	}
	if precharged < 0 {
		precharged = 0
	}
	if precharged > arena.allocBytes {
		precharged = arena.allocBytes
	}
	avail := arena.remainingAlloc() + precharged
	maxMatches := avail / jsonMatchAllocBytes
	if maxMatches <= 0 {
		if r.valuePattern.MatchString(s) {
			arena.exhausted = true
			return nil, true
		}
		return nil, false
	}
	matches := r.valuePattern.FindAllStringIndex(s, maxMatches+1)
	if len(matches) > maxMatches {
		arena.exhausted = true
		return nil, true
	}
	if len(matches) > 0 {
		extra := len(matches)*jsonMatchAllocBytes - precharged
		if extra > 0 && !arena.reserveAlloc(extra) {
			return nil, true
		}
	}
	return matches, false
}

// analyzeRegexAssertions parses expr once to classify zero-width assertions:
// anchorFree reports that expr contains no zero-width assertions at all, while
// noWordBoundary reports that expr contains no \b or \B word-boundary ops.
func analyzeRegexAssertions(expr string) (anchorFree, noWordBoundary bool) {
	parsed, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return false, false
	}
	hasAnchor, hasWordBoundary := regexAssertions(parsed)
	return !hasAnchor && !hasWordBoundary, !hasWordBoundary
}

func regexAssertions(re *syntax.Regexp) (hasAnchor, hasWordBoundary bool) {
	switch re.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		hasAnchor = true
	case syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		hasWordBoundary = true
	}
	for _, sub := range re.Sub {
		a, wb := regexAssertions(sub)
		hasAnchor = hasAnchor || a
		hasWordBoundary = hasWordBoundary || wb
		if hasAnchor && hasWordBoundary {
			return true, true
		}
	}
	return hasAnchor, hasWordBoundary
}

func (r *Redactor) scrubStringRegex(s string, apply bool, c *counts) (string, bool) {
	if !r.valuePatternMatches(s) {
		return "", false
	}
	if !apply {
		return "", true
	}
	// Literal replacement: a mask such as "$1" must not expand.
	out := r.valuePattern.ReplaceAllLiteralString(s, r.maskText())
	if out == s {
		return "", false
	}
	if c != nil {
		c.values++
	}
	return out, true
}

// scrubStringRegexMatches runs value-pattern scrubbing on s and, when
// needMatches is true and apply is true, returns the non-overlapping match
// intervals in s for Pass B/C coverage sweeps. Single-match leaves use
// FindStringIndex (16 B arena charge) instead of FindAllStringIndex (128 B per
// match) and reuse r.maskText() on full-string matches; anchor-free non-empty
// multi-match leaves continue scanning from the first match's end, while
// anchored or empty-matching leaves whose first match does not end s fall back
// to a bounded FindAllStringIndex rescan of s (reserving 16 B up front and
// crediting it against the conservative 128 B/match rescan charge, which covers
// both allocations). matched reports whether r.valuePattern matched s even when
// replacement was idempotent (out == s), so JSON coverage sweeps preserve
// surrounding text. When arena is non-nil, match slices and rewritten output
// are charged against arena's allocation budget and fail closed on overflow.
func (r *Redactor) scrubStringRegexMatches(s string, apply, needMatches bool, c *counts, arena *jsonParseArena) (out string, changed, matched bool, matches jsonRegexMatches, budgetExceeded bool) {
	if !apply {
		if !r.valuePatternMatches(s) {
			return "", false, false, jsonRegexMatches{}, false
		}
		return "", true, true, jsonRegexMatches{}, false
	}
	if !needMatches && arena == nil {
		if !r.valuePatternMatches(s) {
			return "", false, false, jsonRegexMatches{}, false
		}
		out = r.valuePattern.ReplaceAllLiteralString(s, r.maskText())
		if out == s {
			return "", false, true, jsonRegexMatches{}, false
		}
		if c != nil {
			c.values++
		}
		return out, true, true, jsonRegexMatches{}, false
	}
	if r.valuePattern == nil || s == "" || !r.hasValuePrefix(s) {
		return "", false, false, jsonRegexMatches{}, false
	}
	if arena != nil && arena.remainingAlloc() < jsonSingleMatchAllocBytes {
		if r.valuePattern.MatchString(s) {
			arena.exhausted = true
			return "", true, true, jsonRegexMatches{}, true
		}
		return "", false, false, jsonRegexMatches{}, false
	}
	loc := r.valuePattern.FindStringIndex(s)
	if loc == nil {
		return "", false, false, jsonRegexMatches{}, false
	}
	if arena != nil && !arena.reserveAlloc(jsonSingleMatchAllocBytes) {
		return "", true, true, jsonRegexMatches{}, true
	}
	nonEmpty := loc[1] > loc[0]
	anchorFreeNonEmpty := nonEmpty && r.valuePatternAnchorFree && !r.valuePatternMatchesEmpty
	if nonEmpty && (loc[1] == len(s) || (anchorFreeNonEmpty && !r.valuePatternMatches(s[loc[1]:]))) {
		if needMatches {
			matches = jsonRegexMatches{
				single:    intRange{lo: int32(loc[0]), hi: int32(loc[1])},
				hasSingle: true,
			}
		}
		mask := r.maskText()
		if loc[0] == 0 && loc[1] == len(s) {
			if mask == s {
				return "", false, true, matches, false
			}
			if c != nil {
				c.values++
			}
			return mask, true, true, matches, false
		}
		outLen := len(s) - (loc[1] - loc[0]) + len(mask)
		if arena != nil && !arena.reserveAlloc(outLen) {
			return "", true, true, jsonRegexMatches{}, true
		}
		var b strings.Builder
		if outLen > 0 {
			b.Grow(outLen)
		}
		b.WriteString(s[:loc[0]])
		b.WriteString(mask)
		b.WriteString(s[loc[1]:])
		out = b.String()
		if out == s {
			return "", false, true, matches, false
		}
		if c != nil {
			c.values++
		}
		return out, true, true, matches, false
	}
	var rawMatches [][]int
	var exceeded bool
	if anchorFreeNonEmpty {
		var suffix [][]int
		suffix, exceeded = r.findValuePatternMatchesBounded(s[loc[1]:], arena)
		if exceeded {
			return "", true, true, jsonRegexMatches{}, true
		}
		for i := range suffix {
			suffix[i][0] += loc[1]
			suffix[i][1] += loc[1]
		}
		if cap(suffix) > len(suffix) {
			suffix = append(suffix, nil)
			copy(suffix[1:], suffix)
			suffix[0] = loc
			rawMatches = suffix
		} else {
			rawMatches = make([][]int, len(suffix)+1)
			rawMatches[0] = loc
			copy(rawMatches[1:], suffix)
		}
	} else {
		rawMatches, exceeded = r.findValuePatternMatchesBoundedWithCredit(s, arena, jsonSingleMatchAllocBytes)
		if exceeded {
			return "", true, true, jsonRegexMatches{}, true
		}
		if len(rawMatches) == 0 {
			return "", false, false, jsonRegexMatches{}, false
		}
	}
	mask := r.maskText()
	matchedBytes := 0
	for _, m := range rawMatches {
		matchedBytes += m[1] - m[0]
	}
	outLen := len(s) - matchedBytes + len(rawMatches)*len(mask)
	if arena != nil && !arena.reserveAlloc(outLen) {
		return "", true, true, jsonRegexMatches{}, true
	}
	var b strings.Builder
	if outLen > 0 {
		b.Grow(outLen)
	}
	pos := 0
	for _, m := range rawMatches {
		b.WriteString(s[pos:m[0]])
		b.WriteString(mask)
		pos = m[1]
	}
	b.WriteString(s[pos:])
	out = b.String()
	if needMatches {
		matches = jsonRegexMatches{multi: rawMatches}
	}
	if out == s {
		return "", false, true, matches, false
	}
	if c != nil {
		c.values++
	}
	return out, true, true, matches, false
}

func (r *Redactor) walkValueAtDepth(v pcommon.Value, depth int, redactContent, apply bool, c *counts) (hit bool) {
	if depth > r.maxDepth() {
		if !apply {
			return true
		}
		v.SetStr(r.maskText())
		if c != nil {
			c.values++
		}
		return true
	}
	switch v.Type() {
	case pcommon.ValueTypeStr:
		if !redactContent {
			return false
		}
		if out, ok := r.scrubString(v.Str(), apply, c); ok {
			if !apply {
				return true
			}
			v.SetStr(out)
			return true
		}
		return false
	case pcommon.ValueTypeMap:
		return r.walkMapAtDepth(v.Map(), depth+1, redactContent, apply, c)
	case pcommon.ValueTypeSlice:
		for _, el := range v.Slice().All() {
			if r.walkValueAtDepth(el, depth+1, redactContent, apply, c) {
				if !apply {
					return true
				}
				hit = true
			}
		}
		return hit
	}
	// Ints, doubles, bools, bytes, and empty values are never scanned: byte
	// payloads are opaque and the others cannot carry a secret string.
	return false
}

// Single-pass depth-bounded copy-and-redact helpers. Unlike pdata's recursive
// CopyTo, these stop at r.maxDepth()+1 and mask blocked keys and over-depth
// subtrees without recursing into or copying deeper nodes.

func (r *Redactor) copyTraces(dst, src ptrace.Traces, c *counts) {
	srcRS := src.ResourceSpans()
	dstRS := dst.ResourceSpans()
	dstRS.EnsureCapacity(srcRS.Len())
	for _, rs := range srcRS.All() {
		drs := dstRS.AppendEmpty()
		r.copyResource(drs.Resource(), rs.Resource(), c)
		drs.SetSchemaUrl(rs.SchemaUrl())
		srcSS := rs.ScopeSpans()
		dstSS := drs.ScopeSpans()
		dstSS.EnsureCapacity(srcSS.Len())
		for _, ss := range srcSS.All() {
			dss := dstSS.AppendEmpty()
			r.copyScope(dss.Scope(), ss.Scope(), c)
			dss.SetSchemaUrl(ss.SchemaUrl())
			srcSpans := ss.Spans()
			dstSpans := dss.Spans()
			dstSpans.EnsureCapacity(srcSpans.Len())
			for _, sp := range srcSpans.All() {
				r.copySpan(dstSpans.AppendEmpty(), sp, c)
			}
		}
	}
}

func (r *Redactor) copyLogs(dst, src plog.Logs, c *counts) {
	srcRL := src.ResourceLogs()
	dstRL := dst.ResourceLogs()
	dstRL.EnsureCapacity(srcRL.Len())
	for _, rl := range srcRL.All() {
		drl := dstRL.AppendEmpty()
		r.copyResource(drl.Resource(), rl.Resource(), c)
		drl.SetSchemaUrl(rl.SchemaUrl())
		srcSL := rl.ScopeLogs()
		dstSL := drl.ScopeLogs()
		dstSL.EnsureCapacity(srcSL.Len())
		for _, sl := range srcSL.All() {
			dsl := dstSL.AppendEmpty()
			r.copyScope(dsl.Scope(), sl.Scope(), c)
			dsl.SetSchemaUrl(sl.SchemaUrl())
			srcLRs := sl.LogRecords()
			dstLRs := dsl.LogRecords()
			dstLRs.EnsureCapacity(srcLRs.Len())
			for _, lr := range srcLRs.All() {
				r.copyLogRecord(dstLRs.AppendEmpty(), lr, c)
			}
		}
	}
}

func (r *Redactor) copyMetrics(dst, src pmetric.Metrics, c *counts) {
	srcRM := src.ResourceMetrics()
	dstRM := dst.ResourceMetrics()
	dstRM.EnsureCapacity(srcRM.Len())
	for _, rm := range srcRM.All() {
		drm := dstRM.AppendEmpty()
		r.copyResource(drm.Resource(), rm.Resource(), c)
		drm.SetSchemaUrl(rm.SchemaUrl())
		srcSM := rm.ScopeMetrics()
		dstSM := drm.ScopeMetrics()
		dstSM.EnsureCapacity(srcSM.Len())
		for _, sm := range srcSM.All() {
			dsm := dstSM.AppendEmpty()
			r.copyScope(dsm.Scope(), sm.Scope(), c)
			dsm.SetSchemaUrl(sm.SchemaUrl())
			srcMs := sm.Metrics()
			dstMs := dsm.Metrics()
			dstMs.EnsureCapacity(srcMs.Len())
			for _, m := range srcMs.All() {
				r.copyMetric(dstMs.AppendEmpty(), m, c)
			}
		}
	}
}

func (r *Redactor) copyResource(dst, src pcommon.Resource, c *counts) {
	if dst == src {
		r.walkMap(dst.Attributes(), true, c)
		return
	}
	dst.SetDroppedAttributesCount(src.DroppedAttributesCount())
	r.copyMapRedacted(dst.Attributes(), src.Attributes(), 1, true, c)
	entity.ResourceEntityRefs(src).CopyTo(entity.ResourceEntityRefs(dst))
}

func (r *Redactor) copyScope(dst, src pcommon.InstrumentationScope, c *counts) {
	if dst == src {
		r.walkMap(dst.Attributes(), true, c)
		return
	}
	dst.SetName(src.Name())
	dst.SetVersion(src.Version())
	dst.SetDroppedAttributesCount(src.DroppedAttributesCount())
	r.copyMapRedacted(dst.Attributes(), src.Attributes(), 1, true, c)
}

func (r *Redactor) copySpan(dst, src ptrace.Span, c *counts) {
	if dst == src {
		r.walkSpan(dst, true, c)
		return
	}
	dst.SetTraceID(src.TraceID())
	dst.SetSpanID(src.SpanID())
	dst.TraceState().FromRaw(src.TraceState().AsRaw())
	dst.SetParentSpanID(src.ParentSpanID())
	dst.SetFlags(src.Flags())
	if out, ok := r.scrubString(src.Name(), true, c); ok {
		dst.SetName(out)
	} else {
		dst.SetName(src.Name())
	}
	dst.SetKind(src.Kind())
	dst.SetStartTimestamp(src.StartTimestamp())
	dst.SetEndTimestamp(src.EndTimestamp())
	r.copyMapRedacted(dst.Attributes(), src.Attributes(), 1, true, c)
	dst.SetDroppedAttributesCount(src.DroppedAttributesCount())
	srcEvents := src.Events()
	dstEvents := dst.Events()
	if dstEvents.Len() > 0 {
		dstEvents.RemoveIf(func(ptrace.SpanEvent) bool { return true })
	}
	dstEvents.EnsureCapacity(srcEvents.Len())
	for _, ev := range srcEvents.All() {
		dev := dstEvents.AppendEmpty()
		dev.SetTimestamp(ev.Timestamp())
		if out, ok := r.scrubString(ev.Name(), true, c); ok {
			dev.SetName(out)
		} else {
			dev.SetName(ev.Name())
		}
		r.copyMapRedacted(dev.Attributes(), ev.Attributes(), 1, true, c)
		dev.SetDroppedAttributesCount(ev.DroppedAttributesCount())
	}
	dst.SetDroppedEventsCount(src.DroppedEventsCount())
	srcLinks := src.Links()
	dstLinks := dst.Links()
	if dstLinks.Len() > 0 {
		dstLinks.RemoveIf(func(ptrace.SpanLink) bool { return true })
	}
	dstLinks.EnsureCapacity(srcLinks.Len())
	for _, ln := range srcLinks.All() {
		dln := dstLinks.AppendEmpty()
		dln.SetTraceID(ln.TraceID())
		dln.SetSpanID(ln.SpanID())
		dln.TraceState().FromRaw(ln.TraceState().AsRaw())
		r.copyMapRedacted(dln.Attributes(), ln.Attributes(), 1, true, c)
		dln.SetDroppedAttributesCount(ln.DroppedAttributesCount())
		dln.SetFlags(ln.Flags())
	}
	dst.SetDroppedLinksCount(src.DroppedLinksCount())
	src.Status().CopyTo(dst.Status())
	if out, ok := r.scrubString(src.Status().Message(), true, c); ok {
		dst.Status().SetMessage(out)
	}
}

func (r *Redactor) copyLogRecord(dst, src plog.LogRecord, c *counts) {
	if dst == src {
		r.walkLogRecord(dst, true, c)
		return
	}
	dst.SetTimestamp(src.Timestamp())
	dst.SetObservedTimestamp(src.ObservedTimestamp())
	dst.SetSeverityNumber(src.SeverityNumber())
	if out, ok := r.scrubString(src.SeverityText(), true, c); ok {
		dst.SetSeverityText(out)
	} else {
		dst.SetSeverityText(src.SeverityText())
	}
	if dst.Body().Type() != pcommon.ValueTypeEmpty {
		pcommon.NewValueEmpty().CopyTo(dst.Body())
	}
	r.copyValueRedacted(dst.Body(), src.Body(), 1, r.logBody, c)
	r.copyMapRedacted(dst.Attributes(), src.Attributes(), 1, true, c)
	dst.SetDroppedAttributesCount(src.DroppedAttributesCount())
	dst.SetFlags(src.Flags())
	dst.SetTraceID(src.TraceID())
	dst.SetSpanID(src.SpanID())
	if out, ok := r.scrubString(src.EventName(), true, c); ok {
		dst.SetEventName(out)
	} else {
		dst.SetEventName(src.EventName())
	}
}

func (r *Redactor) copyMetric(dst, src pmetric.Metric, c *counts) {
	dst.SetName(src.Name())
	dst.SetDescription(src.Description())
	dst.SetUnit(src.Unit())
	r.copyMapRedacted(dst.Metadata(), src.Metadata(), 1, true, c)
	switch src.Type() {
	case pmetric.MetricTypeGauge:
		srcDPs := src.Gauge().DataPoints()
		dstDPs := dst.SetEmptyGauge().DataPoints()
		dstDPs.EnsureCapacity(srcDPs.Len())
		for _, dp := range srcDPs.All() {
			r.copyNumberDataPoint(dstDPs.AppendEmpty(), dp, c)
		}
	case pmetric.MetricTypeSum:
		ss := src.Sum()
		ds := dst.SetEmptySum()
		ds.SetAggregationTemporality(ss.AggregationTemporality())
		ds.SetIsMonotonic(ss.IsMonotonic())
		srcDPs := ss.DataPoints()
		dstDPs := ds.DataPoints()
		dstDPs.EnsureCapacity(srcDPs.Len())
		for _, dp := range srcDPs.All() {
			r.copyNumberDataPoint(dstDPs.AppendEmpty(), dp, c)
		}
	case pmetric.MetricTypeHistogram:
		sh := src.Histogram()
		dh := dst.SetEmptyHistogram()
		dh.SetAggregationTemporality(sh.AggregationTemporality())
		srcDPs := sh.DataPoints()
		dstDPs := dh.DataPoints()
		dstDPs.EnsureCapacity(srcDPs.Len())
		for _, dp := range srcDPs.All() {
			r.copyHistogramDataPoint(dstDPs.AppendEmpty(), dp, c)
		}
	case pmetric.MetricTypeExponentialHistogram:
		seh := src.ExponentialHistogram()
		deh := dst.SetEmptyExponentialHistogram()
		deh.SetAggregationTemporality(seh.AggregationTemporality())
		srcDPs := seh.DataPoints()
		dstDPs := deh.DataPoints()
		dstDPs.EnsureCapacity(srcDPs.Len())
		for _, dp := range srcDPs.All() {
			r.copyExponentialHistogramDataPoint(dstDPs.AppendEmpty(), dp, c)
		}
	case pmetric.MetricTypeSummary:
		srcDPs := src.Summary().DataPoints()
		dstDPs := dst.SetEmptySummary().DataPoints()
		dstDPs.EnsureCapacity(srcDPs.Len())
		for _, dp := range srcDPs.All() {
			r.copySummaryDataPoint(dstDPs.AppendEmpty(), dp, c)
		}
	}
}

func (r *Redactor) copyExemplars(dst, src pmetric.ExemplarSlice, c *counts) {
	if dst.Len() > 0 {
		dst.RemoveIf(func(pmetric.Exemplar) bool { return true })
	}
	dst.EnsureCapacity(src.Len())
	for _, ex := range src.All() {
		dex := dst.AppendEmpty()
		r.copyMapRedacted(dex.FilteredAttributes(), ex.FilteredAttributes(), 1, true, c)
		dex.SetTimestamp(ex.Timestamp())
		switch ex.ValueType() {
		case pmetric.ExemplarValueTypeInt:
			dex.SetIntValue(ex.IntValue())
		case pmetric.ExemplarValueTypeDouble:
			dex.SetDoubleValue(ex.DoubleValue())
		}
		dex.SetTraceID(ex.TraceID())
		dex.SetSpanID(ex.SpanID())
	}
}

func (r *Redactor) copyNumberDataPoint(dst, src pmetric.NumberDataPoint, c *counts) {
	if dst == src {
		r.walkMap(dst.Attributes(), true, c)
		for _, ex := range dst.Exemplars().All() {
			r.walkMap(ex.FilteredAttributes(), true, c)
		}
		return
	}
	if src.ValueType() == pmetric.NumberDataPointValueTypeEmpty && dst.ValueType() != pmetric.NumberDataPointValueTypeEmpty {
		pmetric.NewNumberDataPoint().CopyTo(dst)
	}
	r.copyMapRedacted(dst.Attributes(), src.Attributes(), 1, true, c)
	dst.SetStartTimestamp(src.StartTimestamp())
	dst.SetTimestamp(src.Timestamp())
	switch src.ValueType() {
	case pmetric.NumberDataPointValueTypeInt:
		dst.SetIntValue(src.IntValue())
	case pmetric.NumberDataPointValueTypeDouble:
		dst.SetDoubleValue(src.DoubleValue())
	}
	r.copyExemplars(dst.Exemplars(), src.Exemplars(), c)
	dst.SetFlags(src.Flags())
}

func (r *Redactor) copyHistogramDataPoint(dst, src pmetric.HistogramDataPoint, c *counts) {
	if dst == src {
		r.walkMap(dst.Attributes(), true, c)
		for _, ex := range dst.Exemplars().All() {
			r.walkMap(ex.FilteredAttributes(), true, c)
		}
		return
	}
	r.copyMapRedacted(dst.Attributes(), src.Attributes(), 1, true, c)
	dst.SetStartTimestamp(src.StartTimestamp())
	dst.SetTimestamp(src.Timestamp())
	dst.SetCount(src.Count())
	if src.HasSum() {
		dst.SetSum(src.Sum())
	} else {
		dst.RemoveSum()
	}
	src.BucketCounts().CopyTo(dst.BucketCounts())
	src.ExplicitBounds().CopyTo(dst.ExplicitBounds())
	r.copyExemplars(dst.Exemplars(), src.Exemplars(), c)
	dst.SetFlags(src.Flags())
	if src.HasMin() {
		dst.SetMin(src.Min())
	} else {
		dst.RemoveMin()
	}
	if src.HasMax() {
		dst.SetMax(src.Max())
	} else {
		dst.RemoveMax()
	}
}

func (r *Redactor) copyExponentialHistogramDataPoint(dst, src pmetric.ExponentialHistogramDataPoint, c *counts) {
	if dst == src {
		r.walkMap(dst.Attributes(), true, c)
		for _, ex := range dst.Exemplars().All() {
			r.walkMap(ex.FilteredAttributes(), true, c)
		}
		return
	}
	r.copyMapRedacted(dst.Attributes(), src.Attributes(), 1, true, c)
	dst.SetStartTimestamp(src.StartTimestamp())
	dst.SetTimestamp(src.Timestamp())
	dst.SetCount(src.Count())
	if src.HasSum() {
		dst.SetSum(src.Sum())
	} else {
		dst.RemoveSum()
	}
	dst.SetScale(src.Scale())
	dst.SetZeroCount(src.ZeroCount())
	src.Positive().CopyTo(dst.Positive())
	src.Negative().CopyTo(dst.Negative())
	dst.SetFlags(src.Flags())
	r.copyExemplars(dst.Exemplars(), src.Exemplars(), c)
	if src.HasMin() {
		dst.SetMin(src.Min())
	} else {
		dst.RemoveMin()
	}
	if src.HasMax() {
		dst.SetMax(src.Max())
	} else {
		dst.RemoveMax()
	}
	dst.SetZeroThreshold(src.ZeroThreshold())
}

func (r *Redactor) copySummaryDataPoint(dst, src pmetric.SummaryDataPoint, c *counts) {
	if dst == src {
		r.walkMap(dst.Attributes(), true, c)
		return
	}
	r.copyMapRedacted(dst.Attributes(), src.Attributes(), 1, true, c)
	dst.SetStartTimestamp(src.StartTimestamp())
	dst.SetTimestamp(src.Timestamp())
	dst.SetCount(src.Count())
	dst.SetSum(src.Sum())
	src.QuantileValues().CopyTo(dst.QuantileValues())
	dst.SetFlags(src.Flags())
}

func (r *Redactor) mapWithinDepth(m pcommon.Map, valueDepth, maxDepth int) bool {
	if valueDepth > maxDepth {
		return m.Len() == 0
	}
	for _, v := range m.All() {
		if !r.valueWithinDepth(v, valueDepth, maxDepth) {
			return false
		}
	}
	return true
}

func (r *Redactor) valueWithinDepth(v pcommon.Value, depth, maxDepth int) bool {
	if depth > maxDepth {
		return false
	}
	switch v.Type() {
	case pcommon.ValueTypeMap:
		return r.mapWithinDepth(v.Map(), depth+1, maxDepth)
	case pcommon.ValueTypeSlice:
		for _, el := range v.Slice().All() {
			if !r.valueWithinDepth(el, depth+1, maxDepth) {
				return false
			}
		}
	}
	return true
}

func (r *Redactor) copyMapRedacted(dst, src pcommon.Map, valueDepth int, redactContent bool, c *counts) {
	if dst == src {
		r.walkMapAtDepth(dst, valueDepth, redactContent, true, c)
		return
	}
	if src.Len() == 0 {
		if dst.Len() > 0 {
			dst.Clear()
		}
		return
	}
	maxDepth := r.maxDepth()
	if r.mapWithinDepth(src, valueDepth, maxDepth) {
		src.CopyTo(dst)
		if redactContent && r.hasContentRules() {
			r.walkMapAtDepth(dst, valueDepth, true, true, c)
		}
		return
	}
	mask := r.maskText()
	if dst.Len() > 0 {
		dst.Clear()
	}
	dst.EnsureCapacity(src.Len())
	for k, v := range src.All() {
		dv, loaded := dst.GetOrPutEmpty(k)
		if loaded {
			continue
		}
		if redactContent {
			if action := r.actionFor(k); action != keepKey {
				if action == maskKey {
					dv.SetStr(mask)
				} else {
					dv.SetStr(r.pseudonym(v, valueDepth))
				}
				if c != nil {
					c.keys++
				}
				continue
			}
		}
		if valueDepth > maxDepth {
			dv.SetStr(mask)
			if c != nil {
				c.values++
			}
			continue
		}
		r.copyValueRedacted(dv, v, valueDepth, redactContent, c)
	}
}

func (r *Redactor) copyValueRedacted(dst, src pcommon.Value, depth int, redactContent bool, c *counts) {
	maxDepth := r.maxDepth()
	if depth > maxDepth {
		dst.SetStr(r.maskText())
		if c != nil {
			c.values++
		}
		return
	}
	switch src.Type() {
	case pcommon.ValueTypeEmpty:
		// dst is already empty.
	case pcommon.ValueTypeStr:
		s := src.Str()
		if redactContent {
			if out, ok := r.scrubString(s, true, c); ok {
				dst.SetStr(out)
				return
			}
		}
		dst.SetStr(s)
	case pcommon.ValueTypeInt:
		dst.SetInt(src.Int())
	case pcommon.ValueTypeDouble:
		dst.SetDouble(src.Double())
	case pcommon.ValueTypeBool:
		dst.SetBool(src.Bool())
	case pcommon.ValueTypeBytes:
		dst.SetEmptyBytes().FromRaw(src.Bytes().AsRaw())
	case pcommon.ValueTypeMap:
		r.copyMapRedacted(dst.SetEmptyMap(), src.Map(), depth+1, redactContent, c)
	case pcommon.ValueTypeSlice:
		if r.valueWithinDepth(src, depth, maxDepth) {
			src.CopyTo(dst)
			if redactContent && r.hasContentRules() {
				r.walkValueAtDepth(dst, depth, true, true, c)
			}
			return
		}
		srcSlice := src.Slice()
		dstSlice := dst.SetEmptySlice()
		dstSlice.EnsureCapacity(srcSlice.Len())
		for _, el := range srcSlice.All() {
			r.copyValueRedacted(dstSlice.AppendEmpty(), el, depth+1, redactContent, c)
		}
	}
}
