// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/otlpjson"
)

// fuzzSecretPatterns open every FuzzRedact rule set, ahead of any fuzzed
// pattern. Each matches the whole of one of fuzzKnownSecrets when that secret
// stands on a line of its own, which is how FuzzRedact plants it: none
// matches a line break, none is anchored, none matches the empty string, and
// none can match inside or across one of fuzzMasks. Text next to a secret can
// still end a match early: in "Bearer Bearer eyJ…" the bearer pattern matches
// "Bearer Bearer" and leaves the token in cleartext.
var fuzzSecretPatterns = []string{
	`sk-ant-[A-Za-z0-9_-]{8,}`,
	`Bearer [A-Za-z0-9._~+/=-]+`,
	`AIza[0-9A-Za-z_-]{35}`,
}

// fuzzSecretRE finds text that any of fuzzSecretPatterns matches. No string
// value may still contain such text once it has been redacted.
var fuzzSecretRE = regexp.MustCompile(strings.Join(fuzzSecretPatterns, "|"))

// fuzzKnownSecrets are the credentials FuzzRedact plants into its inputs: a
// provider API key, a bearer JWT, and a cloud API key. They are assembled from
// pieces so that secret scanners do not mistake this file for a leak.
var fuzzKnownSecrets = []string{
	"sk-ant-" + "api03-" + strings.Repeat("Fz9_q", 8),
	"Bearer " + "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJmdXp6In0.c2lnbmF0dXJl",
	"AIza" + "Sy" + strings.Repeat("Fuzz0-", 5) + "Q12",
}

// fuzzSecretPrefixes are what fuzzKnownSecrets start with. The rest of a
// secret is its body, no part of which may survive redaction.
var fuzzSecretPrefixes = []string{"sk-ant-", "Bearer ", "AIza"}

// fuzzSensitiveKeys are blocked by DefaultBlockedKeys in each spelling the
// redactor normalizes: exact names, upper case, padding, and suffix forms.
var fuzzSensitiveKeys = []string{
	"api_key", "client_secret", "authorization", "password",
	"API_KEY", " Authorization ", "http.request.header.authorization",
	"X-Api-Key", "db.password", "refresh_token",
}

// fuzzKeys is the dictionary fuzzAttrs draws keys from as an alternative to
// raw fuzz bytes, so blocked keys turn up at every depth.
var fuzzKeys = append(slices.Clone(fuzzSensitiveKeys),
	"gen_ai.prompt", "gen_ai.usage.input_tokens", "gen_ai.token.type", "note", "")

// fuzzMasks are the replacements FuzzRedact configures. "" selects
// DefaultMaskReplacement.
var fuzzMasks = []string{"", DefaultMaskReplacement, "***", "<masked>"}

const (
	// fuzzCarrierKey holds the planted secret, wrapped in fuzzed text.
	fuzzCarrierKey = "fuzz.carrier"
	// fuzzMaxDepth bounds the nesting of maps and slices fuzzAttrs builds.
	fuzzMaxDepth = 4
	// fuzzMaxEntries bounds the values fuzzAttrs builds for one map tree.
	fuzzMaxEntries = 64
	// fuzzSecretWindow is the length of the runs of a planted secret's body
	// that FuzzRedact looks for in redacted text.
	fuzzSecretWindow = 8
)

// FuzzRedact feeds arbitrary attribute trees and rule sets through the
// copy-on-write and in-place redaction of every signal. Whatever the input,
// redaction must not panic, must be deterministic, must leave its input
// untouched, must mask every blocked key, must leave no string value that
// the secret patterns still match, and must leave every log body, string or
// map, exactly as it was unless RedactLogBody is set. A planted credential
// must never survive whole. While only the fixed patterns are in force, its
// line must become exactly the mask, and no 8-byte run of its body may be
// left anywhere in the value. A fuzzed pattern may match across the line
// break in front of the credential and end inside it, after which no
// pattern matches the rest, so those two checks wait for the fixed rules.
//
// raw is an opcode stream for fuzzAttrs. carrier is arbitrary text, line
// breaks removed, that wraps the planted secret and also appears as a value.
// customKey and customPattern are an operator's extra blocked key and value
// pattern. sel picks the planted secret (sel%3), the planted sensitive key
// (sel>>2) and the mask (bits 4-5); bit 6 turns planting off and bit 7 turns
// log body redaction off.
func FuzzRedact(f *testing.F) {
	for i := range fuzzKnownSecrets {
		f.Add([]byte(nil), "", "", "", uint8(i))
	}
	// A nested map and a slice carrying blocked keys below the top level,
	// plus an int and a NaN double that must pass through untouched.
	f.Add([]byte{
		0x86, 13, // "note": map
		0x81, 1, //   "client_secret": carrier
		0xc0, 10, 5, 'h', 'e', 'l', 'l', 'o', //   "gen_ai.prompt": "hello", close
		0x07, 4, 'l', 'i', 's', 't', // "list": slice
		0x01,                      //   carrier
		0x46,                      //   map, close the slice after it
		0xc0, 2, 3, 'a', 'b', 'c', //     "authorization": "abc", close
		0x02, 3, 'n', '_', 'i', 0, 0, 0, 0, 0, 0, 0x30, 0x39, // "n_i": 12345
		0x03, 3, 'n', '_', 'd', 0x7f, 0xf8, 0, 0, 0, 0, 0, 1, // "n_d": NaN
	}, "token=", "", "", uint8(0x15))
	// An operator key and pattern on top of the defaults, with a mask that
	// differs from the default.
	f.Add([]byte{0x00, 4, 'u', 's', 'e', 'r', 6, 'S', 'S', 'N', ' ', '1', '2'}, " and ", "session.cookie_id", `\d{3}-\d{2}-\d{4}`, uint8(0x29))
	// JSON-encoded strings carrying blocked keys, nested double-encoded JSON,
	// duplicate keys, and value-pattern secrets for ParseJSONStrings coverage.
	f.Add([]byte{0x81, 13}, `{"password":"pw","inner":"{\"api_key\":\"k1\",\"a\":1,\"a\":2}","tok":"Bearer eyJabc.def.ghi"}`, "", "", uint8(0x01))
	f.Add([]byte{0x81, 13}, `[{"password":"pw"},{"a":1,"a":2}]`, "", "", uint8(0x41))
	// Superset-oracle seeds covering cross-member, container, escape-crossing,
	// anchored-prefix, and protected-key patterns.
	f.Add([]byte{0x81, 13}, "x", "", `"cards":\s*\[[^\]]*\]`, uint8(0x01))
	f.Add([]byte{0x81, 13}, "x", "", `"address":\s*\{[^}]*\}`, uint8(0x01))
	f.Add([]byte{0x81, 13}, "x", "", `https:\\/\\/secret\.example\\/\S+`, uint8(0x01))
	f.Add([]byte{0x81, 13}, "x", "", `^Bearer`, uint8(0x01))
	f.Add([]byte{0x81, 13}, "x", "", `(?i)bearer\s+[a-z0-9]+`, uint8(0x01))
	f.Add([]byte{0x81, 13}, "x", "", `(?i)token\s*[:=]\s*\w+`, uint8(0x01))
	f.Add([]byte{0x81, 13}, "x", "", `(?m)^\w{4}`, uint8(0x01))
	f.Add([]byte{0x81, 13}, "x", "", `\S{48,}`, uint8(0x01))

	f.Fuzz(func(t *testing.T, raw []byte, carrier, customKey, customPattern string, sel uint8) {
		in := fuzzRedactInput{
			raw:       raw,
			carrier:   strings.ReplaceAll(carrier, "\n", ""),
			secret:    fuzzKnownSecrets[int(sel)%len(fuzzKnownSecrets)],
			sensitive: fuzzSensitiveKeys[int(sel>>2)%len(fuzzSensitiveKeys)],
			plant:     sel&0x40 == 0,
		}

		var logsOff plog.Logs
		var tracesOff ptrace.Traces
		var hOff *fuzzRedactHarness
		for _, parseJSON := range []bool{false, true} {
			h := newFuzzRedactHarness(t, customKey, customPattern, sel, parseJSON)

			logs := fuzzSignal[plog.Logs]{
				name:    "logs",
				build:   in.logs,
				redact:  h.r.Logs,
				inPlace: h.r.RedactLogs,
				marshal: (&plog.ProtoMarshaler{}).MarshalLogs,
				maps: func(ld plog.Logs) []pcommon.Map {
					rl := ld.ResourceLogs().At(0)
					sl := rl.ScopeLogs().At(0)
					return []pcommon.Map{rl.Resource().Attributes(), sl.Scope().Attributes(), sl.LogRecords().At(0).Attributes()}
				},
			}
			out := logs.check(t, h, in)
			h.checkBodies(t, in, out)

			tdOut := fuzzSignal[ptrace.Traces]{
				name:    "traces",
				build:   in.traces,
				redact:  h.r.Traces,
				inPlace: h.r.RedactTraces,
				marshal: (&ptrace.ProtoMarshaler{}).MarshalTraces,
				maps: func(td ptrace.Traces) []pcommon.Map {
					rs := td.ResourceSpans().At(0)
					ss := rs.ScopeSpans().At(0)
					span := ss.Spans().At(0)
					return []pcommon.Map{
						rs.Resource().Attributes(), ss.Scope().Attributes(), span.Attributes(),
						span.Events().At(0).Attributes(), span.Links().At(0).Attributes(),
					}
				},
			}.check(t, h, in)
			h.checkSpanFields(t, in, tdOut)

			fuzzSignal[pmetric.Metrics]{
				name:    "metrics",
				build:   in.metrics,
				redact:  h.r.Metrics,
				inPlace: h.r.RedactMetrics,
				marshal: (&pmetric.ProtoMarshaler{}).MarshalMetrics,
				maps: func(md pmetric.Metrics) []pcommon.Map {
					rm := md.ResourceMetrics().At(0)
					sm := rm.ScopeMetrics().At(0)
					ms := sm.Metrics()
					gauge := ms.At(0).Gauge().DataPoints().At(0)
					sum := ms.At(1).Sum().DataPoints().At(0)
					hist := ms.At(2).Histogram().DataPoints().At(0)
					exp := ms.At(3).ExponentialHistogram().DataPoints().At(0)
					return []pcommon.Map{
						rm.Resource().Attributes(), sm.Scope().Attributes(), ms.At(0).Metadata(),
						gauge.Attributes(), gauge.Exemplars().At(0).FilteredAttributes(),
						sum.Attributes(), sum.Exemplars().At(0).FilteredAttributes(),
						hist.Attributes(), hist.Exemplars().At(0).FilteredAttributes(),
						exp.Attributes(), exp.Exemplars().At(0).FilteredAttributes(),
						ms.At(4).Summary().DataPoints().At(0).Attributes(),
					}
				},
			}.check(t, h, in)

			if !parseJSON {
				hOff = h
				logsOff = out
				tracesOff = tdOut
			} else {
				// Compare ParseJSONStrings=false vs ParseJSONStrings=true:
				// non-JSON strings must produce byte-identical output and any
				// valid bounded JSON string must remain valid JSON after scrubbing.
				checkParseJSONParity(t, h, in.logs(), logsOff, out)
				checkParseJSONTraceParity(t, h, in.traces(), tracesOff, tdOut)
				checkParseJSONSupersetOracle(t, hOff.r, h.r, in.carrier)
			}
		}
	})
}

// fuzzRedactHarness is the Redactor under test and what its configuration
// promises.
type fuzzRedactHarness struct {
	r         *Redactor
	mask      string
	logBody   bool
	parseJSON bool
	// idempotent is false when a fuzzed value pattern is in force: such a
	// pattern may match the mask, so a second pass may legitimately change
	// the output, and it may match across the line break in front of a
	// planted secret and end inside it, so part of the secret may survive.
	idempotent bool
	// keys and values accumulate what OnRedact reported.
	keys, values int
}

func newFuzzRedactHarness(t *testing.T, customKey, customPattern string, sel uint8, parseJSON bool) *fuzzRedactHarness {
	t.Helper()
	h := &fuzzRedactHarness{logBody: sel&0x80 == 0, parseJSON: parseJSON, idempotent: true}
	cfg := Config{
		BlockedKeys:          DefaultBlockedKeys(),
		BlockedValuePatterns: slices.Clone(fuzzSecretPatterns),
		MaskReplacement:      fuzzMasks[int(sel>>4)%len(fuzzMasks)],
		RedactLogBody:        h.logBody,
		ParseJSONStrings:     parseJSON,
		OnRedact: func(matchType string, n int) {
			switch matchType {
			case MatchKey:
				h.keys += n
			case MatchValue:
				h.values += n
			}
		},
	}
	if strings.TrimSpace(customKey) != "" {
		cfg.BlockedKeys = append(cfg.BlockedKeys, customKey)
	}
	if strings.TrimSpace(customPattern) != "" && len(customPattern) <= 64 {
		// New rejects a pattern that does not compile alone or once folded
		// into the alternation (an unterminated \Q, for one). Fall back to
		// the fixed rules then, so the rest of the input is still exercised.
		withCustom := cfg
		withCustom.BlockedValuePatterns = append(slices.Clone(cfg.BlockedValuePatterns), customPattern)
		if r, err := New(withCustom); err == nil {
			h.r, h.idempotent = r, false
		}
	}
	if h.r == nil {
		r, err := New(cfg)
		if err != nil {
			t.Fatalf("New rejected the fixed rule set: %v", err)
		}
		h.r = r
	}
	h.mask = cfg.MaskReplacement
	if h.mask == "" {
		h.mask = DefaultMaskReplacement
	}
	return h
}

// checkMap fails if a redacted map still holds a secret: a blocked key whose
// value is not the mask, at any depth, or a string value the secret patterns
// match. Planted entries must be masked as well. Keys and bytes values are
// never scanned, by design, so they are not checked.
func (h *fuzzRedactHarness) checkMap(t *testing.T, where string, in fuzzRedactInput, m pcommon.Map) {
	t.Helper()
	h.checkTree(t, where, m)
	if attrs := otlpjson.EncodePlainMap(m); !json.Valid([]byte(attrs)) {
		t.Fatalf("%s: redacted attributes no longer encode as JSON: %q", where, attrs)
	}
	if !in.plant {
		return
	}
	if v, ok := m.Get(in.sensitive); !ok || v.Str() != h.mask {
		t.Fatalf("%s: planted key %q = %q, want the mask %q", where, in.sensitive, v.AsString(), h.mask)
	}
	// A blocked fuzzCarrierKey holds nothing but the mask, as checkTree
	// has already required.
	v, _ := m.Get(fuzzCarrierKey)
	h.checkPlanted(t, where, in, v.Str(), h.idempotent && !h.r.KeyBlocked(fuzzCarrierKey))
}

// checkPlanted fails if s, the redacted form of in.planted, still holds the
// planted secret whole or holds no mask. When strict, which needs only the
// fixed patterns in force, the secret's own line must have become exactly
// the mask, and no fuzzSecretWindow-byte run of the secret's body may be
// left in s unless the carrier or the mask contains it.
func (h *fuzzRedactHarness) checkPlanted(t *testing.T, where string, in fuzzRedactInput, s string, strict bool) {
	t.Helper()
	if strings.Contains(s, in.secret) || !strings.Contains(s, h.mask) {
		t.Fatalf("%s: planted secret was not masked: %q", where, s)
	}
	if !strict {
		return
	}
	body := fuzzSecretBody(in.secret)
	explained := in.carrier + "\n" + h.mask + "\n" + in.carrier
	for i := 0; i+fuzzSecretWindow <= len(body); i++ {
		if run := body[i : i+fuzzSecretWindow]; strings.Contains(s, run) && !strings.Contains(explained, run) {
			t.Errorf("%s: %q of the planted secret survived redaction in %q", where, run, s)
			break
		}
	}
	if parts := strings.Split(s, "\n"); len(parts) != 3 || parts[1] != h.mask {
		t.Fatalf("%s: planted secret segment is not exactly the mask %q: %q", where, h.mask, s)
	}
}

// fuzzSecretBody is secret without its prefix from fuzzSecretPrefixes.
func fuzzSecretBody(secret string) string {
	for _, p := range fuzzSecretPrefixes {
		if body, ok := strings.CutPrefix(secret, p); ok {
			return body
		}
	}
	return secret
}

func (h *fuzzRedactHarness) checkTree(t *testing.T, where string, m pcommon.Map) {
	t.Helper()
	for k, v := range m.All() {
		if h.r.KeyBlocked(k) {
			if v.Type() != pcommon.ValueTypeStr || v.Str() != h.mask {
				t.Fatalf("%s: blocked key %q kept a %s value, want the mask %q", where, k, v.Type(), h.mask)
			}
			continue
		}
		h.checkValue(t, where, v)
	}
}

func (h *fuzzRedactHarness) checkValue(t *testing.T, where string, v pcommon.Value) {
	t.Helper()
	switch v.Type() {
	case pcommon.ValueTypeStr:
		if loc := fuzzSecretRE.FindStringIndex(v.Str()); loc != nil {
			t.Fatalf("%s: %q survived redaction in %q", where, v.Str()[loc[0]:loc[1]], v.Str())
		}
	case pcommon.ValueTypeMap:
		h.checkTree(t, where, v.Map())
	case pcommon.ValueTypeSlice:
		for _, el := range v.Slice().All() {
			h.checkValue(t, where, el)
		}
	}
}

// checkSpanFields checks that span.Name, span.Status.Message, and event.Name
// were scrubbed by value patterns and no planted secret survived.
func (h *fuzzRedactHarness) checkSpanFields(t *testing.T, in fuzzRedactInput, out ptrace.Traces) {
	t.Helper()
	span := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	for _, field := range []struct {
		where string
		val   string
	}{
		{"span.name", span.Name()},
		{"span.status.message", span.Status().Message()},
		{"span.events[0].name", span.Events().At(0).Name()},
	} {
		if loc := fuzzSecretRE.FindStringIndex(field.val); loc != nil {
			t.Fatalf("%s: %q survived redaction in %q", field.where, field.val[loc[0]:loc[1]], field.val)
		}
		if in.plant {
			h.checkPlanted(t, field.where, in, field.val, h.idempotent)
		}
	}
}

// checkBodies checks the bodies of the redacted log records out holds, which
// are redacted only when RedactLogBody is set. Otherwise every body, string
// or map, must still be exactly the body the record was built with.
func (h *fuzzRedactHarness) checkBodies(t *testing.T, in fuzzRedactInput, out plog.Logs) {
	t.Helper()
	got := out.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	want := in.logs().ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	if got.Len() != want.Len() {
		t.Fatalf("redaction left %d log records, want %d", got.Len(), want.Len())
	}
	for i := range want.Len() {
		where := fmt.Sprintf("log record %d body", i)
		body := got.At(i).Body()
		switch {
		case !h.logBody:
			if wantBody := want.At(i).Body(); !bytes.Equal(fuzzValueBytes(t, body), fuzzValueBytes(t, wantBody)) {
				t.Fatalf("%s changed although RedactLogBody is off: %q, want %q", where, body.AsString(), wantBody.AsString())
			}
		case body.Type() == pcommon.ValueTypeMap:
			h.checkMap(t, where, in, body.Map())
		default:
			h.checkValue(t, where, body)
			if in.plant {
				h.checkPlanted(t, where, in, body.Str(), h.idempotent)
			}
		}
	}
}

// isBoundedValidJSON reports whether s is a valid JSON object or array within
// the default ParseJSONStrings byte and depth limits using stdlib encoding/json
// as an independent oracle (not the parser under test).
func isBoundedValidJSON(s string) bool {
	if len(s) > DefaultMaxJSONParseBytes {
		return false
	}
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 {
		return false
	}
	if (trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}') &&
		(trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']') {
		return false
	}
	if !json.Valid([]byte(s)) {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				depth++
				if depth > DefaultMaxJSONParseDepth {
					return false
				}
			case '}', ']':
				depth--
			}
		}
	}
}

func checkStringParseJSONParity(t *testing.T, where, orig, off, on string) {
	t.Helper()
	if isBoundedValidJSON(orig) {
		if !json.Valid([]byte(on)) {
			t.Fatalf("%s: ParseJSONStrings=true emitted invalid JSON for valid bounded input %q: %q", where, orig, on)
		}
		return
	}
	if on != off {
		t.Fatalf("%s: non-JSON string differed between ParseJSONStrings=false (%q) and true (%q) for input %q", where, off, on, orig)
	}
}

func checkMapParseJSONParity(t *testing.T, h *fuzzRedactHarness, where string, orig, off, on pcommon.Map) {
	t.Helper()
	for k, origV := range orig.All() {
		if h.r.KeyBlocked(k) {
			continue
		}
		offV, okOff := off.Get(k)
		onV, okOn := on.Get(k)
		if !okOff || !okOn {
			continue
		}
		checkValueParseJSONParity(t, h, where+"."+k, origV, offV, onV)
	}
}

func checkValueParseJSONParity(t *testing.T, h *fuzzRedactHarness, where string, orig, off, on pcommon.Value) {
	t.Helper()
	if orig.Type() != off.Type() || orig.Type() != on.Type() {
		return
	}
	switch orig.Type() {
	case pcommon.ValueTypeStr:
		checkStringParseJSONParity(t, where, orig.Str(), off.Str(), on.Str())
	case pcommon.ValueTypeMap:
		checkMapParseJSONParity(t, h, where, orig.Map(), off.Map(), on.Map())
	case pcommon.ValueTypeSlice:
		n := min(orig.Slice().Len(), min(off.Slice().Len(), on.Slice().Len()))
		for i := range n {
			checkValueParseJSONParity(t, h, fmt.Sprintf("%s[%d]", where, i), orig.Slice().At(i), off.Slice().At(i), on.Slice().At(i))
		}
	}
}

func checkParseJSONParity(t *testing.T, h *fuzzRedactHarness, orig, off, on plog.Logs) {
	t.Helper()
	rlOrig, rlOff, rlOn := orig.ResourceLogs().At(0), off.ResourceLogs().At(0), on.ResourceLogs().At(0)
	checkMapParseJSONParity(t, h, "logs.resource", rlOrig.Resource().Attributes(), rlOff.Resource().Attributes(), rlOn.Resource().Attributes())
	slOrig, slOff, slOn := rlOrig.ScopeLogs().At(0), rlOff.ScopeLogs().At(0), rlOn.ScopeLogs().At(0)
	checkMapParseJSONParity(t, h, "logs.scope", slOrig.Scope().Attributes(), slOff.Scope().Attributes(), slOn.Scope().Attributes())
	checkMapParseJSONParity(t, h, "logs.record[0].attrs", slOrig.LogRecords().At(0).Attributes(), slOff.LogRecords().At(0).Attributes(), slOn.LogRecords().At(0).Attributes())
	if h.logBody {
		for i := range slOrig.LogRecords().Len() {
			checkValueParseJSONParity(t, h, fmt.Sprintf("logs.record[%d].body", i),
				slOrig.LogRecords().At(i).Body(), slOff.LogRecords().At(i).Body(), slOn.LogRecords().At(i).Body())
		}
	}
}

func checkParseJSONTraceParity(t *testing.T, h *fuzzRedactHarness, orig, off, on ptrace.Traces) {
	t.Helper()
	spOrig := orig.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	spOff := off.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	spOn := on.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	checkStringParseJSONParity(t, "span.name", spOrig.Name(), spOff.Name(), spOn.Name())
	checkStringParseJSONParity(t, "span.status.message", spOrig.Status().Message(), spOff.Status().Message(), spOn.Status().Message())
	checkStringParseJSONParity(t, "span.events[0].name", spOrig.Events().At(0).Name(), spOff.Events().At(0).Name(), spOn.Events().At(0).Name())
	checkMapParseJSONParity(t, h, "span.attrs", spOrig.Attributes(), spOff.Attributes(), spOn.Attributes())
}

// supersetSentinel is a unique marker token that never appears in any fuzzMasks
// entry or HMAC pseudonym, used alongside realistic synthetic token shapes to
// verify that ParseJSONStrings=true never leaks any 8-byte secret fragment that
// ParseJSONStrings=false removes.
const supersetSentinel = "SUPERSET_TOK_9f8e7d6c5b4a"

var supersetTokens = []string{
	supersetSentinel,
	"eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdXBlcnNldCJ9.c2lnbmF0dXJlOTk",
	"sk_live_" + "9f8e7d6c5b4a3210fedcba987654",
	"ghp_" + "ZxCvBnMaSdFgHjKlQwErTyUiOp1234567890",
}

func checkParseJSONSupersetOracle(t *testing.T, rOff, rOn *Redactor, carrier string) {
	t.Helper()
	if rOn.KeyBlocked("p") {
		return
	}
	safeCarrier, err := json.Marshal(carrier)
	if err != nil {
		return
	}
	carrierInner := strings.Trim(string(safeCarrier), `"`)
	jwt := supersetTokens[1]
	stripe := supersetTokens[2]
	ghp := supersetTokens[3]
	payloads := []struct {
		json   string
		secret string
	}{
		{fmt.Sprintf(`{"cards": ["%s", {"password": "x"}], "c": %s}`, supersetSentinel, safeCarrier), supersetSentinel},
		{fmt.Sprintf(`{"address": {"street": "%s", "password": "x"}, "c": %s}`, supersetSentinel, safeCarrier), supersetSentinel},
		{fmt.Sprintf(`{"user": "alice", "ssn": "%s", "password": "pw", "c": %s}`, supersetSentinel, safeCarrier), supersetSentinel},
		{fmt.Sprintf(`{"log": "{\"password\":\"pw\",\"url\":\"https:\\/\\/secret.example\\/%s\"}"}`, supersetSentinel), supersetSentinel},
		{fmt.Sprintf(`{"note": "Bearer %s %s"}`, supersetSentinel, carrierInner), supersetSentinel},
		{fmt.Sprintf(`{"note": "\u0042earer Bearer %s"}`, supersetSentinel), supersetSentinel},
		{fmt.Sprintf(`{"note": "%s Bearer %s\u0061bc"}`, carrierInner, supersetSentinel), supersetSentinel},
		{fmt.Sprintf(`{"auth": "Bearer\n%s", "msg": "refresh token:\t%s"}`, jwt, jwt), jwt},
		{fmt.Sprintf(`{"k": "key\n%s", "note": "%s"}`, stripe, carrierInner), stripe},
		{fmt.Sprintf(`{"log": "{\"auth\":\"Bearer\\n%s\",\"token\":\"%s\"}"}`, jwt, ghp), jwt},
		{fmt.Sprintf(`{"note": "x", "%s_secret": "v"}`, stripe), stripe},
	}
	mask := rOn.maskText()
	for _, tc := range payloads {
		if !isBoundedValidJSON(tc.json) {
			continue
		}
		mOff := pcommon.NewMap()
		mOff.PutStr("p", tc.json)
		rOff.RedactMap(mOff)
		offVal, _ := mOff.Get("p")

		mOn := pcommon.NewMap()
		mOn.PutStr("p", tc.json)
		rOn.RedactMap(mOn)
		onVal, _ := mOn.Get("p")

		if !json.Valid([]byte(onVal.Str())) {
			t.Fatalf("superset oracle: ParseJSONStrings=true emitted invalid JSON for %q: %q", tc.json, onVal.Str())
		}
		for i := 0; i+fuzzSecretWindow <= len(tc.secret); i++ {
			frag := tc.secret[i : i+fuzzSecretWindow]
			if strings.Contains(mask, frag) || strings.Contains(carrierInner, frag) {
				continue
			}
			if !strings.Contains(offVal.Str(), frag) && strings.Contains(onVal.Str(), frag) {
				t.Fatalf("superset oracle violated: ParseJSONStrings=false removed 8-byte fragment %q of %q (%q) but ParseJSONStrings=true leaked it (%q) for input %q",
					frag, tc.secret, offVal.Str(), onVal.Str(), tc.json)
			}
		}
	}
}

// fuzzValueBytes encodes v as a log body, so that two values compare byte
// for byte, NaN doubles included.
func fuzzValueBytes(t *testing.T, v pcommon.Value) []byte {
	t.Helper()
	ld := plog.NewLogs()
	v.CopyTo(ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body())
	b, err := (&plog.ProtoMarshaler{}).MarshalLogs(ld)
	if err != nil {
		t.Fatalf("marshaling a log body: %v", err)
	}
	return b
}

// fuzzSignal is one OTLP signal type as FuzzRedact drives it.
type fuzzSignal[T comparable] struct {
	name    string
	build   func() T
	redact  func(T) T
	inPlace func(T) (keys, values int)
	marshal func(T) ([]byte, error)
	maps    func(T) []pcommon.Map
}

// check redacts a freshly built batch and returns the result, failing if the
// copy-on-write and in-place paths disagree, if either is not deterministic or
// mutates what it must not, or if any attribute map of the result still holds
// a secret.
func (s fuzzSignal[T]) check(t *testing.T, h *fuzzRedactHarness, in fuzzRedactInput) T {
	t.Helper()
	encode := func(v T) []byte {
		t.Helper()
		b, err := s.marshal(v)
		if err != nil {
			t.Fatalf("%s: marshaling: %v", s.name, err)
		}
		return b
	}

	src := s.build()
	before := encode(src)
	h.keys, h.values = 0, 0
	out := s.redact(src)
	reportedKeys, reportedValues := h.keys, h.values
	if !bytes.Equal(encode(src), before) {
		t.Fatalf("%s: copy-on-write redaction mutated its input", s.name)
	}
	got := encode(out)

	if again := encode(s.redact(s.build())); !bytes.Equal(again, got) {
		t.Fatalf("%s: redacting the same batch twice gave different results", s.name)
	}

	cp := s.build()
	keys, values := s.inPlace(cp)
	if !bytes.Equal(encode(cp), got) {
		t.Fatalf("%s: in-place redaction disagrees with the copy-on-write result", s.name)
	}
	if keys != reportedKeys || values != reportedValues {
		t.Fatalf("%s: OnRedact reported %d keys and %d values, the in-place pass replaced %d and %d",
			s.name, reportedKeys, reportedValues, keys, values)
	}
	if out == src && (keys != 0 || values != 0) {
		t.Fatalf("%s: the scan found nothing to redact, yet the in-place pass replaced %d keys and %d values", s.name, keys, values)
	}

	for _, m := range s.maps(out) {
		h.checkMap(t, s.name, in, m)
	}

	// With only the fixed patterns, redacting a redacted batch is a no-op:
	// blocked keys already hold the mask and no pattern matches the mask.
	if h.idempotent {
		if twice := encode(s.redact(out)); !bytes.Equal(twice, got) {
			t.Fatalf("%s: redacting a redacted batch changed it", s.name)
		}
	}
	return out
}

// fuzzRedactInput is one FuzzRedact case: the fuzzed attribute tree, and
// what the harness plants into it.
type fuzzRedactInput struct {
	raw     []byte
	carrier string
	// secret is planted under fuzzCarrierKey and as a log body, wrapped in
	// carrier as planted describes.
	secret string
	// sensitive is a blocked key planted with carrier as its value.
	sensitive string
	plant     bool
}

// planted is the text that carries the secret: the secret on a line of its
// own between two copies of carrier, which has no line breaks, so that no
// fixed pattern can run from carrier into the secret or out of it.
func (in fuzzRedactInput) planted() string {
	return in.carrier + "\n" + in.secret + "\n" + in.carrier
}

// attrs builds the attribute tree raw describes and plants the secret and
// the sensitive key into it.
func (in fuzzRedactInput) attrs() pcommon.Map {
	m := pcommon.NewMap()
	(&fuzzAttrs{data: in.raw, carrier: in.carrier, budget: fuzzMaxEntries}).fill(m, 0)
	if in.plant {
		m.PutStr(fuzzCarrierKey, in.planted())
		m.PutStr(in.sensitive, in.carrier)
	}
	return m
}

// logs places the tree on the resource, the scope and two records. The
// first record carries the tree as attributes, and its body is the planted
// text when planting and a copy of the tree otherwise. The second record's
// body is always a copy of the tree, planted entries included.
func (in fuzzRedactInput) logs() plog.Logs {
	m := in.attrs()
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	m.CopyTo(rl.Resource().Attributes())
	sl := rl.ScopeLogs().AppendEmpty()
	m.CopyTo(sl.Scope().Attributes())
	lr := sl.LogRecords().AppendEmpty()
	m.CopyTo(lr.Attributes())
	if in.plant {
		lr.Body().SetStr(in.planted())
	} else {
		m.CopyTo(lr.Body().SetEmptyMap())
	}
	m.CopyTo(sl.LogRecords().AppendEmpty().Body().SetEmptyMap())
	return ld
}

// traces places the tree on the resource, the scope, a span, and the span's
// event and link, and seeds span.Name, span.Status.Message, and event.Name
// with the planted secret (or fuzzed carrier text).
func (in fuzzRedactInput) traces() ptrace.Traces {
	m := in.attrs()
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	m.CopyTo(rs.Resource().Attributes())
	ss := rs.ScopeSpans().AppendEmpty()
	m.CopyTo(ss.Scope().Attributes())
	span := ss.Spans().AppendEmpty()
	ev := span.Events().AppendEmpty()
	if in.plant {
		span.SetName(in.planted())
		span.Status().SetMessage(in.planted())
		ev.SetName(in.planted())
	} else {
		span.SetName(in.carrier)
		span.Status().SetMessage(in.carrier)
		ev.SetName(in.carrier)
	}
	m.CopyTo(span.Attributes())
	m.CopyTo(ev.Attributes())
	m.CopyTo(span.Links().AppendEmpty().Attributes())
	return td
}

// metrics places the tree on the resource, the scope, a gauge's metadata,
// a point and its exemplar of each of a gauge, a sum, a histogram and an
// exponential histogram, and a summary point, which has no exemplars.
func (in fuzzRedactInput) metrics() pmetric.Metrics {
	m := in.attrs()
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	m.CopyTo(rm.Resource().Attributes())
	sm := rm.ScopeMetrics().AppendEmpty()
	m.CopyTo(sm.Scope().Attributes())
	point := func(attrs pcommon.Map, exemplars pmetric.ExemplarSlice) {
		m.CopyTo(attrs)
		m.CopyTo(exemplars.AppendEmpty().FilteredAttributes())
	}
	gauge := sm.Metrics().AppendEmpty()
	gauge.SetName("fuzz.gauge")
	m.CopyTo(gauge.Metadata())
	dp := gauge.SetEmptyGauge().DataPoints().AppendEmpty()
	point(dp.Attributes(), dp.Exemplars())
	sum := sm.Metrics().AppendEmpty()
	sum.SetName("fuzz.sum")
	sdp := sum.SetEmptySum().DataPoints().AppendEmpty()
	point(sdp.Attributes(), sdp.Exemplars())
	hist := sm.Metrics().AppendEmpty()
	hist.SetName("fuzz.histogram")
	hdp := hist.SetEmptyHistogram().DataPoints().AppendEmpty()
	point(hdp.Attributes(), hdp.Exemplars())
	exp := sm.Metrics().AppendEmpty()
	exp.SetName("fuzz.exponential_histogram")
	edp := exp.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
	point(edp.Attributes(), edp.Exemplars())
	summary := sm.Metrics().AppendEmpty()
	summary.SetName("fuzz.summary")
	m.CopyTo(summary.SetEmptySummary().DataPoints().AppendEmpty().Attributes())
	return md
}

// fuzzAttrs grows a nested attribute tree from fuzz bytes. Each value starts
// with an opcode byte: the low three bits pick its type, bit 7 draws a map
// key from fuzzKeys instead of raw bytes, and bit 6 closes the enclosing
// nested map or slice after the value. Strings are raw bytes and need not be
// valid UTF-8.
type fuzzAttrs struct {
	data    []byte
	carrier string
	budget  int
}

func (b *fuzzAttrs) next() byte {
	if len(b.data) == 0 {
		return 0
	}
	c := b.data[0]
	b.data = b.data[1:]
	return c
}

// text consumes a length byte and then up to that many bytes.
func (b *fuzzAttrs) text() string {
	n := min(int(b.next())%32, len(b.data))
	s := string(b.data[:n])
	b.data = b.data[n:]
	return s
}

func (b *fuzzAttrs) bits() uint64 {
	var u uint64
	for range 8 {
		u = u<<8 | uint64(b.next())
	}
	return u
}

func (b *fuzzAttrs) fill(m pcommon.Map, depth int) {
	for len(b.data) > 0 && b.budget > 0 {
		b.budget--
		op := b.next()
		var k string
		if op&0x80 != 0 {
			k = fuzzKeys[int(b.next())%len(fuzzKeys)]
		} else {
			k = b.text()
		}
		b.set(m.PutEmpty(k), op, depth)
		if depth > 0 && op&0x40 != 0 {
			return
		}
	}
}

func (b *fuzzAttrs) fillSlice(s pcommon.Slice, depth int) {
	for len(b.data) > 0 && b.budget > 0 {
		b.budget--
		op := b.next()
		b.set(s.AppendEmpty(), op, depth)
		if op&0x40 != 0 {
			return
		}
	}
}

// set gives v the type and value op selects. At fuzzMaxDepth a map or slice
// opcode leaves v empty instead.
func (b *fuzzAttrs) set(v pcommon.Value, op byte, depth int) {
	switch op & 0x07 {
	case 0:
		v.SetStr(b.text())
	case 1:
		v.SetStr(b.carrier)
	case 2:
		v.SetInt(int64(b.bits()))
	case 3:
		v.SetDouble(math.Float64frombits(b.bits()))
	case 4:
		v.SetBool(op&0x08 != 0)
	case 5:
		v.SetEmptyBytes().FromRaw([]byte(b.text()))
	case 6:
		if depth < fuzzMaxDepth {
			b.fill(v.SetEmptyMap(), depth+1)
		}
	default:
		if depth < fuzzMaxDepth {
			b.fillSlice(v.SetEmptySlice(), depth+1)
		}
	}
}
