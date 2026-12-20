// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

// testHMACKey is 24 bytes of test data, not a credential.
const testHMACKey = "pseudonymize-test-key-24"

// wantDigest computes the pseudonym a Redactor must write for data with the
// standard library alone, so the tests do not share code with hmac.go.
func wantDigest(key, keyID string, data []byte) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(data)
	prefix := "hmac-sha256:"
	if keyID != "" {
		prefix += keyID + ":"
	}
	return prefix + hex.EncodeToString(mac.Sum(nil))
}

var digestFormat = regexp.MustCompile(`^hmac-sha256:(?:[A-Za-z0-9_-]{1,32}:)?[0-9a-f]{64}$`)

// pseudonymizeOne sets one attribute with set, runs RedactMap, and returns
// the attribute's new value with the counts RedactMap reported.
func pseudonymizeOne(t *testing.T, r *Redactor, key string, set func(pcommon.Value)) (got pcommon.Value, keys, values int) {
	t.Helper()
	m := pcommon.NewMap()
	set(m.PutEmpty(key))
	keys, values = r.RedactMap(m)
	got, ok := m.Get(key)
	if !ok {
		t.Fatalf("attribute %q disappeared", key)
	}
	return got, keys, values
}

func setStr(s string) func(pcommon.Value) {
	return func(v pcommon.Value) { v.SetStr(s) }
}

func setBytes(b []byte) func(pcommon.Value) {
	return func(v pcommon.Value) { v.SetEmptyBytes().FromRaw(b) }
}

// TestPseudonymizeMatchesRFC4231Vectors pins the pseudonym to
// HMAC-SHA256(hmac_key, value) in lowercase hex using the RFC 4231 section 4
// test cases whose key meets the 16-byte minimum (cases 2 and 5 do not, or
// truncate the output). String values digest their UTF-8 bytes and bytes
// values their raw bytes, so cases 3 and 4 go through a bytes attribute.
func TestPseudonymizeMatchesRFC4231Vectors(t *testing.T) {
	seq := make([]byte, 25)
	for i := range seq {
		seq[i] = byte(i + 1)
	}
	cases := []struct {
		name string
		key  []byte
		set  func(pcommon.Value)
		hex  string
	}{
		{
			name: "case 1",
			key:  bytes.Repeat([]byte{0x0b}, 20),
			set:  setStr("Hi There"),
			hex:  "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
		},
		{
			name: "case 3",
			key:  bytes.Repeat([]byte{0xaa}, 20),
			set:  setBytes(bytes.Repeat([]byte{0xdd}, 50)),
			hex:  "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
		},
		{
			name: "case 4",
			key:  seq,
			set:  setBytes(bytes.Repeat([]byte{0xcd}, 50)),
			hex:  "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
		},
		{
			name: "case 6",
			key:  bytes.Repeat([]byte{0xaa}, 131),
			set:  setStr("Test Using Larger Than Block-Size Key - Hash Key First"),
			hex:  "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
		},
		{
			name: "case 7",
			key:  bytes.Repeat([]byte{0xaa}, 131),
			set:  setStr("This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."),
			hex:  "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
		},
	}
	for _, tc := range cases {
		for _, keyID := range []string{"", "rfc4231"} {
			t.Run(fmt.Sprintf("%s key_id=%q", tc.name, keyID), func(t *testing.T) {
				r := mustNew(t, Config{
					PseudonymizeKeys: []string{"enduser.id"},
					HMACKey:          string(tc.key),
					HMACKeyID:        keyID,
				})
				want := "hmac-sha256:" + tc.hex
				if keyID != "" {
					want = "hmac-sha256:" + keyID + ":" + tc.hex
				}
				got, keys, values := pseudonymizeOne(t, r, "enduser.id", tc.set)
				if got.Type() != pcommon.ValueTypeStr || got.Str() != want {
					t.Fatalf("pseudonym = %s %q, want %q", got.Type(), got.AsString(), want)
				}
				if keys != 1 || values != 0 {
					t.Fatalf("RedactMap = (%d keys, %d values), want (1, 0)", keys, values)
				}
			})
		}
	}
}

// TestPseudonymizeKeyIDAndRotation shows what operators rely on when they
// rotate: the same key and value always give the same pseudonym, a new key
// gives a different one, and hmac_key_id only labels the digest.
func TestPseudonymizeKeyIDAndRotation(t *testing.T) {
	const (
		keyA = "rotation-key-a-0123456789"
		keyB = "rotation-key-b-0123456789"
	)
	pseudonym := func(key, keyID, value string) string {
		t.Helper()
		r := mustNew(t, Config{PseudonymizeKeys: []string{"user.id"}, HMACKey: key, HMACKeyID: keyID})
		got, _, _ := pseudonymizeOne(t, r, "user.id", setStr(value))
		if !digestFormat.MatchString(got.Str()) {
			t.Fatalf("pseudonym %q does not match %s", got.Str(), digestFormat)
		}
		return got.Str()
	}
	hexOf := func(p string) string { return p[strings.LastIndexByte(p, ':')+1:] }

	a := pseudonym(keyA, "2026a", "alice")
	if a != wantDigest(keyA, "2026a", []byte("alice")) {
		t.Fatalf("pseudonym = %q, want %q", a, wantDigest(keyA, "2026a", []byte("alice")))
	}
	if again := pseudonym(keyA, "2026a", "alice"); again != a {
		t.Fatalf("pseudonym is not deterministic: %q then %q", a, again)
	}
	if other := pseudonym(keyA, "2026a", "bob"); other == a {
		t.Fatal("different values share a pseudonym")
	}
	rotated := pseudonym(keyB, "2026b", "alice")
	if !strings.HasPrefix(rotated, "hmac-sha256:2026b:") || hexOf(rotated) == hexOf(a) {
		t.Fatalf("rotated pseudonym %q must carry the new key id and a different digest than %q", rotated, a)
	}
	relabeled := pseudonym(keyA, "2026b", "alice")
	if !strings.HasPrefix(relabeled, "hmac-sha256:2026b:") || hexOf(relabeled) != hexOf(a) {
		t.Fatalf("hmac_key_id must only label the digest: %q vs %q", relabeled, a)
	}
	unlabeled := pseudonym(keyA, "", "alice")
	if unlabeled != "hmac-sha256:"+hexOf(a) {
		t.Fatalf("pseudonym without hmac_key_id = %q, want %q", unlabeled, "hmac-sha256:"+hexOf(a))
	}
}

// TestPseudonymizeFailClosedPrecedence covers keys that a blocked glob and a
// pseudonymize glob both match: the key is masked, and its value never feeds
// a digest, not even when it is nested inside a pseudonymized map.
func TestPseudonymizeFailClosedPrecedence(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:      []string{"*secret*"},
		PseudonymizeKeys: []string{"user.*"},
		HMACKey:          testHMACKey,
	})
	for _, k := range []string{"user.secret", "USER.Secret_Answer", " user.client_secret "} {
		if !r.KeyBlocked(k) || r.KeyPseudonymized(k) {
			t.Errorf("%q: KeyBlocked=%v KeyPseudonymized=%v, want blocked only", k, r.KeyBlocked(k), r.KeyPseudonymized(k))
		}
	}
	for _, k := range []string{"user.id", "User.Email", " user.name "} {
		if r.KeyBlocked(k) || !r.KeyPseudonymized(k) {
			t.Errorf("%q: KeyBlocked=%v KeyPseudonymized=%v, want pseudonymized only", k, r.KeyBlocked(k), r.KeyPseudonymized(k))
		}
	}
	for _, k := range []string{"account.id", "user", ""} {
		if r.KeyPseudonymized(k) {
			t.Errorf("KeyPseudonymized(%q) = true, want false", k)
		}
	}

	m := pcommon.NewMap()
	m.PutStr("user.secret", "hunter2")
	m.PutStr("user.id", "alice")
	keys, values := r.RedactMap(m)
	if keys != 2 || values != 0 {
		t.Fatalf("RedactMap = (%d keys, %d values), want (2, 0)", keys, values)
	}
	if v, _ := m.Get("user.secret"); v.Str() != DefaultMaskReplacement {
		t.Fatalf("user.secret = %q, want the mask", v.Str())
	}
	if v, _ := m.Get("user.id"); v.Str() != wantDigest(testHMACKey, "", []byte("alice")) {
		t.Fatalf("user.id = %q, want its pseudonym", v.Str())
	}

	withDefaults := mustNew(t, Config{
		BlockedKeys:      DefaultBlockedKeys(),
		PseudonymizeKeys: []string{"user.*", "profile"},
		HMACKey:          testHMACKey,
	})
	for _, k := range []string{"user.password", "user.access_token", "user.api_key", "user.cookie"} {
		if !withDefaults.KeyBlocked(k) || withDefaults.KeyPseudonymized(k) {
			t.Errorf("%q must stay masked by the built-in list", k)
		}
	}
	// A blocked key nested inside a pseudonymized map is masked before the
	// map is digested, so two maps that differ only in that secret share a
	// pseudonym, and that pseudonym is the digest of the masked form.
	nested := func(password string) string {
		got, keys, _ := pseudonymizeOne(t, withDefaults, "profile", func(v pcommon.Value) {
			p := v.SetEmptyMap()
			p.PutInt("id", 42)
			p.PutStr("password", password)
		})
		if keys != 1 {
			t.Fatalf("profile counted %d keys, want 1", keys)
		}
		return got.Str()
	}
	first, second := nested("hunter2"), nested("correct-horse")
	if first != second {
		t.Fatalf("nested secret changed the pseudonym: %q vs %q", first, second)
	}
	if want := wantDigest(testHMACKey, "", []byte(`{"id":42,"password":"[REDACTED]"}`)); first != want {
		t.Fatalf("profile = %q, want the digest of the masked map %q", first, want)
	}
}

// TestPseudonymizeEveryValueType pins the digest input of every value type:
// scalars digest their canonical text, a double the number encoding/json
// writes for it, so an int 42, a double 42, and a string "42" share a
// pseudonym, and maps and slices digest compact JSON with sorted keys.
func TestPseudonymizeEveryValueType(t *testing.T) {
	r := mustNew(t, Config{PseudonymizeKeys: []string{"v"}, HMACKey: testHMACKey})
	cases := []struct {
		name  string
		set   func(pcommon.Value)
		input string
	}{
		{"string", setStr("alice"), "alice"},
		{"empty string", setStr(""), ""},
		{"utf-8 string", setStr("名前"), "名前"},
		{"int", func(v pcommon.Value) { v.SetInt(-42) }, "-42"},
		{"max int", func(v pcommon.Value) { v.SetInt(math.MaxInt64) }, "9223372036854775807"},
		{"double", func(v pcommon.Value) { v.SetDouble(1.5) }, "1.5"},
		{"integral double", func(v pcommon.Value) { v.SetDouble(42) }, "42"},
		{"million double", func(v pcommon.Value) { v.SetDouble(1e6) }, "1000000"},
		{"large double", func(v pcommon.Value) { v.SetDouble(1e21) }, "1e+21"},
		{"tiny double", func(v pcommon.Value) { v.SetDouble(1e-7) }, "1e-7"},
		{"negative zero", func(v pcommon.Value) { v.SetDouble(math.Copysign(0, -1)) }, "-0"},
		{"nan", func(v pcommon.Value) { v.SetDouble(math.NaN()) }, "NaN"},
		{"infinity", func(v pcommon.Value) { v.SetDouble(math.Inf(-1)) }, "-Inf"},
		{"bool", func(v pcommon.Value) { v.SetBool(true) }, "true"},
		{"bytes", setBytes([]byte{0x00, 0xff, 'a'}), "\x00\xffa"},
		{"empty", func(pcommon.Value) {}, ""},
		{"map", func(v pcommon.Value) {
			m := v.SetEmptyMap()
			m.PutInt("b", 1)
			m.PutStr("a", `x"<y>`)
		}, `{"a":"x\"\u003cy\u003e","b":1}`},
		{"slice", func(v pcommon.Value) {
			s := v.SetEmptySlice()
			s.AppendEmpty().SetInt(1)
			s.AppendEmpty().SetStr("a")
			s.AppendEmpty().SetBool(false)
			s.AppendEmpty()
			s.AppendEmpty().SetDouble(2.5)
			s.AppendEmpty().SetEmptyBytes().FromRaw([]byte{1})
			s.AppendEmpty().SetEmptyMap().PutDouble("k", math.Inf(1))
			s.AppendEmpty().SetEmptySlice()
		}, `[1,"a",false,null,2.5,"AQ==",{"k":"+Inf"},[]]`},
		{"empty map", func(v pcommon.Value) { v.SetEmptyMap() }, `{}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, keys, values := pseudonymizeOne(t, r, "v", tc.set)
			if want := wantDigest(testHMACKey, "", []byte(tc.input)); got.Type() != pcommon.ValueTypeStr || got.Str() != want {
				t.Fatalf("pseudonym = %s %q, want the digest of %q (%q)", got.Type(), got.AsString(), tc.input, want)
			}
			if keys != 1 || values != 0 {
				t.Fatalf("RedactMap = (%d keys, %d values), want (1, 0)", keys, values)
			}
		})
	}

	t.Run("map key order does not matter", func(t *testing.T) {
		ab, _, _ := pseudonymizeOne(t, r, "v", func(v pcommon.Value) {
			m := v.SetEmptyMap()
			m.PutStr("a", "1")
			m.PutStr("b", "2")
		})
		ba, _, _ := pseudonymizeOne(t, r, "v", func(v pcommon.Value) {
			m := v.SetEmptyMap()
			m.PutStr("b", "2")
			m.PutStr("a", "1")
		})
		if ab.Str() != ba.Str() {
			t.Fatalf("insertion order changed the pseudonym: %q vs %q", ab.Str(), ba.Str())
		}
	})
	t.Run("int and string share a pseudonym", func(t *testing.T) {
		i, _, _ := pseudonymizeOne(t, r, "v", func(v pcommon.Value) { v.SetInt(42) })
		s, _, _ := pseudonymizeOne(t, r, "v", setStr("42"))
		if i.Str() != s.Str() {
			t.Fatalf("int 42 = %q, string \"42\" = %q; want one pseudonym", i.Str(), s.Str())
		}
	})
}

// TestPseudonymizeCompositeEmptyBytesIsNotEmptyValue keeps empty bytes and
// an empty value apart inside a map or slice: empty bytes digest as "", the
// base64 encoding of no bytes, and an empty value as null.
func TestPseudonymizeCompositeEmptyBytesIsNotEmptyValue(t *testing.T) {
	r := mustNew(t, Config{PseudonymizeKeys: []string{"v"}, HMACKey: testHMACKey})
	for _, tc := range []struct {
		name                   string
		emptyBytes, emptyValue func(pcommon.Value)
		bytesInput, emptyInput string
	}{
		{
			name:       "map",
			emptyBytes: func(v pcommon.Value) { v.SetEmptyMap().PutEmptyBytes("a") },
			emptyValue: func(v pcommon.Value) { v.SetEmptyMap().PutEmpty("a") },
			bytesInput: `{"a":""}`,
			emptyInput: `{"a":null}`,
		},
		{
			name:       "slice",
			emptyBytes: func(v pcommon.Value) { v.SetEmptySlice().AppendEmpty().SetEmptyBytes() },
			emptyValue: func(v pcommon.Value) { v.SetEmptySlice().AppendEmpty() },
			bytesInput: `[""]`,
			emptyInput: `[null]`,
		},
		{
			name: "nested map in slice",
			emptyBytes: func(v pcommon.Value) {
				v.SetEmptySlice().AppendEmpty().SetEmptyMap().PutEmptyBytes("a")
			},
			emptyValue: func(v pcommon.Value) {
				v.SetEmptySlice().AppendEmpty().SetEmptyMap().PutEmpty("a")
			},
			bytesInput: `[{"a":""}]`,
			emptyInput: `[{"a":null}]`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, _, _ := pseudonymizeOne(t, r, "v", tc.emptyBytes)
			e, _, _ := pseudonymizeOne(t, r, "v", tc.emptyValue)
			if b.Str() == e.Str() {
				t.Fatalf("empty bytes and an empty value share the pseudonym %q", b.Str())
			}
			if want := wantDigest(testHMACKey, "", []byte(tc.bytesInput)); b.Str() != want {
				t.Errorf("empty bytes pseudonym = %q, want the digest of %s (%q)", b.Str(), tc.bytesInput, want)
			}
			if want := wantDigest(testHMACKey, "", []byte(tc.emptyInput)); e.Str() != want {
				t.Errorf("empty value pseudonym = %q, want the digest of %s (%q)", e.Str(), tc.emptyInput, want)
			}
		})
	}
}

// TestPseudonymizeCompositeOverDepthIsMasked caps the digest the way the
// rest of the Redactor caps traversal: a map or slice that nests beyond
// MaxNestingDepth is masked instead of digested, in both the copy and the
// in-place paths, and still counts as one key.
func TestPseudonymizeCompositeOverDepthIsMasked(t *testing.T) {
	var keys, values int
	r := mustNew(t, Config{
		PseudonymizeKeys: []string{"user"},
		HMACKey:          testHMACKey,
		MaxNestingDepth:  3,
		OnRedact: func(matchType string, n int) {
			switch matchType {
			case MatchKey:
				keys += n
			case MatchValue:
				values += n
			}
		},
	})
	// user's map is depth 1, a's value depth 2, b's value depth 3.
	build := func(levels int) ptrace.Traces {
		td := ptrace.NewTraces()
		sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		m := sp.Attributes().PutEmptyMap("user")
		for i := 1; i < levels; i++ {
			m = m.PutEmptyMap(string(rune('a' + i - 1)))
		}
		m.PutStr("leaf", "x")
		return td
	}
	userOf := func(td ptrace.Traces) pcommon.Value {
		v, _ := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("user")
		return v
	}
	for _, tc := range []struct {
		levels int
		want   string
	}{
		{2, wantDigest(testHMACKey, "", []byte(`{"a":{"leaf":"x"}}`))},
		{3, DefaultMaskReplacement},
		{5, DefaultMaskReplacement},
	} {
		t.Run(fmt.Sprintf("levels=%d", tc.levels), func(t *testing.T) {
			keys, values = 0, 0
			in := build(tc.levels)
			before := marshalTraces(t, in)
			out := r.Traces(in)
			if got := userOf(out); got.Type() != pcommon.ValueTypeStr || got.Str() != tc.want {
				t.Fatalf("copy path: user = %s %q, want %q", got.Type(), got.AsString(), tc.want)
			}
			if keys != 1 || values != 0 {
				t.Fatalf("OnRedact = (%d keys, %d values), want (1, 0)", keys, values)
			}
			if !bytes.Equal(before, marshalTraces(t, in)) {
				t.Fatal("input traces were mutated")
			}
			inPlace := build(tc.levels)
			if k, v := r.RedactTraces(inPlace); k != 1 || v != 0 {
				t.Fatalf("RedactTraces = (%d keys, %d values), want (1, 0)", k, v)
			}
			if !bytes.Equal(marshalTraces(t, out), marshalTraces(t, inPlace)) {
				t.Fatal("copy and in-place results differ")
			}
		})
	}
}

// pseudonymFill puts every value type under a pseudonymized key next to a
// blocked key, a value-pattern match, a plain attribute, and an over-depth
// sibling that forces the per-key copy path. tag tells locations apart.
func pseudonymFill(m pcommon.Map, tag string) {
	m.PutStr("user.name", "name-"+tag)
	m.PutInt("user.number", 7)
	m.PutDouble("user.ratio", 0.25)
	m.PutBool("user.admin", true)
	m.PutEmptyBytes("user.raw").FromRaw([]byte{1, 2, 3})
	m.PutEmpty("user.none")
	p := m.PutEmptyMap("user.profile")
	p.PutStr("email", "a@example.com")
	p.PutStr("password", "pw-"+tag)
	s := m.PutEmptySlice("session")
	s.AppendEmpty().SetStr("s1")
	s.AppendEmpty().SetInt(2)
	m.PutStr("password", "pw")
	m.PutStr("note", "key sk-live-0123abcd")
	m.PutStr("plain", "kept-"+tag)
	deep := m.PutEmptyMap("deep")
	for range 6 {
		deep = deep.PutEmptyMap("next")
	}
	deep.PutStr("leaf", "deep-"+tag)
}

// pseudonymTags lists the tag of every location the signal builders fill.
var pseudonymTags = map[string][]string{
	"traces":  {"resource", "scope", "span", "event", "link"},
	"logs":    {"resource", "scope", "record", "body"},
	"metrics": {"resource", "scope", "metadata", "gauge", "gauge-exemplar", "sum", "sum-exemplar", "histogram", "histogram-exemplar", "exphistogram", "exphistogram-exemplar", "summary"},
}

func pseudonymTraces() ptrace.Traces {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	pseudonymFill(rs.Resource().Attributes(), "resource")
	ss := rs.ScopeSpans().AppendEmpty()
	pseudonymFill(ss.Scope().Attributes(), "scope")
	sp := ss.Spans().AppendEmpty()
	sp.SetName("span")
	pseudonymFill(sp.Attributes(), "span")
	pseudonymFill(sp.Events().AppendEmpty().Attributes(), "event")
	pseudonymFill(sp.Links().AppendEmpty().Attributes(), "link")
	return td
}

func pseudonymLogs() plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	pseudonymFill(rl.Resource().Attributes(), "resource")
	sl := rl.ScopeLogs().AppendEmpty()
	pseudonymFill(sl.Scope().Attributes(), "scope")
	lr := sl.LogRecords().AppendEmpty()
	pseudonymFill(lr.Attributes(), "record")
	pseudonymFill(lr.Body().SetEmptyMap(), "body")
	return ld
}

func pseudonymMetrics() pmetric.Metrics {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	pseudonymFill(rm.Resource().Attributes(), "resource")
	sm := rm.ScopeMetrics().AppendEmpty()
	pseudonymFill(sm.Scope().Attributes(), "scope")
	g := sm.Metrics().AppendEmpty()
	g.SetName("gauge")
	pseudonymFill(g.Metadata(), "metadata")
	gp := g.SetEmptyGauge().DataPoints().AppendEmpty()
	gp.SetIntValue(1)
	pseudonymFill(gp.Attributes(), "gauge")
	pseudonymFill(gp.Exemplars().AppendEmpty().FilteredAttributes(), "gauge-exemplar")
	s := sm.Metrics().AppendEmpty()
	s.SetName("sum")
	sp := s.SetEmptySum().DataPoints().AppendEmpty()
	sp.SetDoubleValue(2)
	pseudonymFill(sp.Attributes(), "sum")
	pseudonymFill(sp.Exemplars().AppendEmpty().FilteredAttributes(), "sum-exemplar")
	h := sm.Metrics().AppendEmpty()
	h.SetName("histogram")
	hp := h.SetEmptyHistogram().DataPoints().AppendEmpty()
	pseudonymFill(hp.Attributes(), "histogram")
	pseudonymFill(hp.Exemplars().AppendEmpty().FilteredAttributes(), "histogram-exemplar")
	e := sm.Metrics().AppendEmpty()
	e.SetName("exphistogram")
	ep := e.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
	pseudonymFill(ep.Attributes(), "exphistogram")
	pseudonymFill(ep.Exemplars().AppendEmpty().FilteredAttributes(), "exphistogram-exemplar")
	su := sm.Metrics().AppendEmpty()
	su.SetName("summary")
	pseudonymFill(su.SetEmptySummary().DataPoints().AppendEmpty().Attributes(), "summary")
	return md
}

// checkPseudonymized asserts that out pseudonymized user.name at every
// location tag, masked the blocked and matching values, kept the plain
// attribute, and leaked none of the cleartext.
func checkPseudonymized(t *testing.T, js string, tags []string) {
	t.Helper()
	for _, tag := range tags {
		if strings.Contains(js, `"name-`+tag+`"`) || strings.Contains(js, "pw-"+tag) {
			t.Errorf("%s: cleartext survived:\n%s", tag, js)
		}
		if want := wantDigest(testHMACKey, "parity", []byte("name-"+tag)); !strings.Contains(js, want) {
			t.Errorf("%s: user.name pseudonym %q missing:\n%s", tag, want, js)
		}
		if !strings.Contains(js, "kept-"+tag) {
			t.Errorf("%s: plain attribute dropped", tag)
		}
	}
	for _, leak := range []string{`"pw"`, "sk-live-0123abcd", "a@example.com", `"s1"`} {
		if strings.Contains(js, leak) {
			t.Errorf("output still contains %q", leak)
		}
	}
}

// TestPseudonymizeSignalsCopyOnWriteAndInPlaceAgree pseudonymizes every
// attribute location of every signal: the input is never mutated, the
// in-place variant writes exactly what the copy path returns, a batch
// without pseudonymized keys comes back as-is, and pseudonymized keys report
// as key matches.
func TestPseudonymizeSignalsCopyOnWriteAndInPlaceAgree(t *testing.T) {
	var counts redactCounts
	r := mustNew(t, Config{
		BlockedKeys:          DefaultBlockedKeys(),
		BlockedValuePatterns: []string{`sk-live-[0-9a-f]+`},
		PseudonymizeKeys:     []string{"user.*", "session"},
		HMACKey:              testHMACKey,
		HMACKeyID:            "parity",
		RedactLogBody:        true,
		MaxNestingDepth:      4,
		OnRedact: func(matchType string, n int) {
			switch matchType {
			case MatchKey:
				counts.keys += n
			case MatchValue:
				counts.values += n
			default:
				t.Errorf("unexpected match type %q", matchType)
			}
		},
	})
	// Per location: eight pseudonymized keys plus one blocked key, and one
	// pattern match plus one over-depth value.
	wantCounts := func(t *testing.T, locations int) {
		t.Helper()
		if counts.keys != 9*locations || counts.values != 2*locations {
			t.Fatalf("OnRedact = (%d keys, %d values), want (%d, %d)", counts.keys, counts.values, 9*locations, 2*locations)
		}
	}

	t.Run("traces", func(t *testing.T) {
		counts = redactCounts{}
		in := pseudonymTraces()
		before := marshalTraces(t, in)
		out := r.Traces(in)
		if out == in {
			t.Fatal("matching batch must be copied")
		}
		if !bytes.Equal(before, marshalTraces(t, in)) {
			t.Fatal("input traces were mutated")
		}
		wantCounts(t, len(pseudonymTags["traces"]))
		checkPseudonymized(t, string(marshalTraces(t, out)), pseudonymTags["traces"])
		inPlace := pseudonymTraces()
		r.RedactTraces(inPlace)
		if !bytes.Equal(marshalTraces(t, out), marshalTraces(t, inPlace)) {
			t.Fatalf("copy and in-place traces differ:\n%s\n%s", marshalTraces(t, out), marshalTraces(t, inPlace))
		}
	})

	t.Run("logs", func(t *testing.T) {
		counts = redactCounts{}
		in := pseudonymLogs()
		before := logsJSON(t, in)
		remembering := r.Remembering()
		out := remembering.Logs(in)
		if out == in {
			t.Fatal("matching batch must be copied")
		}
		if logsJSON(t, in) != before {
			t.Fatal("input logs were mutated")
		}
		wantCounts(t, len(pseudonymTags["logs"]))
		checkPseudonymized(t, logsJSON(t, out), pseudonymTags["logs"])
		inPlace := pseudonymLogs()
		r.RedactLogs(inPlace)
		if logsJSON(t, out) != logsJSON(t, inPlace) {
			t.Fatalf("copy and in-place logs differ:\n%s\n%s", logsJSON(t, out), logsJSON(t, inPlace))
		}
		if remembering.CloneLogs(in) != out {
			t.Fatal("CloneLogs must return the remembered batch")
		}
		if got := r.CloneLogs(in); logsJSON(t, got) != logsJSON(t, out) {
			t.Fatal("CloneLogs must pseudonymize exactly like Logs")
		}
	})

	t.Run("metrics", func(t *testing.T) {
		counts = redactCounts{}
		in := pseudonymMetrics()
		before := metricsJSON(t, in)
		out := r.Metrics(in)
		if out == in {
			t.Fatal("matching batch must be copied")
		}
		if metricsJSON(t, in) != before {
			t.Fatal("input metrics were mutated")
		}
		wantCounts(t, len(pseudonymTags["metrics"]))
		checkPseudonymized(t, metricsJSON(t, out), pseudonymTags["metrics"])
		inPlace := pseudonymMetrics()
		r.RedactMetrics(inPlace)
		if metricsJSON(t, out) != metricsJSON(t, inPlace) {
			t.Fatalf("copy and in-place metrics differ:\n%s\n%s", metricsJSON(t, out), metricsJSON(t, inPlace))
		}
	})

	t.Run("body keys only with redact_log_body", func(t *testing.T) {
		attrsOnly := mustNew(t, Config{PseudonymizeKeys: []string{"user.id"}, HMACKey: testHMACKey})
		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.Attributes().PutStr("user.id", "attr-user")
		lr.Body().SetEmptyMap().PutStr("user.id", "body-user")
		js := logsJSON(t, attrsOnly.Logs(ld))
		if strings.Contains(js, "attr-user") || !strings.Contains(js, wantDigest(testHMACKey, "", []byte("attr-user"))) {
			t.Fatalf("attribute not pseudonymized: %s", js)
		}
		if !strings.Contains(js, "body-user") {
			t.Fatalf("body key pseudonymized without redact_log_body: %s", js)
		}
	})

	t.Run("pseudonymize keys alone trigger the copy", func(t *testing.T) {
		var calls int
		only := mustNew(t, Config{
			PseudonymizeKeys: []string{"user.id"},
			HMACKey:          testHMACKey,
			OnRedact:         func(string, int) { calls++ },
		})
		if only.MaxNestingDepth() != DefaultMaxNestingDepth {
			t.Fatalf("pseudonymize-only Redactor is a no-op: MaxNestingDepth() = %d", only.MaxNestingDepth())
		}
		clean := ptrace.NewTraces()
		clean.ResourceSpans().AppendEmpty().Resource().Attributes().PutStr("service.name", "svc")
		if out := only.Traces(clean); out != clean || calls != 0 {
			t.Fatalf("batch without pseudonymized keys must come back as-is without OnRedact (calls=%d)", calls)
		}
		hit := ptrace.NewTraces()
		hit.ResourceSpans().AppendEmpty().Resource().Attributes().PutStr("user.id", "alice")
		out := only.Traces(hit)
		if out == hit || calls != 1 {
			t.Fatalf("batch with only a pseudonymized key must be copied and reported (calls=%d)", calls)
		}
		if v, _ := out.ResourceSpans().At(0).Resource().Attributes().Get("user.id"); v.Str() != wantDigest(testHMACKey, "", []byte("alice")) {
			t.Fatalf("user.id = %q", v.Str())
		}
	})
}

// TestPseudonymizeConcurrentCallsAgree runs one Redactor from many
// goroutines; under -race it proves the digest shares no mutable state.
func TestPseudonymizeConcurrentCallsAgree(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:      DefaultBlockedKeys(),
		PseudonymizeKeys: []string{"user.id"},
		HMACKey:          testHMACKey,
		HMACKeyID:        "race",
	})
	build := func(i int) ptrace.Traces {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("user.id", fmt.Sprintf("user-%d", i%8))
		rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutInt("user.id", int64(i%8))
		return td
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for g := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 50 {
				n := (g + i) % 8
				out := r.Traces(build(n))
				rs := out.ResourceSpans().At(0)
				res, _ := rs.Resource().Attributes().Get("user.id")
				span, _ := rs.ScopeSpans().At(0).Spans().At(0).Attributes().Get("user.id")
				if res.Str() != wantDigest(testHMACKey, "race", []byte(fmt.Sprintf("user-%d", n))) ||
					span.Str() != wantDigest(testHMACKey, "race", []byte(fmt.Sprint(n))) ||
					!r.KeyPseudonymized("USER.ID") {
					errs <- fmt.Errorf("goroutine %d iteration %d: resource %q span %q", g, i, res.Str(), span.Str())
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestNewRejectsInvalidPseudonymization(t *testing.T) {
	const short = "fifteen-bytes!!"
	cases := []struct {
		name string
		cfg  Config
		want string
	}{
		{"key missing", Config{PseudonymizeKeys: []string{"user.id"}}, "hmac_key must be at least 16 bytes when pseudonymize_keys is set"},
		{"key too short", Config{PseudonymizeKeys: []string{"user.id"}, HMACKey: short}, "hmac_key must be at least 16 bytes"},
		{"short key without pseudonymize keys", Config{BlockedKeys: []string{"a"}, HMACKey: short}, "hmac_key must be at least 16 bytes"},
		{"empty entry", Config{PseudonymizeKeys: []string{"user.id", " "}, HMACKey: testHMACKey}, "pseudonymize_keys[1] is empty"},
		{"key id with separator", Config{PseudonymizeKeys: []string{"user.id"}, HMACKey: testHMACKey, HMACKeyID: "a:b"}, "hmac_key_id must be"},
		{"key id too long", Config{PseudonymizeKeys: []string{"user.id"}, HMACKey: testHMACKey, HMACKeyID: strings.Repeat("k", 33)}, "hmac_key_id must be"},
		{"key id with space", Config{PseudonymizeKeys: []string{"user.id"}, HMACKey: testHMACKey, HMACKeyID: "key 1"}, "hmac_key_id must be"},
		{"key id not ascii", Config{PseudonymizeKeys: []string{"user.id"}, HMACKey: testHMACKey, HMACKeyID: "clé"}, "hmac_key_id must be"},
		{
			"same entry in both lists",
			Config{BlockedKeys: []string{"User.Email"}, PseudonymizeKeys: []string{" user.email "}, HMACKey: testHMACKey},
			`pseudonymize_keys[0] " user.email " overlaps blocked key "User.Email"`,
		},
		{
			"same glob in both lists",
			Config{BlockedKeys: []string{"x-*"}, PseudonymizeKeys: []string{"X-*"}, HMACKey: testHMACKey},
			`pseudonymize_keys[0] "X-*" overlaps blocked key "x-*"`,
		},
		{
			"literal entry a blocked glob matches",
			Config{BlockedKeys: DefaultBlockedKeys(), PseudonymizeKeys: []string{"user.id", "user.password"}, HMACKey: testHMACKey},
			`pseudonymize_keys[1] "user.password" overlaps blocked key "*password*"`,
		},
		{
			"glob entry that matches a blocked literal",
			Config{BlockedKeys: []string{"user.ssn"}, PseudonymizeKeys: []string{"user.*"}, HMACKey: testHMACKey},
			`pseudonymize_keys[0] "user.*" overlaps blocked key "user.ssn"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.cfg)
			if err == nil {
				t.Fatalf("New succeeded, want an error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
			if tc.cfg.HMACKey != "" && strings.Contains(err.Error(), tc.cfg.HMACKey) {
				t.Fatal("error echoes the HMAC key")
			}
		})
	}

	valid := map[string]Config{
		// Globs that only might overlap stay legal; precedence decides at
		// runtime, so the built-in list does not block common patterns.
		"globs that can intersect": {BlockedKeys: DefaultBlockedKeys(), PseudonymizeKeys: []string{"user.*", "*.id"}, HMACKey: testHMACKey},
		"pseudonymize keys alone":  {PseudonymizeKeys: []string{"user.id"}, HMACKey: testHMACKey, HMACKeyID: "k-2026_a"},
		"exactly 16 bytes":         {PseudonymizeKeys: []string{"user.id"}, HMACKey: "sixteen-bytes-ok"},
		"32 character key id":      {PseudonymizeKeys: []string{"user.id"}, HMACKey: testHMACKey, HMACKeyID: strings.Repeat("Z", 32)},
	}
	for name, cfg := range valid {
		if _, err := New(cfg); err != nil {
			t.Errorf("%s: New = %v, want nil", name, err)
		}
	}
}

func TestValidHMACKeyID(t *testing.T) {
	for _, id := range []string{"a", "k1", "2026-01_rotation", "A-Z_a-z_0-9", strings.Repeat("x", 32)} {
		if !ValidHMACKeyID(id) {
			t.Errorf("ValidHMACKeyID(%q) = false, want true", id)
		}
	}
	for _, id := range []string{"", strings.Repeat("x", 33), "a:b", "a b", "a/b", "a.b", "é", "k\n"} {
		if ValidHMACKeyID(id) {
			t.Errorf("ValidHMACKeyID(%q) = true, want false", id)
		}
	}
}

func TestKeyOverlap(t *testing.T) {
	cases := []struct {
		name          string
		blocked, pkey []string
		wantIndex     int
		wantBlocked   string
		wantFound     bool
	}{
		{"none", []string{"password"}, []string{"user.id"}, 0, "", false},
		{"empty lists", nil, nil, 0, "", false},
		{"identical after normalization", []string{"Customer.Email"}, []string{"customer.email"}, 0, "Customer.Email", true},
		{"identical glob", []string{"*.ssn"}, []string{" *.SSN "}, 0, "*.ssn", true},
		{"literal matched by blocked glob", []string{"*secret*"}, []string{"user.id", "user.secret_answer"}, 1, "*secret*", true},
		{"blocked literal matched by glob", []string{"token", "user.phone"}, []string{"user.*"}, 0, "user.phone", true},
		{"globs that can intersect", []string{"*secret*"}, []string{"user.*"}, 0, "", false},
		{"first pseudonymize entry wins", []string{"a", "b"}, []string{"b", "a"}, 0, "b", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			i, b, found := KeyOverlap(tc.blocked, tc.pkey)
			if found != tc.wantFound || (found && (i != tc.wantIndex || b != tc.wantBlocked)) {
				t.Fatalf("KeyOverlap = (%d, %q, %v), want (%d, %q, %v)", i, b, found, tc.wantIndex, tc.wantBlocked, tc.wantFound)
			}
		})
	}
}

func TestKeyPseudonymizedOnNoOpRedactors(t *testing.T) {
	var nilR *Redactor
	if nilR.KeyPseudonymized("user.id") {
		t.Error("nil Redactor must pseudonymize nothing")
	}
	if (&Redactor{}).KeyPseudonymized("user.id") {
		t.Error("zero Redactor must pseudonymize nothing")
	}
	if mustNew(t, Config{BlockedKeys: []string{"user.*"}}).KeyPseudonymized("user.id") {
		t.Error("a blocked-only Redactor must pseudonymize nothing")
	}
}
