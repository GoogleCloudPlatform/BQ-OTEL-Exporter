// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

func TestJSONScrubConstantsAndValidation(t *testing.T) {
	if DefaultMaxJSONParseBytes != 65536 {
		t.Fatalf("DefaultMaxJSONParseBytes = %d, want 65536", DefaultMaxJSONParseBytes)
	}
	if MaxAllowedJSONParseBytes != 1048576 {
		t.Fatalf("MaxAllowedJSONParseBytes = %d, want 1048576", MaxAllowedJSONParseBytes)
	}
	if DefaultMaxJSONParseDepth != 16 {
		t.Fatalf("DefaultMaxJSONParseDepth = %d, want 16", DefaultMaxJSONParseDepth)
	}
	if MaxAllowedJSONParseDepth != 64 {
		t.Fatalf("MaxAllowedJSONParseDepth = %d, want 64", MaxAllowedJSONParseDepth)
	}

	valid := map[string]Config{
		"defaults when zero": {
			BlockedKeys:      []string{"password"},
			ParseJSONStrings: true,
		},
		"minimum positive bounds": {
			BlockedKeys:       []string{"password"},
			ParseJSONStrings:  true,
			MaxJSONParseBytes: 1,
			MaxJSONParseDepth: 1,
		},
		"maximum allowed bounds": {
			BlockedKeys:       []string{"password"},
			ParseJSONStrings:  true,
			MaxJSONParseBytes: MaxAllowedJSONParseBytes,
			MaxJSONParseDepth: MaxAllowedJSONParseDepth,
		},
		"bounds accepted when parse_json_strings false": {
			BlockedKeys:       []string{"password"},
			ParseJSONStrings:  false,
			MaxJSONParseBytes: 4096,
			MaxJSONParseDepth: 8,
		},
	}
	for name, cfg := range valid {
		t.Run("valid/"+name, func(t *testing.T) {
			if _, err := New(cfg); err != nil {
				t.Fatalf("New() = %v, want nil", err)
			}
		})
	}

	invalid := []struct {
		name string
		cfg  Config
		want string
	}{
		{
			name: "negative max_json_parse_bytes when enabled",
			cfg:  Config{BlockedKeys: []string{"password"}, ParseJSONStrings: true, MaxJSONParseBytes: -1},
			want: "max_json_parse_bytes",
		},
		{
			name: "negative max_json_parse_bytes even when disabled",
			cfg:  Config{BlockedKeys: []string{"password"}, ParseJSONStrings: false, MaxJSONParseBytes: -1},
			want: "max_json_parse_bytes",
		},
		{
			name: "over-max max_json_parse_bytes even when disabled",
			cfg:  Config{BlockedKeys: []string{"password"}, ParseJSONStrings: false, MaxJSONParseBytes: MaxAllowedJSONParseBytes + 1},
			want: "max_json_parse_bytes",
		},
		{
			name: "negative max_json_parse_depth when enabled",
			cfg:  Config{BlockedKeys: []string{"password"}, ParseJSONStrings: true, MaxJSONParseDepth: -1},
			want: "max_json_parse_depth",
		},
		{
			name: "negative max_json_parse_depth even when disabled",
			cfg:  Config{BlockedKeys: []string{"password"}, ParseJSONStrings: false, MaxJSONParseDepth: -1},
			want: "max_json_parse_depth",
		},
		{
			name: "over-max max_json_parse_depth even when disabled",
			cfg:  Config{BlockedKeys: []string{"password"}, ParseJSONStrings: false, MaxJSONParseDepth: MaxAllowedJSONParseDepth + 1},
			want: "max_json_parse_depth",
		},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			_, err := New(tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New() = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestJSONScrubDisabledByDefault(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:          []string{"password"},
		BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
	})
	m := pcommon.NewMap()
	raw := `{"password":"keep-when-disabled","note":"Bearer tok123"}`
	m.PutStr("payload", raw)

	keys, values := r.RedactMap(m)
	if keys != 0 || values != 1 {
		t.Fatalf("RedactMap counts = (%d, %d), want (0, 1)", keys, values)
	}
	got, _ := m.Get("payload")
	want := `{"password":"keep-when-disabled","note":"[REDACTED]"}`
	if got.Str() != want {
		t.Fatalf("payload = %q, want %q", got.Str(), want)
	}
}

func TestJSONScrubObjectAndArrayNestedRules(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:          DefaultBlockedKeys(),
		BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`, `sk-live-[0-9a-f]+`},
		HMACKey:              testHMACKey,
		HMACKeyID:            "k1",
		PseudonymizeKeys:     []string{"enduser.id", "user.*"},
		ParseJSONStrings:     true,
	})

	t.Run("nested object with blocked keys, pseudonymize keys, patterns, and HTML chars", func(t *testing.T) {
		m := pcommon.NewMap()
		m.PutStr("payload", `{
			"PASSWORD": "s3cr3t",
			"enduser.id": "alice",
			"user.password": "blocked-wins-over-pseudo",
			"url": "https://example.com/search?a=1&b=2&tag=<b>ok</b>",
			"nested": {
				"X-Api-Key": 12345,
				"note": "auth Bearer tok.abc and sk-live-0123abcd"
			},
			"items": [
				{"client_secret": {"deep": "gone"}},
				"plain",
				"token sk-live-ff00"
			]
		}`)

		keys, values := r.RedactMap(m)
		// Keys: PASSWORD, enduser.id, user.password, X-Api-Key, client_secret = 5
		// Values: nested.note, items[2] = 2
		if keys != 5 || values != 2 {
			t.Fatalf("counts = (%d, %d), want (5, 2)", keys, values)
		}

		gotVal, _ := m.Get("payload")
		got := gotVal.Str()
		if strings.HasSuffix(got, "\n") {
			t.Fatalf("output must not end with newline: %q", got)
		}
		// HTML characters must not be escaped.
		if !strings.Contains(got, `"https://example.com/search?a=1&b=2&tag=<b>ok</b>"`) {
			t.Fatalf("HTML chars escaped or lost in %q", got)
		}
		for _, leaked := range []string{"s3cr3t", "alice", "blocked-wins-over-pseudo", "12345", "tok.abc", "0123abcd", "gone", "ff00"} {
			if strings.Contains(got, leaked) {
				t.Fatalf("secret %q leaked in %s", leaked, got)
			}
		}

		var parsed map[string]any
		if err := json.Unmarshal([]byte(got), &parsed); err != nil {
			t.Fatalf("output is not valid JSON: %v (%q)", err, got)
		}
		if parsed["PASSWORD"] != DefaultMaskReplacement {
			t.Errorf("PASSWORD = %v, want %q", parsed["PASSWORD"], DefaultMaskReplacement)
		}
		if parsed["user.password"] != DefaultMaskReplacement {
			t.Errorf("user.password = %v, want %q (blocked must beat pseudonymize)", parsed["user.password"], DefaultMaskReplacement)
		}
		wantPseudo := wantDigest(testHMACKey, "k1", []byte("alice"))
		if parsed["enduser.id"] != wantPseudo {
			t.Errorf("enduser.id = %v, want %q", parsed["enduser.id"], wantPseudo)
		}
		nested := parsed["nested"].(map[string]any)
		if nested["X-Api-Key"] != DefaultMaskReplacement {
			t.Errorf("nested.X-Api-Key = %v, want %q", nested["X-Api-Key"], DefaultMaskReplacement)
		}
		if nested["note"] != "auth [REDACTED] and [REDACTED]" {
			t.Errorf("nested.note = %v", nested["note"])
		}
		items := parsed["items"].([]any)
		if items[0].(map[string]any)["client_secret"] != DefaultMaskReplacement {
			t.Errorf("items[0].client_secret = %v", items[0])
		}
		if items[1] != "plain" {
			t.Errorf("items[1] = %v, want plain", items[1])
		}
		if items[2] != "token [REDACTED]" {
			t.Errorf("items[2] = %v", items[2])
		}
	})

	t.Run("array at root", func(t *testing.T) {
		m := pcommon.NewMap()
		m.PutStr("events", `[{"password":"pw1"},{"user.id":"bob"},["ok","Bearer t1"]]`)
		keys, values := r.RedactMap(m)
		if keys != 2 || values != 1 {
			t.Fatalf("counts = (%d, %d), want (2, 1)", keys, values)
		}
		gotVal, _ := m.Get("events")
		want := fmt.Sprintf(`[{"password":"[REDACTED]"},{"user.id":%q},["ok","[REDACTED]"]]`, wantDigest(testHMACKey, "k1", []byte("bob")))
		if gotVal.Str() != want {
			t.Fatalf("events = %s, want %s", gotVal.Str(), want)
		}
	})

	t.Run("custom mask replacement with quotes stays valid JSON", func(t *testing.T) {
		custom := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`sk-[0-9]+`},
			MaskReplacement:      `"$1"\scrubbed`,
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("payload", `{"password":"pw","msg":"key=sk-99"}`)
		keys, values := custom.RedactMap(m)
		if keys != 1 || values != 1 {
			t.Fatalf("counts = (%d, %d), want (1, 1)", keys, values)
		}
		gotVal, _ := m.Get("payload")
		var parsed map[string]string
		if err := json.Unmarshal([]byte(gotVal.Str()), &parsed); err != nil {
			t.Fatalf("output not valid JSON: %v (%s)", err, gotVal.Str())
		}
		if parsed["password"] != `"$1"\scrubbed` || parsed["msg"] != `key="$1"\scrubbed` {
			t.Fatalf("parsed = %#v", parsed)
		}
	})
}

func TestJSONScrubPreserves64BitIntegers(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:      []string{"secret"},
		HMACKey:          testHMACKey,
		PseudonymizeKeys: []string{"account_id"},
		ParseJSONStrings: true,
	})
	m := pcommon.NewMap()
	m.PutStr("payload", `{"big_int":9007199254740993,"max_int64":9223372036854775807,"min_int64":-9223372036854775808,"max_uint64":18446744073709551615,"account_id":9007199254740993,"secret":"drop"}`)
	keys, values := r.RedactMap(m)
	if keys != 2 || values != 0 {
		t.Fatalf("counts = (%d, %d), want (2, 0)", keys, values)
	}
	gotVal, _ := m.Get("payload")
	got := gotVal.Str()
	if !json.Valid([]byte(got)) {
		t.Fatalf("invalid JSON: %s", got)
	}
	wantPseudo := wantDigest(testHMACKey, "", []byte("9007199254740993"))
	want := fmt.Sprintf(`{"big_int":9007199254740993,"max_int64":9223372036854775807,"min_int64":-9223372036854775808,"max_uint64":18446744073709551615,"account_id":%q,"secret":"[REDACTED]"}`, wantPseudo)
	if got != want {
		t.Fatalf("payload =\n%s\nwant:\n%s", got, want)
	}
}

func TestJSONScrubPseudonymParityWithPdataValues(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:      []string{"password"},
		HMACKey:          testHMACKey,
		HMACKeyID:        "v2",
		PseudonymizeKeys: []string{"target"},
		ParseJSONStrings: true,
	})

	cases := []struct {
		name     string
		jsonExpr string
		setPdata func(pcommon.Value)
	}{
		{
			name:     "string",
			jsonExpr: `"alice@example.com"`,
			setPdata: setStr("alice@example.com"),
		},
		{
			name:     "64-bit integer",
			jsonExpr: `9007199254740993`,
			setPdata: func(v pcommon.Value) { v.SetInt(9007199254740993) },
		},
		{
			name:     "double",
			jsonExpr: `3.25`,
			setPdata: func(v pcommon.Value) { v.SetDouble(3.25) },
		},
		{
			name:     "bool true",
			jsonExpr: `true`,
			setPdata: func(v pcommon.Value) { v.SetBool(true) },
		},
		{
			name:     "bool false",
			jsonExpr: `false`,
			setPdata: func(v pcommon.Value) { v.SetBool(false) },
		},
		{
			name:     "null vs empty",
			jsonExpr: `null`,
			setPdata: func(pcommon.Value) {},
		},
		{
			name:     "nested object with blocked child masked before digest",
			jsonExpr: `{"b":2,"a":"x<y","password":"different-secret-in-json"}`,
			setPdata: func(v pcommon.Value) {
				sub := v.SetEmptyMap()
				sub.PutStr("a", "x<y")
				sub.PutInt("b", 2)
				sub.PutStr("password", "different-secret-in-pdata")
			},
		},
		{
			name:     "nested array with object holding blocked child",
			jsonExpr: `[1,{"password":"json-pw","k":"v"}]`,
			setPdata: func(v pcommon.Value) {
				sl := v.SetEmptySlice()
				sl.AppendEmpty().SetInt(1)
				sub := sl.AppendEmpty().SetEmptyMap()
				sub.PutStr("k", "v")
				sub.PutStr("password", "pdata-pw")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pdataGot, _, _ := pseudonymizeOne(t, r, "target", tc.setPdata)
			m := pcommon.NewMap()
			m.PutStr("blob", `{"target":`+tc.jsonExpr+`}`)
			keys, values := r.RedactMap(m)
			if keys != 1 || values != 0 {
				t.Fatalf("counts = (%d, %d), want (1, 0)", keys, values)
			}
			gotBlob, _ := m.Get("blob")
			var parsed map[string]string
			if err := json.Unmarshal([]byte(gotBlob.Str()), &parsed); err != nil {
				t.Fatalf("unmarshal %q: %v", gotBlob.Str(), err)
			}
			if parsed["target"] != pdataGot.Str() {
				t.Fatalf("JSON pseudonym = %q, pdata pseudonym = %q", parsed["target"], pdataGot.Str())
			}
		})
	}
}

func TestJSONScrubUnmodifiedStringReturnedUntouched(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:          []string{"password"},
		BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
		ParseJSONStrings:     true,
	})
	pretty := "  {\n  \"z\": 1,\n  \"a\": \"hello & <world>\"\n}  "
	td := ptrace.NewTraces()
	span := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.Attributes().PutStr("payload", pretty)

	out := r.Traces(td)
	// No match means zero copy-on-write clone; original batch returned untouched.
	if out != td {
		t.Fatal("Traces cloned batch when JSON string had no matches")
	}
	got, _ := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("payload")
	if got.Str() != pretty {
		t.Fatalf("payload modified: got %q, want %q", got.Str(), pretty)
	}
}

func TestJSONScrubFastPathZeroAllocsForPlainStrings(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:      []string{"password"},
		ParseJSONStrings: true,
	})
	inputs := []string{
		"plain string without braces",
		"   leading whitespace then plain text",
		"1234567890",
		`"json string literal"`,
		"[INFO] service started on port 8080",
		"{unclosed log line",
		"",
	}
	for _, s := range inputs {
		allocs := testing.AllocsPerRun(200, func() {
			if out, ok := r.scrubString(s, true, nil); ok || out != "" {
				t.Fatalf("unexpected match for %q: (%q, %v)", s, out, ok)
			}
		})
		if allocs != 0 {
			t.Errorf("scrubString(%q) allocs = %v, want 0", s, allocs)
		}
	}
}

func TestJSONScrubBoundsAndRegexFallback(t *testing.T) {
	const pat = `Bearer [A-Za-z0-9._-]+`

	t.Run("exact byte boundary parsed; +1 byte falls back to value patterns", func(t *testing.T) {
		exact := `{"password":"s","msg":"Bearer tok1"}`
		rExact := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{pat},
			ParseJSONStrings:     true,
			MaxJSONParseBytes:    len(exact),
		})
		m := pcommon.NewMap()
		m.PutStr("p", exact)
		keys, values := rExact.RedactMap(m)
		if keys != 1 || values != 1 {
			t.Fatalf("at exact byte limit: counts = (%d, %d), want (1, 1)", keys, values)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("at exact byte limit: invalid JSON: %q", got.Str())
		}
		if got.Str() != `{"password":"[REDACTED]","msg":"[REDACTED]"}` {
			t.Fatalf("at exact byte limit: got %q", got.Str())
		}

		rOver := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{pat},
			ParseJSONStrings:     true,
			MaxJSONParseBytes:    len(exact) - 1,
		})
		m2 := pcommon.NewMap()
		m2.PutStr("p", exact)
		keys, values = rOver.RedactMap(m2)
		if keys != 0 || values != 1 {
			t.Fatalf("over byte limit: counts = (%d, %d), want (0, 1)", keys, values)
		}
		got2, _ := m2.Get("p")
		if strings.Contains(got2.Str(), "tok1") || !strings.Contains(got2.Str(), "[REDACTED]") {
			t.Fatalf("over byte limit must still scrub value patterns: got %q", got2.Str())
		}
	})

	t.Run("exact depth boundary parsed; +1 depth falls back to value patterns", func(t *testing.T) {
		// Depth 3: root { -> "a": { -> "b": { "password": "s", "msg": "Bearer tok2" } } }
		depth3 := `{"a":{"b":{"password":"s","msg":"Bearer tok2"}}}`
		rExact := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{pat},
			ParseJSONStrings:     true,
			MaxJSONParseDepth:    3,
		})
		m := pcommon.NewMap()
		m.PutStr("p", depth3)
		keys, values := rExact.RedactMap(m)
		if keys != 1 || values != 1 {
			t.Fatalf("at exact depth 3: counts = (%d, %d), want (1, 1)", keys, values)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("at exact depth 3: invalid JSON: %q", got.Str())
		}
		if got.Str() != `{"a":{"b":{"password":"[REDACTED]","msg":"[REDACTED]"}}}` {
			t.Fatalf("at exact depth 3: got %q", got.Str())
		}

		rTooDeep := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{pat},
			ParseJSONStrings:     true,
			MaxJSONParseDepth:    2,
		})
		m2 := pcommon.NewMap()
		m2.PutStr("p", depth3)
		keys, values = rTooDeep.RedactMap(m2)
		if keys != 0 || values != 1 {
			t.Fatalf("over depth limit: counts = (%d, %d), want (0, 1)", keys, values)
		}
		got2, _ := m2.Get("p")
		if strings.Contains(got2.Str(), "tok2") || !strings.Contains(got2.Str(), "[REDACTED]") {
			t.Fatalf("over depth limit must still scrub value patterns: got %q", got2.Str())
		}
	})

	t.Run("pathological deep nesting does not panic and falls back", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{pat},
			ParseJSONStrings:     true,
		})
		deep := strings.Repeat("[", 20000) + `"Bearer tokdeep"` + strings.Repeat("]", 20000)
		m := pcommon.NewMap()
		m.PutStr("p", deep)
		keys, values := r.RedactMap(m)
		if keys != 0 || values != 1 {
			t.Fatalf("pathological nesting counts = (%d, %d), want (0, 1)", keys, values)
		}
		got, _ := m.Get("p")
		if strings.Contains(got.Str(), "tokdeep") {
			t.Fatal("secret leaked in pathological deep nesting fallback")
		}
	})

	malformedCases := map[string]string{
		"truncated object":         `{"password":"s","msg":"Bearer tok1"`,
		"trailing comma":           `{"password":"s","msg":"Bearer tok1",}`,
		"unquoted key":             `{password:"s", msg:"Bearer tok1"}`,
		"trailing garbage":         `{"password":"s"} trailing Bearer tok1`,
		"two concatenated objects": `{"password":"s"}{"msg":"Bearer tok1"}`,
		"mismatched brackets":      `{"a":[1,2}, "msg":"Bearer tok1"]`,
	}
	for name, input := range malformedCases {
		t.Run("malformed/"+name, func(t *testing.T) {
			r := mustNew(t, Config{
				BlockedKeys:          []string{"password"},
				BlockedValuePatterns: []string{pat},
				ParseJSONStrings:     true,
			})
			m := pcommon.NewMap()
			m.PutStr("p", input)
			keys, values := r.RedactMap(m)
			if keys != 0 || values != 1 {
				t.Fatalf("counts = (%d, %d), want (0, 1)", keys, values)
			}
			got, _ := m.Get("p")
			if strings.Contains(got.Str(), "tok1") || !strings.Contains(got.Str(), "[REDACTED]") {
				t.Fatalf("malformed fallback failed: got %q", got.Str())
			}
		})
	}
}

func TestJSONScrubDuplicateKeySmuggling(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:          []string{"password"},
		BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
		ParseJSONStrings:     true,
	})
	for name, tc := range map[string]struct {
		input string
		want  string
	}{
		"shadowed pattern secret": {
			input: `{"msg":"Bearer secret123","msg":"benign"}`,
			want:  `{"msg":"[REDACTED]","msg":"benign"}`,
		},
		"shadowed blocked key": {
			input: `{"msg":{"password":"s3cr3t"},"msg":"benign"}`,
			want:  `{"msg":{"password":"[REDACTED]"},"msg":"benign"}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			keys, values := r.RedactMap(m)
			if keys+values == 0 {
				t.Fatalf("expected redaction hit for %s", name)
			}
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON: %q", got.Str())
			}
			if strings.Contains(got.Str(), "secret123") || strings.Contains(got.Str(), "s3cr3t") {
				t.Fatalf("shadowed secret leaked in %q", got.Str())
			}
			if got.Str() != tc.want {
				t.Fatalf("got %q, want %q", got.Str(), tc.want)
			}
		})
	}

	t.Run("duplicate key without secrets stays untouched", func(t *testing.T) {
		raw := `{"a": 1, "a": 2}`
		m := pcommon.NewMap()
		m.PutStr("p", raw)
		keys, values := r.RedactMap(m)
		if keys != 0 || values != 0 {
			t.Fatalf("counts = (%d, %d), want (0, 0)", keys, values)
		}
		got, _ := m.Get("p")
		if got.Str() != raw {
			t.Fatalf("got %q, want untouched %q", got.Str(), raw)
		}
	})
}

func TestJSONScrubNestedDoubleEncodedJSONStrings(t *testing.T) {
	t.Run("GenAI tool_calls arguments double-encoded JSON", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          DefaultBlockedKeys(),
			BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"user.id"},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("gen_ai.input.messages", `[{"role":"assistant","tool_calls":[{"function":{"name":"query","arguments":"{\"password\":\"s3cr3t\",\"user.id\":\"alice\",\"note\":\"Bearer tok99\"}"}}]}]`)
		keys, values := r.RedactMap(m)
		if keys != 2 || values != 1 {
			t.Fatalf("counts = (%d, %d), want (2, 1)", keys, values)
		}
		got, _ := m.Get("gen_ai.input.messages")
		for _, leaked := range []string{"s3cr3t", "alice", "tok99"} {
			if strings.Contains(got.Str(), leaked) {
				t.Fatalf("leaked %q in %s", leaked, got.Str())
			}
		}
		var msgs []map[string]any
		if err := json.Unmarshal([]byte(got.Str()), &msgs); err != nil {
			t.Fatalf("outer invalid JSON: %v (%s)", err, got.Str())
		}
		toolCalls := msgs[0]["tool_calls"].([]any)
		fn := toolCalls[0].(map[string]any)["function"].(map[string]any)
		argsStr := fn["arguments"].(string)
		var args map[string]string
		if err := json.Unmarshal([]byte(argsStr), &args); err != nil {
			t.Fatalf("inner arguments invalid JSON: %v (%s)", err, argsStr)
		}
		if args["password"] != DefaultMaskReplacement {
			t.Errorf("inner password = %q, want %q", args["password"], DefaultMaskReplacement)
		}
		wantPseudo := wantDigest(testHMACKey, "k1", []byte("alice"))
		if args["user.id"] != wantPseudo {
			t.Errorf("inner user.id = %q, want %q", args["user.id"], wantPseudo)
		}
		if args["note"] != DefaultMaskReplacement {
			t.Errorf("inner note = %q, want %q", args["note"], DefaultMaskReplacement)
		}
	})

	t.Run("Kubernetes/Cloud Logging JSON envelope", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          DefaultBlockedKeys(),
			BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("envelope", `{"stream":"stderr","log":"{\"authorization\":\"Bearer xyz\",\"api_key\":\"secret-k8s\"}"}`)
		keys, values := r.RedactMap(m)
		if keys != 2 || values != 0 {
			t.Fatalf("counts = (%d, %d), want (2, 0)", keys, values)
		}
		got, _ := m.Get("envelope")
		for _, leaked := range []string{"xyz", "secret-k8s"} {
			if strings.Contains(got.Str(), leaked) {
				t.Fatalf("leaked %q in %s", leaked, got.Str())
			}
		}
		var env map[string]string
		if err := json.Unmarshal([]byte(got.Str()), &env); err != nil {
			t.Fatalf("outer invalid JSON: %v", err)
		}
		if env["log"] != `{"authorization":"[REDACTED]","api_key":"[REDACTED]"}` {
			t.Fatalf("inner log = %q", env["log"])
		}
	})

	t.Run("remaining depth budget bounds nested JSON strings and falls back to value patterns", func(t *testing.T) {
		raw := `{"log":"{\"password\":\"inner-pw\",\"note\":\"Bearer tok99\"}"}`
		// Depth 2: outer { (1) + inner { (1) = 2 -> inner is parsed.
		rDepth2 := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
			ParseJSONStrings:     true,
			MaxJSONParseDepth:    2,
		})
		m2 := pcommon.NewMap()
		m2.PutStr("p", raw)
		keys, values := rDepth2.RedactMap(m2)
		if keys != 1 || values != 1 {
			t.Fatalf("depth=2 counts = (%d, %d), want (1, 1)", keys, values)
		}
		got2, _ := m2.Get("p")
		if strings.Contains(got2.Str(), "inner-pw") || strings.Contains(got2.Str(), "tok99") {
			t.Fatalf("depth=2 leaked secret: %s", got2.Str())
		}

		// Depth 1: outer { consumes the entire budget -> inner falls back to regex.
		rDepth1 := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
			ParseJSONStrings:     true,
			MaxJSONParseDepth:    1,
		})
		m1 := pcommon.NewMap()
		m1.PutStr("p", raw)
		keys, values = rDepth1.RedactMap(m1)
		if keys != 0 || values != 1 {
			t.Fatalf("depth=1 counts = (%d, %d), want (0, 1)", keys, values)
		}
		got1, _ := m1.Get("p")
		if strings.Contains(got1.Str(), "tok99") {
			t.Fatalf("depth=1 leaked value-pattern secret: %s", got1.Str())
		}
		var parsed map[string]string
		if err := json.Unmarshal([]byte(got1.Str()), &parsed); err != nil {
			t.Fatalf("depth=1 invalid JSON: %v", err)
		}
		if parsed["log"] != `{"password":"inner-pw","note":"[REDACTED]"}` {
			t.Fatalf("depth=1 inner = %q", parsed["log"])
		}
	})

	t.Run("deep Russian-doll JSON strings terminate safely within depth limit", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
			ParseJSONStrings:     true,
			MaxJSONParseDepth:    4,
		})
		s := `{"password":"deep-pw","tok":"Bearer deep-tok"}`
		for range 8 {
			b, err := json.Marshal(map[string]string{"wrap": s})
			if err != nil {
				t.Fatal(err)
			}
			s = string(b)
		}
		m := pcommon.NewMap()
		m.PutStr("p", s)
		keys, values := r.RedactMap(m)
		if keys != 0 || values == 0 {
			t.Fatalf("deep nested counts = (%d, %d), want (0, >0)", keys, values)
		}
		got, _ := m.Get("p")
		if strings.Contains(got.Str(), "deep-tok") {
			t.Fatalf("deep nested leaked Bearer token: %s", got.Str())
		}
	})
}

func TestJSONScrubBlockedValuePatternsNeverWeaken(t *testing.T) {
	t.Run("secrets inside JSON object keys are scrubbed", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          DefaultBlockedKeys(),
			BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`, `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`},
			ParseJSONStrings:     true,
		})

		cases := []struct {
			name     string
			input    string
			leaked   []string
			wantKeys int
			wantVals int
		}{
			{
				name:     "bearer token as key with bool value",
				input:    `{"Bearer tok123":true}`,
				leaked:   []string{"tok123"},
				wantKeys: 0,
				wantVals: 1,
			},
			{
				name:     "email as key",
				input:    `{"alice@example.com":"x"}`,
				leaked:   []string{"alice@example.com"},
				wantKeys: 0,
				wantVals: 1,
			},
			{
				name:     "secret in key that also matches blocked key glob",
				input:    `{"Bearer tok123_token":"val-secret"}`,
				leaked:   []string{"tok123", "val-secret"},
				wantKeys: 1,
				wantVals: 1,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := pcommon.NewMap()
				m.PutStr("p", tc.input)
				keys, values := r.RedactMap(m)
				if keys != tc.wantKeys || values != tc.wantVals {
					t.Fatalf("counts = (%d, %d), want (%d, %d)", keys, values, tc.wantKeys, tc.wantVals)
				}
				got, _ := m.Get("p")
				for _, s := range tc.leaked {
					if strings.Contains(got.Str(), s) {
						t.Fatalf("leaked %q in %s", s, got.Str())
					}
				}
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("output is not valid JSON: %s", got.Str())
				}
			})
		}

		// Deterministic collision handling when two keys scrub to the same key.
		var first string
		for i := range 20 {
			m := pcommon.NewMap()
			m.PutStr("p", `{"Bearer tokB":"fromB","Bearer tokA":"fromA"}`)
			keys, values := r.RedactMap(m)
			if keys != 0 || values != 2 {
				t.Fatalf("iter %d: counts = (%d, %d), want (0, 2)", i, keys, values)
			}
			got, _ := m.Get("p")
			if strings.Contains(got.Str(), "tokA") || strings.Contains(got.Str(), "tokB") {
				t.Fatalf("leaked secret in %s", got.Str())
			}
			if i == 0 {
				first = got.Str()
			} else if got.Str() != first {
				t.Fatalf("non-deterministic key collision output: %q vs %q", got.Str(), first)
			}
		}
	})

	t.Run("unquoted JSON numbers matching value patterns are scrubbed to valid JSON strings", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`\b\d{16}\b`, `\b\d{10}\b`},
			ParseJSONStrings:     true,
		})

		cases := []struct {
			name     string
			input    string
			want     string
			wantKeys int
			wantVals int
		}{
			{
				name:     "object with 16-digit PAN number",
				input:    `{"cc":4111111111111111}`,
				want:     `{"cc":"[REDACTED]"}`,
				wantKeys: 0,
				wantVals: 1,
			},
			{
				name:     "array with 10-digit phone number",
				input:    `[4155551234]`,
				want:     `["[REDACTED]"]`,
				wantKeys: 0,
				wantVals: 1,
			},
			{
				name:     "blocked key alongside matching and non-matching 64-bit numbers",
				input:    `{"password":"p","cc":4111111111111111,"max_int64":9223372036854775807}`,
				want:     `{"password":"[REDACTED]","cc":"[REDACTED]","max_int64":9223372036854775807}`,
				wantKeys: 1,
				wantVals: 1,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := pcommon.NewMap()
				m.PutStr("p", tc.input)
				keys, values := r.RedactMap(m)
				if keys != tc.wantKeys || values != tc.wantVals {
					t.Fatalf("counts = (%d, %d), want (%d, %d)", keys, values, tc.wantKeys, tc.wantVals)
				}
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("invalid JSON: %s", got.Str())
				}
				if got.Str() != tc.want {
					t.Fatalf("got %s, want %s", got.Str(), tc.want)
				}
			})
		}
	})

	t.Run("cross-structure patterns catch unmodified and partially-modified JSON", func(t *testing.T) {
		var repKeys, repVals int
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`"ssn"\s*:\s*"[0-9-]+"`},
			ParseJSONStrings:     true,
			OnRedact: func(matchType string, n int) {
				switch matchType {
				case MatchKey:
					repKeys += n
				case MatchValue:
					repVals += n
				}
			},
		})

		for _, tc := range []struct {
			name     string
			input    string
			wantKeys int
			wantVals int
		}{
			{
				name:     "unmodified structured JSON matches cross-structure pattern",
				input:    `{"ssn":"123-45-6789"}`,
				wantKeys: 0,
				wantVals: 1,
			},
			{
				name:     "partially-modified structured JSON also scrubs cross-structure pattern",
				input:    `{"password":"pw","ssn":"123-45-6789"}`,
				wantKeys: 1,
				wantVals: 1,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				repKeys, repVals = 0, 0
				td := ptrace.NewTraces()
				sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
				sp.Attributes().PutStr("payload", tc.input)

				out := r.Traces(td)
				if out == td {
					t.Fatal("Traces failed to clone on cross-structure match (dry-run missed)")
				}
				if repKeys != tc.wantKeys || repVals != tc.wantVals {
					t.Fatalf("COW OnRedact = (%d, %d), want (%d, %d)", repKeys, repVals, tc.wantKeys, tc.wantVals)
				}
				gotCOW, _ := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("payload")
				if !json.Valid([]byte(gotCOW.Str())) {
					t.Fatalf("COW emitted invalid JSON: %s", gotCOW.Str())
				}
				if strings.Contains(gotCOW.Str(), "123-45-6789") || strings.Contains(gotCOW.Str(), "pw") {
					t.Fatalf("COW leaked secret: %s", gotCOW.Str())
				}

				// In-place must agree identically with COW.
				inPlaceKeys, inPlaceVals := r.RedactTraces(td)
				if inPlaceKeys != tc.wantKeys || inPlaceVals != tc.wantVals {
					t.Fatalf("in-place counts = (%d, %d), want (%d, %d)", inPlaceKeys, inPlaceVals, tc.wantKeys, tc.wantVals)
				}
				gotIP, _ := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("payload")
				if gotIP.Str() != gotCOW.Str() {
					t.Fatalf("in-place %q != COW %q", gotIP.Str(), gotCOW.Str())
				}
			})
		}
	})

	t.Run("post-pass does not corrupt masks or HMAC pseudonyms", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`[0-9a-f]{32}`, `REDACTED`},
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"user.id"},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"password":"pw","user.id":"alice","hex":"0123456789abcdef0123456789abcdef"}`)
		keys, values := r.RedactMap(m)
		if keys != 2 || values != 1 {
			t.Fatalf("counts = (%d, %d), want (2, 1)", keys, values)
		}
		got, _ := m.Get("p")
		var parsed map[string]string
		if err := json.Unmarshal([]byte(got.Str()), &parsed); err != nil {
			t.Fatalf("invalid JSON: %v (%s)", err, got.Str())
		}
		if parsed["password"] != DefaultMaskReplacement {
			t.Errorf("password = %q, want %q", parsed["password"], DefaultMaskReplacement)
		}
		wantPseudo := wantDigest(testHMACKey, "k1", []byte("alice"))
		if parsed["user.id"] != wantPseudo {
			t.Errorf("user.id = %q, want intact pseudonym %q", parsed["user.id"], wantPseudo)
		}
		if parsed["hex"] != DefaultMaskReplacement {
			t.Errorf("hex = %q, want %q", parsed["hex"], DefaultMaskReplacement)
		}
	})
}

func TestJSONScrubUnmodifiedDupObjectPreserved(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:      []string{"password"},
		ParseJSONStrings: true,
	})
	cases := map[string]struct {
		input string
		want  string
	}{
		"unmodified dup object sibling in object": {
			input: `{"password":"x","inner":{"a":1,"a":2}}`,
			want:  `{"password":"[REDACTED]","inner":{"a":1,"a":2}}`,
		},
		"unmodified dup object sibling in array": {
			input: `[{"password":"x"},{"a":1,"a":2}]`,
			want:  `[{"password":"[REDACTED]"},{"a":1,"a":2}]`,
		},
		"deeply nested unmodified dup object in array": {
			input: `{"password":"x","list":[{"deep":{"k":1,"k":2}}]}`,
			want:  `{"password":"[REDACTED]","list":[{"deep":{"k":1,"k":2}}]}`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			keys, values := r.RedactMap(m)
			if keys != 1 || values != 0 {
				t.Fatalf("counts = (%d, %d), want (1, 0)", keys, values)
			}
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON: %s", got.Str())
			}
			if got.Str() != tc.want {
				t.Fatalf("got %s, want %s", got.Str(), tc.want)
			}
		})
	}
}

func TestJSONScrubDuplicateBlockedKeyMasksEveryOccurrence(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:      []string{"password"},
		ParseJSONStrings: true,
	})
	m := pcommon.NewMap()
	m.PutStr("p", `{"password":"s1","password":"s2"}`)
	keys, values := r.RedactMap(m)
	if keys != 2 || values != 0 {
		t.Fatalf("counts = (%d, %d), want (2, 0)", keys, values)
	}
	got, _ := m.Get("p")
	if !json.Valid([]byte(got.Str())) {
		t.Fatalf("invalid JSON: %s", got.Str())
	}
	if got.Str() != `{"password":"[REDACTED]","password":"[REDACTED]"}` {
		t.Fatalf("got %s", got.Str())
	}
}

func TestJSONScrubPseudonymFloatExponentParity(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:      []string{"password"},
		HMACKey:          testHMACKey,
		HMACKeyID:        "v2",
		PseudonymizeKeys: []string{"target"},
		ParseJSONStrings: true,
	})

	cases := []struct {
		name     string
		jsonExpr string
		setPdata func(pcommon.Value)
	}{
		{
			name:     "42.0 matches pdata int 42",
			jsonExpr: `42.0`,
			setPdata: func(v pcommon.Value) { v.SetInt(42) },
		},
		{
			name:     "42.0 matches pdata double 42.0",
			jsonExpr: `42.0`,
			setPdata: func(v pcommon.Value) { v.SetDouble(42.0) },
		},
		{
			name:     "1e6 matches pdata int 1000000",
			jsonExpr: `1e6`,
			setPdata: func(v pcommon.Value) { v.SetInt(1000000) },
		},
		{
			name:     "1.50 matches pdata double 1.5",
			jsonExpr: `1.50`,
			setPdata: func(v pcommon.Value) { v.SetDouble(1.5) },
		},
		{
			name:     "1e-7 matches pdata double 1e-7",
			jsonExpr: `1e-7`,
			setPdata: func(v pcommon.Value) { v.SetDouble(1e-7) },
		},
		{
			name:     "-0.0 matches pdata negative zero",
			jsonExpr: `-0.0`,
			setPdata: func(v pcommon.Value) { v.SetDouble(math.Copysign(0, -1)) },
		},
		{
			name:     "nested object floats and exponents match pdata map",
			jsonExpr: `{"a":42.0,"b":1e6,"c":1.50,"password":"secret"}`,
			setPdata: func(v pcommon.Value) {
				sub := v.SetEmptyMap()
				sub.PutDouble("a", 42.0)
				sub.PutDouble("b", 1e6)
				sub.PutDouble("c", 1.5)
				sub.PutStr("password", "other")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pdataGot, _, _ := pseudonymizeOne(t, r, "target", tc.setPdata)
			m := pcommon.NewMap()
			m.PutStr("blob", `{"target":`+tc.jsonExpr+`}`)
			keys, values := r.RedactMap(m)
			if keys != 1 || values != 0 {
				t.Fatalf("counts = (%d, %d), want (1, 0)", keys, values)
			}
			gotBlob, _ := m.Get("blob")
			var parsed map[string]string
			if err := json.Unmarshal([]byte(gotBlob.Str()), &parsed); err != nil {
				t.Fatalf("unmarshal %q: %v", gotBlob.Str(), err)
			}
			if parsed["target"] != pdataGot.Str() {
				t.Fatalf("JSON pseudonym = %q, pdata pseudonym = %q", parsed["target"], pdataGot.Str())
			}
		})
	}

	t.Run("overflow float falls back to raw json.Number token", func(t *testing.T) {
		m := pcommon.NewMap()
		m.PutStr("blob", `{"target":1e500}`)
		keys, values := r.RedactMap(m)
		if keys != 1 || values != 0 {
			t.Fatalf("counts = (%d, %d), want (1, 0)", keys, values)
		}
		gotBlob, _ := m.Get("blob")
		var parsed map[string]string
		if err := json.Unmarshal([]byte(gotBlob.Str()), &parsed); err != nil {
			t.Fatalf("unmarshal %q: %v", gotBlob.Str(), err)
		}
		want := wantDigest(testHMACKey, "v2", []byte("1e500"))
		if parsed["target"] != want {
			t.Fatalf("overflow pseudonym = %q, want %q", parsed["target"], want)
		}
	})
}

func TestJSONScrubStringFieldsWithoutValuePatterns(t *testing.T) {
	// BlockedValuePatterns is intentionally empty to exercise the
	// parseJSONStrings clause of canScrubStrings on every top-level string field.
	r := mustNew(t, Config{
		BlockedKeys:      []string{"password"},
		ParseJSONStrings: true,
	})

	t.Run("span.Name", func(t *testing.T) {
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().SetName(`{"password":"sp-name-secret"}`)
		out := r.Traces(td)
		if out == td {
			t.Fatal("Traces did not clone when span.Name held blocked JSON key")
		}
		if got := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Name(); got != `{"password":"[REDACTED]"}` {
			t.Fatalf("span.Name = %q", got)
		}
	})

	t.Run("span.Status.Message", func(t *testing.T) {
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Status().SetMessage(`{"password":"sp-status-secret"}`)
		out := r.Traces(td)
		if out == td {
			t.Fatal("Traces did not clone when span.Status.Message held blocked JSON key")
		}
		if got := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Status().Message(); got != `{"password":"[REDACTED]"}` {
			t.Fatalf("span.Status.Message = %q", got)
		}
	})

	t.Run("span.Events.Name", func(t *testing.T) {
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Events().AppendEmpty().SetName(`{"password":"ev-name-secret"}`)
		out := r.Traces(td)
		if out == td {
			t.Fatal("Traces did not clone when event.Name held blocked JSON key")
		}
		if got := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Events().At(0).Name(); got != `{"password":"[REDACTED]"}` {
			t.Fatalf("event.Name = %q", got)
		}
	})

	t.Run("log.EventName", func(t *testing.T) {
		ld := plog.NewLogs()
		ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().SetEventName(`{"password":"log-ev-secret"}`)
		out := r.Logs(ld)
		if out == ld {
			t.Fatal("Logs did not clone when log.EventName held blocked JSON key")
		}
		if got := out.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).EventName(); got != `{"password":"[REDACTED]"}` {
			t.Fatalf("log.EventName = %q", got)
		}
	})

	t.Run("log.SeverityText", func(t *testing.T) {
		ld := plog.NewLogs()
		ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().SetSeverityText(`{"password":"log-sev-secret"}`)
		out := r.Logs(ld)
		if out == ld {
			t.Fatal("Logs did not clone when log.SeverityText held blocked JSON key")
		}
		if got := out.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).SeverityText(); got != `{"password":"[REDACTED]"}` {
			t.Fatalf("log.SeverityText = %q", got)
		}
	})
}

func TestJSONScrubAllTelemetrySurfacesAndTelemetryCounts(t *testing.T) {
	var mu sync.Mutex
	reported := map[string]int{}
	onRedact := func(matchType string, n int) {
		mu.Lock()
		reported[matchType] += n
		mu.Unlock()
	}

	r := mustNew(t, Config{
		BlockedKeys:          []string{"password"},
		BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
		RedactLogBody:        true,
		ParseJSONStrings:     true,
		OnRedact:             onRedact,
	})

	// Traces: resource, scope, span attr, span name, span status message, event name, event attr, link attr.
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("res_json", `{"password":"r1"}`)
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().Attributes().PutStr("scope_json", `{"password":"s1"}`)
	sp := ss.Spans().AppendEmpty()
	sp.SetName(`{"password":"spname"}`)
	sp.Status().SetMessage(`{"password":"spstatus"}`)
	sp.Attributes().PutStr("span_json", `{"password":"sp1","note":"Bearer t1"}`)
	ev := sp.Events().AppendEmpty()
	ev.SetName(`{"password":"evname"}`)
	ev.Attributes().PutStr("ev_json", `{"password":"e1"}`)
	ln := sp.Links().AppendEmpty()
	ln.Attributes().PutStr("ln_json", `{"password":"l1"}`)

	outTraces := r.Traces(td)
	if outTraces == td {
		t.Fatal("Traces must clone when JSON strings match")
	}
	// Original input must remain untouched.
	origAttr, _ := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("span_json")
	if !strings.Contains(origAttr.Str(), "sp1") {
		t.Fatal("Traces mutated input batch")
	}
	marshaledTraces, err := (&ptrace.JSONMarshaler{}).MarshalTraces(outTraces)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"r1", "s1", "spname", "spstatus", "sp1", "t1", "evname", "e1", "l1"} {
		if strings.Contains(string(marshaledTraces), leaked) {
			t.Fatalf("trace secret %q leaked in %s", leaked, marshaledTraces)
		}
	}

	// Logs: resource, scope, log attr, event name, severity text, string body.
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("res_json", `{"password":"lr1"}`)
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().Attributes().PutStr("scope_json", `{"password":"ls1"}`)
	lr := sl.LogRecords().AppendEmpty()
	lr.SetEventName(`{"password":"levname"}`)
	lr.SetSeverityText(`{"password":"lsev"}`)
	lr.Attributes().PutStr("log_json", `{"password":"la1"}`)
	lr.Body().SetStr(`{"password":"lb1","note":"Bearer lt1"}`)

	outLogs := r.Logs(ld)
	marshaledLogs, err := (&plog.JSONMarshaler{}).MarshalLogs(outLogs)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"lr1", "ls1", "levname", "lsev", "la1", "lb1", "lt1"} {
		if strings.Contains(string(marshaledLogs), leaked) {
			t.Fatalf("log secret %q leaked in %s", leaked, marshaledLogs)
		}
	}

	// Log body must stay untouched when RedactLogBody is false.
	rNoBody := mustNew(t, Config{
		BlockedKeys:      []string{"password"},
		RedactLogBody:    false,
		ParseJSONStrings: true,
	})
	ldBodyOnly := plog.NewLogs()
	ldBodyOnly.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr(`{"password":"kept"}`)
	if got := rNoBody.Logs(ldBodyOnly); got != ldBodyOnly {
		t.Fatal("Logs must not scrub JSON log body when RedactLogBody is false")
	}

	// Metrics: resource, scope, metadata, data point attr, exemplar attr.
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("res_json", `{"password":"mr1"}`)
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().Attributes().PutStr("scope_json", `{"password":"ms1"}`)
	met := sm.Metrics().AppendEmpty()
	met.SetName("m")
	met.Metadata().PutStr("meta_json", `{"password":"mm1"}`)
	dp := met.SetEmptyGauge().DataPoints().AppendEmpty()
	dp.Attributes().PutStr("dp_json", `{"password":"md1","note":"Bearer mt1"}`)
	dp.Exemplars().AppendEmpty().FilteredAttributes().PutStr("ex_json", `{"password":"me1"}`)

	outMetrics := r.Metrics(md)
	marshaledMetrics, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(outMetrics)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"mr1", "ms1", "mm1", "md1", "mt1", "me1"} {
		if strings.Contains(string(marshaledMetrics), leaked) {
			t.Fatalf("metric secret %q leaked in %s", leaked, marshaledMetrics)
		}
	}

	// Only MatchKey and MatchValue may ever be reported (no new match_type enum).
	for k := range reported {
		if k != MatchKey && k != MatchValue {
			t.Errorf("unexpected match_type %q", k)
		}
	}
	// Traces: 8 keys + 1 value; Logs: 6 keys + 1 value; Metrics: 5 keys + 1 value => 19 keys, 3 values.
	if reported[MatchKey] != 19 || reported[MatchValue] != 3 {
		t.Fatalf("OnRedact reported = %v, want key=19 value=3", reported)
	}
}

func TestJSONScrubConcurrent(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:          []string{"password"},
		BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
		HMACKey:              testHMACKey,
		HMACKeyID:            "conc",
		PseudonymizeKeys:     []string{"user.id"},
		ParseJSONStrings:     true,
	})
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				m := pcommon.NewMap()
				m.PutStr("payload", fmt.Sprintf(`{"password":"pw-%d-%d","user.id":"u-%d","note":"Bearer tok%d"}`, id, i, id, i))
				keys, values := r.RedactMap(m)
				if keys != 2 || values != 1 {
					t.Errorf("counts = (%d, %d), want (2, 1)", keys, values)
					return
				}
				v, _ := m.Get("payload")
				if strings.Contains(v.Str(), "pw-") || strings.Contains(v.Str(), "tok") {
					t.Errorf("leaked secret: %s", v.Str())
					return
				}
			}
		}(g)
	}
	redactTestWaitGroup(t, &wg, redactTestWaitTimeout, "concurrent JSON scrub workers")
}

func TestJSONScrubProtectedOverlapPreservesHMACAndCounts(t *testing.T) {
	t.Run("key-and-value pattern does not clobber HMAC pseudonym or blocked mask", func(t *testing.T) {
		var repKeys, repVals int
		r := mustNew(t, Config{
			BlockedKeys:          DefaultBlockedKeys(),
			BlockedValuePatterns: []string{`(?i)"?(?:password|user\.id)"?\s*[:=]\s*"?[^",\s}]+`},
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"user.id"},
			ParseJSONStrings:     true,
			OnRedact: func(matchType string, n int) {
				switch matchType {
				case MatchKey:
					repKeys += n
				case MatchValue:
					repVals += n
				}
			},
		})

		wantPseudo := wantDigest(testHMACKey, "k1", []byte("alice"))
		for _, tc := range []struct {
			name    string
			input   string
			wantKey string
			wantVal string
			leaked  string
		}{
			{
				name:    "pseudonymized user.id",
				input:   `{"other":"ok","user.id":"alice"}`,
				wantKey: "user.id",
				wantVal: wantPseudo,
				leaked:  "alice",
			},
			{
				name:    "blocked password",
				input:   `{"other":"ok","password":"s3cr3t"}`,
				wantKey: "password",
				wantVal: DefaultMaskReplacement,
				leaked:  "s3cr3t",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				repKeys, repVals = 0, 0
				td := ptrace.NewTraces()
				td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", tc.input)
				out := r.Traces(td)
				if repKeys != 1 || repVals != 0 {
					t.Fatalf("OnRedact = (keys=%d, vals=%d), want (1, 0)", repKeys, repVals)
				}
				got, _ := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("invalid JSON output: %s", got.Str())
				}
				if strings.Contains(got.Str(), tc.leaked) {
					t.Fatalf("leaked %q in %s", tc.leaked, got.Str())
				}
				var parsed map[string]string
				if err := json.Unmarshal([]byte(got.Str()), &parsed); err != nil {
					t.Fatalf("unmarshal: %v (%s)", err, got.Str())
				}
				if parsed[tc.wantKey] != tc.wantVal || parsed["other"] != "ok" {
					t.Fatalf("parsed = %#v, want %s=%q other=ok", parsed, tc.wantKey, tc.wantVal)
				}
			})
		}
	})

	t.Run("key-agnostic colon-string pattern does not clobber HMAC pseudonym", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedValuePatterns: []string{`:"[A-Za-z0-9_:-]{20,}`},
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"id"},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"id":"bob"}`)
		keys, vals := r.RedactMap(m)
		if keys != 1 || vals != 0 {
			t.Fatalf("counts = (%d, %d), want (1, 0)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON output: %s", got.Str())
		}
		want := fmt.Sprintf(`{"id":%q}`, wantDigest(testHMACKey, "k1", []byte("bob")))
		if got.Str() != want {
			t.Fatalf("got %s, want %s", got.Str(), want)
		}
	})

	t.Run("key-agnostic colon-string pattern does not clobber nested double-encoded HMAC pseudonym", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedValuePatterns: []string{`:"[A-Za-z0-9_:\\"{}.-]{50,}`},
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"user.id"},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"log":"{\"user.id\":\"alice\"}"}`)
		keys, vals := r.RedactMap(m)
		if keys != 1 || vals != 0 {
			t.Fatalf("counts = (%d, %d), want (1, 0)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON output: %s", got.Str())
		}
		var outer map[string]string
		if err := json.Unmarshal([]byte(got.Str()), &outer); err != nil {
			t.Fatalf("outer unmarshal: %v", err)
		}
		var inner map[string]string
		if err := json.Unmarshal([]byte(outer["log"]), &inner); err != nil {
			t.Fatalf("inner unmarshal: %v (%s)", err, outer["log"])
		}
		wantPseudo := wantDigest(testHMACKey, "k1", []byte("alice"))
		if inner["user.id"] != wantPseudo {
			t.Fatalf("inner user.id = %q, want %q", inner["user.id"], wantPseudo)
		}
	})
}

func TestJSONScrubAlwaysEmitsValidJSONAndScrubsBoolNull(t *testing.T) {
	const customMask = `"$1"\scrubbed`
	r := mustNew(t, Config{
		BlockedKeys:          []string{"password"},
		BlockedValuePatterns: []string{`"ssn"\s*:\s*"[0-9-]+"`, `(?i)pin"?\s*[:=]\s*\S+`, `\btrue\b`, `\bnull\b`},
		MaskReplacement:      customMask,
		ParseJSONStrings:     true,
	})

	cases := []struct {
		name     string
		input    string
		mustHide []string
		mustKeep []string
		wantKeys int
		wantVals int
	}{
		{
			name:     "cross-structure ssn unmodified",
			input:    `{"ssn":"123-45-6789"}`,
			mustHide: []string{"123-45-6789"},
			wantKeys: 0,
			wantVals: 1,
		},
		{
			name:     "cross-structure ssn alongside blocked password",
			input:    `{"password":"pw","ssn":"123-45-6789"}`,
			mustHide: []string{"pw", "123-45-6789"},
			wantKeys: 1,
			wantVals: 1,
		},
		{
			name:     "bool and null leaves scrubbed to valid JSON strings",
			input:    `{"flag":true,"empty":null}`,
			mustHide: []string{"true", "null"},
			wantKeys: 0,
			wantVals: 2,
		},
		{
			name:     "pin pattern preserves sibling user and stays valid JSON",
			input:    `{"pin": "9999", "user": "alice"}`,
			mustHide: []string{"9999"},
			mustKeep: []string{"alice"},
			wantKeys: 0,
			wantVals: 1,
		},
		{
			name:     "pin pattern alongside blocked password preserves sibling user",
			input:    `{"password": "pw", "pin": "9999", "user": "alice"}`,
			mustHide: []string{"pw", "9999"},
			mustKeep: []string{"alice"},
			wantKeys: 1,
			wantVals: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			keys, vals := r.RedactMap(m)
			if keys != tc.wantKeys || vals != tc.wantVals {
				t.Fatalf("counts = (%d, %d), want (%d, %d)", keys, vals, tc.wantKeys, tc.wantVals)
			}
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON emitted: %s", got.Str())
			}
			for _, s := range tc.mustHide {
				if strings.Contains(got.Str(), s) {
					t.Fatalf("leaked %q in %s", s, got.Str())
				}
			}
			for _, s := range tc.mustKeep {
				if !strings.Contains(got.Str(), s) {
					t.Fatalf("lost %q in %s", s, got.Str())
				}
			}
			var parsed map[string]string
			if err := json.Unmarshal([]byte(got.Str()), &parsed); err != nil {
				t.Fatalf("unmarshal: %v (%s)", err, got.Str())
			}
		})
	}
}

func TestJSONScrubPreservesFormattingSpacingKeyOrderAndEscapes(t *testing.T) {
	t.Run("python json.dumps spacing pattern still fires alongside blocked key", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          DefaultBlockedKeys(),
			BlockedValuePatterns: []string{`"home_address": "[^"]*"`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"home_address": "1 Main St, Springfield", "token": "t-123"}`)
		keys, vals := r.RedactMap(m)
		if keys != 1 || vals != 1 {
			t.Fatalf("counts = (%d, %d), want (1, 1)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		for _, leaked := range []string{"1 Main St", "Springfield", "t-123"} {
			if strings.Contains(got.Str(), leaked) {
				t.Fatalf("leaked %q in %s", leaked, got.Str())
			}
		}
	})

	t.Run("key-order cross-sibling pattern scrubs overlapped members cleanly", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`"a":\s*1,\s*"b":\s*2`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"a": 1, "b": 2, "c": "keep"}`)
		keys, vals := r.RedactMap(m)
		if keys != 0 || vals != 1 {
			t.Fatalf("counts = (%d, %d), want (0, 1)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		want := `{"[REDACTED]": "[REDACTED]", "[REDACTED]": "[REDACTED]", "c": "keep"}`
		if got.Str() != want {
			t.Fatalf("got %s, want %s", got.Str(), want)
		}
	})

	t.Run("escaped-slash URL pattern fires and unmodified sibling keeps raw formatting", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`https:\\/\\/secret\.example\.com\\/tok`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"z":  1, "url":"https:\/\/secret.example.com\/tok", "password":"pw", "ok":"https:\/\/benign.example"}`)
		keys, vals := r.RedactMap(m)
		if keys != 1 || vals != 1 {
			t.Fatalf("counts = (%d, %d), want (1, 1)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if strings.Contains(got.Str(), "secret.example.com") || strings.Contains(got.Str(), `"pw"`) {
			t.Fatalf("leaked secret in %s", got.Str())
		}
		if !strings.Contains(got.Str(), `"z":  1`) || !strings.Contains(got.Str(), `"https:\/\/benign.example"`) {
			t.Fatalf("unmodified sibling formatting/escapes altered: %s", got.Str())
		}
	})
}

func TestJSONScrubUnicodeEscapeBypassBlocked(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:          []string{"password"},
		BlockedValuePatterns: []string{`"ssn"\s*:\s*"[0-9-]+"`},
		ParseJSONStrings:     true,
	})
	td := ptrace.NewTraces()
	td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", `{"\u0073sn":"123-45-6789"}`)

	out := r.Traces(td)
	if out == td {
		t.Fatal("Traces failed to clone on unicode-escaped key matching cross-structure pattern")
	}
	got, _ := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
	if !json.Valid([]byte(got.Str())) {
		t.Fatalf("invalid JSON: %s", got.Str())
	}
	if strings.Contains(got.Str(), "123-45-6789") {
		t.Fatalf("unicode-escape bypass leaked secret: %s", got.Str())
	}
	keys, vals := r.RedactTraces(td)
	if keys != 0 || vals != 1 {
		t.Fatalf("in-place counts = (%d, %d), want (0, 1)", keys, vals)
	}
	gotIP, _ := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
	if gotIP.Str() != got.Str() {
		t.Fatalf("in-place %q != COW %q", gotIP.Str(), got.Str())
	}
}

func TestJSONScrubKeyCollisionPreservesBothValues(t *testing.T) {
	r := mustNew(t, Config{
		BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
		ParseJSONStrings:     true,
	})
	m := pcommon.NewMap()
	m.PutStr("p", `{"Bearer abc":"keep-1","Bearer xyz":"keep-2"}`)
	keys, vals := r.RedactMap(m)
	if keys != 0 || vals != 2 {
		t.Fatalf("counts = (%d, %d), want (0, 2)", keys, vals)
	}
	got, _ := m.Get("p")
	want := `{"[REDACTED]":"keep-1","[REDACTED]":"keep-2"}`
	if got.Str() != want {
		t.Fatalf("got %s, want %s", got.Str(), want)
	}
	if !json.Valid([]byte(got.Str())) {
		t.Fatalf("invalid JSON: %s", got.Str())
	}
}

func TestJSONScrubNestedArrayPerformanceBudget(t *testing.T) {
	cases := []struct {
		name      string
		sizeBytes int
		maxAlloc  uint64
	}{
		{
			name:      "64 KiB nested JSON strings",
			sizeBytes: DefaultMaxJSONParseBytes,
			maxAlloc:  4 * 1024 * 1024,
		},
		{
			name:      "1 MiB nested JSON strings",
			sizeBytes: MaxAllowedJSONParseBytes,
			maxAlloc:  32 * 1024 * 1024,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := mustNew(t, Config{
				BlockedKeys:          []string{"password"},
				BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
				ParseJSONStrings:     true,
				MaxJSONParseBytes:    tc.sizeBytes,
			})
			var b strings.Builder
			b.Grow(tc.sizeBytes)
			b.WriteByte('[')
			elem := `"{\"a\":1}"`
			for b.Len()+len(elem)+48 < tc.sizeBytes {
				if b.Len() > 1 {
					b.WriteByte(',')
				}
				b.WriteString(elem)
			}
			b.WriteString(`,"{\"password\":\"tail-secret\"}"]`)
			payload := b.String()

			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			m := pcommon.NewMap()
			m.PutStr("arr", payload)
			keys, vals := r.RedactMap(m)
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)

			if keys != 1 || vals != 0 {
				t.Fatalf("counts = (%d, %d), want (1, 0)", keys, vals)
			}
			got, _ := m.Get("arr")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON output")
			}
			if strings.Contains(got.Str(), "tail-secret") {
				t.Fatal("trailing secret leaked")
			}
			allocBytes := after.TotalAlloc - before.TotalAlloc
			t.Logf("%s: payload=%dB, alloc=%dB, elapsed=%v", tc.name, len(payload), allocBytes, elapsed)
			if allocBytes > tc.maxAlloc {
				t.Fatalf("%s allocated %d bytes (> %d), elapsed=%v", tc.name, allocBytes, tc.maxAlloc, elapsed)
			}
		})
	}
}

func TestJSONScrubCompactSpillDoesNotCorruptSibling(t *testing.T) {
	wantPseudo := wantDigest(testHMACKey, "k1", []byte("alice"))

	t.Run("bounded regex keeps protected member and leaves compact sibling untouched", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			PseudonymizeKeys:     []string{"user.id"},
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			BlockedValuePatterns: []string{`(?i)"?(?:password|user\.id)"?\s*[:=]\s*"?[^",\s}]+`},
			ParseJSONStrings:     true,
		})
		for _, tc := range []struct {
			name    string
			input   string
			wantKey string
			wantVal string
		}{
			{
				name:    "pseudonymized member before sibling in compact JSON",
				input:   `{"user.id":"alice","other":"ok"}`,
				wantKey: "user.id",
				wantVal: wantPseudo,
			},
			{
				name:    "blocked member before sibling in compact JSON",
				input:   `{"password":"pw","other":"ok"}`,
				wantKey: "password",
				wantVal: DefaultMaskReplacement,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m := pcommon.NewMap()
				m.PutStr("p", tc.input)
				keys, vals := r.RedactMap(m)
				if keys != 1 || vals != 0 {
					t.Fatalf("counts = (%d, %d), want (1, 0)", keys, vals)
				}
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("invalid JSON: %s", got.Str())
				}
				var parsed map[string]string
				if err := json.Unmarshal([]byte(got.Str()), &parsed); err != nil {
					t.Fatalf("unmarshal: %v (%s)", err, got.Str())
				}
				if parsed[tc.wantKey] != tc.wantVal || parsed["other"] != "ok" {
					t.Fatalf("parsed = %#v, want %s=%q other=ok (raw=%s)", parsed, tc.wantKey, tc.wantVal, got.Str())
				}
			})
		}
	})

	t.Run("unbounded \\S+ preserves protected HMAC and mask while masking overlapped compact sibling as valid JSON", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			PseudonymizeKeys:     []string{"user.id"},
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			BlockedValuePatterns: []string{`(?i)"?(?:password|user\.id)"?\s*[:=]\s*\S+`},
			ParseJSONStrings:     true,
		})
		for _, tc := range []struct {
			name    string
			input   string
			wantKey string
			wantVal string
		}{
			{
				name:    "pseudonymized member with compact sibling",
				input:   `{"user.id":"alice","other":"ok"}`,
				wantKey: "user.id",
				wantVal: wantPseudo,
			},
			{
				name:    "blocked member with compact sibling",
				input:   `{"password":"pw","other":"ok"}`,
				wantKey: "password",
				wantVal: DefaultMaskReplacement,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m := pcommon.NewMap()
				m.PutStr("p", tc.input)
				keys, vals := r.RedactMap(m)
				if keys != 1 || vals != 1 {
					t.Fatalf("counts = (%d, %d), want (1, 1)", keys, vals)
				}
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("invalid JSON: %s", got.Str())
				}
				var parsed map[string]string
				if err := json.Unmarshal([]byte(got.Str()), &parsed); err != nil {
					t.Fatalf("unmarshal: %v (%s)", err, got.Str())
				}
				if parsed[tc.wantKey] != tc.wantVal {
					t.Fatalf("parsed[%q] = %q, want %q (raw=%s)", tc.wantKey, parsed[tc.wantKey], tc.wantVal, got.Str())
				}
				if strings.Contains(got.Str(), `"other"`) || strings.Contains(got.Str(), `"ok"`) {
					t.Fatalf("overlapped compact sibling should be masked under unbounded \\S+: %s", got.Str())
				}
			})
		}
	})
}

func TestJSONScrubPartiallyModifiedMemberAndNestedEscapeUpgrade(t *testing.T) {
	t.Run("member pattern upgrades partially scrubbed email leaf to full mask", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys: DefaultBlockedKeys(),
			BlockedValuePatterns: []string{
				`"home_address": "[^"]*"`,
				`[a-z0-9._%+-]+@[a-z0-9.-]+`,
			},
			ParseJSONStrings: true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"home_address": "1 Main St, Springfield (alice@example.com)", "token": "t-123"}`)
		keys, vals := r.RedactMap(m)
		if keys != 1 || vals != 1 {
			t.Fatalf("counts = (%d, %d), want (1, 1)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		for _, leaked := range []string{"Main St", "Springfield", "alice@example.com", "t-123"} {
			if strings.Contains(got.Str(), leaked) {
				t.Fatalf("leaked %q in %s", leaked, got.Str())
			}
		}
		var parsed map[string]string
		if err := json.Unmarshal([]byte(got.Str()), &parsed); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if parsed["token"] != DefaultMaskReplacement || parsed[DefaultMaskReplacement] != DefaultMaskReplacement {
			t.Fatalf("parsed = %#v, want fully masked home_address member and token", parsed)
		}
		if r.valuePattern.MatchString(got.Str()) {
			t.Fatalf("valuePattern still matches output: %s", got.Str())
		}
	})

	t.Run("member pattern upgrades partially scrubbed nested JSON string to full mask", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`"card":"[^"]*"`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"card":"[4111111111111111,{\"password\":\"x\"}]"}`)
		keys, vals := r.RedactMap(m)
		if keys != 0 || vals != 1 {
			t.Fatalf("counts = (%d, %d), want (0, 1)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if strings.Contains(got.Str(), "4111111111111111") || strings.Contains(got.Str(), `"x"`) {
			t.Fatalf("leaked card or password: %s", got.Str())
		}
		if r.valuePattern.MatchString(got.Str()) {
			t.Fatalf("valuePattern still matches output: %s", got.Str())
		}
		if got.Str() != `{"[REDACTED]":"[REDACTED]"}` {
			t.Fatalf("got %s, want {\"[REDACTED]\":\"[REDACTED]\"}", got.Str())
		}
	})

	t.Run("key-prefix pattern masks key when scalar leaf partially scrubbed", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedValuePatterns: []string{`Bearer [a-z0-9]+`, `"secret_id_[0-9]+"\s*:\s*"`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"secret_id_42": "hello Bearer tok123"}`)
		keys, vals := r.RedactMap(m)
		if keys != 0 || vals != 1 {
			t.Fatalf("counts = (%d, %d), want (0, 1)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if strings.Contains(got.Str(), "secret_id_42") || strings.Contains(got.Str(), "tok123") {
			t.Fatalf("leaked key or token: %s", got.Str())
		}
	})

	t.Run("key-prefix pattern masks key when nested object container modified", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`"secret_key_[0-9]+"\s*:\s*\{`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"secret_key_999": {"password": "pw"}}`)
		keys, vals := r.RedactMap(m)
		if keys != 1 || vals != 1 {
			t.Fatalf("counts = (%d, %d), want (1, 1)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if strings.Contains(got.Str(), "secret_key_999") || strings.Contains(got.Str(), `"pw"`) {
			t.Fatalf("leaked key or password: %s", got.Str())
		}
	})

	t.Run("escape-aware pattern catches remaining secret inside partially scrubbed nested JSON string", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`\\"ssn\\":\\"[0-9-]+\\"`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"log": "{\"password\":\"pw\",\"ssn\":\"123-45-6789\"}"}`)
		keys, vals := r.RedactMap(m)
		if keys != 0 || vals != 1 {
			t.Fatalf("counts = (%d, %d), want (0, 1)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if strings.Contains(got.Str(), "123-45-6789") || strings.Contains(got.Str(), `"pw"`) {
			t.Fatalf("leaked ssn or pw: %s", got.Str())
		}
		if got.Str() != `{"log": "[REDACTED]"}` {
			t.Fatalf("got %s, want {\"log\": \"[REDACTED]\"}", got.Str())
		}
	})

	t.Run("escape-aware pattern catches escaped URL alongside email in same plain string leaf", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedValuePatterns: []string{
				`[a-z0-9._%+-]+@[a-z0-9.-]+`,
				`https:\\/\\/secret\.example\\/\S+`,
			},
			ParseJSONStrings: true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"url": "https:\/\/secret.example\/tok (alice@example.com)"}`)
		keys, vals := r.RedactMap(m)
		if keys != 0 || vals != 1 {
			t.Fatalf("counts = (%d, %d), want (0, 1)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if strings.Contains(got.Str(), "secret.example") || strings.Contains(got.Str(), "alice@example.com") {
			t.Fatalf("leaked url or email: %s", got.Str())
		}
		if got.Str() != `{"url": "[REDACTED]"}` {
			t.Fatalf("got %s", got.Str())
		}
	})
}

func TestJSONScrubAnchoredQuoteFreeAndCanonicalSeparator(t *testing.T) {
	t.Run("anchored pattern scrubs quote-free numeric array", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedValuePatterns: []string{`^\d{16}$`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `[4111111111111111]`)
		keys, vals := r.RedactMap(m)
		if keys != 0 || vals != 1 {
			t.Fatalf("counts = (%d, %d), want (0, 1)", keys, vals)
		}
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if got.Str() != `["[REDACTED]"]` {
			t.Fatalf("got %s, want [\"[REDACTED]\"]", got.Str())
		}
	})

	t.Run("canonicalMember preserves original separator for unicode-escaped key and value", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedValuePatterns: []string{`"home_address": "[^"]*"`, `"ssn": "[0-9-]+"`},
			ParseJSONStrings:     true,
		})
		for _, tc := range []struct {
			name   string
			input  string
			leaked string
		}{
			{
				name:   "unicode-escaped key with space after colon",
				input:  `{"\u0068ome_address": "1 Main St, Springfield"}`,
				leaked: "Main St",
			},
			{
				name:   "unicode-escaped value with space after colon",
				input:  `{"ssn": "123\u002d45-6789"}`,
				leaked: "6789",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				td := ptrace.NewTraces()
				td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", tc.input)
				out := r.Traces(td)
				if out == td {
					t.Fatalf("Traces failed to clone for %s", tc.input)
				}
				got, _ := out.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("invalid JSON: %s", got.Str())
				}
				if strings.Contains(got.Str(), tc.leaked) {
					t.Fatalf("leaked %q in %s", tc.leaked, got.Str())
				}
			})
		}
	})
}

func TestJSONScrubConsecutiveLoneLowSurrogatesParity(t *testing.T) {
	raw := `{"k":"\uDC00\uDC01"}`
	var std map[string]string
	if err := json.Unmarshal([]byte(raw), &std); err != nil {
		t.Fatalf("stdlib json.Unmarshal: %v", err)
	}
	var arena jsonParseArena
	p := jsonParser{s: raw, pos: 0, end: len(raw), maxDepth: 4, arena: &arena}
	rootIdx, ok := p.parseRoot()
	if !ok {
		t.Fatal("parseRoot failed")
	}
	mIdx := arena.nodes[rootIdx].firstChild
	val := arena.nodes[arena.members[mIdx].valIdx]
	if val.str != std["k"] {
		t.Fatalf("decoded = %q (%x), want stdlib %q (%x)", val.str, []byte(val.str), std["k"], []byte(std["k"]))
	}
}

func TestJSONScrubCOWDryRunResidualOnlyPass(t *testing.T) {
	var repKeys, repVals int
	r := mustNew(t, Config{
		BlockedValuePatterns: []string{`"a":\s*1,\s*"b":\s*2`},
		ParseJSONStrings:     true,
		OnRedact: func(matchType string, n int) {
			switch matchType {
			case MatchKey:
				repKeys += n
			case MatchValue:
				repVals += n
			}
		},
	})
	input := `{"a": 1, "b": 2, "c": 3}`

	// Traces COW dry-run -> clone -> apply must trigger solely via residual pass.
	td := ptrace.NewTraces()
	td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
	tdOut := r.Traces(td)
	if tdOut == td {
		t.Fatal("Traces failed to clone on residual-only cross-sibling match")
	}
	if repKeys != 0 || repVals != 1 {
		t.Fatalf("Traces OnRedact = (%d, %d), want (0, 1)", repKeys, repVals)
	}
	gotSpan, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
	want := `{"[REDACTED]": "[REDACTED]", "[REDACTED]": "[REDACTED]", "c": 3}`
	if !json.Valid([]byte(gotSpan.Str())) || gotSpan.Str() != want {
		t.Fatalf("Traces got %s, want %s", gotSpan.Str(), want)
	}

	// Logs COW dry-run -> clone -> apply must agree identically.
	repKeys, repVals = 0, 0
	ld := plog.NewLogs()
	ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Attributes().PutStr("p", input)
	ldOut := r.Logs(ld)
	if ldOut == ld {
		t.Fatal("Logs failed to clone on residual-only cross-sibling match")
	}
	if repKeys != 0 || repVals != 1 {
		t.Fatalf("Logs OnRedact = (%d, %d), want (0, 1)", repKeys, repVals)
	}
	gotLog, _ := ldOut.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes().Get("p")
	if gotLog.Str() != gotSpan.Str() {
		t.Fatalf("Logs got %s != Traces %s", gotLog.Str(), gotSpan.Str())
	}
}

func TestJSONScrubResidualPerformanceBudget(t *testing.T) {
	cases := []struct {
		name      string
		sizeBytes int
		build     func(int) string
		pattern   string
		maxTime   time.Duration
	}{
		{
			name:      "64 KiB cross-sibling array of objects",
			sizeBytes: DefaultMaxJSONParseBytes,
			build: func(limit int) string {
				var b strings.Builder
				b.Grow(limit)
				b.WriteByte('[')
				elem := `{"a":1,"b":2}`
				for b.Len()+len(elem)+2 < limit {
					if b.Len() > 1 {
						b.WriteByte(',')
					}
					b.WriteString(elem)
				}
				b.WriteByte(']')
				return b.String()
			},
			pattern: `"a":1,"b":2`,
			maxTime: 500 * time.Millisecond,
		},
		{
			name:      "256 KiB duplicate-key cross-sibling object",
			sizeBytes: 256 * 1024,
			build: func(limit int) string {
				var b strings.Builder
				b.Grow(limit)
				b.WriteByte('{')
				pair := `"a":1,"b":2`
				for b.Len()+len(pair)+2 < limit {
					if b.Len() > 1 {
						b.WriteByte(',')
					}
					b.WriteString(pair)
				}
				b.WriteByte('}')
				return b.String()
			},
			pattern: `"a":1,"b":2`,
			maxTime: 500 * time.Millisecond,
		},
		{
			name:      "1 MiB cross-sibling array of objects",
			sizeBytes: MaxAllowedJSONParseBytes,
			build: func(limit int) string {
				var b strings.Builder
				b.Grow(limit)
				b.WriteByte('[')
				elem := `{"a":1,"b":2}`
				for b.Len()+len(elem)+2 < limit {
					if b.Len() > 1 {
						b.WriteByte(',')
					}
					b.WriteString(elem)
				}
				b.WriteByte(']')
				return b.String()
			},
			pattern: `"a":1,"b":2`,
			maxTime: time.Second,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := mustNew(t, Config{
				BlockedValuePatterns: []string{tc.pattern},
				ParseJSONStrings:     true,
				MaxJSONParseBytes:    tc.sizeBytes,
			})
			payload := tc.build(tc.sizeBytes)
			m := pcommon.NewMap()
			m.PutStr("p", payload)
			start := time.Now()
			keys, vals := r.RedactMap(m)
			elapsed := time.Since(start)

			if keys != 0 || vals == 0 {
				t.Fatalf("counts = (%d, %d), expected value hits", keys, vals)
			}
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatal("invalid JSON output")
			}
			if strings.Contains(got.Str(), tc.pattern) {
				t.Fatalf("residual pattern still present")
			}
			limit := tc.maxTime
			if raceEnabled {
				limit *= 15
			}
			t.Logf("%s: payload=%dB, vals=%d, elapsed=%v (limit=%v, race=%v)", tc.name, len(payload), vals, elapsed, limit, raceEnabled)
			if elapsed > limit {
				t.Fatalf("%s took %v (> %v)", tc.name, elapsed, limit)
			}
		})
	}
}

func TestJSONScrubRawCoverageSupersetVectors(t *testing.T) {
	wantAlice := wantDigest(testHMACKey, "k1", []byte("alice"))

	cases := []struct {
		name     string
		cfg      Config
		input    string
		mustHide []string
		mustKeep []string
	}{
		{
			name: "A1 cross-member user+ssn pair",
			cfg: Config{
				BlockedValuePatterns: []string{`"user":\s*"[^"]+",\s*"ssn":\s*"[^"]+"`},
				ParseJSONStrings:     true,
			},
			input:    `{"user": "alice", "ssn": "123-45-6789", "ok": "keep"}`,
			mustHide: []string{"alice", "123-45-6789"},
			mustKeep: []string{"keep"},
		},
		{
			name: "A2 cross-member user+ssn alongside blocked password",
			cfg: Config{
				BlockedKeys:          []string{"password"},
				BlockedValuePatterns: []string{`"user":\s*"[^"]+",\s*"ssn":\s*"[^"]+"`},
				ParseJSONStrings:     true,
			},
			input:    `{"user": "alice", "ssn": "123-45-6789", "password": "pw"}`,
			mustHide: []string{"alice", "123-45-6789", `"pw"`},
		},
		{
			name: "A3 array container pattern with inner blocked password",
			cfg: Config{
				BlockedKeys:          []string{"password"},
				BlockedValuePatterns: []string{`"cards":\s*\[[^\]]*\]`},
				ParseJSONStrings:     true,
			},
			input:    `{"cards": ["4111111111111111", {"password": "x"}], "ok": "keep"}`,
			mustHide: []string{"4111111111111111", `"x"`, `"cards"`},
			mustKeep: []string{"keep"},
		},
		{
			name: "A4 object container pattern with inner blocked password",
			cfg: Config{
				BlockedKeys:          []string{"password"},
				BlockedValuePatterns: []string{`"address":\s*\{[^}]*\}`},
				ParseJSONStrings:     true,
			},
			input:    `{"address": {"street": "1 Main St", "password": "x"}, "ok": "keep"}`,
			mustHide: []string{"1 Main St", `"street"`, `"address"`, `"x"`},
			mustKeep: []string{"keep"},
		},
		{
			name: "A5 array container pattern preserves inner pseudonymized HMAC while masking sibling",
			cfg: Config{
				PseudonymizeKeys:     []string{"user.id"},
				HMACKey:              testHMACKey,
				HMACKeyID:            "k1",
				BlockedValuePatterns: []string{`"cards":\s*\[[^\]]*\]`},
				ParseJSONStrings:     true,
			},
			input:    `{"cards": ["4111111111111111", {"user.id": "alice"}], "ok": "keep"}`,
			mustHide: []string{"4111111111111111", `"alice"`, `"cards"`},
			mustKeep: []string{wantAlice, "keep"},
		},
		{
			name: "A6 cross-member pattern starting on pseudonymized key preserves HMAC and masks sibling ssn",
			cfg: Config{
				PseudonymizeKeys:     []string{"user"},
				HMACKey:              testHMACKey,
				HMACKeyID:            "k1",
				BlockedValuePatterns: []string{`"user":\s*"[^"]+",\s*"ssn":\s*"[^"]+"`},
				ParseJSONStrings:     true,
			},
			input:    `{"user": "alice", "ssn": "123-45-6789", "ok": "keep"}`,
			mustHide: []string{`"alice"`, "123-45-6789", `"ssn"`},
			mustKeep: []string{wantAlice, "keep"},
		},
		{
			name: "E1 nested JSON with blocked password and escaped https URL",
			cfg: Config{
				BlockedKeys:          []string{"password"},
				BlockedValuePatterns: []string{`https:\\/\\/secret\.example\\/\S+`},
				ParseJSONStrings:     true,
			},
			input:    `{"log": "{\"password\":\"pw\",\"url\":\"https:\\/\\/secret.example\\/tok\"}"}`,
			mustHide: []string{"secret.example", `"pw"`},
		},
		{
			name: "A6d nested JSON with blocked password and escaped user+ssn pair",
			cfg: Config{
				BlockedKeys:          []string{"password"},
				BlockedValuePatterns: []string{`\\"user\\":\\"[^\\"]+\\",\\"ssn\\":\\"[^\\"]+\\"`},
				ParseJSONStrings:     true,
			},
			input:    `{"log": "{\"password\":\"pw\",\"user\":\"alice\",\"ssn\":\"123-45-6789\"}"}`,
			mustHide: []string{"alice", "123-45-6789", `"pw"`},
		},
		{
			name: "B1 member pattern referencing Bearer prefix upgrades partially scrubbed session string",
			cfg: Config{
				BlockedValuePatterns: []string{`"session": "Bearer [^"]+"`, `Bearer [a-z.]+`},
				ParseJSONStrings:     true,
			},
			input:    `{"session": "Bearer abc.def user=alice ip=10.0.0.1", "ok": "keep"}`,
			mustHide: []string{"abc.def", "user=alice", "10.0.0.1"},
			mustKeep: []string{"keep"},
		},
		{
			name: "B4 member pattern on unquoted number upgrades partially scrubbed numeric token",
			cfg: Config{
				BlockedValuePatterns: []string{`"acct": \d+`, `\d{16}`},
				ParseJSONStrings:     true,
			},
			input:    `{"acct": 41111111111111119999, "ok": "keep"}`,
			mustHide: []string{"4111111111111111", "9999"},
			mustKeep: []string{"keep"},
		},
		{
			name: "P3-1 blocked key quote-wrapped value pattern also masks key name",
			cfg: Config{
				BlockedKeys:          []string{"secret_token"},
				BlockedValuePatterns: []string{`"secret_token"`},
				ParseJSONStrings:     true,
			},
			input:    `{"secret_token": "val-123", "ok": "keep"}`,
			mustHide: []string{"secret_token", "val-123"},
			mustKeep: []string{"keep"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := mustNew(t, tc.cfg)
			// Verify both in-place and copy-on-write paths agree identically.
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			keys, vals := r.RedactMap(m)
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON output: %s", got.Str())
			}
			for _, h := range tc.mustHide {
				if strings.Contains(got.Str(), h) {
					t.Fatalf("leaked %q in %s", h, got.Str())
				}
			}
			for _, k := range tc.mustKeep {
				if !strings.Contains(got.Str(), k) {
					t.Fatalf("missing expected %q in %s", k, got.Str())
				}
			}

			td := ptrace.NewTraces()
			td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", tc.input)
			tdOut := r.Traces(td)
			if tdOut == td {
				t.Fatalf("Traces failed to clone (counts=(%d,%d))", keys, vals)
			}
			gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
			if gotCOW.Str() != got.Str() {
				t.Fatalf("COW mismatch:\n  COW:      %s\n  in-place: %s", gotCOW.Str(), got.Str())
			}
		})
	}
}

func TestJSONScrubDeepNestingPerformanceBudget(t *testing.T) {
	buildDeep := func(depth, targetBytes int) string {
		var b strings.Builder
		b.Grow(targetBytes + 64)
		for i := 0; i < depth-1; i++ {
			b.WriteString(`{"n":`)
		}
		b.WriteByte('[')
		leaf := `"ok"`
		// Leave room for closing brackets and braces.
		budget := targetBytes - b.Len() - depth - 1
		for b.Len()+len(leaf)+1 < budget {
			if b.Len() > (depth-1)*5+1 {
				b.WriteByte(',')
			}
			b.WriteString(leaf)
		}
		b.WriteByte(']')
		for i := 0; i < depth-1; i++ {
			b.WriteByte('}')
		}
		return b.String()
	}

	cases := []struct {
		name      string
		depth     int
		sizeBytes int
		maxTime   time.Duration
	}{
		{
			name:      "64 KiB depth 16 nested container",
			depth:     DefaultMaxJSONParseDepth,
			sizeBytes: DefaultMaxJSONParseBytes,
			maxTime:   100 * time.Millisecond,
		},
		{
			name:      "1 MiB depth 64 nested container",
			depth:     MaxAllowedJSONParseDepth,
			sizeBytes: MaxAllowedJSONParseBytes,
			maxTime:   time.Second,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := mustNew(t, Config{
				BlockedKeys:          []string{"password"},
				BlockedValuePatterns: []string{`(?i)secret[0-9]{10}|Bearer [A-Za-z0-9._-]+`},
				ParseJSONStrings:     true,
				MaxJSONParseBytes:    tc.sizeBytes,
				MaxJSONParseDepth:    tc.depth,
			})
			// Place one matching sibling at depth 1 alongside an untouched
			// depth-N subtree so rawNoMatch is false and valChanged is false at
			// every nested container level (exposing any O(depth * N) rescan).
			raw := buildDeep(tc.depth-1, tc.sizeBytes-40)
			payload := `{"hit":"Bearer tok12345","deep":` + raw + `}`

			limit := tc.maxTime
			if raceEnabled {
				limit *= 15
			}
			elapsed, attempts := measureBestElapsedWithinBudget(
				perfBudgetMaxAttempts, limit,
				func(attempt int) time.Duration {
					m := pcommon.NewMap()
					m.PutStr("p", payload)
					start := time.Now()
					keys, vals := r.RedactMap(m)
					dur := time.Since(start)

					if keys != 0 || vals != 1 {
						t.Fatalf("counts = (%d, %d), want (0, 1)", keys, vals)
					}
					got, _ := m.Get("p")
					if !json.Valid([]byte(got.Str())) {
						t.Fatal("invalid JSON output")
					}
					if strings.Contains(got.Str(), "tok12345") {
						t.Fatal("leaked tok12345")
					}
					if dur > limit {
						t.Logf(
							"attempt %d/%d exceeded budget: %v > %v",
							attempt, perfBudgetMaxAttempts, dur, limit,
						)
					}
					return dur
				},
			)
			t.Logf(
				"%s: payload=%dB, depth=%d, best=%v, attempts=%d (limit=%v, race=%v)",
				tc.name, len(payload), tc.depth, elapsed, attempts, limit, raceEnabled,
			)
			if elapsed > limit {
				t.Fatalf("%s best of %d attempts took %v (> %v)", tc.name, attempts, elapsed, limit)
			}
		})
	}
}

func assertNoSecretFragmentLeak(t *testing.T, label, off, on, secret string) {
	t.Helper()
	const fragLen = 8
	if len(secret) < fragLen {
		if !strings.Contains(off, secret) && strings.Contains(on, secret) {
			t.Fatalf("%s: ParseJSONStrings=false removed %q (%s) but ParseJSONStrings=true leaked it (%s)", label, secret, off, on)
		}
		return
	}
	for i := 0; i+fragLen <= len(secret); i++ {
		frag := secret[i : i+fragLen]
		if !strings.Contains(off, frag) && strings.Contains(on, frag) {
			t.Fatalf("%s: 8-byte fragment %q of %q removed when ParseJSONStrings=false (%s) but leaked when ParseJSONStrings=true (%s)",
				label, frag, secret, off, on)
		}
	}
}

func TestJSONScrubDecodedIntervalCoverage(t *testing.T) {
	// Assemble synthetic credential shapes from pieces so secret scanners do
	// not flag test fixtures.
	testJWT := "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlMTIzNDU2"
	testStripe := "sk_live_" + "99a8b7c6d5e4f3a2b1c0d9e8f7a6"
	jwtPattern := `eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`
	stripePattern := `sk_live_[A-Za-z0-9]{20,}`

	cases := []struct {
		name     string
		cfg      Config
		input    string
		secrets  []string
		wantSub  []string
		checkOff bool
	}{
		{
			name: "Bug1a_unicode_escape_prefix_shifts_leftmost_Bearer_match",
			cfg: Config{
				BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._~+/=-]+`},
				ParseJSONStrings:     true,
			},
			input:    `{"note": "\u0042earer Bearer SUPERSET_TOK_9f8e7d6c5b4a"}`,
			secrets:  []string{"SUPERSET_TOK_9f8e7d6c5b4a"},
			checkOff: true,
		},
		{
			name: "Bug1b_unicode_escape_suffix_breaks_word_boundary_in_decoded_string",
			cfg: Config{
				BlockedValuePatterns: []string{`Bearer SUPERSET_TOK_9f8e7d6c5b4a\b`, `trigger`},
				ParseJSONStrings:     true,
			},
			input:    `{"note": "trigger Bearer SUPERSET_TOK_9f8e7d6c5b4a\u0061bc"}`,
			secrets:  []string{"SUPERSET_TOK_9f8e7d6c5b4a"},
			checkOff: true,
		},
		{
			name: "Bug1c_anchored_prefix_takes_leftmost_match_leaving_bearer_secret_tail",
			cfg: Config{
				BlockedValuePatterns: []string{`^Bearer`, `Bearer [A-Za-z0-9._~+/=-]+`},
				ParseJSONStrings:     true,
			},
			input:    `{"note": "Bearer SUPERSET_TOK_9f8e7d6c5b4a"}`,
			secrets:  []string{"SUPERSET_TOK_9f8e7d6c5b4a"},
			checkOff: true,
		},
		{
			name: "Bug1d_anchored_numeric_prefix_on_array_leaves_16_digit_PAN_tail",
			cfg: Config{
				BlockedValuePatterns: []string{`^4111`, `\d{16}`},
				ParseJSONStrings:     true,
			},
			input:    `[4111222233334444]`,
			secrets:  []string{"222233334444"},
			checkOff: true,
		},
		{
			name: "Bug1d_anchored_numeric_alternation_on_object_value_leaves_tail",
			cfg: Config{
				BlockedValuePatterns: []string{`^\d{2}|\d{7}`},
				ParseJSONStrings:     true,
			},
			input:    `{"acct":12345678}`,
			secrets:  []string{"345678"},
			checkOff: true,
		},
		{
			name: "Bug1e_nested_JSON_unicode_escape_prefix_shifts_Bearer_match",
			cfg: Config{
				BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._~+/=-]+`},
				HMACKey:              testHMACKey,
				HMACKeyID:            "k1",
				PseudonymizeKeys:     []string{"user.id"},
				ParseJSONStrings:     true,
			},
			input:    `{"log": "{\"note\": \"\u0042earer Bearer SUPERSET_TOK_9f8e7d6c5b4a\", \"user.id\": \"alice\"}"}`,
			secrets:  []string{"SUPERSET_TOK_9f8e7d6c5b4a", "alice"},
			checkOff: true,
		},
		{
			name: "Bug1f_blocked_key_unicode_escape_prefix_shifts_Bearer_match",
			cfg: Config{
				BlockedKeys:          []string{"*secret_key*"},
				BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._~+/=-]+`},
				ParseJSONStrings:     true,
			},
			input:    `{"\u0042earer Bearer SUPERSET_TOK_9f8e7d6c5b4a_secret_key": "pw"}`,
			secrets:  []string{"SUPERSET_TOK_9f8e7d6c5b4a", `"pw"`},
			checkOff: true,
		},
		{
			name: "Bug1f_blocked_key_anchored_prefix_leaves_secret_tail",
			cfg: Config{
				BlockedKeys:          []string{"*secret_key*"},
				BlockedValuePatterns: []string{`^Bearer`, `Bearer [A-Za-z0-9._~+/=-]+`},
				ParseJSONStrings:     true,
			},
			input:    `{"Bearer SUPERSET_TOK_9f8e7d6c5b4a_secret_key": "pw"}`,
			secrets:  []string{"SUPERSET_TOK_9f8e7d6c5b4a", `"pw"`},
			checkOff: true,
		},
		{
			name: "escape_crossing_token_newline_JWT",
			cfg: Config{
				BlockedValuePatterns: []string{`(?i)token\s*[:=]\s*\w+`, jwtPattern},
				ParseJSONStrings:     true,
			},
			input:    fmt.Sprintf(`{"msg":"refresh token:\n%s"}`, testJWT),
			secrets:  []string{testJWT},
			checkOff: true,
		},
		{
			name: "escape_crossing_bearer_newline_JWT_object_value",
			cfg: Config{
				BlockedValuePatterns: []string{`(?i)bearer\s+[a-z0-9]+`, jwtPattern},
				ParseJSONStrings:     true,
			},
			input:    fmt.Sprintf(`{"auth":"Bearer\n%s"}`, testJWT),
			secrets:  []string{testJWT},
			checkOff: true,
		},
		{
			name: "escape_crossing_bearer_tab_JWT_array_element",
			cfg: Config{
				BlockedValuePatterns: []string{`(?i)bearer\s+[a-z0-9]+`, jwtPattern},
				ParseJSONStrings:     true,
			},
			input:    fmt.Sprintf(`["Bearer\t%s"]`, testJWT),
			secrets:  []string{testJWT},
			checkOff: true,
		},
		{
			name: "escape_crossing_bearer_newline_JWT_escaped_key",
			cfg: Config{
				BlockedValuePatterns: []string{`(?i)bearer\s+[a-z0-9]+`, jwtPattern},
				ParseJSONStrings:     true,
			},
			input:    fmt.Sprintf(`{"Bearer\n%s":"v"}`, testJWT),
			secrets:  []string{testJWT},
			checkOff: true,
		},
		{
			name: "escape_crossing_bearer_newline_JWT_nested_JSON_string",
			cfg: Config{
				BlockedValuePatterns: []string{`(?i)bearer\s+[a-z0-9]+`, jwtPattern},
				ParseJSONStrings:     true,
			},
			input:    fmt.Sprintf(`{"log":"{\"auth\":\"Bearer\\n%s\"}"}`, testJWT),
			secrets:  []string{testJWT},
			checkOff: true,
		},
		{
			name: "escape_crossing_key_newline_stripe_secret",
			cfg: Config{
				BlockedValuePatterns: []string{`(?i)key\s+\w{8}`, stripePattern},
				ParseJSONStrings:     true,
			},
			input:    fmt.Sprintf(`{"msg":"key\n%s"}`, testStripe),
			secrets:  []string{testStripe},
			checkOff: true,
		},
		{
			name: "anchored_caret_bearer_leaves_JWT_tail",
			cfg: Config{
				BlockedValuePatterns: []string{`^(?i)bearer\s+\w+`, jwtPattern},
				ParseJSONStrings:     true,
			},
			input:    fmt.Sprintf(`{"auth":"Bearer %s"}`, testJWT),
			secrets:  []string{testJWT},
			checkOff: true,
		},
		{
			name: "anchored_begin_text_leaves_stripe_tail",
			cfg: Config{
				BlockedValuePatterns: []string{`\A\w{6}`, stripePattern},
				ParseJSONStrings:     true,
			},
			input:    fmt.Sprintf(`{"k":"%s"}`, testStripe),
			secrets:  []string{testStripe},
			checkOff: true,
		},
		{
			name: "multiline_caret_after_newline_leaves_JWT_tail",
			cfg: Config{
				BlockedValuePatterns: []string{`(?m)^\w{4}`, jwtPattern},
				ParseJSONStrings:     true,
			},
			input:    fmt.Sprintf(`{"msg":"ok\n%s"}`, testJWT),
			secrets:  []string{testJWT},
			checkOff: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rOn := mustNew(t, tc.cfg)
			cfgOff := tc.cfg
			cfgOff.ParseJSONStrings = false
			rOff := mustNew(t, cfgOff)

			mOff := pcommon.NewMap()
			mOff.PutStr("p", tc.input)
			rOff.RedactMap(mOff)
			offVal, _ := mOff.Get("p")

			// In-place RedactMap.
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			inKeys, inVals := rOn.RedactMap(m)
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("in-place invalid JSON: %s", got.Str())
			}
			for _, sec := range tc.secrets {
				if strings.Contains(got.Str(), sec) {
					t.Fatalf("in-place leaked %q in %s", sec, got.Str())
				}
				if tc.checkOff {
					assertNoSecretFragmentLeak(t, tc.name+" (in-place)", offVal.Str(), got.Str(), sec)
				}
			}
			for _, sub := range tc.wantSub {
				if !strings.Contains(got.Str(), sub) {
					t.Fatalf("in-place missing %q in %s", sub, got.Str())
				}
			}

			// Copy-on-write Traces() must agree identically on output and counts.
			var cowKeys, cowVals int
			cfgCOW := tc.cfg
			cfgCOW.OnRedact = func(mt string, n int) {
				if mt == MatchKey {
					cowKeys += n
				} else {
					cowVals += n
				}
			}
			rCOW := mustNew(t, cfgCOW)
			td := ptrace.NewTraces()
			td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", tc.input)
			tdOut := rCOW.Traces(td)
			if tdOut == td {
				t.Fatalf("COW Traces failed to clone for %s", tc.name)
			}
			gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
			if gotCOW.Str() != got.Str() {
				t.Fatalf("COW %q != in-place %q", gotCOW.Str(), got.Str())
			}
			if cowKeys != inKeys || cowVals != inVals {
				t.Fatalf("COW counts (%d,%d) != in-place (%d,%d)", cowKeys, cowVals, inKeys, inVals)
			}
		})
	}
}

func TestJSONScrubProtectedMemberKeyTargets(t *testing.T) {
	t.Run("blocked key name matched by cross-member pattern is masked alongside its value", func(t *testing.T) {
		longSecretKey := "sk_live_" + "11223344556677889900aabbccddeeff0011223344" + "_secret"
		input := fmt.Sprintf(`{"note":"x","%s":"v"}`, longSecretKey)
		cfg := Config{
			BlockedKeys:          DefaultBlockedKeys(),
			BlockedValuePatterns: []string{`\S{48,}`},
			ParseJSONStrings:     true,
		}
		rOn := mustNew(t, cfg)
		cfgOff := cfg
		cfgOff.ParseJSONStrings = false
		rOff := mustNew(t, cfgOff)

		mOff := pcommon.NewMap()
		mOff.PutStr("p", input)
		rOff.RedactMap(mOff)
		offVal, _ := mOff.Get("p")

		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := rOn.RedactMap(m)
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if strings.Contains(got.Str(), "11223344") || strings.Contains(got.Str(), `"v"`) {
			t.Fatalf("leaked key or value in %s", got.Str())
		}
		assertNoSecretFragmentLeak(t, "blocked-key-cross-member", offVal.Str(), got.Str(), longSecretKey)

		// Verify COW Traces() parity.
		var cowKeys, cowVals int
		cfgCOW := cfg
		cfgCOW.OnRedact = func(mt string, n int) {
			if mt == MatchKey {
				cowKeys += n
			} else {
				cowVals += n
			}
		}
		rCOW := mustNew(t, cfgCOW)
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
		tdOut := rCOW.Traces(td)
		gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
			t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
		}
	})

	t.Run("pseudonymized key name matched by cross-member pattern masks key while preserving value HMAC", func(t *testing.T) {
		wantPseudo := wantDigest(testHMACKey, "k1", []byte("alice"))
		input := `{"a":"ok","user_alice_secret":"alice"}`
		cfg := Config{
			BlockedValuePatterns: []string{`ok","user_\w+`},
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"user_*"},
			ParseJSONStrings:     true,
		}
		rOn := mustNew(t, cfg)
		cfgOff := cfg
		cfgOff.ParseJSONStrings = false
		rOff := mustNew(t, cfgOff)

		mOff := pcommon.NewMap()
		mOff.PutStr("p", input)
		rOff.RedactMap(mOff)
		offVal, _ := mOff.Get("p")

		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := rOn.RedactMap(m)
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if strings.Contains(got.Str(), "user_alice_secret") || strings.Contains(got.Str(), `"alice"`) {
			t.Fatalf("leaked key or cleartext value in %s", got.Str())
		}
		if !strings.Contains(got.Str(), wantPseudo) {
			t.Fatalf("HMAC pseudonym missing from %s (want %s)", got.Str(), wantPseudo)
		}
		assertNoSecretFragmentLeak(t, "pseudonymized-key-cross-member", offVal.Str(), got.Str(), "user_alice_secret")

		// Verify COW Traces() parity.
		var cowKeys, cowVals int
		cfgCOW := cfg
		cfgCOW.OnRedact = func(mt string, n int) {
			if mt == MatchKey {
				cowKeys += n
			} else {
				cowVals += n
			}
		}
		rCOW := mustNew(t, cfgCOW)
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
		tdOut := rCOW.Traces(td)
		gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
			t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
		}
	})

	t.Run("glob-blocked key with embedded secret and newline escape is masked under \\S{48,}", func(t *testing.T) {
		const secret = "sk_live_" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4"
		for _, input := range []string{
			`{"refresh token:\n` + secret + `_secret_key":"v","user.id":"alice"}`,
			`{ "` + secret + `_secret":"v12345"}`,
		} {
			cfg := Config{
				BlockedKeys:          DefaultBlockedKeys(),
				HMACKey:              testHMACKey,
				HMACKeyID:            "k1",
				PseudonymizeKeys:     []string{"user.id"},
				BlockedValuePatterns: []string{`\S{48,}`},
				ParseJSONStrings:     true,
			}
			rOn := mustNew(t, cfg)
			cfgOff := cfg
			cfgOff.ParseJSONStrings = false
			rOff := mustNew(t, cfgOff)

			mOff := pcommon.NewMap()
			mOff.PutStr("p", input)
			rOff.RedactMap(mOff)
			offVal, _ := mOff.Get("p")

			m := pcommon.NewMap()
			m.PutStr("p", input)
			inKeys, inVals := rOn.RedactMap(m)
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON for %s: %s", input, got.Str())
			}
			assertNoSecretFragmentLeak(t, "glob-blocked-key", offVal.Str(), got.Str(), secret)

			td := ptrace.NewTraces()
			td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
			var cowKeys, cowVals int
			cfgCOW := cfg
			cfgCOW.OnRedact = func(mt string, n int) {
				if mt == MatchKey {
					cowKeys += n
				} else {
					cowVals += n
				}
			}
			rCOW := mustNew(t, cfgCOW)
			tdOut := rCOW.Traces(td)
			gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
			if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
				t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
			}
		}
	})
}

func TestRedactorStringIncludesJSONScrubConfig(t *testing.T) {
	r := mustNew(t, Config{
		BlockedKeys:       []string{"password"},
		HMACKey:           testHMACKey,
		HMACKeyID:         "k1",
		PseudonymizeKeys:  []string{"user.id"},
		ParseJSONStrings:  true,
		MaxJSONParseBytes: 4096,
		MaxJSONParseDepth: 8,
	})
	got := r.String()
	for _, want := range []string{
		"parse_json_strings:true",
		"max_json_parse_bytes:4096",
		"max_json_parse_depth:8",
		"hmac_key:" + redactedHMACKey,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("Redactor.String() = %q, missing %q", got, want)
		}
	}
	if strings.Contains(got, testHMACKey) {
		t.Fatalf("Redactor.String() leaked HMAC key: %q", got)
	}
}

func TestJSONScrubEscapeHeavyFragmentDifferential(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x291a5b6c, 0x7d8e9f01))

	secrets := []string{
		"SUPERSET_TOK_9f8e7d6c5b4a",
		"eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJkaWZmIn0.c2lnbmF0dXJlOTg3NjU0",
		"sk_live_" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4",
		"ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
		"4111222233334444",
	}
	patternSets := [][]string{
		{`Bearer [A-Za-z0-9._~+/=-]+`},
		{`^Bearer`, `Bearer [A-Za-z0-9._~+/=-]+`},
		{`(?i)bearer\s+[a-z0-9]+`, `eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`},
		{`(?i)token\s*[:=]\s*\w+`, `eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`},
		{`(?i)key\s+\w{8}`, `sk_live_[A-Za-z0-9]{20,}`},
		{`\A\w{6}`, `sk_live_[A-Za-z0-9]{20,}`, `ghp_[A-Za-z0-9]{20,}`},
		{`(?m)^\w{4}`, `eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`},
		{`Bearer SUPERSET_TOK_9f8e7d6c5b4a\b`, `trigger`},
		{`^4111`, `\d{16}`},
		{`^\d{2}|\d{7}`},
		{`\S{48,}`},
		{`https:\\/\\/secret\.example\\/\S+`, `Bearer [A-Za-z0-9._~+/=-]+`},
		{`"user"\s*:\s*"[^"]+"\s*,\s*"ssn"\s*:\s*"[^"]+"`},
	}
	prefixes := []string{
		"",
		"Bearer ",
		`\u0042earer Bearer `,
		`trigger Bearer `,
		`Bearer\n`,
		`Bearer\t`,
		`refresh token:\n`,
		`key\n`,
		`ok\n`,
		`\uD83D\uDE00 Bearer `,
		`https:\/\/secret.example\/`,
	}
	suffixes := []string{
		"",
		`\u0061bc`,
		`\nend`,
		` tail`,
		`_secret_key`,
		`\u0020ok`,
	}
	keys := []string{
		"note",
		"auth",
		"msg",
		"ssn",
		`\u0073sn`,
		"password",
		"user.id",
		"acct",
	}

	type compiledSet struct {
		pats    []string
		rOn     *Redactor
		rOff    *Redactor
		rCOW    *Redactor
		cowKeys int
		cowVals int
	}
	compiled := make([]compiledSet, len(patternSets))
	for i, pats := range patternSets {
		cs := &compiled[i]
		cs.pats = pats
		cfg := Config{
			BlockedKeys:          []string{"password", "*secret_key*"},
			BlockedValuePatterns: pats,
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"user.id"},
			ParseJSONStrings:     true,
		}
		cs.rOn = mustNew(t, cfg)
		cfgOff := cfg
		cfgOff.ParseJSONStrings = false
		cs.rOff = mustNew(t, cfgOff)
		cfgCOW := cfg
		cfgCOW.OnRedact = func(mt string, n int) {
			if mt == MatchKey {
				cs.cowKeys += n
			} else {
				cs.cowVals += n
			}
		}
		cs.rCOW = mustNew(t, cfgCOW)
	}

	iterations := 40000
	if raceEnabled {
		iterations = 5000
	}
	for i := range iterations {
		cs := &compiled[rng.IntN(len(compiled))]
		pats := cs.pats
		sec := secrets[rng.IntN(len(secrets))]
		pre := prefixes[rng.IntN(len(prefixes))]
		suf := suffixes[rng.IntN(len(suffixes))]
		k1 := keys[rng.IntN(len(keys))]
		k2 := keys[rng.IntN(len(keys))]

		var payload string
		switch rng.IntN(6) {
		case 0:
			payload = fmt.Sprintf(`{"%s":"%s%s%s","%s":"ok"}`, k1, pre, sec, suf, k2)
		case 1:
			payload = fmt.Sprintf(`["%s%s%s",4111222233334444,{"password":"pw"}]`, pre, sec, suf)
		case 2:
			payload = fmt.Sprintf(`{"%s%s%s":"v","user.id":"alice"}`, pre, sec, suf)
		case 3:
			inner := fmt.Sprintf(`{"note":"%s%s%s","user.id":"alice","password":"pw"}`, pre, sec, suf)
			innerEnc, _ := json.Marshal(inner)
			payload = fmt.Sprintf(`{"log":%s,"c":"ok"}`, string(innerEnc))
		case 4:
			payload = fmt.Sprintf(`{"user":"alice","ssn":"%s","%s":12345678,"password":"pw"}`, sec, k1)
		case 5:
			payload = fmt.Sprintf(`{"cards":["%s%s%s",{"password":"x","user.id":"alice"}]}`, pre, sec, suf)
		}
		if !json.Valid([]byte(payload)) {
			continue
		}

		mOff := pcommon.NewMap()
		mOff.PutStr("p", payload)
		cs.rOff.RedactMap(mOff)
		offVal, _ := mOff.Get("p")

		mOn := pcommon.NewMap()
		mOn.PutStr("p", payload)
		inKeys, inVals := cs.rOn.RedactMap(mOn)
		onVal, _ := mOn.Get("p")

		if !json.Valid([]byte(onVal.Str())) {
			t.Fatalf("case %d: invalid JSON for %s -> %s", i, payload, onVal.Str())
		}
		assertNoSecretFragmentLeak(t, fmt.Sprintf("case %d pats=%v input=%s", i, pats, payload), offVal.Str(), onVal.Str(), sec)

		// Verify COW Traces() parity on every case.
		cs.cowKeys, cs.cowVals = 0, 0
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", payload)
		tdOut := cs.rCOW.Traces(td)
		gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if gotCOW.Str() != onVal.Str() || cs.cowKeys != inKeys || cs.cowVals != inVals {
			t.Fatalf("case %d: COW (%q, %d,%d) != in-place (%q, %d,%d) for %s",
				i, gotCOW.Str(), cs.cowKeys, cs.cowVals, onVal.Str(), inKeys, inVals, payload)
		}
	}
}

func TestJSONScrubEscapedMemberOriginalMatchBeforePartialEdit(t *testing.T) {
	t.Run("escaped slash URL member pattern still fires after narrower host pattern edits leaf", func(t *testing.T) {
		cfg := Config{
			BlockedValuePatterns: []string{
				`"url"\s*:\s*"https?://[^"]+"`,
				`https?://[^/\s"]+`,
			},
			ParseJSONStrings: true,
		}
		input := `{"url":"https:\/\/accounts.example.org\/reset\/DEMO-RESET-001"}`
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if got.Str() != `{"[REDACTED]":"[REDACTED]"}` {
			t.Fatalf("got %s, want {\"[REDACTED]\":\"[REDACTED]\"}", got.Str())
		}
		if inKeys != 0 || inVals != 1 {
			t.Fatalf("counts = (%d, %d), want (0, 1)", inKeys, inVals)
		}

		// Verify COW Traces() parity.
		var cowKeys, cowVals int
		cfgCOW := cfg
		cfgCOW.OnRedact = func(mt string, n int) {
			if mt == MatchKey {
				cowKeys += n
			} else {
				cowVals += n
			}
		}
		rCOW := mustNew(t, cfgCOW)
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
		tdOut := rCOW.Traces(td)
		gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
			t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
		}
	})

	t.Run("unicode-escaped angle-bracket email member pattern fires after narrower pattern edits leaf", func(t *testing.T) {
		input := `{"from":"Alice Smith \u003calice@example.org\u003e"}`
		for _, tc := range []struct {
			name string
			pats []string
		}{
			{
				name: "email pattern plus member angle-bracket pattern",
				pats: []string{`[a-z0-9._%+-]+@[a-z0-9.-]+`, `"from"\s*:\s*"[^"]*<[^>]+>"`},
			},
			{
				name: "name prefix pattern plus anchored member angle-bracket pattern",
				pats: []string{`Alice Smith`, `"from"\s*:\s*"Alice[^"]*<[^>]+>"`},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := Config{
					BlockedValuePatterns: tc.pats,
					ParseJSONStrings:     true,
				}
				r := mustNew(t, cfg)
				m := pcommon.NewMap()
				m.PutStr("p", input)
				inKeys, inVals := r.RedactMap(m)
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("invalid JSON: %s", got.Str())
				}
				if got.Str() != `{"[REDACTED]":"[REDACTED]"}` {
					t.Fatalf("got %s, want {\"[REDACTED]\":\"[REDACTED]\"}", got.Str())
				}
				if inKeys != 0 || inVals != 1 {
					t.Fatalf("counts = (%d, %d), want (0, 1)", inKeys, inVals)
				}

				var cowKeys, cowVals int
				cfgCOW := cfg
				cfgCOW.OnRedact = func(mt string, n int) {
					if mt == MatchKey {
						cowKeys += n
					} else {
						cowVals += n
					}
				}
				rCOW := mustNew(t, cfgCOW)
				td := ptrace.NewTraces()
				td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
				tdOut := rCOW.Traces(td)
				gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
				if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
					t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
				}
			})
		}
	})

	t.Run("narrow host pattern alone does not over-mask escaped URL tail", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedValuePatterns: []string{`https?://[^/\s"]+`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"url":"https:\/\/accounts.example.org\/reset\/DEMO-RESET-001"}`)
		keys, vals := r.RedactMap(m)
		got, _ := m.Get("p")
		want := `{"url":"[REDACTED]/reset/DEMO-RESET-001"}`
		if got.Str() != want {
			t.Fatalf("got %s, want %s", got.Str(), want)
		}
		if keys != 0 || vals != 1 {
			t.Fatalf("counts = (%d, %d), want (0, 1)", keys, vals)
		}
	})
}

func TestJSONScrubEscapedMemberKeyOnlyMatchPreservesValue(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "64-bit integer value preserved when pattern matches escaped key and colon only",
			input: `{"user_\u0031\u0032\u0033":9223372036854775807}`,
			want:  `{"[REDACTED]":9223372036854775807}`,
		},
		{
			name:  "nested object value preserved when pattern matches escaped key and colon only",
			input: `{"user_\u0031\u0032\u0033":{"ok":1}}`,
			want:  `{"[REDACTED]":{"ok":1}}`,
		},
		{
			name:  "string value preserved when pattern matches escaped key and colon only",
			input: `{"user_\u0031\u0032\u0033":"safe-val"}`,
			want:  `{"[REDACTED]":"safe-val"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				BlockedValuePatterns: []string{`"user_[0-9]+"\s*:`},
				ParseJSONStrings:     true,
			}
			r := mustNew(t, cfg)
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			inKeys, inVals := r.RedactMap(m)
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON: %s", got.Str())
			}
			if got.Str() != tc.want {
				t.Fatalf("got %s, want %s", got.Str(), tc.want)
			}
			if inKeys != 0 || inVals != 1 {
				t.Fatalf("counts = (%d, %d), want (0, 1)", inKeys, inVals)
			}

			var cowKeys, cowVals int
			cfgCOW := cfg
			cfgCOW.OnRedact = func(mt string, n int) {
				if mt == MatchKey {
					cowKeys += n
				} else {
					cowVals += n
				}
			}
			rCOW := mustNew(t, cfgCOW)
			td := ptrace.NewTraces()
			td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", tc.input)
			tdOut := rCOW.Traces(td)
			gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
			if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
				t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
			}
		})
	}
}

func TestJSONScrubDuplicateKeyPseudonymFirstEntryParity(t *testing.T) {
	cfg := Config{
		HMACKey:          testHMACKey,
		HMACKeyID:        "k1",
		PseudonymizeKeys: []string{"profile"},
		ParseJSONStrings: true,
	}
	r := mustNew(t, cfg)

	// Reference pdata map with dup="first" vs dup="second".
	mFirst := pcommon.NewMap()
	mFirst.PutEmptyMap("profile").PutStr("dup", "first")
	r.RedactMap(mFirst)
	wantFirst, _ := mFirst.Get("profile")

	mSecond := pcommon.NewMap()
	mSecond.PutEmptyMap("profile").PutStr("dup", "second")
	r.RedactMap(mSecond)
	wantSecond, _ := mSecond.Get("profile")
	if wantFirst.Str() == wantSecond.Str() {
		t.Fatal("reference digests unexpectedly equal")
	}

	mJSON := pcommon.NewMap()
	mJSON.PutStr("p", `{"profile":{"dup":"first","dup":"second"}}`)
	keys, vals := r.RedactMap(mJSON)
	if keys != 1 || vals != 0 {
		t.Fatalf("counts = (%d, %d), want (1, 0)", keys, vals)
	}
	got, _ := mJSON.Get("p")
	var parsed map[string]string
	if err := json.Unmarshal([]byte(got.Str()), &parsed); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, got.Str())
	}
	if parsed["profile"] != wantFirst.Str() {
		t.Fatalf("duplicate-key JSON digest = %q, want first-entry pdata digest %q (second=%q)",
			parsed["profile"], wantFirst.Str(), wantSecond.Str())
	}

	// Verify first-entry wins even when the first duplicate value is JSON null.
	mNullFirst := pcommon.NewMap()
	mNullFirst.PutEmptyMap("profile").PutEmpty("dup")
	r.RedactMap(mNullFirst)
	wantNull, _ := mNullFirst.Get("profile")

	mJSONNull := pcommon.NewMap()
	mJSONNull.PutStr("p", `{"profile":{"dup":null,"dup":"second"}}`)
	r.RedactMap(mJSONNull)
	gotNull, _ := mJSONNull.Get("p")
	parsed = nil
	if err := json.Unmarshal([]byte(gotNull.Str()), &parsed); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, gotNull.Str())
	}
	if parsed["profile"] != wantNull.Str() {
		t.Fatalf("null-first duplicate-key digest = %q, want %q", parsed["profile"], wantNull.Str())
	}
}

func TestJSONScrubDryRunKeyOnlyRawMatch(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		input   string
		want    string
	}{
		{
			name:    "escaped slash URL key raw match only",
			pattern: `https:\\/\\/secret\.example\\/\S+`,
			input:   `{"https:\/\/secret.example\/abc": 1}`,
			want:    `{"[REDACTED]": 1}`,
		},
		{
			name:    "unicode escape fragment key raw match only",
			pattern: `a\\u00`,
			input:   `{"payloa\u0064": false, "note": ""}`,
			want:    `{"[REDACTED]": false, "note": ""}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var cowKeys, cowVals int
			cfg := Config{
				BlockedValuePatterns: []string{tc.pattern},
				ParseJSONStrings:     true,
			}
			rInPlace := mustNew(t, cfg)
			cfgCOW := cfg
			cfgCOW.OnRedact = func(mt string, n int) {
				if mt == MatchKey {
					cowKeys += n
				} else {
					cowVals += n
				}
			}
			rCOW := mustNew(t, cfgCOW)

			makeLogs := func() plog.Logs {
				ld := plog.NewLogs()
				lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
				lr.Attributes().PutStr("payload", tc.input)
				return ld
			}

			ldInPlace := makeLogs()
			inKeys, inVals := rInPlace.RedactLogs(ldInPlace)
			gotInPlace, _ := ldInPlace.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes().Get("payload")
			if !json.Valid([]byte(gotInPlace.Str())) {
				t.Fatalf("in-place invalid JSON: %s", gotInPlace.Str())
			}
			if gotInPlace.Str() != tc.want {
				t.Fatalf("RedactLogs got %s, want %s", gotInPlace.Str(), tc.want)
			}
			if inKeys != 0 || inVals != 1 {
				t.Fatalf("RedactLogs counts = (%d, %d), want (0, 1)", inKeys, inVals)
			}

			ldCOW := makeLogs()
			ldOut := rCOW.Logs(ldCOW)
			if ldOut == ldCOW {
				t.Fatalf("Logs() dry-run missed key-only raw match and returned uncloned input for %s", tc.input)
			}
			origAfter, _ := ldCOW.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes().Get("payload")
			if origAfter.Str() != tc.input {
				t.Fatalf("Logs() mutated caller input: got %s, want %s", origAfter.Str(), tc.input)
			}
			gotCOW, _ := ldOut.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes().Get("payload")
			if gotCOW.Str() != gotInPlace.Str() || cowKeys != inKeys || cowVals != inVals {
				t.Fatalf("Logs() (%q, %d,%d) != RedactLogs() (%q, %d,%d)",
					gotCOW.Str(), cowKeys, cowVals, gotInPlace.Str(), inKeys, inVals)
			}
		})
	}
}

func TestJSONScrubEscapedContainerMemberMasksChildren(t *testing.T) {
	// A container-body value pattern matching an escaped key and its child
	// array/object must mask every overlapped unprotected child leaf as well as
	// the escaped key, while keeping protected BlockedKeys/PseudonymizeKeys
	// values intact.
	input := `{"\u0063ards":["4111-secret","4222-secret"]}`
	pattern := `"cards"\s*:\s*\[[^\]]*\]`

	cfg := Config{
		BlockedValuePatterns: []string{pattern},
		ParseJSONStrings:     true,
	}
	rOn := mustNew(t, cfg)
	mOn := pcommon.NewMap()
	mOn.PutStr("p", input)
	inKeys, inVals := rOn.RedactMap(mOn)
	gotOn, _ := mOn.Get("p")
	want := `{"[REDACTED]":["[REDACTED]","[REDACTED]"]}`
	if !json.Valid([]byte(gotOn.Str())) {
		t.Fatalf("invalid JSON: %s", gotOn.Str())
	}
	if gotOn.Str() != want {
		t.Fatalf("got %s, want %s", gotOn.Str(), want)
	}
	if inKeys != 0 || inVals != 1 {
		t.Fatalf("counts = (%d, %d), want (0, 1)", inKeys, inVals)
	}

	var cowKeys, cowVals int
	cfgCOW := cfg
	cfgCOW.OnRedact = func(mt string, n int) {
		if mt == MatchKey {
			cowKeys += n
		} else {
			cowVals += n
		}
	}
	rCOW := mustNew(t, cfgCOW)
	td := ptrace.NewTraces()
	td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
	tdOut := rCOW.Traces(td)
	if tdOut == td {
		t.Fatal("Traces() dry-run missed escaped container-body pattern")
	}
	gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
	if gotCOW.Str() != gotOn.Str() || cowKeys != inKeys || cowVals != inVals {
		t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, gotOn.Str(), inKeys, inVals)
	}

	// Protected members nested inside the matched container keep their masks
	// and HMAC pseudonyms intact while unprotected sibling elements are masked.
	inputMixed := `{"\u0063ards":["4111-secret",{"user.id":"alice","password":"pw"}]}`
	rMixed := mustNew(t, Config{
		BlockedKeys:          []string{"password"},
		HMACKey:              testHMACKey,
		HMACKeyID:            "k1",
		PseudonymizeKeys:     []string{"user.id"},
		BlockedValuePatterns: []string{pattern},
		ParseJSONStrings:     true,
	})
	mMixed := pcommon.NewMap()
	mMixed.PutStr("p", inputMixed)
	rMixed.RedactMap(mMixed)
	gotMixed, _ := mMixed.Get("p")
	if !json.Valid([]byte(gotMixed.Str())) {
		t.Fatalf("invalid JSON: %s", gotMixed.Str())
	}
	if strings.Contains(gotMixed.Str(), "4111-secret") || strings.Contains(gotMixed.Str(), `"pw"`) || strings.Contains(gotMixed.Str(), `"alice"`) {
		t.Fatalf("leaked secret in %s", gotMixed.Str())
	}
	if !strings.Contains(gotMixed.Str(), "hmac-sha256:k1:") {
		t.Fatalf("lost HMAC pseudonym in %s", gotMixed.Str())
	}
}

const perfBudgetMaxAttempts = 3

// measureBestElapsedWithinBudget runs measure up to maxAttempts times (at
// least 1), returning immediately on the first sample <= limit so fast runs
// incur zero retry overhead while tolerating up to maxAttempts - 1 transient
// GC/OS preemption spikes.
func measureBestElapsedWithinBudget(
	maxAttempts int,
	limit time.Duration,
	measure func(attempt int) time.Duration,
) (best time.Duration, attempts int) {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		elapsed := measure(attempt)
		if attempt == 1 || elapsed < best {
			best = elapsed
		}
		if elapsed <= limit {
			return best, attempt
		}
	}
	return best, maxAttempts
}

func TestMeasureBestElapsedWithinBudget(t *testing.T) {
	t.Parallel()

	t.Run("passes_on_first_attempt", func(t *testing.T) {
		t.Parallel()
		samples := []time.Duration{5 * time.Millisecond, time.Millisecond, time.Millisecond}
		best, attempts := measureBestElapsedWithinBudget(
			perfBudgetMaxAttempts, 100*time.Millisecond,
			func(attempt int) time.Duration { return samples[attempt-1] },
		)
		if attempts != 1 || best != 5*time.Millisecond {
			t.Fatalf("got (best=%v, attempts=%d), want (5ms, 1)", best, attempts)
		}
	})

	t.Run("recovers_from_single_transient_spike", func(t *testing.T) {
		t.Parallel()
		samples := []time.Duration{122 * time.Millisecond, 4 * time.Millisecond, 9 * time.Millisecond}
		best, attempts := measureBestElapsedWithinBudget(
			perfBudgetMaxAttempts, 100*time.Millisecond,
			func(attempt int) time.Duration { return samples[attempt-1] },
		)
		if attempts != 2 || best != 4*time.Millisecond {
			t.Fatalf("got (best=%v, attempts=%d), want (4ms, 2)", best, attempts)
		}
	})

	t.Run("exits_early_at_exact_limit", func(t *testing.T) {
		t.Parallel()
		samples := []time.Duration{130 * time.Millisecond, 100 * time.Millisecond, 10 * time.Millisecond}
		best, attempts := measureBestElapsedWithinBudget(
			perfBudgetMaxAttempts, 100*time.Millisecond,
			func(attempt int) time.Duration { return samples[attempt-1] },
		)
		if attempts != 2 || best != 100*time.Millisecond {
			t.Fatalf("got (best=%v, attempts=%d), want (100ms, 2)", best, attempts)
		}
	})

	t.Run("recovers_at_exact_limit_on_final_attempt", func(t *testing.T) {
		t.Parallel()
		samples := []time.Duration{130 * time.Millisecond, 115 * time.Millisecond, 100 * time.Millisecond}
		best, attempts := measureBestElapsedWithinBudget(
			perfBudgetMaxAttempts, 100*time.Millisecond,
			func(attempt int) time.Duration { return samples[attempt-1] },
		)
		if attempts != 3 || best != 100*time.Millisecond {
			t.Fatalf("got (best=%v, attempts=%d), want (100ms, 3)", best, attempts)
		}
	})

	t.Run("reports_best_after_persistent_regression", func(t *testing.T) {
		t.Parallel()
		samples := []time.Duration{210 * time.Millisecond, 145 * time.Millisecond, 180 * time.Millisecond}
		best, attempts := measureBestElapsedWithinBudget(
			perfBudgetMaxAttempts, 100*time.Millisecond,
			func(attempt int) time.Duration { return samples[attempt-1] },
		)
		if attempts != 3 || best != 145*time.Millisecond {
			t.Fatalf("got (best=%v, attempts=%d), want (145ms, 3)", best, attempts)
		}
	})

	t.Run("clamps_non_positive_max_attempts_to_one", func(t *testing.T) {
		t.Parallel()
		best, attempts := measureBestElapsedWithinBudget(
			0, 100*time.Millisecond,
			func(_ int) time.Duration { return 150 * time.Millisecond },
		)
		if attempts != 1 || best != 150*time.Millisecond {
			t.Fatalf("got (best=%v, attempts=%d), want (150ms, 1)", best, attempts)
		}
	})
}

func TestJSONScrubEscapedMemberPerformanceBudget(t *testing.T) {
	buildEscapedTokens := func(maxBodyBytes int) (string, int) {
		var b strings.Builder
		b.Grow(maxBodyBytes)
		n := 0
		for i := 0; ; i++ {
			var tok string
			if i > 0 {
				tok = fmt.Sprintf(`\nXYZW%08d`, i)
			} else {
				tok = fmt.Sprintf(`XYZW%08d`, i)
			}
			if b.Len()+len(tok) > maxBodyBytes {
				break
			}
			b.WriteString(tok)
			n++
		}
		return b.String(), n
	}

	cases := []struct {
		name      string
		sizeBytes int
		maxTime   time.Duration
		build     func(sizeBytes int) (payload string, tokenCount int)
		checkKey  bool
	}{
		{
			name:      "64 KiB newline-separated escaped leaf",
			sizeBytes: DefaultMaxJSONParseBytes,
			maxTime:   100 * time.Millisecond,
			build: func(sizeBytes int) (string, int) {
				body, n := buildEscapedTokens(sizeBytes - len(`{"note":""}`))
				return `{"note":"` + body + `"}`, n
			},
		},
		{
			name:      "1 MiB newline-separated escaped leaf",
			sizeBytes: MaxAllowedJSONParseBytes,
			maxTime:   time.Second,
			build: func(sizeBytes int) (string, int) {
				body, n := buildEscapedTokens(sizeBytes - len(`{"note":""}`))
				return `{"note":"` + body + `"}`, n
			},
		},
		{
			name:      "1 MiB escaped leaf with spaced separator",
			sizeBytes: MaxAllowedJSONParseBytes,
			maxTime:   time.Second,
			build: func(sizeBytes int) (string, int) {
				body, n := buildEscapedTokens(sizeBytes - len(`{"note": ""}`))
				return `{"note": "` + body + `"}`, n
			},
		},
		{
			name:      "1 MiB escaped key",
			sizeBytes: MaxAllowedJSONParseBytes,
			maxTime:   time.Second,
			build: func(sizeBytes int) (string, int) {
				body, n := buildEscapedTokens(sizeBytes - len(`{"":"ok"}`))
				return `{"` + body + `":"ok"}`, n
			},
			checkKey: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := mustNew(t, Config{
				BlockedValuePatterns: []string{`XYZW\d{8}`},
				ParseJSONStrings:     true,
				MaxJSONParseBytes:    tc.sizeBytes,
			})
			payload, tokenCount := tc.build(tc.sizeBytes)
			if len(payload) > tc.sizeBytes {
				t.Fatalf("payload %dB exceeds %dB", len(payload), tc.sizeBytes)
			}

			limit := tc.maxTime
			if raceEnabled {
				limit *= 15
			}
			elapsed, attempts := measureBestElapsedWithinBudget(
				perfBudgetMaxAttempts, limit,
				func(attempt int) time.Duration {
					m := pcommon.NewMap()
					m.PutStr("p", payload)
					start := time.Now()
					keys, vals := r.RedactMap(m)
					dur := time.Since(start)

					if keys != 0 || vals != 1 {
						t.Fatalf("counts = (%d, %d), want (0, 1)", keys, vals)
					}
					got, _ := m.Get("p")
					if !json.Valid([]byte(got.Str())) {
						t.Fatal("invalid JSON output")
					}
					if strings.Contains(got.Str(), "XYZW") {
						t.Fatal("leaked XYZW token")
					}
					if !strings.Contains(got.Str(), `\n`) {
						t.Fatal("escaped leaf/key was over-masked instead of preserving partial Pass A edits")
					}
					if tc.checkKey && !strings.HasSuffix(got.Str(), `:"ok"}`) {
						t.Fatal("escaped key test altered unmodified value")
					}
					if dur > limit {
						t.Logf(
							"attempt %d/%d exceeded budget: %v > %v",
							attempt, perfBudgetMaxAttempts, dur, limit,
						)
					}
					return dur
				},
			)
			t.Logf(
				"%s: payload=%dB, tokens=%d, best=%v, attempts=%d (limit=%v, race=%v)",
				tc.name, len(payload), tokenCount, elapsed, attempts, limit, raceEnabled,
			)
			if elapsed > limit {
				t.Fatalf("%s best of %d attempts took %v (> %v)", tc.name, attempts, elapsed, limit)
			}
		})
	}

	t.Run("1 MiB escaped cross-member object", func(t *testing.T) {
		var b strings.Builder
		b.Grow(MaxAllowedJSONParseBytes)
		b.WriteByte('{')
		const entry = `"\u006b":"v",`
		for b.Len()+len(entry)+len(`"\u0075ser":"alice","\u0073sn":"123-45-6789"}`) <= MaxAllowedJSONParseBytes {
			b.WriteString(entry)
		}
		b.WriteString(`"\u0075ser":"alice","\u0073sn":"123-45-6789"}`)
		payload := b.String()

		r := mustNew(t, Config{
			BlockedValuePatterns: []string{`"user"\s*:\s*"[^"]+",\s*"ssn"\s*:\s*"[^"]+"`},
			ParseJSONStrings:     true,
			MaxJSONParseBytes:    MaxAllowedJSONParseBytes,
		})
		limit := time.Second
		if raceEnabled {
			limit *= 15
		}
		elapsed, attempts := measureBestElapsedWithinBudget(
			perfBudgetMaxAttempts, limit,
			func(attempt int) time.Duration {
				m := pcommon.NewMap()
				m.PutStr("p", payload)
				start := time.Now()
				keys, vals := r.RedactMap(m)
				dur := time.Since(start)

				if keys != 0 || vals != 1 {
					t.Fatalf("counts = (%d, %d), want (0, 1)", keys, vals)
				}
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatal("invalid JSON output")
				}
				if strings.Contains(got.Str(), "123-45-6789") {
					t.Fatal("leaked SSN in 1 MiB escaped cross-member object")
				}
				if dur > limit {
					t.Logf(
						"attempt %d/%d exceeded budget: %v > %v",
						attempt, perfBudgetMaxAttempts, dur, limit,
					)
				}
				return dur
			},
		)
		t.Logf(
			"1 MiB escaped cross-member object: payload=%dB, best=%v, attempts=%d (limit=%v, race=%v)",
			len(payload), elapsed, attempts, limit, raceEnabled,
		)
		if elapsed > limit {
			t.Fatalf(
				"1 MiB escaped cross-member object best of %d attempts took %v (> %v)",
				attempts, elapsed, limit,
			)
		}
	})

	t.Run("1 MiB leading whitespace spanning protected keys", func(t *testing.T) {
		var b strings.Builder
		b.Grow(MaxAllowedJSONParseBytes)
		b.WriteString(`["`)
		b.WriteString(strings.Repeat(" ", 512*1024))
		b.WriteString(`x"`)
		const unit = `,{"password":1}`
		protectedCount := 0
		for b.Len()+len(unit)+1 <= MaxAllowedJSONParseBytes {
			b.WriteString(unit)
			protectedCount++
		}
		b.WriteByte(']')
		payload := b.String()

		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`\s+x[\s\S]*`},
			ParseJSONStrings:     true,
			MaxJSONParseBytes:    MaxAllowedJSONParseBytes,
		})
		limit := time.Second
		if raceEnabled {
			limit *= 15
		}
		elapsed, attempts := measureBestElapsedWithinBudget(
			perfBudgetMaxAttempts, limit,
			func(attempt int) time.Duration {
				m := pcommon.NewMap()
				m.PutStr("p", payload)
				start := time.Now()
				keys, vals := r.RedactMap(m)
				dur := time.Since(start)

				if keys != protectedCount || vals != 2 {
					t.Fatalf("counts = (%d, %d), want (%d, 2)", keys, vals, protectedCount)
				}
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatal("invalid JSON output")
				}
				if strings.Contains(got.Str(), `x"`) {
					t.Fatal("leaked matched element in leading-whitespace payload")
				}
				if dur > limit {
					t.Logf(
						"attempt %d/%d exceeded budget: %v > %v",
						attempt, perfBudgetMaxAttempts, dur, limit,
					)
				}
				return dur
			},
		)
		t.Logf(
			"1 MiB leading whitespace spanning protected keys: payload=%dB, "+
				"protectedKeys=%d, best=%v, attempts=%d (limit=%v, race=%v)",
			len(payload), protectedCount, elapsed, attempts, limit, raceEnabled,
		)
		if elapsed > limit {
			t.Fatalf(
				"1 MiB leading whitespace spanning protected keys best of %d attempts took %v (> %v)",
				attempts, elapsed, limit,
			)
		}
	})

	t.Run("1 MiB leading delimiters and whitespace before nested JSON strings", func(t *testing.T) {
		var b strings.Builder
		b.Grow(MaxAllowedJSONParseBytes)
		b.WriteString(`{"logs": [`)
		unit := `{"email":"a@example.org", "n": 1}`
		encUnit, _ := json.Marshal(unit)
		entry := string(encUnit)
		nestedCount := 0
		for b.Len()+len(entry)+3 <= MaxAllowedJSONParseBytes {
			if nestedCount > 0 {
				b.WriteString(`, `)
			}
			b.WriteString(entry)
			nestedCount++
		}
		b.WriteString(`]}`)
		payload := b.String()

		r := mustNew(t, Config{
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"email"},
			BlockedValuePatterns: []string{`(?:^|\s|\[|,)\s*\S+@\S+`},
			ParseJSONStrings:     true,
			MaxJSONParseBytes:    MaxAllowedJSONParseBytes,
		})
		limit := 2 * time.Second
		if raceEnabled {
			limit *= 15
		}
		elapsed, attempts := measureBestElapsedWithinBudget(
			perfBudgetMaxAttempts, limit,
			func(attempt int) time.Duration {
				m := pcommon.NewMap()
				m.PutStr("p", payload)
				start := time.Now()
				keys, vals := r.RedactMap(m)
				dur := time.Since(start)

				if keys != nestedCount || vals != 0 {
					t.Fatalf("counts = (%d, %d), want (%d, 0)", keys, vals, nestedCount)
				}
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatal("invalid JSON output")
				}
				if strings.Contains(got.Str(), "a@example.org") {
					t.Fatal("leaked email in 1 MiB nested JSON array payload")
				}
				if dur > limit {
					t.Logf(
						"attempt %d/%d exceeded budget: %v > %v",
						attempt, perfBudgetMaxAttempts, dur, limit,
					)
				}
				return dur
			},
		)
		t.Logf(
			"1 MiB leading delimiters before nested JSON strings: payload=%dB, "+
				"nested=%d, best=%v, attempts=%d (limit=%v, race=%v)",
			len(payload), nestedCount, elapsed, attempts, limit, raceEnabled,
		)
		if elapsed > limit {
			t.Fatalf(
				"1 MiB leading delimiters before nested JSON strings best of %d attempts took %v (> %v)",
				attempts, elapsed, limit,
			)
		}
	})
}

func TestJSONScrubEscapedCrossMemberPatterns(t *testing.T) {
	pattern := `"user"\s*:\s*"[^"]+",\s*"ssn"\s*:\s*"[^"]+"`
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "both sibling keys unicode-escaped",
			input: `{"\u0075ser":"alice","\u0073sn":"123-45-6789","ok":"keep"}`,
			want:  `{"[REDACTED]":"[REDACTED]","[REDACTED]":"[REDACTED]","ok":"keep"}`,
		},
		{
			name:  "single sibling key unicode-escaped",
			input: `{"user":"alice","\u0073sn":"123-45-6789","ok":"keep"}`,
			want:  `{"[REDACTED]":"[REDACTED]","[REDACTED]":"[REDACTED]","ok":"keep"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				BlockedValuePatterns: []string{pattern},
				ParseJSONStrings:     true,
			}
			r := mustNew(t, cfg)
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			inKeys, inVals := r.RedactMap(m)
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON: %s", got.Str())
			}
			if got.Str() != tc.want {
				t.Fatalf("RedactMap got %s, want %s", got.Str(), tc.want)
			}
			if inKeys != 0 || inVals != 1 {
				t.Fatalf("RedactMap counts = (%d, %d), want (0, 1)", inKeys, inVals)
			}

			var cowKeys, cowVals int
			cfgCOW := cfg
			cfgCOW.OnRedact = func(mt string, n int) {
				if mt == MatchKey {
					cowKeys += n
				} else {
					cowVals += n
				}
			}
			rCOW := mustNew(t, cfgCOW)
			td := ptrace.NewTraces()
			td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", tc.input)
			tdOut := rCOW.Traces(td)
			if tdOut == td {
				t.Fatalf("Traces() dry-run left escaped cross-member secret untouched: %s", tc.input)
			}
			gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
			if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
				t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
			}
		})
	}

	t.Run("cross-member spanning protected key and escaped sibling preserves protected key", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			BlockedValuePatterns: []string{`"password"\s*:\s*"[^"]+",\s*"ssn"\s*:\s*"[^"]+"`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"password":"\u0070w","\u0073sn":"123-45-6789","ok":"keep"}`)
		r.RedactMap(m)
		got, _ := m.Get("p")
		want := `{"password":"[REDACTED]","[REDACTED]":"[REDACTED]","ok":"keep"}`
		if got.Str() != want {
			t.Fatalf("got %s, want %s", got.Str(), want)
		}
	})
}

func TestJSONScrubNestedJSONMatchEndingInEscapedQuote(t *testing.T) {
	t.Run("nested object preserves pseudonymized email and sibling field", func(t *testing.T) {
		cfg := Config{
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"email"},
			BlockedValuePatterns: []string{`[^\s"]+@[^\s"]+`},
			ParseJSONStrings:     true,
		}
		input := `{"log":"{\"email\":\"a@example.org\",\"n\":42}"}`
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		var outer map[string]string
		if err := json.Unmarshal([]byte(got.Str()), &outer); err != nil {
			t.Fatalf("unmarshal outer: %v (%s)", err, got.Str())
		}
		var inner map[string]any
		if err := json.Unmarshal([]byte(outer["log"]), &inner); err != nil {
			t.Fatalf("outer log was collapsed instead of preserving nested JSON: %q (outer=%s)", outer["log"], got.Str())
		}
		emailStr, _ := inner["email"].(string)
		if !strings.HasPrefix(emailStr, "hmac-sha256:k1:") {
			t.Fatalf("inner email = %q, want hmac-sha256:k1: prefix", emailStr)
		}
		if inner["n"] != float64(42) {
			t.Fatalf("inner n = %v, want 42", inner["n"])
		}
		if inKeys != 1 || inVals != 0 {
			t.Fatalf("counts = (%d, %d), want (1, 0)", inKeys, inVals)
		}

		// Verify COW Traces() parity.
		var cowKeys, cowVals int
		cfgCOW := cfg
		cfgCOW.OnRedact = func(mt string, n int) {
			if mt == MatchKey {
				cowKeys += n
			} else {
				cowVals += n
			}
		}
		rCOW := mustNew(t, cfgCOW)
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
		tdOut := rCOW.Traces(td)
		gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
			t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
		}
	})

	t.Run("nested object and array preserve sibling fields on value-pattern matches", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedValuePatterns: []string{`[^\s"]+@[^\s"]+`},
			ParseJSONStrings:     true,
		})
		cases := []struct {
			name  string
			input string
			want  string
		}{
			{
				name:  "nested object full leaf mask",
				input: `{"log":"{\"email\":\"a@example.org\",\"n\":42}"}`,
				want:  `{"log":"{\"email\":\"[REDACTED]\",\"n\":42}"}`,
			},
			{
				name:  "nested object partial leaf mask ending before escaped quote",
				input: `{"log":"{\"msg\":\"contact a@example.org\",\"n\":42}"}`,
				want:  `{"log":"{\"msg\":\"contact [REDACTED]\",\"n\":42}"}`,
			},
			{
				name:  "nested array full element mask",
				input: `{"log":"[\"a@example.org\",42]"}`,
				want:  `{"log":"[\"[REDACTED]\",42]"}`,
			},
			{
				name:  "nested array partial element mask ending before escaped quote",
				input: `{"log":"[\"hi a@example.org\",42]"}`,
				want:  `{"log":"[\"hi [REDACTED]\",42]"}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := pcommon.NewMap()
				m.PutStr("p", tc.input)
				keys, vals := r.RedactMap(m)
				got, _ := m.Get("p")
				if got.Str() != tc.want || keys != 0 || vals != 1 {
					t.Fatalf("got=(%s, %d,%d), want=(%s, 0,1)", got.Str(), keys, vals, tc.want)
				}
			})
		}
	})
}

func TestJSONScrubProtectedKeyLeadingWhitespaceExemption(t *testing.T) {
	pat := `\s*"?(?:email|phone)"?\s*:\s*"[^"]+"`
	inputs := []struct {
		name  string
		input string
	}{
		{
			name:  "compact JSON",
			input: `{"email":"a@example.org","phone":"5550123"}`,
		},
		{
			name:  "single-line spaced JSON",
			input: `{ "email": "a@example.org", "phone": "5550123" }`,
		},
		{
			name:  "multi-line indented JSON",
			input: "{\n  \"email\": \"a@example.org\",\n  \"phone\": \"5550123\"\n}",
		},
	}

	for _, mode := range []struct {
		name             string
		blockedKeys      []string
		pseudonymizeKeys []string
	}{
		{name: "pseudonymized keys", pseudonymizeKeys: []string{"email", "phone"}},
		{name: "blocked keys", blockedKeys: []string{"email", "phone"}},
	} {
		for _, tc := range inputs {
			t.Run(mode.name+"/"+tc.name, func(t *testing.T) {
				cfg := Config{
					BlockedKeys:          mode.blockedKeys,
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     mode.pseudonymizeKeys,
					BlockedValuePatterns: []string{pat},
					ParseJSONStrings:     true,
				}
				r := mustNew(t, cfg)
				m := pcommon.NewMap()
				m.PutStr("p", tc.input)
				keys, vals := r.RedactMap(m)
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("invalid JSON: %s", got.Str())
				}
				var parsed map[string]string
				if err := json.Unmarshal([]byte(got.Str()), &parsed); err != nil {
					t.Fatalf("unmarshal: %v (%s)", err, got.Str())
				}
				if len(parsed) != 2 {
					t.Fatalf("expected 2 unique preserved keys, got %d in %s", len(parsed), got.Str())
				}
				for _, k := range []string{"email", "phone"} {
					v, ok := parsed[k]
					if !ok {
						t.Fatalf("missing protected key %q in %s", k, got.Str())
					}
					if len(mode.pseudonymizeKeys) > 0 && !strings.HasPrefix(v, "hmac-sha256:k1:") {
						t.Fatalf("key %q = %q, want HMAC pseudonym", k, v)
					}
					if len(mode.blockedKeys) > 0 && v != DefaultMaskReplacement {
						t.Fatalf("key %q = %q, want %q", k, v, DefaultMaskReplacement)
					}
				}
				if keys != 2 || vals != 0 {
					t.Fatalf("counts = (%d, %d), want (2, 0)", keys, vals)
				}
			})
		}
	}

	t.Run("non-whitespace prefix before protected key is not exempted", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"phone"},
			BlockedValuePatterns: []string{`ok"\s*,\s*"phone"\s*:\s*"[^"]+"`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"note":"ok","phone":"5550123"}`)
		r.RedactMap(m)
		got, _ := m.Get("p")
		if strings.Contains(got.Str(), `"ok"`) || strings.Contains(got.Str(), `"5550123"`) {
			t.Fatalf("leaked matched content in %s", got.Str())
		}
		if !strings.Contains(got.Str(), `"[REDACTED]":"[REDACTED]"`) {
			t.Fatalf("expected non-whitespace-prefixed key to be masked: %s", got.Str())
		}
	})
}

func TestJSONScrubIdempotentReplacementPreservesSurroundingText(t *testing.T) {
	r := mustNew(t, Config{
		BlockedValuePatterns: []string{`\[REDACTED\]`},
		ParseJSONStrings:     true,
	})
	cases := []struct {
		name  string
		input string
	}{
		{
			name:  "partial literal mask inside string leaf",
			input: `{"a":"prefix [REDACTED] suffix","b":"keep"}`,
		},
		{
			name:  "exact literal mask inside string leaf",
			input: `{"a":"[REDACTED]","b":"keep"}`,
		},
		{
			name:  "escaped string leaf with literal mask",
			input: `{"a":"line1\n[REDACTED]\nline2","b":"keep"}`,
		},
		{
			name:  "nested JSON string with literal mask",
			input: `{"log":"{\"a\":\"prefix [REDACTED] suffix\",\"n\":42}","b":"keep"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			keys, vals := r.RedactMap(m)
			got, _ := m.Get("p")
			if got.Str() != tc.input {
				t.Fatalf("idempotent re-redaction altered string:\ngot:  %s\nwant: %s", got.Str(), tc.input)
			}
			if keys != 0 || vals != 0 {
				t.Fatalf("idempotent re-redaction counts = (%d, %d), want (0, 0)", keys, vals)
			}
		})
	}
}

func TestJSONScrubQuoteFreeNumericArrayLowAlloc(t *testing.T) {
	var b strings.Builder
	b.Grow(DefaultMaxJSONParseBytes)
	b.WriteByte('[')
	for i := 0; ; i++ {
		tok := "0.12345"
		if i > 0 {
			tok = "," + tok
		}
		if b.Len()+len(tok)+1 > DefaultMaxJSONParseBytes {
			break
		}
		b.WriteString(tok)
	}
	b.WriteByte(']')
	payload := b.String()

	for _, tc := range []struct {
		name string
		pats []string
	}{
		{name: "no value patterns", pats: nil},
		{name: "non-matching anchor-free value pattern", pats: []string{`Bearer \S+`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := mustNew(t, Config{
				BlockedKeys:          []string{"password"},
				BlockedValuePatterns: tc.pats,
				ParseJSONStrings:     true,
			})
			m := pcommon.NewMap()
			m.PutStr("vec", payload)

			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			keys, vals := r.RedactMap(m)
			runtime.ReadMemStats(&after)

			if keys != 0 || vals != 0 {
				t.Fatalf("counts = (%d, %d), want (0, 0)", keys, vals)
			}
			got, _ := m.Get("vec")
			if got.Str() != payload {
				t.Fatal("numeric array was modified")
			}
			allocBytes := after.TotalAlloc - before.TotalAlloc
			if !raceEnabled && allocBytes > 4096 {
				t.Fatalf("quote-free 64 KiB numeric array allocated %d bytes (> 4096B); expected validation-only zero-tree path", allocBytes)
			}
		})
	}

	// Malformed and over-depth quote-free inputs still fall back to raw regex.
	r := mustNew(t, Config{
		BlockedValuePatterns: []string{`999999`},
		ParseJSONStrings:     true,
		MaxJSONParseDepth:    2,
	})
	for _, bad := range []string{`[1, 999999,]`, `[[[999999]]]`} {
		m := pcommon.NewMap()
		m.PutStr("p", bad)
		keys, vals := r.RedactMap(m)
		got, _ := m.Get("p")
		if keys != 0 || vals != 1 || strings.Contains(got.Str(), "999999") {
			t.Fatalf("bad quote-free input %s did not fall back: got=(%s, %d,%d)", bad, got.Str(), keys, vals)
		}
	}
}

func TestJSONScrubEmptyContainerValuePattern(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		input   string
		want    string
	}{
		{name: "empty object", pattern: `\{\}`, input: `{}`, want: `"[REDACTED]"`},
		{name: "empty array", pattern: `\[\]`, input: `[]`, want: `"[REDACTED]"`},
		{name: "padded empty object", pattern: `\{\}`, input: `  {}  `, want: `  "[REDACTED]"  `},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				BlockedValuePatterns: []string{tc.pattern},
				ParseJSONStrings:     true,
			}
			r := mustNew(t, cfg)
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			inKeys, inVals := r.RedactMap(m)
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON: %s", got.Str())
			}
			if got.Str() != tc.want || inKeys != 0 || inVals != 1 {
				t.Fatalf("got=(%q, %d,%d), want=(%q, 0,1)", got.Str(), inKeys, inVals, tc.want)
			}

			var cowKeys, cowVals int
			cfgCOW := cfg
			cfgCOW.OnRedact = func(mt string, n int) {
				if mt == MatchKey {
					cowKeys += n
				} else {
					cowVals += n
				}
			}
			rCOW := mustNew(t, cfgCOW)
			td := ptrace.NewTraces()
			td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", tc.input)
			tdOut := rCOW.Traces(td)
			if tdOut == td {
				t.Fatalf("Traces() dry-run missed empty container match for %q", tc.input)
			}
			gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
			if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
				t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
			}
		})
	}
}

func TestIsBoundedValidJSONLargeExponent(t *testing.T) {
	for _, in := range []string{`[1e500]`, `{"n":1e500,"password":"pw"}`} {
		if !isBoundedValidJSON(in) {
			t.Fatalf("isBoundedValidJSON(%q) = false, want true", in)
		}
	}
	r := mustNew(t, Config{
		BlockedKeys:      []string{"password"},
		ParseJSONStrings: true,
	})
	m := pcommon.NewMap()
	m.PutStr("p", `{"n":1e500,"password":"pw"}`)
	r.RedactMap(m)
	got, _ := m.Get("p")
	want := `{"n":1e500,"password":"[REDACTED]"}`
	if got.Str() != want {
		t.Fatalf("got %s, want %s", got.Str(), want)
	}
}

func TestEscapedIntervalCoveredAtTrailingBackslashGuard(t *testing.T) {
	t.Run("positive escaped quote inside literal", func(t *testing.T) {
		// Literal body: `a@b.c\"rest` (quotes at 0 and 12; litEnd = 12).
		text := `"a@b.c\"rest"`
		litEnd := len(text) - 1
		rawCov := []intRange{{lo: 1, hi: 6}} // covers `a@b.c`
		cur := 0
		// Match [1, 7) is `a@b.c\`, ending right before '"' of '\"' inside literal.
		if !escapedIntervalCoveredAt(text, litEnd, rawCov, &cur, 1, 7) {
			t.Fatal("expected trailing syntax backslash before escaped quote to be covered")
		}
	})

	t.Run("negative literal escaped backslash before closing quote", func(t *testing.T) {
		// Literal body: `a@b.c\\` (quotes at 0 and 8; litEnd = 8).
		// The closing '"' is at litEnd, NOT inside the literal; `\\` is a content
		// backslash, so neither mEnd=7 (before second '\') nor mEnd=8 (at litEnd)
		// may be treated as a covered trailing syntax backslash.
		text := `"a@b.c\\"`
		litEnd := len(text) - 1
		rawCov := []intRange{{lo: 1, hi: 6}} // covers `a@b.c` only
		for _, mEnd := range []int{7, 8} {
			cur := 0
			if escapedIntervalCoveredAt(text, litEnd, rawCov, &cur, 1, mEnd) {
				t.Fatalf("escapedIntervalCoveredAt(%q, litEnd=%d, mEnd=%d) = true, want false", text, litEnd, mEnd)
			}
		}

		// End-to-end check: raw match covering the literal escaped backslash `\\`
		// beyond Pass A's match on `a@b.c` must fail closed and mask the leaf.
		r := mustNew(t, Config{
			BlockedValuePatterns: []string{`a@b\.c\\\\|a@b\.c`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"s":"a@b.c\\"}`)
		keys, vals := r.RedactMap(m)
		got, _ := m.Get("p")
		want := `{"s":"[REDACTED]"}`
		if got.Str() != want || keys != 0 || vals != 1 {
			t.Fatalf("got=(%s, %d,%d), want=(%s, 0,1)", got.Str(), keys, vals, want)
		}
	})

	t.Run("negative non-quote escape after trailing backslash", func(t *testing.T) {
		// Literal body: `a@b.c\nx` (quotes at 0 and 9; litEnd = 9).
		// mEnd = 7 ends at '\' of '\n' where text[mEnd] == 'n' != '"'.
		text := `"a@b.c\nx"`
		litEnd := len(text) - 1
		rawCov := []intRange{{lo: 1, hi: 6}} // covers `a@b.c`
		cur := 0
		if escapedIntervalCoveredAt(text, litEnd, rawCov, &cur, 1, 7) {
			t.Fatal("expected trailing backslash before non-quote escape (\\n) to be uncovered")
		}
	})
}

func TestJSONParserValidateOnlyNilArenaWithEscapedString(t *testing.T) {
	in := `{"k":"a\nb","n":[1,2,3]}`
	p := jsonParser{s: in, pos: 0, end: len(in), maxDepth: 4, validateOnly: true}
	if _, ok := p.parseRoot(); !ok {
		t.Fatal("validateOnly parseRoot() = false, want true")
	}
	bad := `{"k":"bad\q"}`
	pBad := jsonParser{s: bad, pos: 0, end: len(bad), maxDepth: 4, validateOnly: true}
	if _, ok := pBad.parseRoot(); ok {
		t.Fatal("validateOnly parseRoot() on invalid escape = true, want false")
	}
}

func TestJSONScrubNestedJSONStructuralSyntaxCoverage(t *testing.T) {
	wantEmailPseudo := wantDigest(testHMACKey, "k1", []byte("a@example.org"))

	t.Run("preserves nested JSON when raw match includes adjacent verified structural syntax", func(t *testing.T) {
		cases := []struct {
			name     string
			cfg      Config
			input    string
			want     string
			wantKeys int
			wantVals int
		}{
			{
				name: "spaced comma after pseudonymized email",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `{"log":"{\"email\": \"a@example.org\", \"n\": 41}"}`,
				want:     `{"log":"{\"email\": \"` + wantEmailPseudo + `\", \"n\": 41}"}`,
				wantKeys: 1,
				wantVals: 0,
			},
			{
				name: "spaced comma after blocked authorization bearer token",
				cfg: Config{
					BlockedKeys:          []string{"authorization"},
					BlockedValuePatterns: []string{`Bearer\s+\S+`},
					ParseJSONStrings:     true,
				},
				input:    `{"log":"{\"authorization\": \"Bearer secret-tok\", \"n\": 41}"}`,
				want:     `{"log":"{\"authorization\": \"[REDACTED]\", \"n\": 41}"}`,
				wantKeys: 1,
				wantVals: 0,
			},
			{
				name: "closing brace after pseudonymized email",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `{"log":"{\"email\": \"a@example.org\"}"}`,
				want:     `{"log":"{\"email\": \"` + wantEmailPseudo + `\"}"}`,
				wantKeys: 1,
				wantVals: 0,
			},
			{
				name: "closing brace and outer sibling comma after pseudonymized email",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `{"log":"{\"email\": \"a@example.org\"}", "other": 1}`,
				want:     `{"log":"{\"email\": \"` + wantEmailPseudo + `\"}", "other": 1}`,
				wantKeys: 1,
				wantVals: 0,
			},
			{
				name: "compact colon with spaced outer key and spaced comma after pseudonymized email",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `{"log": "{\"email\":\"a@example.org\", \"n\": 41}"}`,
				want:     `{"log": "{\"email\":\"` + wantEmailPseudo + `\", \"n\": 41}"}`,
				wantKeys: 1,
				wantVals: 0,
			},
			{
				name: "nested array comma and closing bracket",
				cfg: Config{
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `{"log": "[\"a@example.org\", 41]"}`,
				want:     `{"log": "[\"[REDACTED]\", 41]"}`,
				wantKeys: 0,
				wantVals: 1,
			},
			{
				name: "nested array single element closing bracket",
				cfg: Config{
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `{"log": "[\"a@example.org\"]"}`,
				want:     `{"log": "[\"[REDACTED]\"]"}`,
				wantKeys: 0,
				wantVals: 1,
			},
			{
				name: "inner leaf greedy match preserves partial prefix and sibling without collapsing outer log string",
				cfg: Config{
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `{"log":"{\"msg\": \"hi a@example.org\", \"n\": 41}"}`,
				want:     `{"log":"{\"msg\": \"hi [REDACTED]\", \"n\": 41}"}`,
				wantKeys: 0,
				wantVals: 1,
			},
			{
				name: "partial leaf match followed by escaped closing quote and comma",
				cfg: Config{
					BlockedValuePatterns: []string{`a@example\.org(?:\\",)?`},
					ParseJSONStrings:     true,
				},
				input:    `{"log":"{\"msg\": \"hi a@example.org\", \"n\": 41}"}`,
				want:     `{"log":"{\"msg\": \"hi [REDACTED]\", \"n\": 41}"}`,
				wantKeys: 0,
				wantVals: 1,
			},
			{
				name: "three-level nested JSON preserves inner pseudonym and sibling",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `{"a":"{\"b\":\"{\\\"email\\\": \\\"a@example.org\\\", \\\"n\\\": 41}\"}"}`,
				want:     `{"a":"{\"b\":\"{\\\"email\\\": \\\"` + wantEmailPseudo + `\\\", \\\"n\\\": 41}\"}"}`,
				wantKeys: 1,
				wantVals: 0,
			},
			{
				name: "array element nested JSON string with leading bracket",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `{"logs": ["{\"email\":\"a@example.org\", \"n\": 41}"]}`,
				want:     `{"logs": ["{\"email\":\"` + wantEmailPseudo + `\", \"n\": 41}"]}`,
				wantKeys: 1,
				wantVals: 0,
			},
			{
				name: "nested array of nested JSON strings with leading brackets",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `[["{\"email\":\"a@example.org\", \"n\": 41}"]]`,
				want:     `[["{\"email\":\"` + wantEmailPseudo + `\", \"n\": 41}"]]`,
				wantKeys: 1,
				wantVals: 0,
			},
			{
				name: "leading whitespace before nested JSON string",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`(?:^|\s)\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `{"log": "{\"email\":\"a@example.org\", \"n\": 41}"}`,
				want:     `{"log": "{\"email\":\"` + wantEmailPseudo + `\", \"n\": 41}"}`,
				wantKeys: 1,
				wantVals: 0,
			},
			{
				name: "top-level array nested JSON string with whitespace-prefixed pattern",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`(?:^|\s)\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input:    `["{\"email\":\"a@example.org\", \"n\": 41}"]`,
				want:     `["{\"email\":\"` + wantEmailPseudo + `\", \"n\": 41}"]`,
				wantKeys: 1,
				wantVals: 0,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := mustNew(t, tc.cfg)
				m := pcommon.NewMap()
				m.PutStr("p", tc.input)
				inKeys, inVals := r.RedactMap(m)
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("invalid JSON: %s", got.Str())
				}
				if got.Str() != tc.want || inKeys != tc.wantKeys || inVals != tc.wantVals {
					t.Fatalf("RedactMap got=(%s, %d,%d), want=(%s, %d,%d)", got.Str(), inKeys, inVals, tc.want, tc.wantKeys, tc.wantVals)
				}

				var cowKeys, cowVals int
				cfgCOW := tc.cfg
				cfgCOW.OnRedact = func(mt string, n int) {
					if mt == MatchKey {
						cowKeys += n
					} else {
						cowVals += n
					}
				}
				rCOW := mustNew(t, cfgCOW)
				td := ptrace.NewTraces()
				td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", tc.input)
				tdOut := rCOW.Traces(td)
				gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
				if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
					t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
				}
			})
		}
	})

	t.Run("fails closed when raw match touches unprotected sibling or pure syntax", func(t *testing.T) {
		cases := []struct {
			name  string
			cfg   Config
			input string
			want  string
		}{
			{
				name: "greedy pattern spilling past compact comma masks inner sibling while preserving pseudonym",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input: `{"log": "{\"email\":\"a@example.org\",\"n\":41}"}`,
				want:  `{"log": "{\"email\":\"` + wantEmailPseudo + `\",\"[REDACTED]\":\"[REDACTED]\"}"}`,
			},
			{
				name: "raw pattern spans protected value into unprotected sibling key",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`a@example\.org\\",\s*\\"note\\"`},
					ParseJSONStrings:     true,
				},
				input: `{"log":"{\"email\": \"a@example.org\", \"note\": \"keep\"}"}`,
			},
			{
				name: "pure syntax match with zero covered data bytes",
				cfg: Config{
					BlockedKeys:          []string{"password"},
					BlockedValuePatterns: []string{`,\s*`},
					ParseJSONStrings:     true,
				},
				input: `{"log":"{\"password\": \"pw\", \"n\": 41}"}`,
			},
			{
				name: "escaped outer pattern matching only protected key without its value",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\\"email\\"`},
					ParseJSONStrings:     true,
				},
				input: `{"log":"{\"email\":\"a@example.org\",\"n\":41}"}`,
				want:  `{"log":"[REDACTED]"}`,
			},
			{
				name: "greedy pattern crossing outer unprotected key masks key while preserving scrubbed nested array",
				cfg: Config{
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input: `{"log":"[\"a@example.org\", 41]"}`,
				want:  `{"[REDACTED]":"[\"[REDACTED]\", 41]"}`,
			},
			{
				name: "greedy pattern spilling across outer closing quote masks unprotected outer sibling while preserving nested pseudonym",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input: `{"log":"{\"email\": \"a@example.org\"}","other":1}`,
				want:  `{"log":"{\"email\": \"` + wantEmailPseudo + `\"}","[REDACTED]":"[REDACTED]"}`,
			},
			{
				name: "leading match crossing empty object sibling masks empty object while preserving nested pseudonym",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\{\},\s*"\{\\"email\\":\\"a@example\.org\\"`},
					ParseJSONStrings:     true,
				},
				input: `[{}, "{\"email\":\"a@example.org\", \"n\": 41}"]`,
				want:  `["[REDACTED]", "{\"email\":\"` + wantEmailPseudo + `\", \"n\": 41}"]`,
			},
			{
				name: "leading match crossing compact outer key masks outer key while preserving array nested pseudonym",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`\S+@\S+`},
					ParseJSONStrings:     true,
				},
				input: `{"logs":["{\"email\":\"a@example.org\", \"n\": 41}"]}`,
				want:  `{"[REDACTED]":["{\"email\":\"` + wantEmailPseudo + `\", \"n\": 41}"]}`,
			},
			{
				name: "outer match spanning unprotected prefix before escaped newline in partial leaf",
				cfg: Config{
					BlockedValuePatterns: []string{`yo a@x\.org\\"|a@x\.org`},
					ParseJSONStrings:     true,
				},
				input: `{"log":"{\"msg\": \"hi\\nyo a@x.org\"}"}`,
				want:  `{"log":"[REDACTED]"}`,
			},
			{
				name: "three-level nested JSON fails closed when outer match touches unprotected sibling key",
				cfg: Config{
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     []string{"email"},
					BlockedValuePatterns: []string{`a@x\.org\\\\\\", \\\\\\"n`},
					ParseJSONStrings:     true,
				},
				input: `{"a":"{\"b\":\"{\\\"email\\\": \\\"a@x.org\\\", \\\"n\\\": 41}\"}"}`,
				want:  `{"a":"[REDACTED]"}`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := mustNew(t, tc.cfg)
				m := pcommon.NewMap()
				m.PutStr("p", tc.input)
				r.RedactMap(m)
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("invalid JSON: %s", got.Str())
				}
				want := tc.want
				if want == "" {
					want = `{"log":"[REDACTED]"}`
				}
				if got.Str() != want {
					t.Fatalf("expected fail-closed full mask %s, got %s", want, got.Str())
				}
			})
		}
	})
}

func TestJSONScrubProtectedKeyLeadingDelimiterExemption(t *testing.T) {
	pat := `[,{]\s*"(?:email|phone)"\s*:\s*"[^"]+"`
	inputs := []struct {
		name  string
		input string
	}{
		{
			name:  "compact JSON",
			input: `{"email":"a@example.org","phone":"5550123"}`,
		},
		{
			name:  "single-line spaced JSON",
			input: `{ "email": "a@example.org", "phone": "5550123" }`,
		},
		{
			name:  "multi-line indented JSON",
			input: "{\n  \"email\": \"a@example.org\",\n  \"phone\": \"5550123\"\n}",
		},
	}

	for _, mode := range []struct {
		name             string
		blockedKeys      []string
		pseudonymizeKeys []string
	}{
		{name: "pseudonymized keys", pseudonymizeKeys: []string{"email", "phone"}},
		{name: "blocked keys", blockedKeys: []string{"email", "phone"}},
	} {
		for _, tc := range inputs {
			t.Run(mode.name+"/"+tc.name, func(t *testing.T) {
				r := mustNew(t, Config{
					BlockedKeys:          mode.blockedKeys,
					HMACKey:              testHMACKey,
					HMACKeyID:            "k1",
					PseudonymizeKeys:     mode.pseudonymizeKeys,
					BlockedValuePatterns: []string{pat},
					ParseJSONStrings:     true,
				})
				m := pcommon.NewMap()
				m.PutStr("p", tc.input)
				keys, vals := r.RedactMap(m)
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("invalid JSON: %s", got.Str())
				}
				var parsed map[string]string
				if err := json.Unmarshal([]byte(got.Str()), &parsed); err != nil {
					t.Fatalf("unmarshal: %v (%s)", err, got.Str())
				}
				if len(parsed) != 2 {
					t.Fatalf("expected 2 unique preserved keys, got %d in %s", len(parsed), got.Str())
				}
				for _, k := range []string{"email", "phone"} {
					v, ok := parsed[k]
					if !ok {
						t.Fatalf("missing protected key %q in %s", k, got.Str())
					}
					if len(mode.pseudonymizeKeys) > 0 && !strings.HasPrefix(v, "hmac-sha256:k1:") {
						t.Fatalf("key %q = %q, want HMAC pseudonym", k, v)
					}
					if len(mode.blockedKeys) > 0 && v != DefaultMaskReplacement {
						t.Fatalf("key %q = %q, want %q", k, v, DefaultMaskReplacement)
					}
				}
				if keys != 2 || vals != 0 {
					t.Fatalf("counts = (%d, %d), want (2, 0)", keys, vals)
				}
			})
		}
	}

	t.Run("unprotected sibling before comma is still masked", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"phone"},
			BlockedValuePatterns: []string{`"note"\s*:\s*"ok"\s*,\s*"phone"\s*:\s*"[^"]+"`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"note":"ok","phone":"5550123"}`)
		r.RedactMap(m)
		got, _ := m.Get("p")
		want := `{"[REDACTED]":"[REDACTED]","[REDACTED]":"[REDACTED]"}`
		if got.Str() != want {
			t.Fatalf("got %s, want %s", got.Str(), want)
		}
	})

	t.Run("array-leading protected keys stay intact", func(t *testing.T) {
		rEmail := mustNew(t, Config{
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"email"},
			BlockedValuePatterns: []string{`\S+@\S+`},
			ParseJSONStrings:     true,
		})
		ref := pcommon.NewMap()
		ref.PutStr("email", "a@example.org")
		rEmail.RedactMap(ref)
		wantEmail, _ := ref.Get("email")

		m := pcommon.NewMap()
		m.PutStr("p", `[{"email":"a@example.org", "n":41}]`)
		keys, vals := rEmail.RedactMap(m)
		got, _ := m.Get("p")
		want := `[{"email":"` + wantEmail.Str() + `", "n":41}]`
		if got.Str() != want || keys != 1 || vals != 0 {
			t.Fatalf("got (%s, %d,%d), want (%s, 1,0)", got.Str(), keys, vals, want)
		}

		rNested := mustNew(t, Config{
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"email", "phone"},
			BlockedValuePatterns: []string{`[,{\[]\s*"(?:email|phone)"\s*:\s*"[^"]+"`},
			ParseJSONStrings:     true,
		})
		m2 := pcommon.NewMap()
		m2.PutStr("p", `[[ {"email":"a@example.org", "phone":"5550123"} ]]`)
		keys2, vals2 := rNested.RedactMap(m2)
		got2, _ := m2.Get("p")
		var parsed [][]map[string]string
		if err := json.Unmarshal([]byte(got2.Str()), &parsed); err != nil {
			t.Fatalf("unmarshal: %v (%s)", err, got2.Str())
		}
		if len(parsed) != 1 || len(parsed[0]) != 1 || len(parsed[0][0]) != 2 ||
			!strings.HasPrefix(parsed[0][0]["email"], "hmac-sha256:k1:") ||
			!strings.HasPrefix(parsed[0][0]["phone"], "hmac-sha256:k1:") ||
			keys2 != 2 || vals2 != 0 {
			t.Fatalf("unexpected nested array output (%s, %d,%d)", got2.Str(), keys2, vals2)
		}
	})

	t.Run("unprotected empty object before array protected key still fails closed", func(t *testing.T) {
		r := mustNew(t, Config{
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"email"},
			BlockedValuePatterns: []string{`\{\},\s*\{\s*"email":\s*"[^"]+"`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `[{}, {"email":"a@example.org"}]`)
		r.RedactMap(m)
		got, _ := m.Get("p")
		if strings.Contains(got.Str(), `{}`) || strings.Contains(got.Str(), `"email"`) {
			t.Fatalf("expected both unprotected {} and crossed key to be masked, got %s", got.Str())
		}
		if !strings.Contains(got.Str(), `"hmac-sha256:k1:`) {
			t.Fatalf("expected protected pseudonym preserved, got %s", got.Str())
		}
	})
}

func TestJSONScrubPseudonymNegativeZeroParity(t *testing.T) {
	r := mustNew(t, Config{
		HMACKey:          testHMACKey,
		HMACKeyID:        "k1",
		PseudonymizeKeys: []string{"v", "obj"},
		ParseJSONStrings: true,
	})

	negZero := math.Copysign(0, -1)

	// Reference structured pdata double -0.0 and +0.0 pseudonyms.
	ref := pcommon.NewMap()
	ref.PutDouble("v", negZero)
	r.RedactMap(ref)
	wantNegZero, _ := ref.Get("v")

	refPos := pcommon.NewMap()
	refPos.PutDouble("v", 0.0)
	r.RedactMap(refPos)
	wantPosZero, _ := refPos.Get("v")

	if wantNegZero.Str() == wantPosZero.Str() {
		t.Fatalf("expected pdata -0.0 and +0.0 to have distinct pseudonyms, both got %q", wantNegZero.Str())
	}

	for _, tc := range []struct {
		name  string
		input string
		want  string
	}{
		{name: "JSON -0", input: `{"v":-0}`, want: wantNegZero.Str()},
		{name: "JSON -0.0", input: `{"v":-0.0}`, want: wantNegZero.Str()},
		{name: "JSON -0e0", input: `{"v":-0e0}`, want: wantNegZero.Str()},
		{name: "JSON 0", input: `{"v":0}`, want: wantPosZero.Str()},
		{name: "JSON 0.0", input: `{"v":0.0}`, want: wantPosZero.Str()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			r.RedactMap(m)
			got, _ := m.Get("p")
			var parsed map[string]string
			if err := json.Unmarshal([]byte(got.Str()), &parsed); err != nil {
				t.Fatalf("unmarshal: %v (%s)", err, got.Str())
			}
			if parsed["v"] != tc.want {
				t.Fatalf("%s pseudonym = %q, want %q", tc.name, parsed["v"], tc.want)
			}
		})
	}

	// Nested object parity: JSON {"obj":{"x":-0}} matches structured pdata map {"x": -0.0}.
	refObj := pcommon.NewMap()
	refObj.PutEmptyMap("obj").PutDouble("x", negZero)
	r.RedactMap(refObj)
	wantObj, _ := refObj.Get("obj")

	mObj := pcommon.NewMap()
	mObj.PutStr("p", `{"obj":{"x":-0}}`)
	r.RedactMap(mObj)
	gotObj, _ := mObj.Get("p")
	var parsedObj map[string]string
	if err := json.Unmarshal([]byte(gotObj.Str()), &parsedObj); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, gotObj.Str())
	}
	if parsedObj["obj"] != wantObj.Str() {
		t.Fatalf("nested object -0 pseudonym = %q, want %q", parsedObj["obj"], wantObj.Str())
	}
}

func TestJSONScrubPseudonymWideIntegerPrecision(t *testing.T) {
	r := mustNew(t, Config{
		HMACKey:          testHMACKey,
		HMACKeyID:        "k1",
		PseudonymizeKeys: []string{"id", "obj"},
		ParseJSONStrings: true,
	})

	pseudonymFor := func(input, key string) string {
		t.Helper()
		m := pcommon.NewMap()
		m.PutStr("p", input)
		r.RedactMap(m)
		got, _ := m.Get("p")
		var parsed map[string]string
		if err := json.Unmarshal([]byte(got.Str()), &parsed); err != nil {
			t.Fatalf("unmarshal %q: %v", got.Str(), err)
		}
		if !strings.HasPrefix(parsed[key], "hmac-sha256:k1:") {
			t.Fatalf("key %q = %q, want HMAC pseudonym", key, parsed[key])
		}
		return parsed[key]
	}

	pos1 := pseudonymFor(`{"id":100000000000000000001}`, "id")
	pos2 := pseudonymFor(`{"id":100000000000000000002}`, "id")
	if pos1 == pos2 {
		t.Fatalf("distinct wide positive integers collided on pseudonym %q", pos1)
	}

	neg1 := pseudonymFor(`{"id":-100000000000000000001}`, "id")
	neg2 := pseudonymFor(`{"id":-100000000000000000002}`, "id")
	if neg1 == neg2 {
		t.Fatalf("distinct wide negative integers collided on pseudonym %q", neg1)
	}

	obj1 := pseudonymFor(`{"obj":{"n":100000000000000000001}}`, "obj")
	obj2 := pseudonymFor(`{"obj":{"n":100000000000000000002}}`, "obj")
	if obj1 == obj2 {
		t.Fatalf("distinct nested wide integers collided on pseudonym %q", obj1)
	}

	// Verify existing float/zero normalization invariants still hold.
	if pseudonymFor(`{"id":1.0}`, "id") != pseudonymFor(`{"id":1}`, "id") {
		t.Fatalf("expected 1.0 and 1 to share the same pseudonym")
	}
	if pseudonymFor(`{"id":-0}`, "id") != pseudonymFor(`{"id":-0.0}`, "id") {
		t.Fatalf("expected -0 and -0.0 to share the same pseudonym")
	}
}

func TestJSONScrubCrossBoundaryIntersectionCoverage(t *testing.T) {
	ref := mustNew(t, Config{
		HMACKey:          testHMACKey,
		HMACKeyID:        "k1",
		PseudonymizeKeys: []string{"user.id"},
	})
	rm := pcommon.NewMap()
	rm.PutStr("user.id", "alice")
	ref.RedactMap(rm)
	wantAlice, _ := rm.Get("user.id")

	cases := []struct {
		name     string
		cfg      Config
		input    string
		want     string
		wantKeys int
		wantVals int
	}{
		{
			name: "compact container log envelope preserves scrubbed nested log while masking uncovered sibling",
			cfg: Config{
				HMACKey:              testHMACKey,
				HMACKeyID:            "k1",
				BlockedKeys:          []string{"authorization"},
				PseudonymizeKeys:     []string{"user.id"},
				BlockedValuePatterns: []string{`Bearer\s+\S+`},
				ParseJSONStrings:     true,
			},
			input:    `{"log":"{\"user.id\":\"alice\",\"seq\":41,\"authorization\":\"Bearer example\"}","stream":"stdout"}`,
			want:     `{"log":"{\"user.id\":\"` + wantAlice.Str() + `\",\"seq\":41,\"authorization\":\"[REDACTED]\"}","[REDACTED]":"[REDACTED]"}`,
			wantKeys: 2,
			wantVals: 1,
		},
		{
			name: "flat partial message preserves prefix when greedy pattern crosses closing quote",
			cfg: Config{
				BlockedValuePatterns: []string{`Bearer\s+\S+`},
				ParseJSONStrings:     true,
			},
			input:    `{"message":"request 41 failed with Bearer example"}`,
			want:     `{"message":"request 41 failed with [REDACTED]"}`,
			wantKeys: 0,
			wantVals: 1,
		},
		{
			name: "flat partial message preserves prefix while masking uncovered sibling",
			cfg: Config{
				BlockedValuePatterns: []string{`Bearer\s+\S+`},
				ParseJSONStrings:     true,
			},
			input:    `{"message":"request 41 failed with Bearer example","other":"keep"}`,
			want:     `{"message":"request 41 failed with [REDACTED]","[REDACTED]":"[REDACTED]"}`,
			wantKeys: 0,
			wantVals: 2,
		},
		{
			name: "flat partial message fails closed when cross-boundary match consumes uncovered prefix inside same string",
			cfg: Config{
				BlockedValuePatterns: []string{`secret prefix a@example\.org",|a@example\.org`},
				ParseJSONStrings:     true,
			},
			input:    `{"message":"secret prefix a@example.org","other":"ok"}`,
			want:     `{"message":"[REDACTED]","other":"ok"}`,
			wantKeys: 0,
			wantVals: 1,
		},
		{
			name: "quote-only delimiter match between two partial strings fails closed on both",
			cfg: Config{
				BlockedValuePatterns: []string{`a@x\.org|b@x\.org|","`},
				ParseJSONStrings:     true,
			},
			input:    `{"a":"hi a@x.org","b":"hi b@x.org"}`,
			want:     `{"a":"[REDACTED]","[REDACTED]":"hi [REDACTED]"}`,
			wantKeys: 0,
			wantVals: 2,
		},
		{
			name: "unescaped nested JSON fails closed when outer match overlaps only allowed syntax without redacted data",
			cfg: Config{
				BlockedValuePatterns: []string{`\d{3}`, `,`},
				ParseJSONStrings:     true,
			},
			input:    `{"msg":"[123,4]"}`,
			want:     `{"msg":"[REDACTED]"}`,
			wantKeys: 0,
			wantVals: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := mustNew(t, tc.cfg)
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			inKeys, inVals := r.RedactMap(m)
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON: %s", got.Str())
			}
			if got.Str() != tc.want || inKeys != tc.wantKeys || inVals != tc.wantVals {
				t.Fatalf("RedactMap got=(%s, %d,%d), want=(%s, %d,%d)", got.Str(), inKeys, inVals, tc.want, tc.wantKeys, tc.wantVals)
			}

			var cowKeys, cowVals int
			cfgCOW := tc.cfg
			cfgCOW.OnRedact = func(mt string, n int) {
				if mt == MatchKey {
					cowKeys += n
				} else {
					cowVals += n
				}
			}
			rCOW := mustNew(t, cfgCOW)
			td := ptrace.NewTraces()
			td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", tc.input)
			tdOut := rCOW.Traces(td)
			gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
			if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
				t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
			}
		})
	}
}

func TestJSONScrubQuoteFreeNumericArrayAnchoredPattern(t *testing.T) {
	t.Run("anchored scalar patterns still redact matching numbers and booleans", func(t *testing.T) {
		rNum := mustNew(t, Config{
			BlockedValuePatterns: []string{`^12345$`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `[1, 12345, 2]`)
		keys, vals := rNum.RedactMap(m)
		got, _ := m.Get("p")
		if got.Str() != `[1, "[REDACTED]", 2]` || keys != 0 || vals != 1 {
			t.Fatalf("got (%s, %d,%d), want ([1, \"[REDACTED]\", 2], 0,1)", got.Str(), keys, vals)
		}

		rBool := mustNew(t, Config{
			BlockedValuePatterns: []string{`^true$`},
			ParseJSONStrings:     true,
		})
		m2 := pcommon.NewMap()
		m2.PutStr("p", `[false, true, null]`)
		keys2, vals2 := rBool.RedactMap(m2)
		got2, _ := m2.Get("p")
		if got2.Str() != `[false, "[REDACTED]", null]` || keys2 != 0 || vals2 != 1 {
			t.Fatalf("got (%s, %d,%d), want ([false, \"[REDACTED]\", null], 0,1)", got2.Str(), keys2, vals2)
		}

		rNull := mustNew(t, Config{
			BlockedValuePatterns: []string{`^null$`},
			ParseJSONStrings:     true,
		})
		m3 := pcommon.NewMap()
		m3.PutStr("p", `[false, true, null]`)
		keys3, vals3 := rNull.RedactMap(m3)
		got3, _ := m3.Get("p")
		if got3.Str() != `[false, true, "[REDACTED]"]` || keys3 != 0 || vals3 != 1 {
			t.Fatalf("got (%s, %d,%d), want ([false, true, \"[REDACTED]\"], 0,1)", got3.Str(), keys3, vals3)
		}
	})

	t.Run("65 KiB numeric array with README anchored SSN pattern allocates zero AST nodes", func(t *testing.T) {
		var b strings.Builder
		b.Grow(DefaultMaxJSONParseBytes)
		b.WriteByte('[')
		for i := 0; b.Len()+8 <= DefaultMaxJSONParseBytes; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Itoa(i))
		}
		b.WriteByte(']')
		payload := b.String()

		r := mustNew(t, Config{
			BlockedKeys:          []string{"password", "authorization"},
			BlockedValuePatterns: []string{`\b\d{3}-\d{2}-\d{4}\b`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", payload)

		// Warm once, then measure bytes/op on an unchanged numeric array.
		if keys, vals := r.RedactMap(m); keys != 0 || vals != 0 {
			t.Fatalf("unexpected redaction on numeric array: (%d,%d)", keys, vals)
		}
		if raceEnabled {
			return
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		const iters = 10
		for i := 0; i < iters; i++ {
			r.RedactMap(m)
		}
		runtime.ReadMemStats(&after)
		bytesPerOp := (after.TotalAlloc - before.TotalAlloc) / iters
		t.Logf("65 KiB numeric array with anchored SSN pattern: payload=%dB, bytes/op=%d", len(payload), bytesPerOp)
		if bytesPerOp > 4096 {
			t.Fatalf("65 KiB numeric array allocated %d B/op (> 4096 B/op)", bytesPerOp)
		}
	})
}

// wrapMinimalEscape nests s as a JSON string inside `["..."]` depth times
// using \u005c and \u0022 so each nesting layer grows linearly in input bytes
// rather than doubling backslashes.
func wrapMinimalEscape(s string, depth int) string {
	cur := s
	for range depth {
		var b strings.Builder
		b.Grow(len(cur) + 64)
		b.WriteString(`["`)
		for i := 0; i < len(cur); i++ {
			switch cur[i] {
			case '\\':
				b.WriteString(`\u005c`)
			case '"':
				b.WriteString(`\u0022`)
			default:
				b.WriteByte(cur[i])
			}
		}
		b.WriteString(`"]`)
		cur = b.String()
	}
	return cur
}

// unwrapNestedJSON recursively peels single-element JSON string array wrappers
// (`["..."]`) up to maxDepth layers so tests can verify unredacted fixtures
// actually contain their target secrets and scrubbed outputs never leak them
// under any JSON escape encoding (such as \u0022).
func unwrapNestedJSON(t *testing.T, s string, maxDepth int) string {
	t.Helper()
	cur := s
	for range maxDepth {
		var arr []string
		if err := json.Unmarshal([]byte(cur), &arr); err != nil || len(arr) != 1 {
			break
		}
		cur = arr[0]
	}
	return cur
}

func TestJSONScrubNestedReencodeAmplificationBounded(t *testing.T) {
	assertCOWParity := func(t *testing.T, cfg Config, input, wantOut string, wantKeys, wantVals int) {
		t.Helper()
		var cowKeys, cowVals int
		cfgCOW := cfg
		cfgCOW.OnRedact = func(mt string, n int) {
			if mt == MatchKey {
				cowKeys += n
			} else {
				cowVals += n
			}
		}
		rCOW := mustNew(t, cfgCOW)
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
		tdOut := rCOW.Traces(td)
		if tdOut == td {
			t.Fatalf("COW Traces failed to clone modified nested payload")
		}
		gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if gotCOW.Str() != wantOut || cowKeys != wantKeys || cowVals != wantVals {
			t.Fatalf("COW (%dB, %d,%d) != in-place (%dB, %d,%d)", len(gotCOW.Str()), cowKeys, cowVals, len(wantOut), wantKeys, wantVals)
		}
	}

	t.Run("Vector1_d15_minimal_escape_0xFF_default_blocked_keys", func(t *testing.T) {
		inner := `{"password":"x","pad":"` + strings.Repeat("\xff", 1000) + `"}`
		input := wrapMinimalEscape(inner, 15)
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds default limit", len(input))
		}
		if unwrappedIn := unwrapNestedJSON(t, input, 32); !strings.Contains(unwrappedIn, `"password":"x"`) {
			t.Fatalf("test setup: unwrapped input missing secret: %q", unwrappedIn[:min(len(unwrappedIn), 80)])
		}
		cfg := Config{
			BlockedKeys:      DefaultBlockedKeys(),
			ParseJSONStrings: true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		out := got.Str()
		maxAllowed := max(len(input)*8, 16384)
		t.Logf("Vector1: in=%dB out=%dB (limit=%dB) counts=(%d,%d)", len(input), len(out), maxAllowed, inKeys, inVals)
		if len(out) > maxAllowed {
			t.Fatalf("output amplified to %dB (> %dB)", len(out), maxAllowed)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output (len=%d)", len(out))
		}
		if inKeys == 0 {
			t.Fatalf("expected key redaction count > 0, got (%d,%d)", inKeys, inVals)
		}
		unwrappedOut := unwrapNestedJSON(t, out, 32)
		if strings.Contains(out, `"x"`) || strings.Contains(unwrappedOut, `"password":"x"`) || strings.Contains(unwrappedOut, `"x"`) {
			t.Fatalf("leaked password value in output or unwrapped payload")
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("Vector2a_d12_U2028_U2029_do_not_amplify_across_nesting", func(t *testing.T) {
		inner := `{"token":1,"p":"` + strings.Repeat("\u2028", 5445) + strings.Repeat("\u2029", 5445) + `"}`
		input := wrapMinimalEscape(inner, 12)
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds default limit", len(input))
		}
		if unwrappedIn := unwrapNestedJSON(t, input, 32); !strings.Contains(unwrappedIn, `"token":1`) {
			t.Fatalf("test setup: unwrapped input missing secret")
		}
		cfg := Config{
			BlockedKeys:      DefaultBlockedKeys(),
			ParseJSONStrings: true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		out := got.Str()
		// Raw U+2028 and U+2029 emit verbatim with no backslash escaping, so the
		// 10,890 runes stay 32,670 B rather than amplifying to 22.4 MB.
		maxAllowed := len(input) * 3
		t.Logf("Vector2a (U+2028/U+2029): in=%dB out=%dB (limit=%dB) counts=(%d,%d)", len(input), len(out), maxAllowed, inKeys, inVals)
		if len(out) > maxAllowed {
			t.Fatalf("U+2028/U+2029 output amplified to %dB (> %dB)", len(out), maxAllowed)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output (len=%d)", len(out))
		}
		if inKeys == 0 {
			t.Fatalf("expected key redaction count > 0, got (%d,%d)", inKeys, inVals)
		}
		if strings.Contains(out, `\u2028`) || strings.Contains(out, `\u2029`) {
			t.Fatalf("expected raw U+2028/U+2029 without backslash escaping")
		}
		if strings.Count(out, "\u2028") != 5445 || strings.Count(out, "\u2029") != 5445 {
			t.Fatalf("expected raw U+2028/U+2029 runes preserved verbatim")
		}
		unwrappedOut := unwrapNestedJSON(t, out, 32)
		if strings.Contains(out, `token\":1`) || strings.Contains(out, `"token":1`) || strings.Contains(unwrappedOut, `"token":1`) {
			t.Fatalf("leaked token:1")
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("Vector2b_d12_0xFF_default_blocked_keys", func(t *testing.T) {
		inner := `{"token":1,"p":"` + strings.Repeat("\xff", 30000) + `"}`
		input := wrapMinimalEscape(inner, 12)
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds default limit", len(input))
		}
		if unwrappedIn := unwrapNestedJSON(t, input, 32); !strings.Contains(unwrappedIn, `"token":1`) {
			t.Fatalf("test setup: unwrapped input missing secret")
		}
		cfg := Config{
			BlockedKeys:      DefaultBlockedKeys(),
			ParseJSONStrings: true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		out := got.Str()
		maxAllowed := max(len(input)*8, 16384)
		t.Logf("Vector2b (0xFF): in=%dB out=%dB (limit=%dB) counts=(%d,%d)", len(input), len(out), maxAllowed, inKeys, inVals)
		if len(out) > maxAllowed {
			t.Fatalf("0xFF output amplified to %dB (> %dB)", len(out), maxAllowed)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output (len=%d)", len(out))
		}
		if inKeys == 0 {
			t.Fatalf("expected key redaction count > 0, got (%d,%d)", inKeys, inVals)
		}
		unwrappedOut := unwrapNestedJSON(t, out, 32)
		if strings.Contains(out, `token\":1`) || strings.Contains(out, `"token":1`) || strings.Contains(unwrappedOut, `"token":1`) {
			t.Fatalf("leaked token:1")
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("Vector3_d15_dense_empty_members_default_blocked_keys", func(t *testing.T) {
		inner := `{"password":"x"` + strings.Repeat(`,"":""`, 200) + `}`
		input := wrapMinimalEscape(inner, 15)
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds default limit", len(input))
		}
		if unwrappedIn := unwrapNestedJSON(t, input, 32); !strings.Contains(unwrappedIn, `"password":"x"`) {
			t.Fatalf("test setup: unwrapped input missing secret")
		}
		cfg := Config{
			BlockedKeys:      DefaultBlockedKeys(),
			ParseJSONStrings: true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		out := got.Str()
		maxAllowed := max(len(input)*8, 16384)
		t.Logf("Vector3 (200 empty members): in=%dB out=%dB (limit=%dB) counts=(%d,%d)", len(input), len(out), maxAllowed, inKeys, inVals)
		if len(out) > maxAllowed {
			t.Fatalf("output amplified to %dB (> %dB)", len(out), maxAllowed)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output (len=%d)", len(out))
		}
		if inKeys == 0 {
			t.Fatalf("expected key redaction count > 0, got (%d,%d)", inKeys, inVals)
		}
		unwrappedOut := unwrapNestedJSON(t, out, 32)
		if strings.Contains(out, `"x"`) || strings.Contains(unwrappedOut, `"password":"x"`) || strings.Contains(unwrappedOut, `"x"`) {
			t.Fatalf("leaked password value in output or unwrapped payload")
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("nested_8x_rootLen_cap_pinned", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			inner string
		}{
			{
				name:  "1.8KiB_floor_16KiB",
				inner: `{"password":"x","pad":"` + strings.Repeat("a", 120) + `"}`,
			},
			{
				name:  "3.5KiB_strict_8x_rootLen",
				inner: `{"password":"x","a":"b","c":"d","pad":"` + strings.Repeat("a", 1200) + `"}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				input := wrapMinimalEscape(tc.inner, 15)
				if len(input) > DefaultMaxJSONParseBytes {
					t.Fatalf("test setup: input %dB exceeds default limit", len(input))
				}
				if unwrappedIn := unwrapNestedJSON(t, input, 32); !strings.Contains(unwrappedIn, `"password":"x"`) {
					t.Fatalf("test setup: unwrapped input missing secret")
				}
				cfg := Config{
					BlockedKeys:      DefaultBlockedKeys(),
					ParseJSONStrings: true,
				}
				r := mustNew(t, cfg)
				m := pcommon.NewMap()
				m.PutStr("p", input)
				inKeys, inVals := r.RedactMap(m)
				got, _ := m.Get("p")
				out := got.Str()
				nestedCap := max(8*len(input), 16384)
				t.Logf("%s: in=%dB out=%dB (nestedCap=%dB, rootCap=%dB) counts=(%d,%d)", tc.name, len(input), len(out), nestedCap, DefaultMaxJSONParseBytes*8, inKeys, inVals)
				if len(out) > nestedCap {
					t.Fatalf("nested output %dB exceeded 8x rootLen cap %dB", len(out), nestedCap)
				}
				if !json.Valid([]byte(out)) {
					t.Fatalf("invalid JSON output (len=%d)", len(out))
				}
				if inKeys != 1 || inVals != 0 {
					t.Fatalf("counts = (%d,%d), want (1,0)", inKeys, inVals)
				}
				unwrappedOut := unwrapNestedJSON(t, out, 32)
				if strings.Contains(unwrappedOut, `"password":"x"`) || strings.Contains(unwrappedOut, `"x"`) {
					t.Fatalf("leaked password value")
				}
				assertCOWParity(t, cfg, input, out, inKeys, inVals)
			})
		}
	})

	t.Run("rollbackAndCountMask_nested_overflow_preserves_sibling", func(t *testing.T) {
		inner := `[` + strings.Repeat(`1,`, 500) + `1]`
		nested := wrapMinimalEscape(inner, 6)
		nestedEnc, err := json.Marshal(nested)
		if err != nil {
			t.Fatalf("marshal nested: %v", err)
		}
		input := `{"nested":` + string(nestedEnc) + `,"keep":"ok"}`
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds default limit", len(input))
		}
		cfg := Config{
			BlockedValuePatterns: []string{`\b\d+\b`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		out := got.Str()
		nestedCap := max(8*len(input), 16384)
		t.Logf("rollbackAndCountMask sibling: in=%dB out=%dB (nestedCap=%dB) counts=(%d,%d)", len(input), len(out), nestedCap, inKeys, inVals)
		if len(out) > nestedCap {
			t.Fatalf("output %dB exceeded nestedCap %dB", len(out), nestedCap)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output: %q", out)
		}
		if inKeys != 0 || inVals != 1 {
			t.Fatalf("expected rollbackAndCountMask counts (0,1), got (%d,%d)", inKeys, inVals)
		}
		if !strings.Contains(out, `"keep":"ok"`) {
			t.Fatalf("expected sibling member preserved, got %q", out)
		}
		if strings.Contains(out, "1") {
			t.Fatalf("leaked numeric token: %q", out)
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("Vector4a_d15_numeric_value_pattern_default_limits", func(t *testing.T) {
		inner := `[` + strings.Repeat(`1,`, 16000) + `1]`
		input := wrapMinimalEscape(inner, 15)
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds default limit", len(input))
		}
		if unwrappedIn := unwrapNestedJSON(t, input, 32); !strings.Contains(unwrappedIn, `1,1,1`) {
			t.Fatalf("test setup: unwrapped input missing numeric tokens")
		}
		cfg := Config{
			BlockedValuePatterns: []string{`\b\d+\b`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		start := time.Now()
		inKeys, inVals := r.RedactMap(m)
		elapsed := time.Since(start)
		got, _ := m.Get("p")
		out := got.Str()
		maxAllowed := DefaultMaxJSONParseBytes * 8
		t.Logf("Vector4a (d=15 \\b\\d+\\b): in=%dB out=%dB (limit=%dB) elapsed=%v counts=(%d,%d)", len(input), len(out), maxAllowed, elapsed, inKeys, inVals)
		if len(out) > maxAllowed {
			t.Fatalf("output amplified to %dB (> %dB)", len(out), maxAllowed)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output (len=%d)", len(out))
		}
		if inKeys != 0 || inVals != 1 {
			t.Fatalf("expected rollbackAndCountMask counts (0,1), got (%d,%d)", inKeys, inVals)
		}
		unwrappedOut := unwrapNestedJSON(t, out, 32)
		if strings.Contains(out, `1`) || strings.Contains(unwrappedOut, `1`) {
			t.Fatalf("leaked numeric token")
		}
		limit := 5 * time.Second
		if raceEnabled {
			limit = 120 * time.Second
		}
		if elapsed > limit {
			t.Fatalf("Vector4a took %v (> %v)", elapsed, limit)
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("Vector4b_d32_numeric_value_pattern_max_limits", func(t *testing.T) {
		inner := `[` + strings.Repeat(`1,`, 100) + `1]`
		input := wrapMinimalEscape(inner, 32)
		if len(input) > MaxAllowedJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds max limit", len(input))
		}
		if unwrappedIn := unwrapNestedJSON(t, input, 40); !strings.Contains(unwrappedIn, `1,1,1`) {
			t.Fatalf("test setup: unwrapped input missing numeric tokens")
		}
		cfg := Config{
			BlockedValuePatterns: []string{`\b\d+\b`},
			ParseJSONStrings:     true,
			MaxJSONParseBytes:    MaxAllowedJSONParseBytes,
			MaxJSONParseDepth:    MaxAllowedJSONParseDepth,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		start := time.Now()
		inKeys, inVals := r.RedactMap(m)
		elapsed := time.Since(start)
		got, _ := m.Get("p")
		out := got.Str()
		maxAllowed := MaxAllowedJSONParseBytes * 8
		t.Logf("Vector4b (d=32 \\b\\d+\\b max limits): in=%dB out=%dB (limit=%dB) elapsed=%v counts=(%d,%d)", len(input), len(out), maxAllowed, elapsed, inKeys, inVals)
		if len(out) > maxAllowed {
			t.Fatalf("output amplified to %dB (> %dB)", len(out), maxAllowed)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output (len=%d)", len(out))
		}
		if strings.Contains(out, `1`) || strings.Contains(unwrapNestedJSON(t, out, 40), `1`) {
			t.Fatalf("leaked numeric token")
		}
		limit := 5 * time.Second
		if raceEnabled {
			limit = 120 * time.Second
		}
		if elapsed > limit {
			t.Fatalf("Vector4b took %v (> %v)", elapsed, limit)
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("Vector4c_multi_sibling_d32_cumulative_alloc_bounded", func(t *testing.T) {
		leaf := wrapMinimalEscape(`[1,2,3,4,5,6,7,8,9,10]`, 32)
		var b strings.Builder
		b.WriteByte('[')
		for i := range 20 {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(leaf)
		}
		b.WriteByte(']')
		input := b.String()
		if len(input) > MaxAllowedJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds max limit", len(input))
		}
		cfg := Config{
			BlockedValuePatterns: []string{`\b\d+\b`},
			ParseJSONStrings:     true,
			MaxJSONParseBytes:    MaxAllowedJSONParseBytes,
			MaxJSONParseDepth:    MaxAllowedJSONParseDepth,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		inKeys, inVals := r.RedactMap(m)
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		allocBytes := after.TotalAlloc - before.TotalAlloc
		got, _ := m.Get("p")
		out := got.Str()
		maxAllowed := MaxAllowedJSONParseBytes * 8
		t.Logf("Vector4c (20x d=32 siblings): in=%dB out=%dB (limit=%dB) alloc=%dB elapsed=%v counts=(%d,%d)", len(input), len(out), maxAllowed, allocBytes, elapsed, inKeys, inVals)
		if !raceEnabled && allocBytes > 64<<20 {
			t.Fatalf("Vector4c allocated %d B (> 64 MiB)", allocBytes)
		}
		if len(out) > maxAllowed {
			t.Fatalf("output amplified to %dB (> %dB)", len(out), maxAllowed)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output (len=%d)", len(out))
		}
		if strings.Contains(out, `1`) {
			t.Fatalf("leaked numeric token")
		}
		limit := 5 * time.Second
		if raceEnabled {
			limit = 120 * time.Second
		}
		if elapsed > limit {
			t.Fatalf("Vector4c took %v (> %v)", elapsed, limit)
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("root_level_output_budget_fails_closed_as_valid_JSON_with_COW_parity", func(t *testing.T) {
		// Small MaxJSONParseBytes with many single-digit pseudonymized members
		// overflows rootMaxOut (max(8*maxJSONBytes, rootLen+4096)) and must fail
		// closed to jsonMask rather than falling back to raw regex or emitting
		// invalid JSON.
		var b strings.Builder
		b.WriteByte('{')
		for i := range 200 {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `"u%d":1`, i)
		}
		b.WriteByte('}')
		input := b.String()
		cfg := Config{
			HMACKey:           testHMACKey,
			HMACKeyID:         "k1",
			PseudonymizeKeys:  []string{"u*"},
			ParseJSONStrings:  true,
			MaxJSONParseBytes: len(input),
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		out := got.Str()
		if out != `"[REDACTED]"` || inKeys != 1 || inVals != 0 {
			t.Fatalf("root budget fail-closed got=(%s, %d,%d), want=(\"[REDACTED]\", 1,0)", out, inKeys, inVals)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("root fail-closed output is not valid JSON: %s", out)
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("encodedJSONStringLen matches encodeJSONString exactly", func(t *testing.T) {
		samples := []string{
			"",
			"plain ascii",
			"\"quotes\" and \\backslashes\\",
			"ctrl:\x00\x01\x08\x0c\n\r\t\x1f",
			"line\u2028and\u2029separators",
			"invalid utf8: \xff\xfe\x80 and valid 😀",
			strings.Repeat("\u2028\xff\"\\\x07", 64),
		}
		for _, s := range samples {
			enc := encodeJSONString(s)
			if got := encodedJSONStringLen(s); got != len(enc) {
				t.Fatalf("encodedJSONStringLen(%q) = %d, want len(encodeJSONString) = %d (%q)", s, got, len(enc), enc)
			}
			n := encodedJSONStringLenBytes([]byte(s))
			if got := encodeJSONStringBytesWithCap([]byte(s), n); n != len(enc) || got != enc {
				t.Fatalf("byte variant of encodeJSONString(%q) = %q (length %d), want %q (%d)", s, got, n, enc, len(enc))
			}
			if !json.Valid([]byte(enc)) {
				t.Fatalf("encodeJSONString(%q) produced invalid JSON: %q", s, enc)
			}
		}
	})
}

func TestJSONScrubNestedArrayUneditedLeafGuards(t *testing.T) {
	cases := []struct {
		name  string
		cfg   Config
		input string
		want  string
	}{
		{
			name: "scalar leaf guard under skipValuePattern and needInnerCov fails closed on outer syntax-spanning match",
			cfg: Config{
				BlockedKeys:          []string{"password"},
				BlockedValuePatterns: []string{`pw\\"\},42`},
				ParseJSONStrings:     true,
			},
			input: `{"k":"[{\"password\":\"pw\"},42]"}`,
			want:  `{"k":"[REDACTED]"}`,
		},
		{
			name: "string leaf guard under skipValuePattern and needInnerCov fails closed on outer syntax-spanning match",
			cfg: Config{
				BlockedKeys:          []string{"password"},
				BlockedValuePatterns: []string{`pw\\"\},\\"keep\\"`},
				ParseJSONStrings:     true,
			},
			input: `{"k":"[{\"password\":\"pw\"},\"keep\"]"}`,
			want:  `{"k":"[REDACTED]"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := mustNew(t, tc.cfg)
			m := pcommon.NewMap()
			m.PutStr("p", tc.input)
			inKeys, inVals := r.RedactMap(m)
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON: %s", got.Str())
			}
			if got.Str() != tc.want {
				t.Fatalf("got %s, want %s", got.Str(), tc.want)
			}

			var cowKeys, cowVals int
			cfgCOW := tc.cfg
			cfgCOW.OnRedact = func(mt string, n int) {
				if mt == MatchKey {
					cowKeys += n
				} else {
					cowVals += n
				}
			}
			rCOW := mustNew(t, cfgCOW)
			td := ptrace.NewTraces()
			td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", tc.input)
			tdOut := rCOW.Traces(td)
			gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
			if gotCOW.Str() != got.Str() || cowKeys != inKeys || cowVals != inVals {
				t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, got.Str(), inKeys, inVals)
			}
		})
	}
}

func TestJSONScrubLeadingOuterSyntaxEndPrecision(t *testing.T) {
	t.Run("stops at first non-syntax byte rather than returning limit", func(t *testing.T) {
		text := `{"password":"pw","email":"a@example.org"}`
		cache := -1
		if got := leadingOuterSyntaxEnd(text, 0, len(text), &cache); got != 1 {
			t.Fatalf("leadingOuterSyntaxEnd at 0 = %d, want 1", got)
		}
		// Match starting at non-syntax byte 'p' inside "pw" must stop immediately.
		mStart := strings.Index(text, `pw"`)
		cache = -1
		if got := leadingOuterSyntaxEnd(text, mStart, len(text), &cache); got != mStart {
			t.Fatalf("leadingOuterSyntaxEnd at non-syntax %d = %d, want %d", mStart, got, mStart)
		}
		// Match starting at delimiter `","` stops at opening quote of `"email"`.
		commaPos := strings.Index(text, `,"email"`)
		cache = -1
		if got := leadingOuterSyntaxEnd(text, commaPos, len(text), &cache); got != commaPos+1 {
			t.Fatalf("leadingOuterSyntaxEnd at comma %d = %d, want %d", commaPos, got, commaPos+1)
		}
	})

	t.Run("end-to-end match starting inside prior protected value masks crossed protected key", func(t *testing.T) {
		r := mustNew(t, Config{
			BlockedKeys:          []string{"password"},
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"email"},
			BlockedValuePatterns: []string{`pw","email":"[^"]+"`},
			ParseJSONStrings:     true,
		})
		m := pcommon.NewMap()
		m.PutStr("p", `{"password":"pw","email":"a@example.org"}`)
		r.RedactMap(m)
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if strings.Contains(got.Str(), `"email"`) {
			t.Fatalf("expected crossed key \"email\" to be masked when match begins inside prior non-syntax token, got %s", got.Str())
		}
		if !strings.Contains(got.Str(), `"password":"[REDACTED]"`) || !strings.Contains(got.Str(), `"hmac-sha256:k1:`) {
			t.Fatalf("expected protected password mask and email pseudonym preserved, got %s", got.Str())
		}
	})
}

func TestJSONScrubNestedTransientAllocBounded(t *testing.T) {
	assertCOWParity := func(t *testing.T, cfg Config, input, wantOut string, wantKeys, wantVals int) {
		t.Helper()
		var cowKeys, cowVals int
		cfgCOW := cfg
		cfgCOW.OnRedact = func(mt string, n int) {
			if mt == MatchKey {
				cowKeys += n
			} else {
				cowVals += n
			}
		}
		rCOW := mustNew(t, cfgCOW)
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
		tdOut := rCOW.Traces(td)
		if tdOut == td {
			t.Fatalf("COW Traces failed to clone modified payload")
		}
		gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if gotCOW.Str() != wantOut || cowKeys != wantKeys || cowVals != wantVals {
			t.Fatalf("COW (%dB, %d,%d) != in-place (%dB, %d,%d)", len(gotCOW.Str()), cowKeys, cowVals, len(wantOut), wantKeys, wantVals)
		}
	}

	t.Run("default_limits_64KiB_d16_pattern_1", func(t *testing.T) {
		inner := `[` + strings.Repeat(`1,`, 32200) + `1]`
		input := wrapMinimalEscape(inner, 15)
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds default limit", len(input))
		}
		cfg := Config{
			BlockedValuePatterns: []string{`1`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		inKeys, inVals := r.RedactMap(m)
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		allocBytes := after.TotalAlloc - before.TotalAlloc

		got, _ := m.Get("p")
		out := got.Str()
		t.Logf("default 64KiB d16 pattern '1': in=%dB out=%dB TotalAlloc=%dB (%.2f MiB) elapsed=%v counts=(%d,%d)",
			len(input), len(out), allocBytes, float64(allocBytes)/(1<<20), elapsed, inKeys, inVals)
		if len(out) > DefaultMaxJSONParseBytes*8 {
			t.Fatalf("output %dB exceeds 8x default limit", len(out))
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output: %q", out)
		}
		if strings.Contains(out, "1") || strings.Contains(unwrapNestedJSON(t, out, 32), "1") {
			t.Fatalf("leaked matched token '1'")
		}
		if !raceEnabled && allocBytes > 16<<20 {
			t.Fatalf("default 64KiB d16 transient TotalAlloc=%dB (%.2f MiB) exceeds 16 MiB bound", allocBytes, float64(allocBytes)/(1<<20))
		}
		limit := 2 * time.Second
		if raceEnabled {
			limit = 60 * time.Second
		}
		if elapsed > limit {
			t.Fatalf("default 64KiB d16 took %v (> %v)", elapsed, limit)
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("default_limits_64KiB_d16_email_pattern", func(t *testing.T) {
		inner := `["` + strings.Repeat(`a@b.c `, 9500) + `a@b.c"]`
		input := wrapMinimalEscape(inner, 15)
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds default limit", len(input))
		}
		cfg := Config{
			BlockedValuePatterns: []string{`\S+@\S+`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		inKeys, inVals := r.RedactMap(m)
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		allocBytes := after.TotalAlloc - before.TotalAlloc

		got, _ := m.Get("p")
		out := got.Str()
		t.Logf("default 64KiB d16 email: in=%dB out=%dB TotalAlloc=%dB (%.2f MiB) elapsed=%v counts=(%d,%d)",
			len(input), len(out), allocBytes, float64(allocBytes)/(1<<20), elapsed, inKeys, inVals)
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output: %q", out)
		}
		if strings.Contains(out, "a@b.c") || strings.Contains(unwrapNestedJSON(t, out, 32), "a@b.c") {
			t.Fatalf("leaked email")
		}
		if !raceEnabled && allocBytes > 16<<20 {
			t.Fatalf("default 64KiB d16 email TotalAlloc=%dB (%.2f MiB) exceeds 16 MiB bound", allocBytes, float64(allocBytes)/(1<<20))
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("max_limits_1MiB_d64_pattern_1", func(t *testing.T) {
		inner := `[` + strings.Repeat(`1,`, 490000) + `1]`
		input := wrapMinimalEscape(inner, 63)
		if len(input) > MaxAllowedJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds max limit", len(input))
		}
		cfg := Config{
			BlockedValuePatterns: []string{`1`},
			ParseJSONStrings:     true,
			MaxJSONParseBytes:    MaxAllowedJSONParseBytes,
			MaxJSONParseDepth:    MaxAllowedJSONParseDepth,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		inKeys, inVals := r.RedactMap(m)
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		allocBytes := after.TotalAlloc - before.TotalAlloc

		got, _ := m.Get("p")
		out := got.Str()
		t.Logf("max 1MiB d64 pattern '1': in=%dB out=%dB TotalAlloc=%dB (%.2f MiB) elapsed=%v counts=(%d,%d)",
			len(input), len(out), allocBytes, float64(allocBytes)/(1<<20), elapsed, inKeys, inVals)
		if len(out) > MaxAllowedJSONParseBytes*8 {
			t.Fatalf("output %dB exceeds 8x max limit", len(out))
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output: %q", out)
		}
		if strings.Contains(out, "1") || strings.Contains(unwrapNestedJSON(t, out, 70), "1") {
			t.Fatalf("leaked matched token '1'")
		}
		if !raceEnabled && allocBytes > 128<<20 {
			t.Fatalf("max 1MiB d64 transient TotalAlloc=%dB (%.2f MiB) exceeds 128 MiB bound", allocBytes, float64(allocBytes)/(1<<20))
		}
		limit := 3 * time.Second
		if raceEnabled {
			limit = 120 * time.Second
		}
		if elapsed > limit {
			t.Fatalf("max 1MiB d64 took %v (> %v)", elapsed, limit)
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("max_limits_1MiB_d64_unescape_flood_zero_matches_COW_parity", func(t *testing.T) {
		inner := `{"a":"` + strings.Repeat("x", 980000) + `"}`
		input := wrapMinimalEscape(inner, 63)
		if len(input) > MaxAllowedJSONParseBytes {
			t.Fatalf("test setup: input %dB exceeds max limit", len(input))
		}
		cfg := Config{
			BlockedKeys:       []string{"password"},
			ParseJSONStrings:  true,
			MaxJSONParseBytes: MaxAllowedJSONParseBytes,
			MaxJSONParseDepth: MaxAllowedJSONParseDepth,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		inKeys, inVals := r.RedactMap(m)
		runtime.ReadMemStats(&after)
		allocBytes := after.TotalAlloc - before.TotalAlloc

		got, _ := m.Get("p")
		out := got.Str()
		t.Logf("max 1MiB d64 unescape flood: in=%dB out=%dB TotalAlloc=%dB (%.2f MiB) counts=(%d,%d)",
			len(input), len(out), allocBytes, float64(allocBytes)/(1<<20), inKeys, inVals)
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output")
		}
		if out != `"[REDACTED]"` || inKeys != 0 || inVals != 1 {
			t.Fatalf("expected fail-closed root mask on 64 MiB unescape flood, got (%dB, %d,%d)", len(out), inKeys, inVals)
		}
		if !raceEnabled && allocBytes > 64<<20 {
			t.Fatalf("max 1MiB d64 unescape flood TotalAlloc=%dB (%.2f MiB) exceeds 64 MiB bound", allocBytes, float64(allocBytes)/(1<<20))
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})
}

func TestJSONScrubFailClosedGuardPins(t *testing.T) {
	t.Run("hasEscape_guard_prevents_raw_skip_on_escaped_windows_path", func(t *testing.T) {
		// Include >= 16 unescaped tokens so canSkipUnescaped is active on the
		// root object. Sibling "a" matches raw C:\\Users\\alice so rawNoMatch
		// is false; sibling "b" has raw C:\\\\Users\\\\bob (four backslashes)
		// which does NOT match raw C:\\Users\\\w+ (two backslashes) and uses
		// only canonical \\ escapes so Pass B does not run. Removing
		// !n.hasEscape in scrubStringNode skips "b" and leaks decoded
		// C:\\Users\\bob.
		cfg := Config{
			BlockedValuePatterns: []string{`C:\\\\Users\\\\\w+`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)
		var sb strings.Builder
		sb.WriteString(`{"a":"C:\\Users\\alice"`)
		for i := range 16 {
			fmt.Fprintf(&sb, `,"k%d":"v%d"`, i, i)
		}
		sb.WriteString(`,"b":"C:\\\\Users\\\\bob"}`)
		input := sb.String()
		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		if !json.Valid([]byte(got.Str())) {
			t.Fatalf("invalid JSON: %s", got.Str())
		}
		if strings.Contains(got.Str(), "bob") || strings.Contains(got.Str(), "alice") {
			t.Fatalf("leaked escaped path: %s", got.Str())
		}
		if !strings.Contains(got.Str(), `"a":"[REDACTED]"`) || !strings.Contains(got.Str(), `"b":"[REDACTED]"`) || inKeys != 0 || inVals != 2 {
			t.Fatalf("got=(%s, %d,%d), want both a and b masked with counts (0,2)", got.Str(), inKeys, inVals)
		}
	})

	t.Run("invalid_utf8_pass_b_guard_prevents_shifted_offset_false_coverage", func(t *testing.T) {
		// In Pass A on decoded n.str ("X\xff\xff\xff\xff12SECRET0001"),
		// X\x{fffd}{4} consumes all four 0xff bytes ([0,5)) so \x{fffd}12 does
		// not match and "12" stays unredacted, while SECRET0001$ matches
		// [7,17). Writing "12" as \u0031\u0032 prevents raw Pass C from
		// matching \x{fffd}12 directly. In Pass B on canonical JSON (where
		// \u0058 -> 'X', \u0031\u0032 -> "12", and each 0xff -> 3-byte raw
		// UTF-8 U+FFFD), `"k":"X` consumes 'X' (interior [0,1), inside [0,5)),
		// leaving \x{fffd}12 to match at canonical interior [10,15), which
		// falsely falls inside decoded [7,17). Removing either !validUTF8[j]
		// guard in applyCoverageSweep (the no-backslash branch or the
		// canonical-backslash branch) leaks "12".
		for _, tc := range []struct {
			name    string
			pattern string
			input   string
		}{
			{
				name:    "no_backslash_in_canon",
				pattern: `"k":"X|X\x{fffd}{4}|\x{fffd}12|SECRET0001$`,
				input:   "{\"k\":\"\\u0058\xff\xff\xff\xff\\u0031\\u0032SECRET0001\"}",
			},
			{
				name:    "canonical_backslash_in_canon",
				pattern: `"k":"X|X\n\x{fffd}{4}|\x{fffd}12|SECRET0001$`,
				input:   "{\"k\":\"\\u0058\\n\xff\xff\xff\xff\\u0031\\u0032SECRET0001\"}",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := mustNew(t, Config{
					BlockedValuePatterns: []string{tc.pattern},
					ParseJSONStrings:     true,
				})
				m := pcommon.NewMap()
				m.PutStr("p", tc.input)
				inKeys, inVals := r.RedactMap(m)
				got, _ := m.Get("p")
				if !json.Valid([]byte(got.Str())) {
					t.Fatalf("invalid JSON: %s", got.Str())
				}
				if strings.Contains(got.Str(), "12") || strings.Contains(got.Str(), "SECRET") {
					t.Fatalf("leaked shifted invalid-UTF-8 span: %q", got.Str())
				}
				if got.Str() != `{"[REDACTED]":"[REDACTED]"}` || inKeys != 0 || inVals != 1 {
					t.Fatalf("got=(%q, %d,%d), want=({\"[REDACTED]\":\"[REDACTED]\"}, 0,1)", got.Str(), inKeys, inVals)
				}
			})
		}

		// Also verify cross-member invalid-UTF-8 canonical match fails closed.
		r2 := mustNew(t, Config{
			BlockedValuePatterns: []string{`"k":"X\S*|SECRET\d+`},
			ParseJSONStrings:     true,
		})
		m2 := pcommon.NewMap()
		m2.PutStr("p", "{\"k\":\"\\u0058\xff1234 SECRET0001\"}")
		r2.RedactMap(m2)
		got2, _ := m2.Get("p")
		if !json.Valid([]byte(got2.Str())) {
			t.Fatalf("invalid JSON: %s", got2.Str())
		}
		if strings.Contains(got2.Str(), "1234") || strings.Contains(got2.Str(), "SECRET") {
			t.Fatalf("leaked invalid-UTF-8 cross-member span: %q", got2.Str())
		}
	})
}

func TestJSONScrubRawUTF8ReplacementEmission(t *testing.T) {
	if got := encodeJSONString("a\xffb"); got != "\"a\xef\xbf\xbdb\"" {
		t.Fatalf("encodeJSONString invalid UTF-8 = %q, want raw U+FFFD %q", got, "\"a\xef\xbf\xbdb\"")
	}
	if got := encodedJSONStringLen("a\xffb"); got != len("\"a\xef\xbf\xbdb\"") {
		t.Fatalf("encodedJSONStringLen invalid UTF-8 = %d, want %d", got, len("\"a\xef\xbf\xbdb\""))
	}

	cfg := Config{
		BlockedValuePatterns: []string{`secret`},
		ParseJSONStrings:     true,
	}
	r := mustNew(t, cfg)
	input := "{\"s\":\"bad\xffsecret\"}"
	m := pcommon.NewMap()
	m.PutStr("p", input)
	inKeys, inVals := r.RedactMap(m)
	got, _ := m.Get("p")
	want := "{\"s\":\"bad\xef\xbf\xbd[REDACTED]\"}"
	if got.Str() != want || inKeys != 0 || inVals != 1 {
		t.Fatalf("got=(%q, %d,%d), want=(%q, 0,1)", got.Str(), inKeys, inVals, want)
	}
	if strings.Contains(got.Str(), `\ufffd`) || strings.Contains(got.Str(), `\uFFFD`) {
		t.Fatalf("expected raw UTF-8 U+FFFD, not \\ufffd escape: %q", got.Str())
	}
	if !json.Valid([]byte(got.Str())) {
		t.Fatalf("invalid JSON: %q", got.Str())
	}
}

func TestJSONScrubProtectedKeyBoundaryRules(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		want    string
	}{
		{
			name:    "match starting at leading JSON syntax before key preserves exact protected key",
			pattern: `\{\s*"email":"[^"]+`,
			want:    `{"email":"[REDACTED]"}`,
		},
		{
			name:    "match starting at first key char mStart==cStart+1 preserves exact protected key",
			pattern: `email":"[^"]+`,
			want:    `{"email":"[REDACTED]"}`,
		},
		{
			name:    "match starting mid-key mStart>cStart+1 masks key",
			pattern: `mail":"[^"]+`,
			want:    `{"[REDACTED]":"[REDACTED]"}`,
		},
		{
			name:    "pattern directly matching quoted key text masks key",
			pattern: `"email"(?::"[^"]+")?`,
			want:    `{"[REDACTED]":"[REDACTED]"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := mustNew(t, Config{
				BlockedKeys:          []string{"email"},
				BlockedValuePatterns: []string{tc.pattern},
				ParseJSONStrings:     true,
			})
			m := pcommon.NewMap()
			m.PutStr("p", `{"email":"a@example.org"}`)
			r.RedactMap(m)
			got, _ := m.Get("p")
			if !json.Valid([]byte(got.Str())) {
				t.Fatalf("invalid JSON: %s", got.Str())
			}
			if got.Str() != tc.want {
				t.Fatalf("got %s, want %s", got.Str(), tc.want)
			}
		})
	}
}

func BenchmarkJSONScrubSparseMatchNumericArray(b *testing.B) {
	var sb strings.Builder
	sb.Grow(DefaultMaxJSONParseBytes)
	sb.WriteByte('[')
	for i := 0; ; i++ {
		tok := "0.12345"
		if i > 0 {
			tok = "," + tok
		}
		if sb.Len()+len(tok)+10 > DefaultMaxJSONParseBytes {
			break
		}
		sb.WriteString(tok)
	}
	sb.WriteString(",999999]")
	payload := sb.String()

	r, err := New(Config{
		BlockedValuePatterns: []string{`999999`},
		ParseJSONStrings:     true,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		var c counts
		out, changed, handled := r.scrubJSON(payload, true, &c)
		if !changed || !handled || len(out) == 0 {
			b.Fatalf("unexpected scrubJSON result: changed=%v handled=%v len=%d", changed, handled, len(out))
		}
	}
}

func TestJSONScrubDenseFlatArrayInPlaceRedaction(t *testing.T) {
	assertCOWParity := func(t *testing.T, cfg Config, input, wantOut string, wantKeys, wantVals int) {
		t.Helper()
		var cowKeys, cowVals int
		cfgCOW := cfg
		cfgCOW.OnRedact = func(mt string, n int) {
			if mt == MatchKey {
				cowKeys += n
			} else {
				cowVals += n
			}
		}
		rCOW := mustNew(t, cfgCOW)
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
		tdOut := rCOW.Traces(td)
		if tdOut == td {
			t.Fatalf("COW Traces failed to clone modified payload")
		}
		gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if gotCOW.Str() != wantOut || cowKeys != wantKeys || cowVals != wantVals {
			t.Fatalf("COW (%dB, %d,%d) != in-place (%dB, %d,%d)", len(gotCOW.Str()), cowKeys, cowVals, len(wantOut), wantKeys, wantVals)
		}
	}

	buildSeqIntArray := func(n int) string {
		var b strings.Builder
		b.WriteByte('[')
		for i := 1; i <= n; i++ {
			if i > 1 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Itoa(i))
		}
		b.WriteByte(']')
		return b.String()
	}

	t.Run("issue_654_repro_12000_ints_word_boundary_pattern", func(t *testing.T) {
		input := buildSeqIntArray(12000)
		if len(input) != 60895 {
			t.Fatalf("test setup: len(input) = %d, want 60895", len(input))
		}
		cfg := Config{
			BlockedValuePatterns: []string{`\b\d+\b`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		inKeys, inVals := r.RedactMap(m)
		runtime.ReadMemStats(&after)
		applyAlloc := after.TotalAlloc - before.TotalAlloc

		got, _ := m.Get("p")
		out := got.Str()

		runtime.GC()
		runtime.ReadMemStats(&before)
		_, dryChanged, dryHandled := r.scrubJSON(input, false, nil)
		runtime.ReadMemStats(&after)
		dryAlloc := after.TotalAlloc - before.TotalAlloc

		t.Logf("12000 ints \\b\\d+\\b: in=%dB out=%dB counts=(%d,%d) applyAlloc=%dB (%.2f MiB) dryAlloc=%dB (%.2f MiB)",
			len(input), len(out), inKeys, inVals, applyAlloc, float64(applyAlloc)/(1<<20), dryAlloc, float64(dryAlloc)/(1<<20))

		if !dryChanged || !dryHandled {
			t.Fatalf("dry-run got (changed=%v, handled=%v), want (true, true)", dryChanged, dryHandled)
		}
		if out == `"[REDACTED]"` {
			t.Fatalf("dense flat array failed closed to whole-value mask; counts=(%d,%d)", inKeys, inVals)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output (len=%d)", len(out))
		}
		var decoded []string
		if err := json.Unmarshal([]byte(out), &decoded); err != nil {
			t.Fatalf("expected JSON array of masked strings, got unmarshal error: %v", err)
		}
		if len(decoded) != 12000 {
			t.Fatalf("decoded len = %d, want 12000", len(decoded))
		}
		for i, elem := range decoded {
			if elem != DefaultMaskReplacement {
				t.Fatalf("decoded[%d] = %q, want %q", i, elem, DefaultMaskReplacement)
			}
		}
		if inKeys != 0 || inVals != 12000 {
			t.Fatalf("counts = (%d,%d), want (0,12000)", inKeys, inVals)
		}
		if !raceEnabled && applyAlloc > 16<<20 {
			t.Fatalf("apply TotalAlloc=%dB exceeds 16 MiB bound", applyAlloc)
		}
		if !raceEnabled && dryAlloc > 8<<20 {
			t.Fatalf("dry-run TotalAlloc=%dB exceeds 8 MiB bound", dryAlloc)
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("12000_ints_anchor_free_pattern", func(t *testing.T) {
		input := buildSeqIntArray(12000)
		cfg := Config{
			BlockedValuePatterns: []string{`\d+`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		inKeys, inVals := r.RedactMap(m)
		runtime.ReadMemStats(&after)
		applyAlloc := after.TotalAlloc - before.TotalAlloc

		got, _ := m.Get("p")
		out := got.Str()
		t.Logf("12000 ints \\d+: in=%dB out=%dB counts=(%d,%d) applyAlloc=%dB (%.2f MiB)",
			len(input), len(out), inKeys, inVals, applyAlloc, float64(applyAlloc)/(1<<20))

		if out == `"[REDACTED]"` || inKeys != 0 || inVals != 12000 {
			t.Fatalf("expected in-place redaction of 12000 ints, got (outLen=%d, %d,%d)", len(out), inKeys, inVals)
		}
		if !raceEnabled && applyAlloc > 16<<20 {
			t.Fatalf("apply TotalAlloc=%dB exceeds 16 MiB bound", applyAlloc)
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("max_dense_64KiB_flat_single_digit_array", func(t *testing.T) {
		// 32,767 single-digit integers = 65,535 bytes (1 byte below 64 KiB cap);
		// rewritten output is 32,767*13 + 1 = 425,972 bytes (< 512 KiB rootMaxOut).
		input := `[` + strings.Repeat(`1,`, 32766) + `1]`
		if len(input) != DefaultMaxJSONParseBytes-1 {
			t.Fatalf("test setup: len(input) = %d, want %d", len(input), DefaultMaxJSONParseBytes-1)
		}
		for _, tc := range []struct {
			name    string
			pattern string
		}{
			{name: "word_boundary", pattern: `\b\d+\b`},
			{name: "anchor_free", pattern: `1`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := Config{
					BlockedValuePatterns: []string{tc.pattern},
					ParseJSONStrings:     true,
				}
				r := mustNew(t, cfg)
				m := pcommon.NewMap()
				m.PutStr("p", input)

				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				inKeys, inVals := r.RedactMap(m)
				runtime.ReadMemStats(&after)
				applyAlloc := after.TotalAlloc - before.TotalAlloc

				got, _ := m.Get("p")
				out := got.Str()

				runtime.GC()
				runtime.ReadMemStats(&before)
				_, dryChanged, dryHandled := r.scrubJSON(input, false, nil)
				runtime.ReadMemStats(&after)
				dryAlloc := after.TotalAlloc - before.TotalAlloc

				t.Logf("32767 ones (%s): in=%dB out=%dB counts=(%d,%d) applyAlloc=%dB (%.2f MiB) dryAlloc=%dB (%.2f MiB)",
					tc.name, len(input), len(out), inKeys, inVals, applyAlloc, float64(applyAlloc)/(1<<20), dryAlloc, float64(dryAlloc)/(1<<20))

				if !dryChanged || !dryHandled {
					t.Fatalf("dry-run got (changed=%v, handled=%v), want (true, true)", dryChanged, dryHandled)
				}
				if out == `"[REDACTED]"` || inKeys != 0 || inVals != 32767 {
					t.Fatalf("expected in-place redaction of 32767 ints, got (outLen=%d, %d,%d)", len(out), inKeys, inVals)
				}
				if !json.Valid([]byte(out)) {
					t.Fatalf("invalid JSON output")
				}
				if strings.Contains(out, "1") {
					t.Fatalf("leaked matched token '1'")
				}
				if !raceEnabled && applyAlloc > 16<<20 {
					t.Fatalf("apply TotalAlloc=%dB exceeds 16 MiB bound", applyAlloc)
				}
				if !raceEnabled && dryAlloc > 8<<20 {
					t.Fatalf("dry-run TotalAlloc=%dB exceeds 8 MiB bound", dryAlloc)
				}
				assertCOWParity(t, cfg, input, out, inKeys, inVals)
			})
		}
	})

	t.Run("dense_64KiB_flat_email_array", func(t *testing.T) {
		// 8,000 email strings = 64,001 bytes (< 64 KiB cap); rewritten output ~104 KiB.
		input := `["a@b.c"` + strings.Repeat(`,"a@b.c"`, 7999) + `]`
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: len(input) = %d > %d", len(input), DefaultMaxJSONParseBytes)
		}
		cfg := Config{
			BlockedValuePatterns: []string{`[a-z]+@[a-z]+\.[a-z]+`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		inKeys, inVals := r.RedactMap(m)
		runtime.ReadMemStats(&after)
		applyAlloc := after.TotalAlloc - before.TotalAlloc

		got, _ := m.Get("p")
		out := got.Str()
		t.Logf("8000 emails: in=%dB out=%dB counts=(%d,%d) applyAlloc=%dB (%.2f MiB)",
			len(input), len(out), inKeys, inVals, applyAlloc, float64(applyAlloc)/(1<<20))

		if out == `"[REDACTED]"` || inKeys != 0 || inVals != 8000 {
			t.Fatalf("expected in-place redaction of 8000 emails, got (outLen=%d, %d,%d)", len(out), inKeys, inVals)
		}
		if !json.Valid([]byte(out)) || strings.Contains(out, "a@b.c") {
			t.Fatalf("invalid or leaking output")
		}
		if !raceEnabled && applyAlloc > 16<<20 {
			t.Fatalf("apply TotalAlloc=%dB exceeds 16 MiB bound", applyAlloc)
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("dense_flat_partial_match_strings", func(t *testing.T) {
		var b strings.Builder
		b.WriteByte('[')
		for i := 1; i <= 5000; i++ {
			if i > 1 {
				b.WriteByte(',')
			}
			b.WriteString(`"id=`)
			b.WriteString(strconv.Itoa(i))
			b.WriteByte('"')
		}
		b.WriteByte(']')
		input := b.String()
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: len(input) = %d > %d", len(input), DefaultMaxJSONParseBytes)
		}
		for _, tc := range []struct {
			name    string
			pattern string
		}{
			{name: "word_boundary", pattern: `\b\d+\b`},
			{name: "anchor_free", pattern: `\d+`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := Config{
					BlockedValuePatterns: []string{tc.pattern},
					ParseJSONStrings:     true,
				}
				r := mustNew(t, cfg)
				m := pcommon.NewMap()
				m.PutStr("p", input)

				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				inKeys, inVals := r.RedactMap(m)
				runtime.ReadMemStats(&after)
				applyAlloc := after.TotalAlloc - before.TotalAlloc

				got, _ := m.Get("p")
				out := got.Str()
				t.Logf("5000 partial strings (%s): in=%dB out=%dB counts=(%d,%d) applyAlloc=%dB (%.2f MiB)",
					tc.name, len(input), len(out), inKeys, inVals, applyAlloc, float64(applyAlloc)/(1<<20))

				if out == `"[REDACTED]"` || inKeys != 0 || inVals != 5000 {
					t.Fatalf("expected in-place partial redaction of 5000 strings, got (outLen=%d, %d,%d)", len(out), inKeys, inVals)
				}
				var decoded []string
				if err := json.Unmarshal([]byte(out), &decoded); err != nil {
					t.Fatalf("unmarshal output: %v", err)
				}
				if len(decoded) != 5000 {
					t.Fatalf("decoded len = %d, want 5000", len(decoded))
				}
				for i, elem := range decoded {
					if elem != "id=[REDACTED]" {
						t.Fatalf("decoded[%d] = %q, want %q", i, elem, "id=[REDACTED]")
					}
				}
				if !raceEnabled && applyAlloc > 16<<20 {
					t.Fatalf("apply TotalAlloc=%dB exceeds 16 MiB bound", applyAlloc)
				}
				assertCOWParity(t, cfg, input, out, inKeys, inVals)
			})
		}
	})

	t.Run("single_match_fast_path_regex_semantics_parity", func(t *testing.T) {
		cases := []struct {
			name    string
			pattern string
			input   string
		}{
			{name: "full_token_word_boundary_alt", pattern: `foo|\b`, input: "foo"},
			{name: "zero_width_word_boundary_only", pattern: `\b`, input: "a"},
			{name: "full_token_start_end_anchors", pattern: `^foo$`, input: "foo"},
			{name: "word_boundary_alt_multi_match", pattern: `foo|\b`, input: "a foo"},
			{name: "partial_suffix_anchored", pattern: `\b\d+\b`, input: "id=42"},
			{name: "partial_middle_anchored_single", pattern: `\b\d+\b`, input: "id=42!"},
			{name: "partial_middle_anchor_free_single", pattern: `\d+`, input: "id=42!"},
			{name: "partial_middle_anchor_free_multi", pattern: `\d+`, input: "a=1 b=2"},
			{name: "anchor_free_multi_match_three", pattern: `\d+`, input: "a=1 b=2 c=3"},
			{name: "anchor_free_multi_match_eleven", pattern: `\d+`, input: "1-2-3-4-5-6-7-8-9-10-11"},
			{name: "non_word_boundary_multi_foo", pattern: `\Bfoo`, input: "afoofoo"},
			{name: "non_word_boundary_multi_digit", pattern: `\B\d`, input: "a12"},
			{name: "idempotent_full_mask", pattern: `\[REDACTED\]`, input: "[REDACTED]"},
			{name: "idempotent_partial_mask", pattern: `\[REDACTED\]`, input: "pre:[REDACTED]"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := mustNew(t, Config{
					BlockedValuePatterns: []string{tc.pattern},
					ParseJSONStrings:     true,
				})
				wantOut := r.valuePattern.ReplaceAllLiteralString(tc.input, r.maskText())
				wantChanged := wantOut != tc.input
				wantMatches := r.valuePattern.FindAllStringIndex(tc.input, -1)
				wantMatched := len(wantMatches) > 0

				arena := jsonParseArena{maxAllocBytes: 1 << 20}
				var c counts
				gotOut, gotChanged, gotMatched, gotMatches, exceeded := r.scrubStringRegexMatches(tc.input, true, true, &c, &arena)
				if exceeded {
					t.Fatalf("unexpected budgetExceeded")
				}
				if gotMatched != wantMatched || gotChanged != wantChanged {
					t.Fatalf("got (changed=%v, matched=%v), want (%v, %v)", gotChanged, gotMatched, wantChanged, wantMatched)
				}
				if gotChanged && gotOut != wantOut {
					t.Fatalf("got out=%q, want %q", gotOut, wantOut)
				}
				var flat [][]int
				if gotMatches.hasSingle {
					flat = [][]int{{int(gotMatches.single.lo), int(gotMatches.single.hi)}}
				} else {
					flat = gotMatches.multi
				}
				if len(flat) != len(wantMatches) {
					t.Fatalf("match count = %d (%v), want %d (%v)", len(flat), flat, len(wantMatches), wantMatches)
				}
				for i := range wantMatches {
					if flat[i][0] != wantMatches[i][0] || flat[i][1] != wantMatches[i][1] {
						t.Fatalf("match[%d] = %v, want %v", i, flat[i], wantMatches[i])
					}
				}
			})
		}

		t.Run("remaining_alloc_below_single_match_fails_closed_only_on_match", func(t *testing.T) {
			r := mustNew(t, Config{
				BlockedValuePatterns: []string{`\b\d+\b`},
				ParseJSONStrings:     true,
			})
			arenaNoMatch := jsonParseArena{maxAllocBytes: jsonSingleMatchAllocBytes - 1}
			var c counts
			_, changed, matched, _, exceeded := r.scrubStringRegexMatches("no_digits", true, true, &c, &arenaNoMatch)
			if changed || matched || exceeded || arenaNoMatch.exhausted {
				t.Fatalf("non-matching string should not exhaust arena: changed=%v matched=%v exceeded=%v exhausted=%v",
					changed, matched, exceeded, arenaNoMatch.exhausted)
			}

			arenaMatch := jsonParseArena{maxAllocBytes: jsonSingleMatchAllocBytes - 1}
			_, _, _, _, exceeded = r.scrubStringRegexMatches("42", true, true, &c, &arenaMatch)
			if !exceeded || !arenaMatch.exhausted {
				t.Fatalf("matching string with <16B remaining must fail closed: exceeded=%v exhausted=%v", exceeded, arenaMatch.exhausted)
			}

			arenaPartialOut := jsonParseArena{maxAllocBytes: jsonSingleMatchAllocBytes + 4}
			_, _, _, _, exceeded = r.scrubStringRegexMatches("id=42", true, true, &c, &arenaPartialOut)
			if !exceeded || !arenaPartialOut.exhausted {
				t.Fatalf("partial single match whose rewritten output exceeds remaining arena must fail closed: exceeded=%v exhausted=%v",
					exceeded, arenaPartialOut.exhausted)
			}

			// Anchor-free multi-match continuation charges 16 B (loc) +
			// (k-1)*128 B (suffix) + rewritten output: for "afoofoo" with
			// pattern "foo" and mask "x", exact budget is 16 + 128 + 3 = 147 B.
			rAnchorFree := mustNew(t, Config{
				BlockedValuePatterns: []string{`foo`},
				MaskReplacement:      "x",
				ParseJSONStrings:     true,
			})
			exactCont := jsonSingleMatchAllocBytes + jsonMatchAllocBytes + len("axx")
			arenaContFit := jsonParseArena{maxAllocBytes: exactCont}
			outCont, changedCont, matchedCont, _, exceeded := rAnchorFree.scrubStringRegexMatches("afoofoo", true, true, &c, &arenaContFit)
			if exceeded || !changedCont || !matchedCont || outCont != "axx" || arenaContFit.allocBytes != exactCont {
				t.Fatalf("anchor-free continuation exact budget failed: out=%q changed=%v matched=%v exceeded=%v alloc=%d want=%d",
					outCont, changedCont, matchedCont, exceeded, arenaContFit.allocBytes, exactCont)
			}
			arenaContTight := jsonParseArena{maxAllocBytes: exactCont - 1}
			_, _, _, _, exceeded = rAnchorFree.scrubStringRegexMatches("afoofoo", true, true, &c, &arenaContTight)
			if !exceeded || !arenaContTight.exhausted {
				t.Fatalf("anchor-free continuation below exact budget must fail closed: exceeded=%v exhausted=%v alloc=%d",
					exceeded, arenaContTight.exhausted, arenaContTight.allocBytes)
			}

			// Anchored multi-match fallback reserves 16 B up front (so <16 B
			// fails closed before FindAllStringIndex) and credits that 16 B
			// against the 128 B/match rescan charge, keeping total charge at
			// k*128 B + outLen (2*128 + 3 = 259 B) without regressing base.
			rAnchored := mustNew(t, Config{
				BlockedValuePatterns: []string{`\Bfoo`},
				MaskReplacement:      "x",
				ParseJSONStrings:     true,
			})
			arenaAnchoredLow := jsonParseArena{maxAllocBytes: jsonSingleMatchAllocBytes - 1}
			_, _, _, _, exceeded = rAnchored.scrubStringRegexMatches("afoofoo", true, true, &c, &arenaAnchoredLow)
			if !exceeded || !arenaAnchoredLow.exhausted {
				t.Fatalf("anchored fallback with <16B remaining must fail closed: exceeded=%v exhausted=%v",
					exceeded, arenaAnchoredLow.exhausted)
			}
			exactAnchored := 2*jsonMatchAllocBytes + len("axx")
			arenaAnchoredTight := jsonParseArena{maxAllocBytes: exactAnchored - 1}
			_, _, _, _, exceeded = rAnchored.scrubStringRegexMatches("afoofoo", true, true, &c, &arenaAnchoredTight)
			if !exceeded || !arenaAnchoredTight.exhausted {
				t.Fatalf("anchored fallback below exact budget must fail closed: exceeded=%v exhausted=%v alloc=%d",
					exceeded, arenaAnchoredTight.exhausted, arenaAnchoredTight.allocBytes)
			}
			arenaAnchoredFit := jsonParseArena{maxAllocBytes: exactAnchored}
			outAnc, changedAnc, matchedAnc, _, exceeded := rAnchored.scrubStringRegexMatches("afoofoo", true, true, &c, &arenaAnchoredFit)
			if exceeded || !changedAnc || !matchedAnc || outAnc != "axx" || arenaAnchoredFit.allocBytes != exactAnchored {
				t.Fatalf("anchored fallback must credit initial 16B against 128B/match rescan: out=%q changed=%v matched=%v exceeded=%v alloc=%d want=%d",
					outAnc, changedAnc, matchedAnc, exceeded, arenaAnchoredFit.allocBytes, exactAnchored)
			}

			// Pin the same 259 B credit in findValuePatternMatchesBoundedWithCredit
			// on a pre-filled arena (allocBytes = 1000) so doubled credit or
			// max-vs-remaining bugs fail immediately.
			const prefilled = 1000
			arenaPrefillFit := jsonParseArena{allocBytes: prefilled, maxAllocBytes: prefilled + exactAnchored}
			outPrefill, changedPrefill, matchedPrefill, _, exceeded := rAnchored.scrubStringRegexMatches("afoofoo", true, true, &c, &arenaPrefillFit)
			if exceeded || !changedPrefill || !matchedPrefill || outPrefill != "axx" || arenaPrefillFit.allocBytes != prefilled+exactAnchored {
				t.Fatalf("prefilled anchored fallback fit failed: out=%q changed=%v matched=%v exceeded=%v alloc=%d want=%d",
					outPrefill, changedPrefill, matchedPrefill, exceeded, arenaPrefillFit.allocBytes, prefilled+exactAnchored)
			}
			arenaPrefillTight := jsonParseArena{allocBytes: prefilled, maxAllocBytes: prefilled + exactAnchored - 1}
			_, _, _, _, exceeded = rAnchored.scrubStringRegexMatches("afoofoo", true, true, &c, &arenaPrefillTight)
			if !exceeded || !arenaPrefillTight.exhausted {
				t.Fatalf("prefilled anchored fallback below exact budget must fail closed: exceeded=%v exhausted=%v alloc=%d",
					exceeded, arenaPrefillTight.exhausted, arenaPrefillTight.allocBytes)
			}
		})
	})

	t.Run("dense_flat_multi_match_strings_and_probe_continuation", func(t *testing.T) {
		buildElemArray := func(elem string, n int) string {
			var b strings.Builder
			b.WriteByte('[')
			for i := range n {
				if i > 0 {
					b.WriteByte(',')
				}
				b.WriteString(elem)
			}
			b.WriteByte(']')
			return b.String()
		}

		for _, tc := range []struct {
			name        string
			maxParse    int
			elem        string
			wantDecoded string
			count       int
			pattern     string
		}{
			{
				name:        "4KiB_200_two_match_versioned_labels",
				maxParse:    4096,
				elem:        `"item-1-v2"`,
				wantDecoded: "item-[REDACTED]-v[REDACTED]",
				count:       200,
				pattern:     `\d+`,
			},
			{
				name:        "4KiB_213_two_match_compact_strings",
				maxParse:    4096,
				elem:        `"1-2"`,
				wantDecoded: "[REDACTED]-[REDACTED]",
				count:       213,
				pattern:     `\d+`,
			},
			{
				name:        "64KiB_3400_two_match_versioned_labels",
				maxParse:    DefaultMaxJSONParseBytes,
				elem:        `"item-1-v2"`,
				wantDecoded: "item-[REDACTED]-v[REDACTED]",
				count:       3400,
				pattern:     `\d+`,
			},
			{
				name:        "64KiB_3426_two_match_compact_strings",
				maxParse:    DefaultMaxJSONParseBytes,
				elem:        `"1-2"`,
				wantDecoded: "[REDACTED]-[REDACTED]",
				count:       3426,
				pattern:     `\d+`,
			},
			{
				name:        "4KiB_401_anchored_mid_leaf_single_match",
				maxParse:    4096,
				elem:        `"a 1 b"`,
				wantDecoded: "a [REDACTED] b",
				count:       401,
				pattern:     `\b\d+\b`,
			},
			{
				name:        "64KiB_6432_anchored_mid_leaf_single_match",
				maxParse:    DefaultMaxJSONParseBytes,
				elem:        `"a 1 b"`,
				wantDecoded: "a [REDACTED] b",
				count:       6432,
				pattern:     `\b\d+\b`,
			},
			{
				name:        "64KiB_3472_anchored_two_match_compact_strings",
				maxParse:    DefaultMaxJSONParseBytes,
				elem:        `"1-2"`,
				wantDecoded: "[REDACTED]-[REDACTED]",
				count:       3472,
				pattern:     `\b\d+\b`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				input := buildElemArray(tc.elem, tc.count)
				if len(input) > tc.maxParse {
					t.Fatalf("test setup: len(input) = %d > maxParse %d", len(input), tc.maxParse)
				}
				cfg := Config{
					BlockedValuePatterns: []string{tc.pattern},
					ParseJSONStrings:     true,
					MaxJSONParseBytes:    tc.maxParse,
				}
				r := mustNew(t, cfg)
				m := pcommon.NewMap()
				m.PutStr("p", input)

				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				inKeys, inVals := r.RedactMap(m)
				runtime.ReadMemStats(&after)
				applyAlloc := after.TotalAlloc - before.TotalAlloc

				got, _ := m.Get("p")
				out := got.Str()
				t.Logf("%s: in=%dB out=%dB counts=(%d,%d) applyAlloc=%dB (%.2f MiB)",
					tc.name, len(input), len(out), inKeys, inVals, applyAlloc, float64(applyAlloc)/(1<<20))

				if out == `"[REDACTED]"` || inKeys != 0 || inVals != tc.count {
					t.Fatalf("expected in-place multi-match redaction of %d items, got (outLen=%d, %d,%d)", tc.count, len(out), inKeys, inVals)
				}
				var decoded []string
				if err := json.Unmarshal([]byte(out), &decoded); err != nil {
					t.Fatalf("unmarshal output: %v", err)
				}
				if len(decoded) != tc.count {
					t.Fatalf("decoded len = %d, want %d", len(decoded), tc.count)
				}
				for i, elem := range decoded {
					if elem != tc.wantDecoded {
						t.Fatalf("decoded[%d] = %q, want %q", i, elem, tc.wantDecoded)
					}
				}
				if !raceEnabled && applyAlloc > 16<<20 {
					t.Fatalf("apply TotalAlloc=%dB exceeds 16 MiB bound", applyAlloc)
				}
				assertCOWParity(t, cfg, input, out, inKeys, inVals)
			})
		}

		t.Run("4KiB_max_dense_single_digit_array_not_starved_by_probe", func(t *testing.T) {
			// 2,047 single-digit integers = 4,095 B (1 B below 4 KiB cap).
			input := `[` + strings.Repeat(`1,`, 2046) + `1]`
			if len(input) != 4095 {
				t.Fatalf("test setup: len(input) = %d, want 4095", len(input))
			}
			cfg := Config{
				BlockedValuePatterns: []string{`1`},
				ParseJSONStrings:     true,
				MaxJSONParseBytes:    4096,
			}
			r := mustNew(t, cfg)
			m := pcommon.NewMap()
			m.PutStr("p", input)
			inKeys, inVals := r.RedactMap(m)
			got, _ := m.Get("p")
			out := got.Str()
			if out == `"[REDACTED]"` || inKeys != 0 || inVals != 2047 {
				t.Fatalf("expected in-place redaction of 2047 ones at 4KiB cap, got (outLen=%d, %d,%d)", len(out), inKeys, inVals)
			}
			assertCOWParity(t, cfg, input, out, inKeys, inVals)
		})

		t.Run("probe_prefix_continuation_covers_matches_past_256_boundary", func(t *testing.T) {
			// Exercise both exact-257 overflow (empty suffix continuation) and
			// >257 overflow (non-empty suffix continuation with +lastEnd shift)
			// across Pass C and dry-run ensureRawMatches().
			for _, total := range []int{jsonSparsePrecomputeMaxMatches + 1, 350} {
				var b strings.Builder
				b.WriteByte('[')
				for i := range total {
					if i > 0 {
						b.WriteByte(',')
					}
					b.WriteString(`{"a":1,"b":2,"keep":"ok"}`)
				}
				b.WriteByte(']')
				input := b.String()
				cfg := Config{
					BlockedValuePatterns: []string{`"a":1,"b":2`},
					ParseJSONStrings:     true,
					MaxJSONParseBytes:    DefaultMaxJSONParseBytes,
				}
				r := mustNew(t, cfg)
				_, dryChanged, dryHandled := r.scrubJSON(input, false, nil)
				if !dryChanged || !dryHandled {
					t.Fatalf("total=%d: dry-run got (changed=%v, handled=%v), want (true, true)", total, dryChanged, dryHandled)
				}
				m := pcommon.NewMap()
				m.PutStr("p", input)
				inKeys, inVals := r.RedactMap(m)
				got, _ := m.Get("p")
				out := got.Str()
				if out == `"[REDACTED]"` || inKeys != 0 || inVals != total {
					t.Fatalf("total=%d: expected %d cross-sibling matches past probe boundary, got (outLen=%d, %d,%d)", total, total, len(out), inKeys, inVals)
				}
				if !json.Valid([]byte(out)) {
					t.Fatalf("total=%d: invalid JSON output", total)
				}
				if strings.Contains(out, `"a":1`) || strings.Contains(out, `"b":2`) {
					t.Fatalf("total=%d: leaked cross-sibling match past probe boundary", total)
				}
				if strings.Count(out, `"keep":"ok"`) != total {
					t.Fatalf("total=%d: expected %d preserved keep siblings, got %d", total, total, strings.Count(out, `"keep":"ok"`))
				}
				assertCOWParity(t, cfg, input, out, inKeys, inVals)
			}

			// Pin exact continuation match count and arena charge (no duplicate
			// 257th match or extra 128 B charge when resuming from lastEnd).
			const exactTotal = jsonSparsePrecomputeMaxMatches + 10
			var sb strings.Builder
			sb.WriteByte('[')
			for i := range exactTotal {
				if i > 0 {
					sb.WriteByte(',')
				}
				sb.WriteString(`{"a":1,"b":2}`)
			}
			sb.WriteByte(']')
			s := sb.String()
			rExact := mustNew(t, Config{
				BlockedValuePatterns: []string{`"a":1,"b":2`},
				ParseJSONStrings:     true,
			})
			prefix := rExact.valuePattern.FindAllStringIndex(s, jsonSparsePrecomputeMaxMatches+1)
			arenaExact := jsonParseArena{
				allocBytes:    len(prefix) * jsonMatchAllocBytes,
				maxAllocBytes: exactTotal * jsonMatchAllocBytes,
			}
			ctxExact := jsonScrubCtx{
				r:              rExact,
				s:              s,
				arena:          &arenaExact,
				rawProbePrefix: prefix,
			}
			hasRaw, exceeded := ctxExact.ensureRawMatches()
			if exceeded || !hasRaw || len(ctxExact.rawMatches) != exactTotal || arenaExact.allocBytes != exactTotal*jsonMatchAllocBytes {
				t.Fatalf("ensureRawMatches continuation exactness failed: hasRaw=%v exceeded=%v len=%d want=%d alloc=%d wantAlloc=%d",
					hasRaw, exceeded, len(ctxExact.rawMatches), exactTotal, arenaExact.allocBytes, exactTotal*jsonMatchAllocBytes)
			}

			// Dry-run post-probe continuation when the first 257 matches are
			// separator-only (matching `, ` between array elements without
			// overlapping any AST value/key span) before a later real
			// cross-sibling match `"a":1,"b":2` at match #258.
			var sepBuf strings.Builder
			sepBuf.WriteByte('[')
			for i := range jsonSparsePrecomputeMaxMatches + 2 {
				if i > 0 {
					sepBuf.WriteString(", ")
				}
				sepBuf.WriteByte('1')
			}
			sepOnlyInput := sepBuf.String() + `]`
			sepWithRealInput := sepBuf.String() + `,{"a":1,"b":2,"keep":"ok"}]`
			sepCfg := Config{
				BlockedValuePatterns: []string{`, |"a":1,"b":2`},
				ParseJSONStrings:     true,
				MaxJSONParseBytes:    DefaultMaxJSONParseBytes,
			}
			rSep := mustNew(t, sepCfg)
			if _, dryChanged, dryHandled := rSep.scrubJSON(sepOnlyInput, false, nil); dryChanged || !dryHandled {
				t.Fatalf("separator-only 257-match dry-run got (changed=%v, handled=%v), want (false, true)", dryChanged, dryHandled)
			}
			if _, dryChanged, dryHandled := rSep.scrubJSON(sepWithRealInput, false, nil); !dryChanged || !dryHandled {
				t.Fatalf("separator-only prefix + match #258 dry-run got (changed=%v, handled=%v), want (true, true)", dryChanged, dryHandled)
			}
			mSep := pcommon.NewMap()
			mSep.PutStr("p", sepWithRealInput)
			sepKeys, sepVals := rSep.RedactMap(mSep)
			sepGot, _ := mSep.Get("p")
			if sepKeys != 0 || sepVals != 1 || strings.Contains(sepGot.Str(), `"a":1`) || !strings.Contains(sepGot.Str(), `"keep":"ok"`) {
				t.Fatalf("separator-only prefix + real match apply got (%q, %d,%d), want 1 value match masking a/b and keeping keep", sepGot.Str(), sepKeys, sepVals)
			}
			assertCOWParity(t, sepCfg, sepWithRealInput, sepGot.Str(), sepKeys, sepVals)

			// Explicitly assert arena.allocBytes includes the pre-Pass-A probe
			// charge in scrubJSONWithArena. Because Pass A hits a matching
			// leaf and exits dry-run before ensureRawMatches() ever runs, the
			// match allocation charge comes strictly from the pre-Pass-A probe.
			for _, probeCase := range []struct {
				name        string
				input       string
				astEntries  int
				wantMatches int
			}{
				{
					name:        "sparse_probe_1_match",
					input:       `[` + strings.Repeat(`0,`, 16) + `9]`,
					astEntries:  18, // 1 array + 17 numbers
					wantMatches: 1,
				},
				{
					name:        "overflow_probe_257_matches",
					input:       `[` + strings.Repeat(`9,`, 300) + `9]`,
					astEntries:  302, // 1 array + 301 numbers
					wantMatches: jsonSparsePrecomputeMaxMatches + 1,
				},
			} {
				rProbe := mustNew(t, Config{
					BlockedValuePatterns: []string{`9`},
					ParseJSONStrings:     true,
					MaxJSONParseBytes:    DefaultMaxJSONParseBytes,
				})
				rootMaxOut, nestedMaxOut := rProbe.jsonOutputBudgets(len(probeCase.input))
				arenaProbe := jsonParseArena{maxAllocBytes: rootMaxOut * 4}
				_, changed, handled, _, exceeded := rProbe.scrubJSONWithArena(
					probeCase.input,
					0,
					len(probeCase.input),
					DefaultMaxJSONParseDepth,
					false,
					false,
					false,
					rootMaxOut,
					nestedMaxOut,
					nil,
					&arenaProbe,
				)
				wantAlloc := probeCase.astEntries*jsonNodeAllocBytes + probeCase.wantMatches*jsonMatchAllocBytes
				if exceeded || !changed || !handled || arenaProbe.allocBytes != wantAlloc {
					t.Fatalf("%s: got (changed=%v handled=%v exceeded=%v alloc=%d), want (true, true, false, %d)",
						probeCase.name, changed, handled, exceeded, arenaProbe.allocBytes, wantAlloc)
				}
			}
		})

		t.Run("probe_prefix_continuation_fails_closed_on_suffix_arena_overflow", func(t *testing.T) {
			// 25,001 numeric tokens (~50 KiB < 64 KiB) with anchor-free `1,1`:
			// Pass A finds zero single-token matches, pre-Pass-A probe stores
			// 257 matches in rawProbePrefix, and ensureRawMatches() continuation
			// overflows the 2 MiB arena budget cleanly on both dry-run and apply.
			input := `[` + strings.Repeat(`1,`, 25000) + `1]`
			cfg := Config{
				BlockedValuePatterns: []string{`1,1`},
				ParseJSONStrings:     true,
			}
			r := mustNew(t, cfg)
			_, dryChanged, dryHandled := r.scrubJSON(input, false, nil)
			if !dryChanged || !dryHandled {
				t.Fatalf("dry-run got (changed=%v, handled=%v), want (true, true)", dryChanged, dryHandled)
			}
			m := pcommon.NewMap()
			m.PutStr("p", input)
			inKeys, inVals := r.RedactMap(m)
			got, _ := m.Get("p")
			if got.Str() != `"[REDACTED]"` || inKeys != 0 || inVals != 1 {
				t.Fatalf("expected whole-value fail-closed mask on suffix overflow, got (%q, %d,%d)", got.Str(), inKeys, inVals)
			}
			assertCOWParity(t, cfg, input, got.Str(), inKeys, inVals)
		})
	})
}

func TestJSONScrubArenaDryRunAndChildExceededPaths(t *testing.T) {
	assertCOWParityAndUntouchedOriginal := func(t *testing.T, cfg Config, input, wantOut string, wantKeys, wantVals int) {
		t.Helper()
		var cowKeys, cowVals int
		cfgCOW := cfg
		cfgCOW.OnRedact = func(mt string, n int) {
			if mt == MatchKey {
				cowKeys += n
			} else {
				cowVals += n
			}
		}
		rCOW := mustNew(t, cfgCOW)
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty().Attributes().PutStr("p", input)
		tdOut := rCOW.Traces(td)
		if tdOut == td {
			t.Fatalf("COW Traces failed to clone payload")
		}
		origAttr, _ := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if origAttr.Str() != input {
			t.Fatalf("COW Traces mutated original batch")
		}
		gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if gotCOW.Str() != wantOut || cowKeys != wantKeys || cowVals != wantVals {
			t.Fatalf("COW (%q, %d,%d) != in-place (%q, %d,%d)", gotCOW.Str(), cowKeys, cowVals, wantOut, wantKeys, wantVals)
		}
	}

	t.Run("dry_run_ensureRawMatches_exceeded_COW_and_alloc_bounded", func(t *testing.T) {
		// 25,001 numeric tokens (~50 KiB < 64 KiB cap): Pass A sees zero
		// single-token matches for anchored `\b1,1\b`, so dry-run (apply=false)
		// falls into ensureRawMatches() where ~12,500 matches * 128 B plus the
		// 25,002-node AST charge (~800 KiB) exceeds the 2 MiB arena budget.
		input := `[` + strings.Repeat(`1,`, 25000) + `1]`
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: len(input) = %d > %d", len(input), DefaultMaxJSONParseBytes)
		}
		cfg := Config{
			BlockedValuePatterns: []string{`\b1,1\b`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)

		// Directly verify dry-run takes the ensureRawMatches exceeded branch
		// with bounded TotalAlloc.
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, dryChanged, dryHandled := r.scrubJSON(input, false, nil)
		runtime.ReadMemStats(&after)
		dryAlloc := after.TotalAlloc - before.TotalAlloc

		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		out := got.Str()

		t.Logf("dry-run ensureRawMatches exceeded: in=%dB out=%q counts=(%d,%d) dryAlloc=%dB (%.2f MiB)",
			len(input), out, inKeys, inVals, dryAlloc, float64(dryAlloc)/(1<<20))

		if !dryChanged || !dryHandled {
			t.Fatalf("dry-run got (changed=%v, handled=%v), want (true, true)", dryChanged, dryHandled)
		}
		if out != `"[REDACTED]"` || inKeys != 0 || inVals != 1 {
			t.Fatalf("expected whole-value fail-closed mask, got (%q, %d,%d)", out, inKeys, inVals)
		}
		if !raceEnabled && dryAlloc > 16<<20 {
			t.Fatalf("dry-run TotalAlloc=%dB exceeds 16 MiB bound", dryAlloc)
		}
		assertCOWParityAndUntouchedOriginal(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("childExceeded_output_budget_preserves_outer_sibling", func(t *testing.T) {
		// Depth-2 nested JSON object with 400 pseudonymized members expands
		// past childMaxOut (~32 KiB) without exhausting the 128 KiB arena, so
		// scrubStringNode receives childExceeded=true with !arena.exhausted,
		// masks only "nested", rolls back child counts to (1,0), and preserves
		// the sibling "keep":"ok".
		var inner strings.Builder
		inner.WriteByte('{')
		for i := range 400 {
			if i > 0 {
				inner.WriteByte(',')
			}
			fmt.Fprintf(&inner, `"u%d":1`, i)
		}
		inner.WriteByte('}')
		nestedEnc, err := json.Marshal(inner.String())
		if err != nil {
			t.Fatalf("marshal inner: %v", err)
		}
		input := `{"nested":` + string(nestedEnc) + `,"keep":"ok"}`
		cfg := Config{
			HMACKey:           testHMACKey,
			HMACKeyID:         "k1",
			PseudonymizeKeys:  []string{"u*"},
			ParseJSONStrings:  true,
			MaxJSONParseBytes: len(input),
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		out := got.Str()
		want := `{"nested":"[REDACTED]","keep":"ok"}`
		if out != want || inKeys != 1 || inVals != 0 {
			t.Fatalf("got (%s, %d,%d), want (%s, 1,0)", out, inKeys, inVals, want)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("invalid JSON output: %s", out)
		}
		assertCOWParityAndUntouchedOriginal(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("childExceeded_arena_exhausted_fails_closed_root", func(t *testing.T) {
		// Depth-2 nested JSON array triggers arena exhaustion inside
		// scrubJSONAtDepth (ensureRawMatches), so scrubStringNode receives
		// childExceeded=true with arena.exhausted=true and fails closed on the
		// entire root JSON (discarding sibling "keep":"ok").
		inner := `[` + strings.Repeat(`1,`, 25000) + `1]`
		nestedEnc, err := json.Marshal(inner)
		if err != nil {
			t.Fatalf("marshal inner: %v", err)
		}
		input := `{"nested":` + string(nestedEnc) + `,"keep":"ok"}`
		if len(input) > DefaultMaxJSONParseBytes {
			t.Fatalf("test setup: len(input) = %d > %d", len(input), DefaultMaxJSONParseBytes)
		}
		cfg := Config{
			BlockedValuePatterns: []string{`\b1,1\b`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, dryChanged, dryHandled := r.scrubJSON(input, false, nil)
		runtime.ReadMemStats(&after)
		dryAlloc := after.TotalAlloc - before.TotalAlloc

		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		got, _ := m.Get("p")
		out := got.Str()

		t.Logf("childExceeded arena exhausted: in=%dB out=%q counts=(%d,%d) dryAlloc=%dB (%.2f MiB)",
			len(input), out, inKeys, inVals, dryAlloc, float64(dryAlloc)/(1<<20))

		if !dryChanged || !dryHandled {
			t.Fatalf("dry-run got (changed=%v, handled=%v), want (true, true)", dryChanged, dryHandled)
		}
		if out != `"[REDACTED]"` || inKeys != 0 || inVals != 1 {
			t.Fatalf("expected root fail-closed mask, got (%q, %d,%d)", out, inKeys, inVals)
		}
		if !raceEnabled && dryAlloc > 16<<20 {
			t.Fatalf("dry-run TotalAlloc=%dB exceeds 16 MiB bound", dryAlloc)
		}
		assertCOWParityAndUntouchedOriginal(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("dry_run_adversarial_nested_TotalAlloc_bounded", func(t *testing.T) {
		inner := `[` + strings.Repeat(`1,`, 32200) + `1]`
		input := wrapMinimalEscape(inner, 15)
		cfg := Config{
			BlockedValuePatterns: []string{`1`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)

		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		_, dryChanged, dryHandled := r.scrubJSON(input, false, nil)
		runtime.ReadMemStats(&after)
		dryAlloc := after.TotalAlloc - before.TotalAlloc

		t.Logf("dry-run default 64KiB d16 pattern '1': in=%dB dryAlloc=%dB (%.2f MiB) changed=%v handled=%v",
			len(input), dryAlloc, float64(dryAlloc)/(1<<20), dryChanged, dryHandled)
		if !dryChanged || !dryHandled {
			t.Fatalf("dry-run got (changed=%v, handled=%v), want (true, true)", dryChanged, dryHandled)
		}
		if !raceEnabled && dryAlloc > 16<<20 {
			t.Fatalf("dry-run TotalAlloc=%dB exceeds 16 MiB bound", dryAlloc)
		}
	})
}

func TestJSONScrubArenaFrameReuseNoAliasing(t *testing.T) {
	assertCOWParity := func(t *testing.T, cfg Config, input, wantOut string, wantKeys, wantVals int) {
		t.Helper()
		var cowKeys, cowVals int
		cfgCOW := cfg
		cfgCOW.OnRedact = func(mt string, n int) {
			if mt == MatchKey {
				cowKeys += n
			} else {
				cowVals += n
			}
		}
		rCOW := mustNew(t, cfgCOW)
		td := ptrace.NewTraces()
		td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().
			Spans().AppendEmpty().Attributes().PutStr("p", input)
		tdOut := rCOW.Traces(td)
		if tdOut == td {
			t.Fatalf("COW Traces failed to clone modified payload")
		}
		gotCOW, _ := tdOut.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if gotCOW.Str() != wantOut || cowKeys != wantKeys || cowVals != wantVals {
			t.Fatalf("COW (%dB, %d,%d) != in-place (%dB, %d,%d)",
				len(gotCOW.Str()), cowKeys, cowVals, len(wantOut), wantKeys, wantVals)
		}
		orig, _ := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("p")
		if orig.Str() != input {
			t.Fatalf("COW mutated original trace input")
		}
	}

	t.Run("deep_nested_and_siblings_no_frame_aliasing", func(t *testing.T) {
		cfg := Config{
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			BlockedKeys:          []string{"secret"},
			PseudonymizeKeys:     []string{"email", "uid", "flag", "meta"},
			BlockedValuePatterns: []string{`(?:^|\s|\[|,)\s*\S+@\S+`},
			ParseJSONStrings:     true,
			MaxJSONParseBytes:    DefaultMaxJSONParseBytes,
			MaxJSONParseDepth:    16,
		}
		r := mustNew(t, cfg)

		// Compute reference pdata pseudonyms to verify arena.mac reuse parity
		// across string, number, bool, and null nodes.
		refPseudonym := func(put func(m pcommon.Map)) string {
			m := pcommon.NewMap()
			put(m)
			r.RedactMap(m)
			v, _ := m.Get("email")
			return v.Str()
		}
		wantEmailA := refPseudonym(func(m pcommon.Map) { m.PutStr("email", "a@example.org") })
		wantEmailB := refPseudonym(func(m pcommon.Map) { m.PutStr("email", "b@example.org") })
		wantUID := refPseudonym(func(m pcommon.Map) { m.PutInt("email", 42) })
		wantFlag := refPseudonym(func(m pcommon.Map) { m.PutBool("email", true) })
		wantNull := refPseudonym(func(m pcommon.Map) { m.PutEmpty("email") })

		// Build 3-level nested JSON with siblings before and after deeper
		// children, non-canonical escapes (\u0061, \/), control bytes, and
		// multi-byte UTF-8 so every frame slice (targets, edits, covered,
		// allowCovered, protectedSpans) and scratch buffer is stressed.
		lvl3 := `{"email":"b@example.org", "secret":"s3", "note":"hi\t\u0001\n\u0061\/z", "n":1}`
		lvl3Enc, err := json.Marshal(lvl3)
		if err != nil {
			t.Fatalf("marshal lvl3: %v", err)
		}
		lvl2A := fmt.Sprintf(
			`{"email":"a@example.org", "uid":42, "flag":true, "meta":null, "deep": %s, "tail":"ok"}`,
			string(lvl3Enc),
		)
		lvl2B := `{"email":"b@example.org", "secret":"s2", "leak":" c@example.org", "keep":"safe"}`
		lvl2AEnc, err := json.Marshal(lvl2A)
		if err != nil {
			t.Fatalf("marshal lvl2A: %v", err)
		}
		lvl2BEnc, err := json.Marshal(lvl2B)
		if err != nil {
			t.Fatalf("marshal lvl2B: %v", err)
		}
		input := fmt.Sprintf(
			`{"before":" x@example.org", "items": [%s, %s, %s], "after": {"email":"a@example.org", "secret":"s0", "ok":"v"}}`,
			string(lvl2AEnc), string(lvl2BEnc), string(lvl2AEnc),
		)

		m := pcommon.NewMap()
		m.PutStr("p", input)
		inKeys, inVals := r.RedactMap(m)
		gotVal, _ := m.Get("p")
		out := gotVal.Str()

		if !json.Valid([]byte(out)) {
			t.Fatalf("outer output is not valid JSON: %s", out)
		}
		leaks := []string{
			"a@example.org", "b@example.org", "c@example.org", "x@example.org",
			`"s0"`, `"s2"`, `"s3"`,
		}
		for _, leak := range leaks {
			if strings.Contains(out, leak) {
				t.Fatalf("leaked sensitive token %q in output: %s", leak, out)
			}
		}

		var root map[string]any
		if err := json.Unmarshal([]byte(out), &root); err != nil {
			t.Fatalf("unmarshal outer output: %v", err)
		}
		if root["before"] != "[REDACTED]" {
			t.Fatalf("root.before = %q, want %q", root["before"], "[REDACTED]")
		}
		afterObj, ok := root["after"].(map[string]any)
		if !ok {
			t.Fatalf("root.after missing or wrong type (%#v) in out=%s", root["after"], out)
		}
		if afterObj["email"] != wantEmailA || afterObj["secret"] != "[REDACTED]" || afterObj["ok"] != "v" {
			t.Fatalf("root.after = %#v, want email=%s secret=[REDACTED] ok=v", afterObj, wantEmailA)
		}
		items, ok := root["items"].([]any)
		if !ok || len(items) != 3 {
			t.Fatalf("root.items = %#v, want len 3 (out=%s)", root["items"], out)
		}
		for _, idx := range []int{0, 2} {
			var mid map[string]any
			if err := json.Unmarshal([]byte(items[idx].(string)), &mid); err != nil {
				t.Fatalf("unmarshal items[%d]: %v", idx, err)
			}
			if mid["email"] != wantEmailA || mid["uid"] != wantUID ||
				mid["flag"] != wantFlag || mid["meta"] != wantNull || mid["tail"] != "ok" {
				t.Fatalf("items[%d] = %#v, pseudonym/sibling mismatch", idx, mid)
			}
			var deep map[string]any
			if err := json.Unmarshal([]byte(mid["deep"].(string)), &deep); err != nil {
				t.Fatalf("unmarshal items[%d].deep: %v", idx, err)
			}
			if deep["email"] != wantEmailB || deep["secret"] != "[REDACTED]" || deep["note"] != "hi\t\x01\na/z" {
				t.Fatalf("items[%d].deep = %#v, mismatch", idx, deep)
			}
		}
		var midB map[string]any
		if err := json.Unmarshal([]byte(items[1].(string)), &midB); err != nil {
			t.Fatalf("unmarshal items[1]: %v", err)
		}
		if midB["email"] != wantEmailB || midB["secret"] != "[REDACTED]" ||
			midB["leak"] != "[REDACTED]" || midB["keep"] != "safe" {
			t.Fatalf("items[1] = %#v, mismatch", midB)
		}
		// Keys: lvl2A(4+2)*2 + lvl2B(2) + root.after(2) = 16; Vals: root.before(1) + lvl2B.leak(1) = 2.
		if inKeys != 16 || inVals != 2 {
			t.Fatalf("counts = (%d, %d), want (16, 2)", inKeys, inVals)
		}
		assertCOWParity(t, cfg, input, out, inKeys, inVals)
	})

	t.Run("single_raw_match_suffix_check_word_boundary_and_multi_match", func(t *testing.T) {
		cases := []struct {
			name        string
			blockedKeys []string
			pattern     string
			input       string
			want        string
			keys        int
			vals        int
		}{
			{
				name:    "anchored_no_wb_single_match",
				pattern: `(?:^|\s|,)\s*tok_[0-9]+`,
				input:   `{"a":"tok_1","b":"ok"}`,
				want:    `{"a":"[REDACTED]","b":"ok"}`,
				vals:    1,
			},
			{
				name:    "anchored_no_wb_multi_match",
				pattern: `(?:^|\s|,)\s*tok_[0-9]+`,
				input:   `{"a":"tok_1","b":"tok_2","c":"ok"}`,
				want:    `{"a":"[REDACTED]","b":"[REDACTED]","c":"ok"}`,
				vals:    2,
			},
			{
				name:    "word_boundary_fallback_multi_match",
				pattern: `\btok_[0-9]+\b`,
				input:   `{"a":"tok_1","b":"tok_2","c":"ok"}`,
				want:    `{"a":"[REDACTED]","b":"[REDACTED]","c":"ok"}`,
				vals:    2,
			},
			{
				name:        "word_boundary_at_match_cut_not_skipped_by_suffix_check",
				blockedKeys: []string{"secret"},
				pattern:     `123|\b,"k":"v"`,
				input:       `{"secret":123,"k":"v","keep":"ok"}`,
				want:        `{"secret":"[REDACTED]","[REDACTED]":"[REDACTED]","keep":"ok"}`,
				keys:        1,
				vals:        1,
			},
			{
				name:        "non_word_boundary_at_match_cut_not_skipped_by_suffix_check",
				blockedKeys: []string{"secret"},
				pattern:     `12|\B3,"k":"v"`,
				input:       `{"secret":123,"k":"v","keep":"ok"}`,
				want:        `{"secret":"[REDACTED]","[REDACTED]":"[REDACTED]","keep":"ok"}`,
				keys:        1,
				vals:        1,
			},
			{
				// An anchored alternative before a word-boundary alternative must
				// not suppress \b detection or re-enable the suffix check.
				name:        "anchored_alt_before_word_boundary_at_match_cut",
				blockedKeys: []string{"secret"},
				pattern:     `^zzz|123|\b,"k":"v"`,
				input:       `{"secret":123,"k":"v","keep":"ok"}`,
				want:        `{"secret":"[REDACTED]","[REDACTED]":"[REDACTED]","keep":"ok"}`,
				keys:        1,
				vals:        1,
			},
			{
				name:    "non_word_boundary_across_boundary",
				pattern: `\Btok_[0-9]+`,
				input:   `{"a":"xtok_1","b":"ytok_2","c":"ok"}`,
				want:    `{"a":"x[REDACTED]","b":"y[REDACTED]","c":"ok"}`,
				vals:    2,
			},
			{
				name:    "anchored_cross_member_multi_match",
				pattern: `(?:^|\{|,)"k[0-9]":"v[0-9]"`,
				input:   `{"k1":"v1","k2":"v2","keep":"ok"}`,
				want:    `{"[REDACTED]":"[REDACTED]","[REDACTED]":"[REDACTED]","keep":"ok"}`,
				vals:    2,
			},
			{
				// The same suffix is checked eight times. A match must never be
				// remembered as a non-match.
				name:    "repeated_nested_multi_match_not_cached_as_no_match",
				pattern: `(?:^|\{|,)"k[0-9]":"v[0-9]"`,
				input:   `[` + strings.Repeat(`"{\"k1\":\"v1\",\"k2\":\"v2\"}",`, 8) + `1]`,
				want:    `[` + strings.Repeat(`"{\"[REDACTED]\":\"[REDACTED]\",\"[REDACTED]\":\"[REDACTED]\"}",`, 8) + `1]`,
				vals:    16,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := Config{
					BlockedKeys:          tc.blockedKeys,
					BlockedValuePatterns: []string{tc.pattern},
					ParseJSONStrings:     true,
				}
				r := mustNew(t, cfg)
				m := pcommon.NewMap()
				m.PutStr("p", tc.input)
				keys, vals := r.RedactMap(m)
				got, _ := m.Get("p")
				if got.Str() != tc.want || keys != tc.keys || vals != tc.vals {
					t.Fatalf("got (%s, %d,%d), want (%s, %d,%d)", got.Str(), keys, vals, tc.want, tc.keys, tc.vals)
				}
				assertCOWParity(t, cfg, tc.input, got.Str(), keys, vals)
			})
		}
	})

	t.Run("no_match_cache_collisions_and_length_boundaries", func(t *testing.T) {
		// collider returns a non-matching value with the same length, first
		// byte, and cache slot as secret so it occupies that slot when secret
		// is looked up.
		slot := func(s string) uint32 { return hashShortString(s) & (jsonRegexNoMatchCacheSize - 1) }
		collider := func(secret string) string {
			for i := range 100000 {
				c := fmt.Sprintf("s%0*d", len(secret)-1, i)
				if slot(c) == slot(secret) {
					return c
				}
			}
			t.Fatalf("no collider found for %q", secret)
			return ""
		}
		secret64 := "secret_" + strings.Repeat("6", jsonRegexNoMatchCacheMaxLen-len("secret_"))
		secret65 := "secret_" + strings.Repeat("7", jsonRegexNoMatchCacheMaxLen+1-len("secret_"))
		var sb strings.Builder
		sb.WriteByte('{')
		for i := range 120 {
			if i > 0 {
				sb.WriteByte(',')
			}
			// Include 64-byte and 65-byte keys/secrets to exercise the max-len
			// boundary and deterministic slot collisions.
			var k string
			switch i {
			case 10:
				k = strings.Repeat("a", jsonRegexNoMatchCacheMaxLen)
			case 11:
				k = strings.Repeat("b", jsonRegexNoMatchCacheMaxLen+1)
			default:
				k = fmt.Sprintf("k%d", i)
			}
			v := fmt.Sprintf("safe_%d", i%8)
			switch i {
			case 12:
				v = secret64
				k = collider(v)
			case 13:
				v = secret65
				k = collider(v)
			case 55, 110:
				v = fmt.Sprintf("secret_%d", i)
				k = collider(v)
			}
			fmt.Fprintf(&sb, `%q:%q`, k, v)
		}
		sb.WriteByte('}')
		input := sb.String()
		cfg := Config{
			// The anchor turns off the raw-match probe, which would otherwise
			// skip every safe leaf before it reaches the cache.
			BlockedValuePatterns: []string{`^secret_[0-9]+`},
			ParseJSONStrings:     true,
		}
		r := mustNew(t, cfg)
		m := pcommon.NewMap()
		m.PutStr("p", input)
		keys, vals := r.RedactMap(m)
		got, _ := m.Get("p")
		if keys != 0 || vals != 4 {
			t.Fatalf("counts = (%d, %d), want (0, 4)", keys, vals)
		}
		if strings.Contains(got.Str(), "secret_") {
			t.Fatalf("missed secret after cache pressure: %s", got.Str())
		}
		assertCOWParity(t, cfg, input, got.Str(), keys, vals)
	})

	t.Run("appendMappedEscapedCovered_run_jumping_parity", func(t *testing.T) {
		refMap := func(s string, litStart, litEnd int, cov []intRange) []intRange {
			var out []intRange
			ci := 0
			rawPos := litStart
			decPos := 0
			for rawPos < litEnd && ci < len(cov) {
				rawLen, decLen := 1, 1
				if s[rawPos] == '\\' {
					var ok bool
					rawLen, decLen, ok = jsonEscapeStep(s, rawPos, litEnd)
					if !ok {
						return out
					}
				}
				for ci < len(cov) && int(cov[ci].hi) <= decPos {
					ci++
				}
				if ci < len(cov) && int(cov[ci].lo) <= decPos && decPos+decLen <= int(cov[ci].hi) {
					lo, hi := int32(rawPos), int32(rawPos+rawLen)
					if n := len(out); n > 0 && out[n-1].hi == lo {
						out[n-1].hi = hi
					} else {
						out = append(out, intRange{lo: lo, hi: hi})
					}
				}
				rawPos += rawLen
				decPos += decLen
			}
			return out
		}

		cases := []struct {
			name string
			lit  string
			cov  []intRange
		}{
			{
				name: "multiple_intervals_in_single_unescaped_run",
				lit:  `abcdefg\"hij`,
				cov:  []intRange{{1, 3}, {4, 6}, {8, 10}},
			},
			{
				name: "straddling_escape_and_surrogate_pair",
				lit:  `pre\"mid\u0041\uD83D\uDE00post\/end`,
				cov:  []intRange{{2, 6}, {7, 13}, {14, 21}},
			},
			{
				name: "leading_and_trailing_escapes",
				lit:  `\\abc\n`,
				cov:  []intRange{{0, 5}},
			},
			{
				name: "partial_escape_not_covered_when_split",
				lit:  `ab\uD83D\uDE00cd`,
				cov:  []intRange{{0, 3}, {5, 8}},
			},
			{
				name: "empty_and_out_of_bounds_ranges",
				lit:  `plain`,
				cov:  []intRange{{1, 1}, {2, 4}, {10, 20}},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				full := `"` + tc.lit + `"`
				want := refMap(full, 1, len(full)-1, tc.cov)
				var got []intRange
				appendMappedEscapedCovered(full, 1, len(full)-1, tc.cov, &got)
				if len(got) != len(want) {
					t.Fatalf("got %v, want %v", got, want)
				}
				for i := range got {
					if got[i] != want[i] {
						t.Fatalf("interval[%d] = %v, want %v (full got=%v want=%v)", i, got[i], want[i], got, want)
					}
				}
			})
		}
	})

	t.Run("nested_arena_reuse_bounds_allocations", func(t *testing.T) {
		const nestedCount = 500
		unit := `{"email":"a@example.org", "n": 1}`
		encUnit, err := json.Marshal(unit)
		if err != nil {
			t.Fatalf("marshal unit: %v", err)
		}
		var sb strings.Builder
		sb.WriteString(`{"logs": [`)
		for i := range nestedCount {
			if i > 0 {
				sb.WriteString(", ")
			}
			sb.Write(encUnit)
		}
		sb.WriteString(`]}`)
		payload := sb.String()

		r := mustNew(t, Config{
			HMACKey:              testHMACKey,
			HMACKeyID:            "k1",
			PseudonymizeKeys:     []string{"email"},
			BlockedValuePatterns: []string{`(?:^|\s|\[|,)\s*\S+@\S+`},
			ParseJSONStrings:     true,
			MaxJSONParseBytes:    DefaultMaxJSONParseBytes,
		})

		m := pcommon.NewMap()
		m.PutStr("p", payload)
		keys, vals := r.RedactMap(m)
		got, _ := m.Get("p")
		if keys != nestedCount || vals != 0 ||
			!json.Valid([]byte(got.Str())) || strings.Contains(got.Str(), "a@example.org") {
			t.Fatalf("unexpected result: keys=%d vals=%d valid=%v", keys, vals, json.Valid([]byte(got.Str())))
		}

		if !raceEnabled {
			allocs := testing.AllocsPerRun(5, func() {
				var c counts
				out, changed, handled := r.scrubJSON(payload, true, &c)
				if !changed || !handled || c.keys != nestedCount || c.values != 0 || len(out) == 0 {
					t.Fatalf("unexpected scrubJSON result: changed=%v handled=%v c=%+v", changed, handled, c)
				}
			})
			allocsPerNested := allocs / float64(nestedCount)
			t.Logf("nested=%d total_allocs=%.0f allocs_per_nested=%.2f", nestedCount, allocs, allocsPerNested)
			if allocsPerNested > 8.0 {
				t.Fatalf(
					"arena reuse regression: %.2f allocs/nested (> 8.0 budget; total=%.0f)",
					allocsPerNested, allocs,
				)
			}
		}
	})

	t.Run("small_payload_word_boundary_no_per_call_regex_parse", func(t *testing.T) {
		payload := `{"role":"user","content":"my ssn is 123-45-6789 ok"}`
		readmePatterns := []string{
			`\b\d{3}-\d{2}-\d{4}\b`,
			`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`,
			`\b(?:\d[ -]*?){13,16}\b`,
		}
		eightWordBoundaryPatterns := []string{
			`\b\d{3}-\d{2}-\d{4}\b`,
			`\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14})\b`,
			`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`,
			`\bAKIA[0-9A-Z]{16}\b`,
			`\bAIza[0-9A-Za-z\-_]{35}\b`,
			`\bghp_[A-Za-z0-9]{36}\b`,
			`\bsk-[A-Za-z0-9]{20,}\b`,
			`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`,
		}
		if (&Redactor{}).canCheckSuffixNoMatch() {
			t.Fatal("zero Redactor.canCheckSuffixNoMatch() = true, want false")
		}
		cases := []struct {
			name           string
			patterns       []string
			wantSuffixFast bool
			maxAllocs      float64
		}{
			{
				name:           "readme_word_boundary_patterns",
				patterns:       readmePatterns,
				wantSuffixFast: false,
				maxAllocs:      25,
			},
			{
				name:           "eight_word_boundary_patterns",
				patterns:       eightWordBoundaryPatterns,
				wantSuffixFast: false,
				maxAllocs:      25,
			},
			{
				name:           "anchored_no_word_boundary_pattern",
				patterns:       []string{`(?:^|\s)\d{3}-\d{2}-\d{4}`},
				wantSuffixFast: true,
				maxAllocs:      25,
			},
			{
				name:           "anchored_and_word_boundary_pattern",
				patterns:       []string{`^zzz|\b\d{3}-\d{2}-\d{4}\b`},
				wantSuffixFast: false,
				maxAllocs:      25,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := mustNew(t, Config{
					BlockedValuePatterns: tc.patterns,
					ParseJSONStrings:     true,
				})
				if got := r.canCheckSuffixNoMatch(); got != tc.wantSuffixFast {
					t.Fatalf("%s: canCheckSuffixNoMatch() = %v, want %v", tc.name, got, tc.wantSuffixFast)
				}
				if n := testing.AllocsPerRun(10, func() { _ = r.canCheckSuffixNoMatch() }); n != 0 {
					t.Fatalf("%s: canCheckSuffixNoMatch() allocs/run = %.1f, want 0", tc.name, n)
				}
				want := `{"role":"user","content":"my ssn is [REDACTED] ok"}`
				if tc.name == "anchored_no_word_boundary_pattern" {
					want = `{"role":"user","content":"my ssn is[REDACTED] ok"}`
				}
				var c counts
				out, changed, handled := r.scrubJSON(payload, true, &c)
				if out != want || !changed || !handled || c.keys != 0 || c.values != 1 {
					t.Fatalf("scrubJSON() = (%s, %v,%v, %+v), want (%s, true,true, {0 1})",
						out, changed, handled, c, want)
				}
				if !raceEnabled {
					allocs := testing.AllocsPerRun(20, func() {
						var runCounts counts
						got, ch, ok := r.scrubJSON(payload, true, &runCounts)
						if !ch || !ok || len(got) == 0 || runCounts.values != 1 {
							t.Fatalf("unexpected scrubJSON result: ch=%v ok=%v c=%+v", ch, ok, runCounts)
						}
					})
					t.Logf("%s: allocs/op=%.1f (limit=%.1f)", tc.name, allocs, tc.maxAllocs)
					if allocs > tc.maxAllocs {
						t.Fatalf("%s: allocs/op = %.1f, exceeds %.1f (per-call regex syntax parse regression)",
							tc.name, allocs, tc.maxAllocs)
					}
				}
			})
		}
	})

	t.Run("nested_reencode_and_span_edit_budget_charges", func(t *testing.T) {
		const sample = `{"a":"b"}`
		smallArena := &jsonParseArena{maxAllocBytes: len(sample) - 1}
		if out, ok := applySpanEditsBytes(sample, nil, 64, smallArena); ok || out != nil || !smallArena.exhausted {
			t.Fatalf("applySpanEditsBytes(no edits, cap=%d) = (%q, %v, exhausted=%v), want (nil, false, true)",
				len(sample)-1, out, ok, smallArena.exhausted)
		}
		exactNoEditArena := &jsonParseArena{maxAllocBytes: len(sample)}
		if out, ok := applySpanEditsBytes(sample, nil, 64, exactNoEditArena); !ok ||
			string(out) != sample || exactNoEditArena.allocBytes != len(sample) || exactNoEditArena.exhausted {
			t.Fatalf(
				"applySpanEditsBytes(no edits, cap=%d) = (%q, %v, alloc=%d, exhausted=%v), want (%q, true, %d, false)",
				len(sample), out, ok, exactNoEditArena.allocBytes, exactNoEditArena.exhausted, sample, len(sample),
			)
		}
		edits := []jsonSpanEdit{{start: 5, end: 8, repl: `"[REDACTED]"`}}
		tightEditArena := &jsonParseArena{maxAllocBytes: 10}
		if out, ok := applySpanEditsBytes(sample, edits, 64, tightEditArena); ok || out != nil ||
			!tightEditArena.exhausted {
			t.Fatalf("applySpanEditsBytes(edits) = (%q, %v, exhausted=%v), want (nil, false, true)",
				out, ok, tightEditArena.exhausted)
		}
		okArena := &jsonParseArena{maxAllocBytes: 64}
		out, ok := applySpanEditsBytes(sample, edits, 64, okArena)
		if !ok || string(out) != `{"a":"[REDACTED]"}` || okArena.allocBytes != len(out) {
			t.Fatalf("applySpanEditsBytes(ok) = (%q, %v, alloc=%d), want (%q, true, %d)",
				out, ok, okArena.allocBytes, `{"a":"[REDACTED]"}`, len(`{"a":"[REDACTED]"}`))
		}

		// Pin the outer nested re-encode encLen arena budget charge against
		// dry-run baseline accounting: apply mode must charge exactly
		// len(scrubbedInner) (nested applySpanEditsBytes) + encLen (re-encode),
		// and capping maxAllocBytes 1 byte below dry+delta must trip
		// budgetExceeded.
		inner := `{"secret":"s1"}`
		scrubbedInner := `{"secret":"[REDACTED]"}`
		innerEnc, err := json.Marshal(inner)
		if err != nil {
			t.Fatalf("marshal inner: %v", err)
		}
		outer := fmt.Sprintf(`{"wrap":%s}`, string(innerEnc))
		r := mustNew(t, Config{
			BlockedKeys:      []string{"secret"},
			ParseJSONStrings: true,
		})
		rootMaxOut, nestedMaxOut := r.jsonOutputBudgets(len(outer))
		dryArena := &jsonParseArena{maxAllocBytes: 4096}
		var dryCounts counts
		_, dryChanged, dryHandled, _, dryExceeded := r.scrubJSONWithArena(
			outer, 0, len(outer), DefaultMaxJSONParseDepth,
			false, false, false, rootMaxOut, nestedMaxOut, &dryCounts, dryArena,
		)
		if !dryChanged || !dryHandled || dryExceeded {
			t.Fatalf("dry run = (changed=%v handled=%v exceeded=%v)", dryChanged, dryHandled, dryExceeded)
		}
		measureArena := &jsonParseArena{maxAllocBytes: 4096}
		var measureCounts counts
		got, changed, handled, _, exceeded := r.scrubJSONWithArena(
			outer, 0, len(outer), DefaultMaxJSONParseDepth,
			true, false, false, rootMaxOut, nestedMaxOut, &measureCounts, measureArena,
		)
		if !changed || !handled || exceeded || strings.Contains(got, `"s1"`) {
			t.Fatalf("measure run = (%s, changed=%v handled=%v exceeded=%v)", got, changed, handled, exceeded)
		}
		wantDelta := len(scrubbedInner) + encodedJSONStringLenBytes([]byte(scrubbedInner))
		if gotDelta := measureArena.allocBytes - dryArena.allocBytes; gotDelta != wantDelta {
			t.Fatalf("apply-vs-dry allocBytes delta = %d, want %d (nested=%d + encLen=%d)",
				gotDelta, wantDelta, len(scrubbedInner), encodedJSONStringLenBytes([]byte(scrubbedInner)))
		}
		tightArena := &jsonParseArena{maxAllocBytes: dryArena.allocBytes + wantDelta - 1}
		var tightCounts counts
		tightOut, tightChanged, tightHandled, _, tightExceeded := r.scrubJSONWithArena(
			outer, 0, len(outer), DefaultMaxJSONParseDepth,
			true, false, false, rootMaxOut, nestedMaxOut, &tightCounts, tightArena,
		)
		if !tightArena.exhausted || !tightExceeded || !tightChanged || !tightHandled || tightOut != "" {
			t.Fatalf("tight encLen run = (%q, ch=%v h=%v ex=%v arenaEx=%v), want (\"\", true,true,true,true)",
				tightOut, tightChanged, tightHandled, tightExceeded, tightArena.exhausted)
		}
	})
}

func TestAnalyzeRegexAssertions(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name               string
		expr               string
		wantAnchorFree     bool
		wantNoWordBoundary bool
	}{
		{
			name:               "plain_pattern",
			expr:               `tok_[0-9]+`,
			wantAnchorFree:     true,
			wantNoWordBoundary: true,
		},
		{
			name:               "escaped_literal_anchor_chars",
			expr:               `\^\$[$^]`,
			wantAnchorFree:     true,
			wantNoWordBoundary: true,
		},
		{
			name:               "begin_text_caret",
			expr:               `^a`,
			wantAnchorFree:     false,
			wantNoWordBoundary: true,
		},
		{
			name:               "end_text_dollar",
			expr:               `a$`,
			wantAnchorFree:     false,
			wantNoWordBoundary: true,
		},
		{
			name:               "begin_text_escape",
			expr:               `\Aa`,
			wantAnchorFree:     false,
			wantNoWordBoundary: true,
		},
		{
			name:               "end_text_escape",
			expr:               `a\z`,
			wantAnchorFree:     false,
			wantNoWordBoundary: true,
		},
		{
			name:               "multiline_begin_line",
			expr:               `(?m)^a`,
			wantAnchorFree:     false,
			wantNoWordBoundary: true,
		},
		{
			name:               "multiline_end_line",
			expr:               `(?m)a$`,
			wantAnchorFree:     false,
			wantNoWordBoundary: true,
		},
		{
			name:               "word_boundary",
			expr:               `\ba`,
			wantAnchorFree:     false,
			wantNoWordBoundary: false,
		},
		{
			name:               "non_word_boundary",
			expr:               `a\B`,
			wantAnchorFree:     false,
			wantNoWordBoundary: false,
		},
		{
			name:               "anchor_before_word_boundary",
			expr:               `x|(?:y(^a|b\b))+`,
			wantAnchorFree:     false,
			wantNoWordBoundary: false,
		},
		{
			name:               "word_boundary_before_anchor",
			expr:               `(?:x|\b)y$`,
			wantAnchorFree:     false,
			wantNoWordBoundary: false,
		},
		{
			name:               "anchored_alt_before_word_boundary_alt",
			expr:               `^zzz|123|\b,"k":"v"`,
			wantAnchorFree:     false,
			wantNoWordBoundary: false,
		},
		{
			name:               "invalid_regex_syntax",
			expr:               `(`,
			wantAnchorFree:     false,
			wantNoWordBoundary: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotAnchorFree, gotNoWordBoundary := analyzeRegexAssertions(tc.expr)
			if gotAnchorFree != tc.wantAnchorFree || gotNoWordBoundary != tc.wantNoWordBoundary {
				t.Fatalf("analyzeRegexAssertions(%q) = (%v, %v), want (%v, %v)",
					tc.expr, gotAnchorFree, gotNoWordBoundary, tc.wantAnchorFree, tc.wantNoWordBoundary)
			}
		})
	}
}
