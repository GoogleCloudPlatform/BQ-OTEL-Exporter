// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestColonHTTPAuthJSONContainerLinearScaling(t *testing.T) {
	var totalScanBytes atomic.Int64
	prevHook := testColonHTTPAuthJSONScanBytesHook
	testColonHTTPAuthJSONScanBytesHook = func(n int) {
		totalScanBytes.Add(int64(n))
	}
	t.Cleanup(func() {
		testColonHTTPAuthJSONScanBytesHook = prevHook
	})

	cases := []struct {
		name           string
		build          func(n int) string
		expectZeroScan bool
		maxFactorOfLen int64
		maxFixedBytes  int64
	}{
		{
			name: "trigger_A_unclosed_bare_brace",
			build: func(n int) string {
				return strings.Repeat("x-api-key: { ", n)
			},
			expectZeroScan: true,
		},
		{
			name: "trigger_B_unclosed_empty_string_bracket",
			build: func(n int) string {
				return strings.Repeat(`x-api-key: ["" `, n)
			},
			maxFactorOfLen: 2,
		},
		{
			name: "trigger_B2_unclosed_redacted_bracket",
			build: func(n int) string {
				return strings.Repeat(`x-api-key: ["[REDACTED]" `, n)
			},
			// Strict RFC 8259 scan aborts immediately on 'x' after "[REDACTED]"
			// (<= 2*len including one lazy LastIndexByte(']')).
			maxFactorOfLen: 4,
		},
		{
			name: "trigger_C1_balanced_invalid_bare_brace",
			build: func(n int) string {
				return strings.Repeat("x-api-key: { ", n) + strings.Repeat("}", n)
			},
			// Only the final "{ }" passes the RFC-8259 opener check (<= 1*len + 3 B).
			maxFactorOfLen: 2,
		},
		{
			name: "trigger_C2_balanced_invalid_quoted_key_brace",
			build: func(n int) string {
				return strings.Repeat(`x-api-key: {"a": `, n) + strings.Repeat("}", n)
			},
			maxFactorOfLen: 4,
		},
		{
			name: "trigger_C3b_balanced_invalid_empty_string_bracket",
			build: func(n int) string {
				return strings.Repeat(`x-api-key: ["" `, n) + strings.Repeat("]", n)
			},
			maxFactorOfLen: 4,
		},
		{
			name: "trigger_D1_in_quote_unclosed_bare_brace",
			build: func(n int) string {
				return `msg="` + strings.Repeat("x-api-key: { ", n) + `"`
			},
			maxFactorOfLen: 2,
		},
		{
			name: "trigger_D1b_in_quote_unclosed_escaped_key_brace",
			build: func(n int) string {
				return `msg="` + strings.Repeat(`x-api-key: {\"a\": `, n) + `"`
			},
			maxFactorOfLen: 2,
		},
		{
			name: "trigger_D2_in_quote_balanced_invalid_bare_brace",
			build: func(n int) string {
				return `msg="` + strings.Repeat("x-api-key: { ", n) + strings.Repeat("}", n) + `"`
			},
			maxFactorOfLen: 2,
		},
		{
			name: "trigger_D2b_in_quote_balanced_invalid_escaped_key_brace",
			build: func(n int) string {
				return `msg="` + strings.Repeat(`x-api-key: {\"a\": `, n) + strings.Repeat("}", n) + `"`
			},
			maxFactorOfLen: 4,
		},
		{
			name: "trigger_D2c_in_quote_chunked_under_4k_balanced_invalid",
			build: func(n int) string {
				chunks := max(1, n/100)
				chunk := strings.Repeat(`x-api-key: {\"a\": `, 100) + strings.Repeat("}", 100) + " "
				return `msg="` + strings.Repeat(chunk, chunks) + `"`
			},
			maxFactorOfLen: 4,
		},
		{
			name: "trigger_D2d_in_quote_single_number_array_chunks",
			build: func(n int) string {
				return `msg="` + strings.Repeat("x-api-key: [12345] ", n) + `"`
			},
			maxFactorOfLen: 4,
		},
		{
			name: "trigger_E_unclosed_string_prefixes_balanced_tail",
			build: func(n int) string {
				return strings.Repeat(`x-api-key: {"a": "`, n) + strings.Repeat(`"}`, n)
			},
			maxFactorOfLen: 6,
		},
		{
			name: "trigger_F_truncated_kv_decoys_balanced_tail",
			build: func(n int) string {
				return strings.Repeat(`x-api-key: {"err": "truncated", `, n) + strings.Repeat("}", n)
			},
			maxFactorOfLen: 4,
		},
		{
			name: "mixed_delimiter_brace_with_trailing_brackets",
			build: func(n int) string {
				return strings.Repeat(`x-api-key: {"a": `, n) + strings.Repeat("]", n)
			},
			maxFactorOfLen: 2,
		},
		{
			name: "mixed_delimiter_bracket_with_trailing_braces",
			build: func(n int) string {
				return strings.Repeat(`x-api-key: ["" `, n) + strings.Repeat("}", n)
			},
			maxFactorOfLen: 2,
		},
		{
			name: "valid_outer_benign_object_with_repeated_nested_escaped_json",
			build: func(n int) string {
				return `x-api-key: {"a": "` + strings.Repeat(`x-api-key: {\"b\": 1} `, n) + `"}`
			},
			maxFactorOfLen: 4,
			maxFixedBytes:  8192,
		},
	}

	const (
		smallN = 500
		largeN = 4000
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			smallLine := tc.build(smallN)
			largeLine := tc.build(largeN)

			totalScanBytes.Store(0)
			_ = collectColonHTTPAuthSchemeSpansInLine(smallLine, 0, nil)
			smallBytes := totalScanBytes.Load()

			totalScanBytes.Store(0)
			start := time.Now()
			_ = collectColonHTTPAuthSchemeSpansInLine(largeLine, 0, nil)
			elapsed := time.Since(start)
			largeBytes := totalScanBytes.Load()

			t.Logf("%s: small(len=%d)=%d B, large(len=%d)=%d B, elapsed=%v",
				tc.name, len(smallLine), smallBytes, len(largeLine), largeBytes, elapsed)

			if tc.expectZeroScan {
				if smallBytes != 0 || largeBytes != 0 {
					t.Fatalf("%s: expected 0 scan bytes via O(1) fast-reject, got small=%d large=%d",
						tc.name, smallBytes, largeBytes)
				}
				return
			}

			if smallBytes <= 0 || largeBytes <= 0 {
				t.Fatalf("%s: expected hook to observe >0 scan bytes, got small=%d large=%d",
					tc.name, smallBytes, largeBytes)
			}
			maxAllowed := tc.maxFactorOfLen*int64(len(largeLine)) + tc.maxFixedBytes
			if largeBytes > maxAllowed {
				t.Fatalf("%s: super-linear JSON container scan: scanned %d bytes for len=%d (limit=%d)",
					tc.name, largeBytes, len(largeLine), maxAllowed)
			}
			ratio := float64(largeBytes) / float64(smallBytes)
			if ratio > 10.0 {
				t.Fatalf("%s: 8x input scaled scan bytes by %.2fx (small=%d, large=%d); expected <= 10.0x linear",
					tc.name, ratio, smallBytes, largeBytes)
			}
		})
	}
}

func TestColonHTTPAuthJSONContainerLargeLineSanity(t *testing.T) {
	var totalScanBytes atomic.Int64
	prevHook := testColonHTTPAuthJSONScanBytesHook
	testColonHTTPAuthJSONScanBytesHook = func(n int) {
		totalScanBytes.Add(int64(n))
	}
	t.Cleanup(func() {
		testColonHTTPAuthJSONScanBytesHook = prevHook
	})

	cases := []struct {
		name           string
		line           string
		maxFactorOfLen int64
		maxFixedBytes  int64
		checkPostTrunc bool
	}{
		{
			name:           "trigger_A_195KiB",
			line:           strings.Repeat("x-api-key: { ", 15000),
			maxFactorOfLen: 2,
			checkPostTrunc: true,
		},
		{
			name:           "trigger_C2_180KiB",
			line:           strings.Repeat(`x-api-key: {"a": `, 10000) + strings.Repeat("}", 10000),
			maxFactorOfLen: 4,
		},
		{
			name:           "trigger_C3b_192KiB",
			line:           strings.Repeat(`x-api-key: ["" `, 12000) + strings.Repeat("]", 12000),
			maxFactorOfLen: 4,
		},
		{
			name:           "trigger_D1_195KiB",
			line:           `msg="` + strings.Repeat("x-api-key: { ", 15000) + `"`,
			maxFactorOfLen: 2,
		},
		{
			name:           "trigger_D2b_200KiB",
			line:           `msg="` + strings.Repeat(`x-api-key: {\"a\": `, 10000) + strings.Repeat("}", 10000) + `"`,
			maxFactorOfLen: 4,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			totalScanBytes.Store(0)
			t0 := time.Now()
			_ = SanitizeCollectorDiagnostics(tc.line, nil, nil)
			sanitizeDur := time.Since(t0)
			sanitizeBytes := totalScanBytes.Load()

			maxAllowed := tc.maxFactorOfLen*int64(len(tc.line)) + tc.maxFixedBytes
			if sanitizeBytes > maxAllowed {
				t.Fatalf("%s SanitizeCollectorDiagnostics: scan bytes %d > limit %d", tc.name, sanitizeBytes, maxAllowed)
			}

			buf, _ := NewCollectorDiagBuffers()
			totalScanBytes.Store(0)
			t1 := time.Now()
			if _, err := buf.Write([]byte(tc.line + "\n")); err != nil {
				t.Fatalf("%s BoundedDiagBuffer.Write: %v", tc.name, err)
			}
			bufDur := time.Since(t1)
			bufBytes := totalScanBytes.Load()
			if bufBytes > maxAllowed {
				t.Fatalf("%s BoundedDiagBuffer.Write: scan bytes %d > limit %d", tc.name, bufBytes, maxAllowed)
			}

			var postTruncDur time.Duration
			if tc.checkPostTrunc {
				ptBuf, _ := NewCollectorDiagBuffers()
				pad := strings.Repeat("a", 70*1024) + "\n"
				if _, err := ptBuf.Write([]byte(pad)); err != nil {
					t.Fatalf("%s postTrunc pad write: %v", tc.name, err)
				}
				totalScanBytes.Store(0)
				t2 := time.Now()
				if _, err := ptBuf.Write([]byte(tc.line + "\n")); err != nil {
					t.Fatalf("%s postTrunc write: %v", tc.name, err)
				}
				postTruncDur = time.Since(t2)
				if got := totalScanBytes.Load(); got > maxAllowed {
					t.Fatalf("%s postTrunc: scan bytes %d > limit %d", tc.name, got, maxAllowed)
				}
			}

			t.Logf("%s (len=%d): sanitize=%v (scan=%d B), buf.Write=%v (scan=%d B), postTrunc=%v",
				tc.name, len(tc.line), sanitizeDur, sanitizeBytes, bufDur, bufBytes, postTruncDur)
		})
	}
}

func TestColonHTTPAuthJSONContainerRedactionPreserved(t *testing.T) {
	// Realistic ~600-byte RS256-shaped IAP JWT assertion (zero padding fields).
	iapJWT := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0xIn0." +
		strings.Repeat("eyJzdWIiOiIxMjM0NTY3ODkwIiwiZW1haWwiOiJ1c2VyQGV4YW1wbGUuY29tIn0", 4) + "." +
		strings.Repeat("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", 7)

	t.Run("legitimate_large_valid_json_object_over_8KiB", func(t *testing.T) {
		pad := strings.Repeat("p", 10*1024)
		secret := "secret_large_json_999"
		in := `level=info x-api-key: {"pad": "` + pad + `", "value": "` + secret + `"}`
		got := SanitizeCollectorDiagnostics(in, nil, nil)
		if strings.Contains(got, secret) {
			t.Fatalf("large (>8 KiB) valid JSON object secret leaked: %q", got[max(0, len(got)-120):])
		}
		if !strings.Contains(got, `"value": "[REDACTED]"`) {
			t.Fatalf("expected large valid JSON value to be redacted, tail=%q", got[max(0, len(got)-120):])
		}
		if !strings.Contains(got, `"pad": "`+pad+`"`) {
			t.Fatalf("expected benign pad field to remain intact")
		}
	})

	t.Run("legitimate_large_valid_json_array_over_8KiB", func(t *testing.T) {
		pad := strings.Repeat("a", 10*1024)
		secret := "secret_large_arr_999"
		in := `x-api-key: ["` + pad + `", "` + secret + `"]`
		got := SanitizeCollectorDiagnostics(in, nil, nil)
		if strings.Contains(got, secret) || strings.Contains(got, pad) {
			t.Fatalf("large (>8 KiB) valid JSON array secret leaked")
		}
		if got != `x-api-key: ["[REDACTED]", "[REDACTED]"]` {
			t.Fatalf("unexpected redacted array output: %q", got)
		}
	})

	t.Run("in_outer_double_quote_escaped_valid_json_container", func(t *testing.T) {
		secret := "escaped_secret_123"
		in := `level=warn msg="x-api-key: {\"value\": \"` + secret + `\"}"`
		got := SanitizeCollectorDiagnostics(in, nil, nil)
		if strings.Contains(got, secret) {
			t.Fatalf("escaped valid JSON container secret leaked: %q", got)
		}
		if !strings.Contains(got, `\"value\": \"[REDACTED]\"`) {
			t.Fatalf("expected escaped valid JSON value to be redacted, got %q", got)
		}
	})

	t.Run("two_plain_truncated_decoys_then_5KiB_valid_object", func(t *testing.T) {
		secret := "SECRET_TOKEN_XYZ_987654321"
		pad := strings.Repeat("a", 5000)
		in := strings.Repeat(`x-api-key: {"err": "truncated", `, 2) +
			`x-api-key: {"value": "` + secret + `", "pad": "` + pad + `"}`
		got := SanitizeCollectorDiagnostics(in, nil, nil)
		if strings.Contains(got, secret) {
			t.Fatalf("5 KiB valid object secret leaked after 2 plain decoys: head=%q", got[:min(len(got), 220)])
		}
		if !strings.Contains(got, `{"value": "[REDACTED]", "pad": "`+pad+`"}`) {
			t.Fatalf("expected 5 KiB valid object value to be redacted while preserving pad")
		}
	})

	t.Run("two_plain_truncated_decoys_then_600B_iap_jwt_object", func(t *testing.T) {
		in := strings.Repeat(`x-goog-iap-jwt-assertion: {"err": "truncated", `, 2) +
			`x-goog-iap-jwt-assertion: {"value": "` + iapJWT + `"}`
		got := SanitizeCollectorDiagnostics(in, nil, nil)
		if strings.Contains(got, iapJWT) {
			t.Fatalf("600B IAP JWT leaked after 2 plain truncated decoys: tail=%q", got[max(0, len(got)-160):])
		}
		if !strings.Contains(got, `{"value": "[REDACTED]"}`) {
			t.Fatalf("expected IAP JWT wrapper value to be redacted, tail=%q", got[max(0, len(got)-160):])
		}
	})

	t.Run("one_4200B_in_quote_decoy_then_600B_escaped_iap_jwt", func(t *testing.T) {
		longTrunc := strings.Repeat("z", 4200)
		in := `msg="x-goog-iap-jwt-assertion: {\"err\": \"` + longTrunc + `\", ` +
			`x-goog-iap-jwt-assertion: {\"value\": \"` + iapJWT + `\"}"`
		got := SanitizeCollectorDiagnostics(in, nil, nil)
		if strings.Contains(got, iapJWT) {
			t.Fatalf("600B escaped IAP JWT leaked after 4.2 KiB in-quote decoy: tail=%q", got[max(0, len(got)-160):])
		}
		if !strings.Contains(got, `{\"value\": \"[REDACTED]\"}`) {
			t.Fatalf("expected escaped IAP JWT wrapper value to be redacted, tail=%q", got[max(0, len(got)-160):])
		}
	})

	t.Run("many_plain_and_escaped_decoys_then_over_256B_multifield_object", func(t *testing.T) {
		meta := strings.Repeat("m", 320)
		plainSecret := "multifield_plain_secret_999"
		inPlain := strings.Repeat(`x-api-key: {"err": "truncated", `, 1000) +
			`x-api-key: {"metadata": "` + meta + `", "value": "` + plainSecret + `"}`
		gotPlain := SanitizeCollectorDiagnostics(inPlain, nil, nil)
		if strings.Contains(gotPlain, plainSecret) {
			t.Fatalf(">256B plain multi-field secret leaked after 1000 decoys: tail=%q", gotPlain[max(0, len(gotPlain)-140):])
		}
		if !strings.Contains(gotPlain, `"value": "[REDACTED]"`) {
			t.Fatalf("expected >256B plain multi-field value redacted, tail=%q", gotPlain[max(0, len(gotPlain)-140):])
		}

		escSecret := "multifield_escaped_secret_999"
		inEsc := `msg="` + strings.Repeat(`x-api-key: {\"err\": \"truncated\", `, 1000) +
			`x-api-key: {\"metadata\": \"` + meta + `\", \"value\": \"` + escSecret + `\"}"`
		gotEsc := SanitizeCollectorDiagnostics(inEsc, nil, nil)
		if strings.Contains(gotEsc, escSecret) {
			t.Fatalf(">256B escaped multi-field secret leaked after 1000 decoys: tail=%q", gotEsc[max(0, len(gotEsc)-140):])
		}
		if !strings.Contains(gotEsc, `\"value\": \"[REDACTED]\"`) {
			t.Fatalf("expected >256B escaped multi-field value redacted, tail=%q", gotEsc[max(0, len(gotEsc)-140):])
		}
	})

	t.Run("plain_decoys_then_over_256B_nested_string_array", func(t *testing.T) {
		first := strings.Repeat("f", 280)
		secret := "nested_array_secret_999"
		for _, count := range []int{2, 1000} {
			in := strings.Repeat(`x-api-key: {"err": "truncated", `, count) +
				`x-api-key: [["` + first + `"], ["` + secret + `"]]`
			got := SanitizeCollectorDiagnostics(in, nil, nil)
			if strings.Contains(got, secret) || strings.Contains(got, first) {
				t.Fatalf("nested >256B array secret leaked after %d decoys: tail=%q", count, got[max(0, len(got)-140):])
			}
			if !strings.Contains(got, `[["[REDACTED]"], ["[REDACTED]"]]`) {
				t.Fatalf("expected nested >256B array elements redacted after %d decoys, tail=%q", count, got[max(0, len(got)-140):])
			}
		}
	})

	t.Run("adversarial_broken_plain_prefix_plus_trailing_valid_secret", func(t *testing.T) {
		secret := "trailing_secret_999"
		in := strings.Repeat(`x-api-key: {"a": `, 1000) + `x-api-key: {"value": "` + secret + `"}`
		got := SanitizeCollectorDiagnostics(in, nil, nil)
		if strings.Contains(got, secret) {
			t.Fatalf("trailing valid JSON secret after adversarial plain decoys leaked: tail=%q", got[max(0, len(got)-120):])
		}
		if !strings.Contains(got, `{"value": "[REDACTED]"}`) {
			t.Fatalf("expected trailing valid JSON container value to be redacted, tail=%q", got[max(0, len(got)-120):])
		}
	})

	t.Run("adversarial_broken_escaped_prefix_plus_trailing_valid_secret", func(t *testing.T) {
		secret := "trailing_escaped_secret_999"
		in := `msg="` + strings.Repeat(`x-api-key: {\"a\": `, 1000) + `x-api-key: {\"value\": \"` + secret + `\"}"`
		got := SanitizeCollectorDiagnostics(in, nil, nil)
		if strings.Contains(got, secret) {
			t.Fatalf("trailing valid escaped JSON secret after adversarial decoys leaked: tail=%q", got[max(0, len(got)-140):])
		}
		if !strings.Contains(got, `{\"value\": \"[REDACTED]\"}`) {
			t.Fatalf("expected trailing valid escaped JSON container value to be redacted, tail=%q", got[max(0, len(got)-140):])
		}
	})

	t.Run("rfc8259_full_syntax_and_stray_outer_quote_parity", func(t *testing.T) {
		secret := "rfc8259_secret_token_999"
		in := `x-api-key: {"n": [-0, 0, 123, -45.67e+8, 1E-2], "b": [true, false, null], "u": "\u0041\/\b\f\n\r\t\\\"", "empty": {}, "arr": [], "value": "` + secret + `"}`
		got := SanitizeCollectorDiagnostics(in, nil, nil)
		if strings.Contains(got, secret) {
			t.Fatalf("RFC 8259 complex JSON object secret leaked: %q", got)
		}
		if !strings.Contains(got, `"value": "[REDACTED]"`) {
			t.Fatalf("expected RFC 8259 complex JSON object value redacted: %q", got)
		}

		// Escaped JSON with \\\" (escaped quote), \\\\ (escaped backslash), \\u0041, and \\n.
		escSecret := "rfc8259_esc_secret_999"
		inEsc := `msg="x-api-key: {\"e\": \"a\\\"b\\\\c\\u0041\\nd\", \"n\": -1.5e2, \"ok\": true, \"value\": \"` + escSecret + `\"}"`
		gotEsc := SanitizeCollectorDiagnostics(inEsc, nil, nil)
		if strings.Contains(gotEsc, escSecret) {
			t.Fatalf("RFC 8259 escaped JSON object secret leaked: %q", gotEsc)
		}
		if !strings.Contains(gotEsc, `\"value\": \"[REDACTED]\"`) {
			t.Fatalf("expected RFC 8259 escaped JSON object value redacted: %q", gotEsc)
		}

		// Stray unmatched outer '"' flips inOuterDoubleQuote=true before a raw JSON container.
		straySecret := "stray_quote_secret_999"
		inStray := `note="unclosed x-api-key: {"value": "` + straySecret + `"}`
		gotStray := SanitizeCollectorDiagnostics(inStray, nil, nil)
		if strings.Contains(gotStray, straySecret) {
			t.Fatalf("raw JSON container after stray outer quote leaked: %q", gotStray)
		}
		if !strings.Contains(gotStray, `"value": "[REDACTED]"`) {
			t.Fatalf("expected raw JSON container after stray quote redacted: %q", gotStray)
		}
	})

	t.Run("post_budget_boundary_small_positive_remainder_no_cliff", func(t *testing.T) {
		plainSecret := "boundary_plain_secret_999"
		plainLine := `x-api-key: {"value": "` + plainSecret + `"}`
		stPlain := newColonJSONContainerScanState(len(plainLine))
		stPlain.plainFailBudget = 8 // 0 < plainFailBudget < colonJSONContainerPostBudgetCap
		if cEnd, _, _, ok := matchSameLineValidJSONContainerEndWithState(plainLine, len("x-api-key: "), false, &stPlain); !ok || cEnd != len(plainLine) {
			t.Fatalf("plain small-remainder budget cliff: ok=%v cEnd=%d want=%d", ok, cEnd, len(plainLine))
		}

		escSecret := "boundary_esc_secret_999"
		escLine := `x-api-key: {\"value\": \"` + escSecret + `\"}`
		stEsc := newColonJSONContainerScanState(len(escLine))
		stEsc.inQuoteFailBudget = 8 // 0 < inQuoteFailBudget < colonJSONContainerPostBudgetCap
		if cEnd, dec, idxMap, ok := matchSameLineValidJSONContainerEndWithState(escLine, len("x-api-key: "), true, &stEsc); !ok || cEnd != len(escLine) || idxMap == nil || !strings.Contains(dec, escSecret) {
			t.Fatalf("in-quote small-remainder budget cliff: ok=%v cEnd=%d want=%d idxMap=%v", ok, cEnd, len(escLine), idxMap != nil)
		}
	})

	t.Run("single_json_number_array_and_benign_object_unchanged", func(t *testing.T) {
		if got := SanitizeCollectorDiagnostics("x-api-key: [12345]", nil, nil); got != "x-api-key: [[REDACTED]]" {
			t.Fatalf("single number array regression: got %q, want %q", got, "x-api-key: [[REDACTED]]")
		}
		if got := SanitizeCollectorDiagnostics(`x-api-key: {"healthy": true}`, nil, nil); got != `x-api-key: {"healthy": true}` {
			t.Fatalf("benign status object regression: got %q", got)
		}
		if got := SanitizeCollectorDiagnostics(`x-api-key: {"k": "keep_me", "value": "secret_kv_123"}`, nil, nil); got != `x-api-key: {"k": "keep_me", "value": "[REDACTED]"}` {
			t.Fatalf("normal object wrapper regression: got %q", got)
		}
	})

	t.Run("direct_helper_backward_compatibility", func(t *testing.T) {
		plain := `{"value": "abc"}`
		if end, ok := findBalancedPlainJSONContainerEnd(plain, 0); !ok || end != len(plain) {
			t.Fatalf("findBalancedPlainJSONContainerEnd(%q): got (%d, %v), want (%d, true)", plain, end, ok, len(plain))
		}
		if end, _, _, ok := matchSameLineValidJSONContainerEnd(plain, 0, false); !ok || end != len(plain) {
			t.Fatalf("matchSameLineValidJSONContainerEnd(%q): got (%d, %v), want (%d, true)", plain, end, ok, len(plain))
		}
	})
}

func TestColonHTTPAuthJSONContainerBudgetAccounting(t *testing.T) {
	t.Run("in_quote_found_true_single_number_array_deducts_budget", func(t *testing.T) {
		line := `x-api-key: [12345]`
		start := len("x-api-key: ")
		st := newColonJSONContainerScanState(len(line))
		before := st.inQuoteFailBudget
		if _, _, _, ok := matchSameLineValidJSONContainerEndWithState(line, start, true, &st); ok {
			t.Fatalf("expected single number array in quote mode to be rejected")
		}
		want := before - len("[12345]")
		if st.inQuoteFailBudget != want {
			t.Fatalf("inQuoteFailBudget after [12345] = %d, want %d (before=%d)", st.inQuoteFailBudget, want, before)
		}
	})

	t.Run("in_quote_found_true_escaped_decode_invalid_deducts_budget", func(t *testing.T) {
		// Plain-quoted JSON containing \" triggers unescapeJSONMsgContainerWithMap -> !json.Valid(dec).
		line := `x-api-key: {"a": "foo\"bar"}`
		start := len("x-api-key: ")
		st := newColonJSONContainerScanState(len(line))
		before := st.inQuoteFailBudget
		if _, _, _, ok := matchSameLineValidJSONContainerEndWithState(line, start, true, &st); ok {
			t.Fatalf("expected unescaped-decode invalid JSON in quote mode to be rejected")
		}
		want := before - len(`{"a": "foo\"bar"}`)
		if st.inQuoteFailBudget != want {
			t.Fatalf("inQuoteFailBudget after invalid unescaped decode = %d, want %d (before=%d)", st.inQuoteFailBudget, want, before)
		}
	})

	t.Run("plain_found_true_single_number_array_deducts_budget", func(t *testing.T) {
		line := `x-api-key: [12345]`
		start := len("x-api-key: ")
		st := newColonJSONContainerScanState(len(line))
		before := st.plainFailBudget
		if _, _, _, ok := matchSameLineValidJSONContainerEndWithState(line, start, false, &st); ok {
			t.Fatalf("expected single number array in plain mode to be rejected")
		}
		want := before - len("[12345]")
		if st.plainFailBudget != want {
			t.Fatalf("plainFailBudget after [12345] = %d, want %d (before=%d)", st.plainFailBudget, want, before)
		}
	})

	t.Run("valid_containers_deduct_zero_budget", func(t *testing.T) {
		plainLine := `x-api-key: {"value": "secret"}`
		stPlain := newColonJSONContainerScanState(len(plainLine))
		beforePlain := stPlain.plainFailBudget
		if cEnd, _, _, ok := matchSameLineValidJSONContainerEndWithState(plainLine, len("x-api-key: "), false, &stPlain); !ok || cEnd != len(plainLine) {
			t.Fatalf("expected valid plain container match, ok=%v cEnd=%d", ok, cEnd)
		}
		if stPlain.plainFailBudget != beforePlain {
			t.Fatalf("valid plain container mutated plainFailBudget: got %d, want %d", stPlain.plainFailBudget, beforePlain)
		}

		escLine := `x-api-key: {\"value\": \"secret\"}`
		stEsc := newColonJSONContainerScanState(len(escLine))
		beforeEsc := stEsc.inQuoteFailBudget
		if cEnd, _, idxMap, ok := matchSameLineValidJSONContainerEndWithState(escLine, len("x-api-key: "), true, &stEsc); !ok || cEnd != len(escLine) || idxMap == nil {
			t.Fatalf("expected valid escaped container match, ok=%v cEnd=%d idxMap=%v", ok, cEnd, idxMap != nil)
		}
		if stEsc.inQuoteFailBudget != beforeEsc {
			t.Fatalf("valid escaped container mutated inQuoteFailBudget: got %d, want %d", stEsc.inQuoteFailBudget, beforeEsc)
		}
	})
}
