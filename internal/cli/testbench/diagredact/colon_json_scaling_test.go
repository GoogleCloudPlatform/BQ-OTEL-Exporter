// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"encoding/json"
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
		{
			name: "natural_truncated_array_of_objects_decoys",
			build: func(n int) string {
				return strings.Repeat(`x-api-key: [{"err": "truncated", `, n) + strings.Repeat("}]", n)
			},
			maxFactorOfLen: 4,
		},
		{
			name: "unbalanced_quote_bracket_in_string_array_of_objects_decoys",
			build: func(n int) string {
				return `note="unclosed ` + strings.Repeat(`x-api-key: [{"msg": "a]b", `, n) + strings.Repeat("}]", n)
			},
			maxFactorOfLen: 4,
		},
		{
			name: "valid_array_of_multifield_diagnostic_and_wrapper_objects",
			build: func(n int) string {
				return `x-api-key: [` + strings.Repeat(`{"healthy":true,"msg":"a]b"}, `, n) + `{"value":"secret_tail_999"}]`
			},
			maxFactorOfLen: 4,
		},
		{
			name: "valid_array_with_embedded_colon_headers_and_wrapper_values",
			build: func(n int) string {
				return `x-api-key: [` + strings.Repeat(`{"msg":"rejected X-Api-Key: SECRET_A","key":"X-Api-Key: SECRET_B"}, `, n) + `{"value":"secret_tail_999"}]`
			},
			maxFactorOfLen: 4,
		},
		{
			name: "valid_array_with_repeated_nested_escaped_json_and_tail_wrapper",
			build: func(n int) string {
				return `x-api-key: [` + strings.Repeat(`{"msg":"x-api-key: {\"key\": \"S\"}"}, `, n) + `{"key":"tail_secret"}]`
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
		name                string
		line                string
		maxFactorOfLen      int64
		maxFixedBytes       int64
		checkPostTrunc      bool
		expectPostTruncScan bool
	}{
		{
			name:           "trigger_A_195KiB",
			line:           strings.Repeat("x-api-key: { ", 15000),
			maxFactorOfLen: 2,
			checkPostTrunc: true,
		},
		{
			name:                "trigger_C2_180KiB",
			line:                strings.Repeat(`x-api-key: {"a": `, 10000) + strings.Repeat("}", 10000),
			maxFactorOfLen:      4,
			checkPostTrunc:      true,
			expectPostTruncScan: true,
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
			sanitized := SanitizeCollectorDiagnostics(tc.line, nil, nil)
			sanitizeDur := time.Since(t0)
			sanitizeBytes := totalScanBytes.Load()
			if sanitized == "" {
				t.Fatalf("%s SanitizeCollectorDiagnostics returned empty output", tc.name)
			}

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
			if gotBuf := buf.String(); gotBuf == "" || !strings.Contains(gotBuf, TruncatedMarker) {
				t.Fatalf("%s BoundedDiagBuffer.String: expected non-empty truncated output, len=%d", tc.name, len(gotBuf))
			}

			var postTruncDur time.Duration
			if tc.checkPostTrunc {
				ptBuf, ptErrBuf := NewCollectorDiagBuffers()
				pad := strings.Repeat("a", 70*1024) + "\n"
				if _, err := ptBuf.Write([]byte(pad)); err != nil {
					t.Fatalf("%s postTrunc pad write: %v", tc.name, err)
				}
				if !ptBuf.truncated || ptBuf.postTrunc == nil {
					t.Fatalf("%s postTrunc setup: truncated=%v postTrunc=%v, want true/non-nil",
						tc.name, ptBuf.truncated, ptBuf.postTrunc != nil)
				}
				totalScanBytes.Store(0)
				t2 := time.Now()
				if _, err := ptBuf.Write([]byte(tc.line + "\n")); err != nil {
					t.Fatalf("%s postTrunc write: %v", tc.name, err)
				}
				postTruncDur = time.Since(t2)
				gotPostTrunc := totalScanBytes.Load()
				if tc.expectPostTruncScan && gotPostTrunc <= 0 {
					t.Fatalf("%s postTrunc: expected >0 scan bytes forwarded after truncation, got %d",
						tc.name, gotPostTrunc)
				}
				if gotPostTrunc > maxAllowed {
					t.Fatalf("%s postTrunc: scan bytes %d > limit %d", tc.name, gotPostTrunc, maxAllowed)
				}
				// Verify post-truncation writes are forwarded to postTrunc and
				// propagate cross-stream state so the test fails if forwarding stops.
				const stderrSecret = "post_trunc_forwarded_secret_999"
				if _, err := ptBuf.Write([]byte("Authorization: Bearer\n")); err != nil {
					t.Fatalf("%s postTrunc bearer write: %v", tc.name, err)
				}
				if _, err := ptErrBuf.Write([]byte(stderrSecret + "\n")); err != nil {
					t.Fatalf("%s postTrunc stderr write: %v", tc.name, err)
				}
				combined := FormatCombinedCollectorDiag(ptBuf, ptErrBuf)
				if combined == "" || !strings.Contains(combined, TruncatedMarker) {
					t.Fatalf("%s postTrunc combined: expected non-empty truncated output, len=%d", tc.name, len(combined))
				}
				if strings.Contains(combined, stderrSecret) || !strings.Contains(combined, "[REDACTED]") {
					t.Fatalf("%s postTrunc: expected forwarded post-truncation state to redact stderr secret", tc.name)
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

	t.Run("unbalanced_quote_bracket_in_string_and_array_nested_objects", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want string
		}{
			{
				name: "unbalanced_quote_obj_close_brace_in_string_redacts_value",
				in:   `note="unclosed x-api-key: {"msg": "a}b", "value": "SECRET_1"}`,
				want: `note="unclosed x-api-key: {"msg": "a}b", "value": "[REDACTED]"}`,
			},
			{
				name: "unbalanced_quote_obj_close_brace_inside_secret_value",
				in:   `note="unclosed x-api-key: {"value": "SEC}RET_1"}`,
				want: `note="unclosed x-api-key: {"value": "[REDACTED]"}`,
			},
			{
				name: "unbalanced_quote_array_nested_wrapper_obj_close_bracket_in_secret",
				in:   `note="unclosed x-api-key: [{"value": "SEC]RET_1"}]`,
				want: `note="unclosed x-api-key: [{"value": "[REDACTED]"}]`,
			},
			{
				name: "unbalanced_quote_iap_array_nested_wrapper_obj_close_bracket",
				in:   `note="unclosed x-goog-iap-jwt-assertion: [{"msg": "a]b", "value": "SEC_JWT"}]`,
				want: `note="unclosed x-goog-iap-jwt-assertion: [{"msg": "a]b", "value": "[REDACTED]"}]`,
			},
			{
				name: "unbalanced_quote_array_nested_benign_diagnostic_obj_preserved",
				in:   `note="unclosed x-api-key: [{"healthy": true, "msg": "a]b"}]`,
				want: `note="unclosed x-api-key: [{"healthy": true, "msg": "a]b"}]`,
			},
			{
				name: "unbalanced_quote_array_benign_obj_then_string_secret",
				in:   `note="unclosed x-api-key: [{"msg": "a]b"}, "SECRET_2"]`,
				want: `note="unclosed x-api-key: [{"msg": "a]b"}, "[REDACTED]"]`,
			},
			{
				name: "unbalanced_quote_nested_string_array_close_bracket",
				in:   `note="unclosed x-api-key: [["SEC]RET_1"], "SECRET_2"]`,
				want: `note="unclosed x-api-key: [["[REDACTED]"], "[REDACTED]"]`,
			},
			{
				name: "array_nested_wrapper_keys_compact_and_spaced_multifield",
				in:   `x-api-key:[{"healthy":true,"msg":"ok"},{"value":"SEC_VAL"},{"val":"SEC_V","key":"SEC_K","raw":"SEC_R"}]`,
				want: `x-api-key:[{"healthy":true,"msg":"ok"},{"value":"[REDACTED]"},{"val":"[REDACTED]","key":"[REDACTED]","raw":"[REDACTED]"}]`,
			},
			{
				name: "array_nested_wrapper_obj_spaced_and_tabbed",
				in:   "x-api-key:\t[ { \"healthy\" : true , \"msg\" : \"a]b\" } , { \"value\" : \"SECRET_SPACED\" } ]",
				want: "x-api-key:\t[ { \"healthy\" : true , \"msg\" : \"a]b\" } , { \"value\" : \"[REDACTED]\" } ]",
			},
			{
				name: "nested_2d_array_wrapper_obj",
				in:   `x-api-key: [[{"value": "SECRET_2D"}]]`,
				want: `x-api-key: [[{"value": "[REDACTED]"}]]`,
			},
			{
				name: "escaped_in_quote_array_nested_wrapper_obj",
				in:   `{"msg":"x-api-key: [{\"healthy\":true,\"msg\":\"a]b\"},{\"value\":\"SECRET_ESC\"}]"}`,
				want: `{"msg":"x-api-key: [{\"healthy\":true,\"msg\":\"a]b\"},{\"value\":\"[REDACTED]\"}]"}`,
			},
			{
				name: "authorization_array_nested_diagnostic_and_cred_objects",
				in:   `Authorization: [{"healthy": true, "msg": "a]b"}, {"authorization": "Basic dXNlcjpwYXNz"}]`,
				want: `Authorization: [{"healthy": true, "msg": "a]b"}, {"authorization": "[REDACTED]"}]`,
			},
			{
				name: "proxy_authorization_array_nested_diagnostic_obj_preserved",
				in:   `Proxy-Authorization: [{"healthy": true, "msg": "a]b"}]`,
				want: `Proxy-Authorization: [{"healthy": true, "msg": "a]b"}]`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := SanitizeCollectorDiagnostics(tc.in, nil, nil)
				if got != tc.want {
					t.Fatalf("SanitizeCollectorDiagnostics(%q)\n got: %q\nwant: %q", tc.in, got, tc.want)
				}
			})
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

func TestColonHTTPAuthJSONContainerLastCloseAndInQuoteCap(t *testing.T) {
	t.Run("unclosed_array_prefix_past_last_close_bracket_pins_lastCloseFor_and_jsonScanState", func(t *testing.T) {
		var (
			hookCalls      atomic.Int64
			totalScanBytes atomic.Int64
		)
		prevHook := testColonHTTPAuthJSONScanBytesHook
		testColonHTTPAuthJSONScanBytesHook = func(n int) {
			hookCalls.Add(1)
			totalScanBytes.Add(int64(n))
		}
		t.Cleanup(func() {
			testColonHTTPAuthJSONScanBytesHook = prevHook
		})

		// `tag=[ok] ` places the line's last ']' at index 7 before all x-api-key
		// occurrences, while trailing `end=}` ensures a bug using '}' instead of
		// ']' for '[' containers would fail to short-circuit. Each occurrence
		// begins with valid RFC 8259 array syntax (`["", 1,1,...`) containing no
		// ']' and yields 0 spans from scanDirectColonBracketElems so all 10
		// occurrences run.
		elem := `x-api-key: ["", ` + strings.Repeat("1,", 200) + " "
		line := "tag=[ok] " + strings.Repeat(elem, 10) + "end=}"

		spans := collectColonHTTPAuthSchemeSpansInLine(line, 0, nil)
		if len(spans) != 0 {
			t.Fatalf("expected 0 spans for unclosed empty-string/numeric array prefixes, got %d", len(spans))
		}
		if gotCalls := hookCalls.Load(); gotCalls != 1 {
			t.Fatalf("expected exactly 1 lazy lastCloseFor(']') hook call across 10 unclosed array prefixes, got %d (scanBytes=%d, len=%d)",
				gotCalls, totalScanBytes.Load(), len(line))
		}
		if gotBytes := totalScanBytes.Load(); gotBytes != int64(len(line)) {
			t.Fatalf("expected exact scan bytes == len(line) (%d) from single cached LastIndexByte(']'), got %d",
				len(line), gotBytes)
		}
	})

	t.Run("valid_in_quote_container_exact_4096_vs_4097_pins_inQuoteMaxScan", func(t *testing.T) {
		var totalScanBytes atomic.Int64
		prevHook := testColonHTTPAuthJSONScanBytesHook
		testColonHTTPAuthJSONScanBytesHook = func(n int) {
			totalScanBytes.Add(int64(n))
		}
		t.Cleanup(func() {
			testColonHTTPAuthJSONScanBytesHook = prevHook
		})

		buildEscapedLine := func(containerLen int, secret string) (line string, start int) {
			prefix := `{\"pad\":\"`
			suffix := `\",\"value\":\"` + secret + `\"}`
			padLen := containerLen - len(prefix) - len(suffix)
			if padLen < 0 {
				t.Fatalf("containerLen %d too small for prefix+suffix (%d)", containerLen, len(prefix)+len(suffix))
			}
			container := prefix + strings.Repeat("p", padLen) + suffix
			if len(container) != containerLen {
				t.Fatalf("constructed container len=%d, want %d", len(container), containerLen)
			}
			lead := `msg="x-api-key: `
			return lead + container + `"`, len(lead)
		}

		// Pin the literal 4096-byte cap (rather than referencing the constant)
		// so raising or lowering colonJSONContainerInQuoteMaxScan fails loudly.
		const wantInQuoteCap = 4096

		// Exact 4096 B container matches in-quote scan cap, deducts 0 budget,
		// and redacts the wrapper secret end-to-end.
		const secretAtCap = "in_quote_exact_4096_secret"
		line4096, start4096 := buildEscapedLine(wantInQuoteCap, secretAtCap)
		st4096 := newColonJSONContainerScanState(len(line4096))
		before4096 := st4096.inQuoteFailBudget
		totalScanBytes.Store(0)
		cEnd, dec, idxMap, ok := matchSameLineValidJSONContainerEndWithState(line4096, start4096, true, &st4096)
		if !ok || cEnd != start4096+wantInQuoteCap || idxMap == nil || !strings.Contains(dec, secretAtCap) {
			t.Fatalf("exact %d B valid in-quote container failed: ok=%v cEnd=%d want=%d idxMap=%v",
				wantInQuoteCap, ok, cEnd, start4096+wantInQuoteCap, idxMap != nil)
		}
		if st4096.inQuoteFailBudget != before4096 {
			t.Fatalf("exact %d B valid in-quote container mutated budget: got %d, want %d",
				wantInQuoteCap, st4096.inQuoteFailBudget, before4096)
		}
		gotSan4096 := SanitizeCollectorDiagnostics(line4096, nil, nil)
		if strings.Contains(gotSan4096, secretAtCap) || !strings.Contains(gotSan4096, `\"value\":\"[REDACTED]\"`) {
			t.Fatalf("exact %d B valid in-quote container secret not redacted", wantInQuoteCap)
		}

		// 4097 B (> 4096 B) valid in-quote container must abort at the 4096 B
		// per-call cap, scanning and deducting exactly 4096 bytes.
		const secretOverCap = "in_quote_over_4096_secret"
		line4097, start4097 := buildEscapedLine(wantInQuoteCap+1, secretOverCap)

		// Stateless path (state == nil) directly pins perCallCap := colonJSONContainerInQuoteMaxScan.
		totalScanBytes.Store(0)
		if _, _, _, ok := matchSameLineValidJSONContainerEnd(line4097, start4097, true); ok {
			t.Fatalf("%d B valid in-quote container unexpectedly matched past %d B cap (nil state)",
				wantInQuoteCap+1, wantInQuoteCap)
		}
		if got := totalScanBytes.Load(); got != wantInQuoteCap {
			t.Fatalf("%d B in-quote stateless scan bytes = %d, want exact cap %d",
				wantInQuoteCap+1, got, wantInQuoteCap)
		}

		// Stateful path pins budget clamping and exact 4096 B fail deduction.
		st4097 := newColonJSONContainerScanState(len(line4097))
		before4097 := st4097.inQuoteFailBudget
		totalScanBytes.Store(0)
		if _, _, _, ok := matchSameLineValidJSONContainerEndWithState(line4097, start4097, true, &st4097); ok {
			t.Fatalf("%d B valid in-quote container unexpectedly matched past %d B cap (with state)",
				wantInQuoteCap+1, wantInQuoteCap)
		}
		wantBudget4097 := before4097 - wantInQuoteCap
		if st4097.inQuoteFailBudget != wantBudget4097 {
			t.Fatalf("%d B in-quote budget after cap abort = %d, want %d (before=%d)",
				wantInQuoteCap+1, st4097.inQuoteFailBudget, wantBudget4097, before4097)
		}
		wantTotalScan := int64(len(line4097) + wantInQuoteCap)
		if got := totalScanBytes.Load(); got != wantTotalScan {
			t.Fatalf("%d B in-quote stateful total scan bytes = %d, want %d (lastCloseFor %d + cap %d)",
				wantInQuoteCap+1, got, wantTotalScan, len(line4097), wantInQuoteCap)
		}
	})
}

func TestColonHTTPAuthJSONContainerUnscannedGapAndPendingLineRedaction(t *testing.T) {
	cases := []struct {
		name           string
		raw            string
		mustNotContain []string
		mustContain    []string
	}{
		{
			name:           "array_msg_before_key",
			raw:            `x-api-key: [{"msg": "rejected X-Api-Key: SECRET1", "key": "SECRET2"}]`,
			mustNotContain: []string{"SECRET1", "SECRET2"},
			mustContain:    []string{`"msg": "rejected X-Api-Key: [REDACTED]"`, `"key": "[REDACTED]"`},
		},
		{
			name:           "array_key_before_msg",
			raw:            `x-api-key: [{"key": "SECRET2", "msg": "rejected X-Api-Key: SECRET1"}]`,
			mustNotContain: []string{"SECRET1", "SECRET2"},
			mustContain:    []string{`"key": "[REDACTED]"`, `"msg": "rejected X-Api-Key: [REDACTED]"`},
		},
		{
			name:           "array_multi_elem_between_wrappers",
			raw:            `x-api-key: [{"key": "SECRET0"}, {"msg": "rejected X-Api-Key: SECRET1"}, {"key": "SECRET2"}]`,
			mustNotContain: []string{"SECRET0", "SECRET1", "SECRET2"},
			mustContain:    []string{`{"key": "[REDACTED]"}`, `{"msg": "rejected X-Api-Key: [REDACTED]"}`},
		},
		{
			name:           "array_raw_string_and_object_auth_basic_before_value",
			raw:            `x-api-key: ["RAW_SECRET", {"msg": "Authorization: Basic dXNlcjpwYXNz", "value": "SECRET2"}]`,
			mustNotContain: []string{"RAW_SECRET", "dXNlcjpwYXNz", "SECRET2"},
			mustContain:    []string{`["[REDACTED]",`, `"value": "[REDACTED]"`},
		},
		{
			name:           "object_msg_before_key",
			raw:            `x-api-key: {"msg": "rejected X-Api-Key: SECRET1", "key": "SECRET2"}`,
			mustNotContain: []string{"SECRET1", "SECRET2"},
			mustContain:    []string{`"msg": "rejected X-Api-Key: [REDACTED]"`, `"key": "[REDACTED]"`},
		},
		{
			name:           "object_key_before_msg",
			raw:            `x-api-key: {"key": "SECRET2", "msg": "rejected X-Api-Key: SECRET1"}`,
			mustNotContain: []string{"SECRET1", "SECRET2"},
			mustContain:    []string{`"key": "[REDACTED]"`, `"msg": "rejected X-Api-Key: [REDACTED]"`},
		},
		{
			name:           "in_quote_escaped_array_msg_before_key",
			raw:            `msg="x-api-key: [{\"msg\": \"rejected X-Api-Key: SECRET1\", \"key\": \"SECRET2\"}]"`,
			mustNotContain: []string{"SECRET1", "SECRET2"},
			mustContain:    []string{`X-Api-Key: [REDACTED]`, `\"key\": \"[REDACTED]\"`},
		},
		{
			name:           "in_quote_escaped_array_key_before_msg",
			raw:            `msg="x-api-key: [{\"key\": \"SECRET2\", \"msg\": \"rejected X-Api-Key: SECRET1\"}]"`,
			mustNotContain: []string{"SECRET1", "SECRET2"},
			mustContain:    []string{`\"key\": \"[REDACTED]\"`, `X-Api-Key: [REDACTED]`},
		},
		{
			name:           "wrapper_value_with_embedded_colon_header_preserves_benign_fields",
			raw:            `x-api-key: [{"key": "X-Api-Key: SECRET1", "healthy": true}]`,
			mustNotContain: []string{"SECRET1"},
			mustContain:    []string{`"key": "[REDACTED]"`, `"healthy": true`},
		},
		{
			name:           "wrapper_value_with_unclosed_str_wrapper_does_not_overredact_siblings",
			raw:            `x-api-key: [{"key": "X-Api-Key: Str(SECRET1", "healthy": true, "status": "ok"}]`,
			mustNotContain: []string{"SECRET1"},
			mustContain:    []string{`"key": "[REDACTED]"`, `"healthy": true`, `"status": "ok"`},
		},
		{
			name:           "wrapper_value_with_auth_basic_and_sibling_msg_header",
			raw:            `x-api-key: [{"msg": "X-Api-Key: SECRET1", "value": "Authorization: Basic dXNlcjpwYXNz", "healthy": true}]`,
			mustNotContain: []string{"SECRET1", "dXNlcjpwYXNz"},
			mustContain:    []string{`"msg": "X-Api-Key: [REDACTED]"`, `"value": "[REDACTED]"`, `"healthy": true`},
		},
		{
			name:           "wrapper_value_with_bearer_preserves_benign_siblings",
			raw:            `x-api-key: [{"value": "Bearer bearer_tok_123", "healthy": true}]`,
			mustNotContain: []string{"bearer_tok_123"},
			mustContain:    []string{`"value": "[REDACTED]"`, `"healthy": true`},
		},
		{
			name:           "zero_inner_span_container_with_trailing_token_preserves_inner_scan",
			raw:            `x-api-key: {"msg": "rejected X-Api-Key: SECRET1"}, TRAILING_SECRET`,
			mustNotContain: []string{"SECRET1", "TRAILING_SECRET"},
			mustContain:    []string{`"msg": "rejected X-Api-Key: [REDACTED]"`, `[REDACTED]`},
		},
		{
			name:        "benign_object_and_array_untouched",
			raw:         `x-api-key: [{"healthy": true, "status": "ok"}]`,
			mustContain: []string{`x-api-key: [{"healthy": true, "status": "ok"}]`},
		},
		{
			name:           "cr_whitespace_inside_array_object_wrapper",
			raw:            "x-api-key: [\r{\"value\": \"SECRET_CR\"}]",
			mustNotContain: []string{"SECRET_CR"},
			mustContain:    []string{`"value": "[REDACTED]"`},
		},
		{
			name:           "cr_whitespace_inside_object_wrapper_key_colon_value",
			raw:            "x-api-key: {\r\"value\"\r:\r\"SECRET_CR2\"\r}",
			mustNotContain: []string{"SECRET_CR2"},
			mustContain:    []string{`"[REDACTED]"`},
		},
		{
			name:           "cr_whitespace_inside_string_array",
			raw:            "x-api-key: [\r\"SECRET_CR3\"\r]",
			mustNotContain: []string{"SECRET_CR3"},
			mustContain:    []string{`"[REDACTED]"`},
		},
	}

	assertOutput := func(t *testing.T, label, got string, mustNotContain, mustContain []string) {
		t.Helper()
		for _, secret := range mustNotContain {
			if strings.Contains(got, secret) {
				t.Fatalf("%s leaked %q in %q", label, secret, got)
			}
		}
		for _, want := range mustContain {
			if !strings.Contains(got, want) {
				t.Fatalf("%s missing expected %q in %q", label, want, got)
			}
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Verify collectColonHTTPAuthSchemeSpansInLine returns sorted, non-overlapping spans.
			spans := collectColonHTTPAuthSchemeSpansInLine(tc.raw, 0, nil)
			for i := 1; i < len(spans); i++ {
				if spans[i].start < spans[i-1].end {
					t.Fatalf("unsorted or overlapping spans at %d: prev=%+v cur=%+v", i, spans[i-1], spans[i])
				}
			}

			// 1. Direct sanitize (both without and with trailing newline) + idempotency.
			directNoNL := SanitizeCollectorDiagnostics(tc.raw, nil, nil)
			assertOutput(t, "direct(no-nl)", directNoNL, tc.mustNotContain, tc.mustContain)
			if idem := SanitizeCollectorDiagnostics(directNoNL, nil, nil); idem != directNoNL {
				t.Fatalf("direct(no-nl) not idempotent:\n  pass1=%q\n  pass2=%q", directNoNL, idem)
			}

			directNL := SanitizeCollectorDiagnostics(tc.raw+"\n", nil, nil)
			assertOutput(t, "direct(nl)", directNL, tc.mustNotContain, tc.mustContain)
			if idem := SanitizeCollectorDiagnostics(directNL, nil, nil); idem != directNL {
				t.Fatalf("direct(nl) not idempotent:\n  pass1=%q\n  pass2=%q", directNL, idem)
			}

			// 2. Streaming BoundedDiagBuffer with trailing newline (single + chunked).
			var bufNL BoundedDiagBuffer
			_, _ = bufNL.Write([]byte(tc.raw + "\n"))
			assertOutput(t, "streamed(nl)", ReadCollectorDiag(&bufNL), tc.mustNotContain, tc.mustContain)

			var bufChunked BoundedDiagBuffer
			writeDiagBoundaryChunks(t, &bufChunked, tc.raw+"\n", 7)
			assertOutput(t, "streamed(chunked-nl)", ReadCollectorDiag(&bufChunked), tc.mustNotContain, tc.mustContain)

			// 3. Pending final diagnostic line without trailing newline (collector exit error path).
			var bufPending BoundedDiagBuffer
			_, _ = bufPending.Write([]byte("startup ok\n" + tc.raw))
			assertOutput(t, "streamed(pending-no-nl)", ReadCollectorDiag(&bufPending), tc.mustNotContain, tc.mustContain)

			stdoutDiag, stderrDiag := NewCollectorDiagBuffers()
			_, _ = stdoutDiag.Write([]byte("collector starting\n"))
			_, _ = stderrDiag.Write([]byte(tc.raw))
			combined := ReadCollectorDiag(&CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag})
			assertOutput(t, "combined(pending-no-nl)", combined, tc.mustNotContain, tc.mustContain)
		})
	}
}

func TestColonHTTPAuthJSONContainerDeferredMaskLargeLineSanity(t *testing.T) {
	const reps = 400
	line := `x-api-key: [` + strings.Repeat(`{"msg":"rejected X-Api-Key: SECRET_A","key":"X-Api-Key: SECRET_B"}, `, reps) + `{"value":"SECRET_TAIL"}]`
	spans := collectColonHTTPAuthSchemeSpansInLine(line, 0, nil)
	if wantMin := 2*reps + 1; len(spans) != wantMin {
		t.Fatalf("expected %d sorted non-overlapping spans, got %d", wantMin, len(spans))
	}
	for i := 1; i < len(spans); i++ {
		if spans[i].start < spans[i-1].end {
			t.Fatalf("unsorted or overlapping spans at %d: prev=%+v cur=%+v", i, spans[i-1], spans[i])
		}
	}
	got := SanitizeCollectorDiagnostics(line, nil, nil)
	for _, secret := range []string{"SECRET_A", "SECRET_B", "SECRET_TAIL"} {
		if strings.Contains(got, secret) {
			t.Fatalf("large deferred-mask container leaked %q", secret)
		}
	}
	if idem := SanitizeCollectorDiagnostics(got, nil, nil); idem != got {
		t.Fatalf("large deferred-mask container output not idempotent")
	}
}

func TestColonHTTPAuthJSONContainerNestedWrapperKeys(t *testing.T) {
	assertOutput := func(t *testing.T, label, got string, mustNotContain, mustContain []string) {
		t.Helper()
		for _, secret := range mustNotContain {
			if strings.Contains(got, secret) {
				t.Fatalf("%s leaked %q in %q", label, secret, got)
			}
		}
		for _, want := range mustContain {
			if !strings.Contains(got, want) {
				t.Fatalf("%s missing expected %q in %q", label, want, got)
			}
		}
	}

	assertSortedSpans := func(t *testing.T, raw string) {
		t.Helper()
		spans := collectColonHTTPAuthSchemeSpansInLine(raw, 0, nil)
		for i := 1; i < len(spans); i++ {
			if spans[i].start < spans[i-1].end {
				t.Fatalf("unsorted or overlapping spans at %d: prev=%+v cur=%+v", i, spans[i-1], spans[i])
			}
		}
	}

	// 1. All 3 Issue #878 payload shapes across headers, JSON-escaped, logfmt,
	// streaming BoundedDiagBuffer (nl, 7B chunked, pending no-nl), and CombinedCollectorDiag.
	corePayloads := []struct {
		name           string
		payload        string
		wantPlain      string
		wantEscapedSub string
	}{
		{
			name:           "object_keys_array_wrapper",
			payload:        `{"keys":[{"value":"sample"}]}`,
			wantPlain:      `{"keys":[{"value":"[REDACTED]"}]}`,
			wantEscapedSub: `{\"keys\":[{\"value\":\"[REDACTED]\"}]}`,
		},
		{
			name:           "array_object_data_wrapper",
			payload:        `[{"data":{"value":"sample"}}]`,
			wantPlain:      `[{"data":{"value":"[REDACTED]"}}]`,
			wantEscapedSub: `[{\"data\":{\"value\":\"[REDACTED]\"}}]`,
		},
		{
			name:           "array_object_value_string_array",
			payload:        `[{"value":["sample"]}]`,
			wantPlain:      `[{"value":["[REDACTED]"]}]`,
			wantEscapedSub: `[{\"value\":[\"[REDACTED]\"]}]`,
		},
	}
	headers := []string{"X-Api-Key", "x-goog-api-key", "x-goog-iap-jwt-assertion"}

	for _, cp := range corePayloads {
		for _, hdr := range headers {
			t.Run(cp.name+"/"+hdr, func(t *testing.T) {
				plain := hdr + ": " + cp.payload
				wantPlain := hdr + ": " + cp.wantPlain
				assertSortedSpans(t, plain)

				gotNoNL := SanitizeCollectorDiagnostics(plain, nil, nil)
				if gotNoNL != wantPlain {
					t.Fatalf("plain(no-nl) = %q, want %q", gotNoNL, wantPlain)
				}
				if idem := SanitizeCollectorDiagnostics(gotNoNL, nil, nil); idem != gotNoNL {
					t.Fatalf("plain(no-nl) not idempotent:\n  pass1=%q\n  pass2=%q", gotNoNL, idem)
				}

				gotNL := SanitizeCollectorDiagnostics(plain+"\n", nil, nil)
				if gotNL != wantPlain+"\n" {
					t.Fatalf("plain(nl) = %q, want %q", gotNL, wantPlain+"\n")
				}

				// JSON-escaped message inside multi-field JSON object (with apostrophe neighbor).
				msgBytes, err := json.Marshal(plain)
				if err != nil {
					t.Fatalf("marshal msg: %v", err)
				}
				jsonLine := `{"msg":` + string(msgBytes) + `,"component":"bq","note":"it's ok"}`
				assertSortedSpans(t, jsonLine)
				gotJSON := SanitizeCollectorDiagnostics(jsonLine, nil, nil)
				assertOutput(t, "json-escaped", gotJSON, []string{"sample"}, []string{cp.wantEscapedSub, `"component":"bq"`, `"note":"it's ok"`})
				if !json.Valid([]byte(gotJSON)) {
					t.Fatalf("json-escaped output is invalid JSON: %q", gotJSON)
				}
				if idem := SanitizeCollectorDiagnostics(gotJSON, nil, nil); idem != gotJSON {
					t.Fatalf("json-escaped not idempotent:\n  pass1=%q\n  pass2=%q", gotJSON, idem)
				}

				// Logfmt outer-quoted message.
				logfmtLine := `level=warn msg=` + string(msgBytes) + ` component=bq`
				assertSortedSpans(t, logfmtLine)
				gotLogfmt := SanitizeCollectorDiagnostics(logfmtLine, nil, nil)
				assertOutput(t, "logfmt", gotLogfmt, []string{"sample"}, []string{cp.wantEscapedSub, `component=bq`})
				if idem := SanitizeCollectorDiagnostics(gotLogfmt, nil, nil); idem != gotLogfmt {
					t.Fatalf("logfmt not idempotent:\n  pass1=%q\n  pass2=%q", gotLogfmt, idem)
				}

				// Streaming BoundedDiagBuffer: nl, 7B chunked, pending final line without nl.
				var bufNL BoundedDiagBuffer
				_, _ = bufNL.Write([]byte(plain + "\n"))
				assertOutput(t, "streamed(nl)", ReadCollectorDiag(&bufNL), []string{"sample"}, []string{wantPlain})

				var bufChunked BoundedDiagBuffer
				writeDiagBoundaryChunks(t, &bufChunked, plain+"\n", 7)
				assertOutput(t, "streamed(chunked-nl)", ReadCollectorDiag(&bufChunked), []string{"sample"}, []string{wantPlain})

				var bufPending BoundedDiagBuffer
				_, _ = bufPending.Write([]byte("startup ok\n" + plain))
				assertOutput(t, "streamed(pending-no-nl)", ReadCollectorDiag(&bufPending), []string{"sample"}, []string{wantPlain})

				stdoutDiag, stderrDiag := NewCollectorDiagBuffers()
				_, _ = stdoutDiag.Write([]byte("collector starting\n"))
				_, _ = stderrDiag.Write([]byte(plain))
				combined := ReadCollectorDiag(&CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag})
				assertOutput(t, "combined(pending-no-nl)", combined, []string{"sample"}, []string{wantPlain})
			})
		}
	}

	// 2. Aliases, deep nesting, non-over-redaction boundaries, embedded headers,
	// depth 8 vs 9, malformed/trailing tokens, and non-direct headers.
	edgeCases := []struct {
		name           string
		raw            string
		mustNotContain []string
		mustContain    []string
		checkJSON      bool
	}{
		{
			name:           "wrapper_key_aliases_and_case_nested_under_keys",
			raw:            `X-Api-Key: {"keys":[{"val":"SEC_VAL"},{"key":"SEC_KEY"},{"raw":"SEC_RAW"},{"VALUE":"SEC_UPPER"}]}`,
			mustNotContain: []string{"SEC_VAL", "SEC_KEY", "SEC_RAW", "SEC_UPPER"},
			mustContain:    []string{`{"keys":[{"val":"[REDACTED]"},{"key":"[REDACTED]"},{"raw":"[REDACTED]"},{"VALUE":"[REDACTED]"}]}`},
		},
		{
			name:           "multi_level_nested_objects",
			raw:            `X-Api-Key: {"a":{"b":{"c":{"value":"SEC_DEEP_OBJ"}}}}`,
			mustNotContain: []string{"SEC_DEEP_OBJ"},
			mustContain:    []string{`{"a":{"b":{"c":{"value":"[REDACTED]"}}}}`},
		},
		{
			name:           "nested_arrays_under_object_key_containing_wrapper_object",
			raw:            `X-Api-Key: {"keys":[[{"value":"SEC_ARR_ARR_OBJ"}]]}`,
			mustNotContain: []string{"SEC_ARR_ARR_OBJ"},
			mustContain:    []string{`{"keys":[[{"value":"[REDACTED]"}]]}`},
		},
		{
			name:           "nested_arrays_under_wrapper_key_value",
			raw:            `X-Api-Key: {"value":[["SEC_NESTED_WRAPPER_ARR_1","SEC_NESTED_WRAPPER_ARR_2"]]}`,
			mustNotContain: []string{"SEC_NESTED_WRAPPER_ARR_1", "SEC_NESTED_WRAPPER_ARR_2"},
			mustContain:    []string{`{"value":[["[REDACTED]","[REDACTED]"]]}`},
		},
		{
			name:           "top_array_wrapper_key_nested_array_and_mixed_object",
			raw:            `X-Api-Key: [{"value":[["SEC_WRAP_ARR"],{"raw":"SEC_WRAP_RAW","note":"benign_note"}]}]`,
			mustNotContain: []string{"SEC_WRAP_ARR", "SEC_WRAP_RAW"},
			mustContain:    []string{`[{"value":[["[REDACTED]"],{"raw":"[REDACTED]","note":"benign_note"}]}]`},
		},
		{
			name:           "wrapper_key_object_preserves_benign_fields_and_redacts_inner_wrapper",
			raw:            `X-Api-Key: {"value":{"value":"SEC_INNER_WRAP","healthy":true,"status":"ok"}}`,
			mustNotContain: []string{"SEC_INNER_WRAP"},
			mustContain:    []string{`{"value":{"value":"[REDACTED]","healthy":true,"status":"ok"}}`},
		},
		{
			name:        "wrapper_key_holding_only_benign_object_preserved",
			raw:         `X-Api-Key: {"value":{"healthy":true,"status":"ok"}}`,
			mustContain: []string{`X-Api-Key: {"value":{"healthy":true,"status":"ok"}}`},
		},
		{
			name:           "non_wrapper_string_array_sibling_not_overredacted",
			raw:            `X-Api-Key: {"tags":["prod-us","healthy"],"keys":[{"value":"SEC_NON_OVER"}]}`,
			mustNotContain: []string{"SEC_NON_OVER"},
			mustContain:    []string{`"tags":["prod-us","healthy"]`, `"keys":[{"value":"[REDACTED]"}]`},
		},
		{
			name:           "mixed_non_wrapper_array_preserves_strings_and_redacts_object_wrapper",
			raw:            `X-Api-Key: {"tags":["prod-us",{"value":"SEC_MIXED_ARR"}],"errors":["timeout","retry"]}`,
			mustNotContain: []string{"SEC_MIXED_ARR"},
			mustContain:    []string{`"tags":["prod-us",{"value":"[REDACTED]"}]`, `"errors":["timeout","retry"]`},
		},
		{
			name:           "nested_non_wrapper_string_array_under_keys_not_overredacted",
			raw:            `X-Api-Key: {"keys":[["benign-tag-1","benign-tag-2"],{"value":"SEC_NESTED_NONWRAP"}]}`,
			mustNotContain: []string{"SEC_NESTED_NONWRAP"},
			mustContain:    []string{`["benign-tag-1","benign-tag-2"]`, `{"value":"[REDACTED]"}`},
		},
		{
			name:           "top_array_object_non_wrapper_tags_preserved_while_nested_data_redacted",
			raw:            `X-Api-Key: [{"tags":["prod-us","healthy"],"data":{"value":"SEC_IN_ARR_OBJ","note":"ok"}}]`,
			mustNotContain: []string{"SEC_IN_ARR_OBJ"},
			mustContain:    []string{`"tags":["prod-us","healthy"]`, `"data":{"value":"[REDACTED]","note":"ok"}`},
		},
		{
			name:        "benign_nested_diagnostic_object_preserved",
			raw:         `X-Api-Key: {"data":{"healthy":true,"request_id":"req-123"}}`,
			mustContain: []string{`X-Api-Key: {"data":{"healthy":true,"request_id":"req-123"}}`},
		},
		{
			name:           "embedded_header_in_msg_and_nested_keys_wrapper",
			raw:            `X-Api-Key: {"msg":"rejected X-Api-Key: SEC_MSG","keys":[{"value":"SEC_KEYS"}]}`,
			mustNotContain: []string{"SEC_MSG", "SEC_KEYS"},
			mustContain:    []string{`"msg":"rejected X-Api-Key: [REDACTED]"`, `"keys":[{"value":"[REDACTED]"}]`},
		},
		{
			name:           "embedded_header_in_non_wrapper_array_element_and_nested_keys_wrapper",
			raw:            `X-Api-Key: {"tags":["rejected X-Api-Key: SEC_TAG","healthy"],"keys":[{"value":"SEC_KEYS"}]}`,
			mustNotContain: []string{"SEC_TAG", "SEC_KEYS"},
			mustContain:    []string{`"tags":["rejected X-Api-Key: [REDACTED]","healthy"]`, `"keys":[{"value":"[REDACTED]"}]`},
		},
		{
			name:           "nested_wrapper_value_with_unclosed_str_preserves_siblings",
			raw:            `X-Api-Key: {"keys":[{"value":"X-Api-Key: Str(SEC_WRAP","healthy":true,"status":"ok"}]}`,
			mustNotContain: []string{"SEC_WRAP"},
			mustContain:    []string{`"value":"[REDACTED]"`, `"healthy":true`, `"status":"ok"`},
		},
		{
			name:           "object_nesting_depth_8_redacted",
			raw:            `X-Api-Key: {"k1":{"k2":{"k3":{"k4":{"k5":{"k6":{"k7":{"k8":{"value":"SEC_D8"}}}}}}}}}`,
			mustNotContain: []string{"SEC_D8"},
			mustContain:    []string{`"value":"[REDACTED]"`},
		},
		{
			name:        "object_nesting_depth_9_respects_depth_cap",
			raw:         `X-Api-Key: {"k1":{"k2":{"k3":{"k4":{"k5":{"k6":{"k7":{"k8":{"k9":{"value":"SEC_D9"}}}}}}}}}}`,
			mustContain: []string{`"value":"SEC_D9"`},
		},
		{
			name:        "already_redacted_nested_wrappers_unchanged",
			raw:         `X-Api-Key: {"keys":[{"value":"[REDACTED]"},{"raw":"[REDACTED_PRIVATE_KEY]"}]}`,
			mustContain: []string{`X-Api-Key: {"keys":[{"value":"[REDACTED]"},{"raw":"[REDACTED_PRIVATE_KEY]"}]}`},
		},
		{
			name:        "non_direct_authorization_header_does_not_redact_nested_wrapper",
			raw:         `Authorization: {"keys":[{"value":"benign_non_direct"}]}`,
			mustContain: []string{`Authorization: {"keys":[{"value":"benign_non_direct"}]}`},
		},
		{
			name:           "trailing_secret_after_nested_wrapper_container",
			raw:            `X-Api-Key: {"keys":[{"value":"SEC_IN"}]}, TRAILING_SEC`,
			mustNotContain: []string{"SEC_IN", "TRAILING_SEC"},
			mustContain:    []string{`{"keys":[{"value":"[REDACTED]"}]}, [REDACTED]`},
		},
		{
			name:           "trailing_logfmt_after_nested_wrapper_container_preserved",
			raw:            `X-Api-Key: {"keys":[{"value":"SEC_IN"}]}, component=bq`,
			mustNotContain: []string{"SEC_IN"},
			mustContain:    []string{`{"keys":[{"value":"[REDACTED]"}]}, component=bq`},
		},
		{
			name:           "malformed_unclosed_nested_wrapper_container_still_redacts",
			raw:            `X-Api-Key: {"keys":[{"value":"SEC_MALFORMED"}`,
			mustNotContain: []string{"SEC_MALFORMED"},
			mustContain:    []string{`[REDACTED]`},
		},
		{
			name:           "indented_multi_field_json_doc_preserves_structure_and_neighbors",
			raw:            "{\n  \"service\": \"bq-otel\",\n  \"note\": \"it's ok\",\n  \"tags\": [\"prod-us\", \"healthy\"],\n  \"msg\": \"X-Api-Key: {\\\"tags\\\":[\\\"prod-us\\\"],\\\"keys\\\":[{\\\"value\\\":\\\"SEC_IND\\\"}]}\"\n}",
			mustNotContain: []string{"SEC_IND"},
			mustContain:    []string{`"service": "bq-otel"`, `"note": "it's ok"`, `"tags": ["prod-us", "healthy"]`, `\"tags\":[\"prod-us\"]`, `\"value\":\"[REDACTED]\"`},
			checkJSON:      true,
		},
	}

	for _, tc := range edgeCases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(tc.raw, "\n") {
				assertSortedSpans(t, tc.raw)
			}
			got := SanitizeCollectorDiagnostics(tc.raw, nil, nil)
			assertOutput(t, tc.name, got, tc.mustNotContain, tc.mustContain)
			if tc.checkJSON && !json.Valid([]byte(got)) {
				t.Fatalf("%s produced invalid JSON: %q", tc.name, got)
			}
			if idem := SanitizeCollectorDiagnostics(got, nil, nil); idem != got {
				t.Fatalf("%s not idempotent:\n  pass1=%q\n  pass2=%q", tc.name, got, idem)
			}
		})
	}
}

func TestColonHTTPAuthJSONContainerNestedWrapperLinearScaling(t *testing.T) {
	var totalScanBytes atomic.Int64
	prevHook := testColonHTTPAuthJSONScanBytesHook
	testColonHTTPAuthJSONScanBytesHook = func(n int) {
		totalScanBytes.Add(int64(n))
	}
	t.Cleanup(func() {
		testColonHTTPAuthJSONScanBytesHook = prevHook
	})

	measure := func(line string) (string, int64) {
		totalScanBytes.Store(0)
		got := SanitizeCollectorDiagnostics(line, nil, nil)
		return got, totalScanBytes.Load()
	}

	builders := []struct {
		name string
		make func(n int) string
	}{
		{
			name: "wide_keys_array_of_wrappers",
			make: func(n int) string {
				return `X-Api-Key: {"tags":["prod-us","healthy"],"keys":[` +
					strings.Repeat(`{"value":"SEC_WIDE","note":"ok"},`, n) +
					`{"value":"SEC_TAIL"}]}`
			},
		},
		{
			name: "depth_8_nested_keys_container",
			make: func(n int) string {
				return `X-Api-Key: {"k1":{"k2":{"k3":{"k4":{"k5":{"k6":{"k7":[` +
					strings.Repeat(`{"value":"SEC_DEEP","note":"ok"},`, n) +
					`{"value":"SEC_TAIL"}]}}}}}}}`
			},
		},
		{
			name: "top_array_nested_data_and_value_arrays",
			make: func(n int) string {
				return `X-Api-Key: [` +
					strings.Repeat(`{"tags":["prod-us"],"data":{"value":["SEC_ARR_1","SEC_ARR_2"]}},`, n) +
					`{"data":{"value":"SEC_TAIL"}}]`
			},
		},
	}

	for _, b := range builders {
		t.Run(b.name, func(t *testing.T) {
			smallLine := b.make(250)
			largeLine := b.make(2000)

			gotSmall, scanSmall := measure(smallLine)
			gotLarge, scanLarge := measure(largeLine)

			for _, sec := range []string{"SEC_WIDE", "SEC_DEEP", "SEC_ARR_1", "SEC_ARR_2", "SEC_TAIL"} {
				if strings.Contains(gotSmall, sec) || strings.Contains(gotLarge, sec) {
					t.Fatalf("%s leaked %q", b.name, sec)
				}
			}
			if strings.Contains(smallLine, `"prod-us"`) && (!strings.Contains(gotSmall, `"prod-us"`) || !strings.Contains(gotLarge, `"prod-us"`)) {
				t.Fatalf("%s over-redacted benign tags array", b.name)
			}
			if !json.Valid([]byte(strings.TrimPrefix(gotLarge, "X-Api-Key: "))) {
				t.Fatalf("%s produced invalid JSON container", b.name)
			}
			if scanSmall <= 0 || scanLarge <= 0 {
				t.Fatalf("%s expected positive scanBytes, got small=%d large=%d", b.name, scanSmall, scanLarge)
			}
			ratio := float64(scanLarge) / float64(scanSmall)
			sizeRatio := float64(len(largeLine)) / float64(len(smallLine))
			if ratio > sizeRatio*1.15 {
				t.Fatalf("%s super-linear scanBytes: small=%d (len=%d) large=%d (len=%d) ratio=%.2fx sizeRatio=%.2fx",
					b.name, scanSmall, len(smallLine), scanLarge, len(largeLine), ratio, sizeRatio)
			}
		})
	}
}
