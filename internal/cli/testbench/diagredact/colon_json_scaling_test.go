// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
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

func TestColonHTTPAuthEscapedJSONContainerDelimiterPreservation(t *testing.T) {
	// Extract the escaped JSON payload inside `msg="x-api-key: ..."` and verify
	// that unquoting the logfmt msg string yields valid JSON.
	assertValidLogfmtEscapedJSON := func(t *testing.T, label, got string) {
		t.Helper()
		const prefix = `msg="x-api-key: `
		if !strings.HasPrefix(got, prefix) || !strings.HasSuffix(got, `"`) {
			t.Fatalf("%s unexpected outer framing: %q", label, got)
		}
		quotedMsg := got[len("msg="):]
		unquotedMsg, err := strconv.Unquote(quotedMsg)
		if err != nil {
			t.Fatalf("%s msg string is not valid quoted string (%v): %q", label, err, got)
		}
		payload := strings.TrimPrefix(unquotedMsg, "x-api-key: ")
		if !json.Valid([]byte(payload)) {
			t.Fatalf("%s unescaped JSON payload is invalid: %q (from %q)", label, payload, got)
		}
	}

	cases := []struct {
		name           string
		raw            string
		want           string
		checkLogfmtMsg bool
		checkPlainJSON bool
		mustNotContain []string
	}{
		{
			name:           "escaped_object_inner_empty_object_before_dot_key",
			raw:            `msg="x-api-key: {\"msg\": \"x-api-key: {}\", \".x\": \"ok\", \"key\": \"SECRET\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-api-key: {}\", \".x\": \"ok\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SECRET"},
		},
		{
			name:           "escaped_array_inner_empty_object_before_dot_key",
			raw:            `msg="x-api-key: [{\"msg\": \"x-api-key: {}\", \".x\": \"ok\", \"key\": \"SECRET\"}]"`,
			want:           `msg="x-api-key: [{\"msg\": \"x-api-key: {}\", \".x\": \"ok\", \"key\": \"[REDACTED]\"}]"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SECRET"},
		},
		{
			name:           "escaped_array_spaced_inner_empty_object_before_empty_key",
			raw:            `msg="x-api-key: [ { \"msg\": \"x-api-key: {}\" }, { \"\": \"ok\" }, { \"key\": \"SECRET\" } ]"`,
			want:           `msg="x-api-key: [ { \"msg\": \"x-api-key: {}\" }, { \"\": \"ok\" }, { \"key\": \"[REDACTED]\" } ]"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SECRET"},
		},
		{
			name:           "escaped_object_inner_empty_array_before_dot_key",
			raw:            `msg="x-api-key: {\"msg\": \"x-api-key: []\", \".x\": \"ok\", \"key\": \"SECRET\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-api-key: []\", \".x\": \"ok\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SECRET"},
		},
		{
			name:           "escaped_object_inner_spaces_before_escaped_quote",
			raw:            `msg="x-api-key: {\"msg\": \"x-api-key: {}   \", \".x\": \"ok\", \"key\": \"SECRET\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-api-key: {}   \", \".x\": \"ok\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SECRET"},
		},
		{
			name: "in_quote_tab_and_cr_before_closing_quote_not_redacted",
			raw:  "msg=\"x-api-key: {}\t\r\"",
			want: "msg=\"x-api-key: {}\t\r\"",
		},
		{
			name:           "escaped_object_inner_trailing_comma_secret_still_redacted",
			raw:            `msg="x-api-key: {\"msg\": \"x-api-key: {}, SECRET1\", \"key\": \"SECRET2\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-api-key: {}, [REDACTED]\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SECRET1", "SECRET2"},
		},
		{
			name:           "escaped_object_nested_triple_backslash_escaped_quote_before_dot_key",
			raw:            `msg="x-api-key: {\"msg\": \"inner \\\"x-api-key: {}\\\", \\\".x\\\": \\\"ok\\\"\", \"key\": \"SECRET\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"inner \\\"x-api-key: {}\\\", \\\".x\\\": \\\"ok\\\"\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SECRET"},
		},
		{
			name:           "plain_json_inner_even_backslashes_before_raw_quote",
			raw:            `{"msg": "x-api-key: {}\\", ".x": "ok", "key": "SECRET"}`,
			want:           `{"msg": "x-api-key: {}\\", ".x": "ok", "key": "SECRET"}`,
			checkPlainJSON: true,
		},
		{
			name:           "opening_escaped_quote_secret_after_container_plain_json",
			raw:            `{"msg": "x-api-key: {} \"SEC_T08\"", "ok": "BENIGN_08"}`,
			want:           `{"msg": "x-api-key: {} [REDACTED]", "ok": "BENIGN_08"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_T08"},
		},
		{
			name:           "opening_escaped_quote_secret_after_container_logfmt",
			raw:            `msg="x-api-key: {} \"SEC_T09\"" component=bq`,
			want:           `msg="x-api-key: {} [REDACTED]" component=bq`,
			mustNotContain: []string{"SEC_T09"},
		},
		{
			name:           "opening_escaped_quote_secret_after_array_container",
			raw:            `{"msg": "x-api-key: [\"SEC_T10A\"] \"SEC_T10B\"", "ok": "BENIGN_10"}`,
			want:           `{"msg": "x-api-key: [\"[REDACTED]\"] [REDACTED]", "ok": "BENIGN_10"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_T10A", "SEC_T10B"},
		},
		{
			name:           "opening_escaped_quote_secret_inside_outer_x_api_key_container",
			raw:            `x-api-key: {"pre": "grep 'token=ok' f", "msg": "x-api-key: {} \"SEC_IN_DQ\"", "next": "BENIGN_SIB", "key": "SEC_OUTER_KEY"}`,
			want:           `x-api-key: {"pre": "grep 'token=ok' f", "msg": "x-api-key: {} [REDACTED]", "next": "BENIGN_SIB", "key": "[REDACTED]"}`,
			mustNotContain: []string{"SEC_IN_DQ", "SEC_OUTER_KEY"},
		},
		{
			name:           "opening_escaped_quote_leading_space_secret_after_container",
			raw:            `{"msg": "x-api-key: {} \" SEC_LEAD_SPACE\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: {} [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_LEAD_SPACE"},
		},
		{
			name:           "opening_escaped_quote_comma_prefixed_secret_still_redacted",
			raw:            `{"msg": "x-goog-iap-jwt-assertion: \", eyJhbGciOiJFUzI1NiJ9.e30.sig\""}`,
			want:           `{"msg": "x-goog-iap-jwt-assertion: [REDACTED]"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"eyJhbGciOiJFUzI1NiJ9"},
		},
		{
			name:           "empty_escaped_quoted_token_then_comma_secret_still_redacted",
			raw:            `msg="x-api-key: \"\", SEC_AFTER_EMPTY_Q"`,
			want:           `msg="x-api-key: \"\", [REDACTED]"`,
			mustNotContain: []string{"SEC_AFTER_EMPTY_Q"},
		},
		{
			name:           "empty_inner_header_before_dot_sibling_key",
			raw:            `msg="x-api-key: {\"msg\": \"x-api-key: \", \".x\": \"BENIGN_DOT\", \"key\": \"SEC_T02\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-api-key: \", \".x\": \"BENIGN_DOT\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_T02"},
		},
		{
			name:           "empty_inner_header_spaced_array_before_empty_key",
			raw:            `msg="x-api-key: [ { \"msg\": \"x-api-key: \" }, { \"\": \"ok\" }, { \"key\": \"SEC_T04\" } ]"`,
			want:           `msg="x-api-key: [ { \"msg\": \"x-api-key: \" }, { \"\": \"ok\" }, { \"key\": \"[REDACTED]\" } ]"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_T04"},
		},
		{
			name:           "empty_inner_iap_header_before_dot_sibling_key",
			raw:            `msg="x-api-key: {\"msg\": \"x-goog-iap-jwt-assertion: \", \".x\": \"BENIGN_DOT\", \"key\": \"SEC_T15\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-goog-iap-jwt-assertion: \", \".x\": \"BENIGN_DOT\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_T15"},
		},
		{
			name:           "inner_container_trailing_comma_before_dot_sibling_key",
			raw:            `msg="x-api-key: {\"msg\": \"x-api-key: {},\", \".x\": \"BENIGN_DOT\", \"key\": \"SEC_T05\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-api-key: {},\", \".x\": \"BENIGN_DOT\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_T05"},
		},
		{
			name:           "inner_token_trailing_comma_before_dot_sibling_key",
			raw:            `msg="x-api-key: {\"msg\": \"x-api-key: SEC_IN06,\", \".x\": \"BENIGN_DOT\", \"key\": \"SEC_T06\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-api-key: [REDACTED],\", \".x\": \"BENIGN_DOT\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_IN06", "SEC_T06"},
		},
		{
			name:           "inner_empty_escaped_quote_trailing_comma_before_dot_sibling_key",
			raw:            `msg="x-api-key: {\"msg\": \"x-api-key: \\\"\\\",\", \".x\": \"BENIGN_DOT\", \"key\": \"SEC_T07\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-api-key: \\\"\\\",\", \".x\": \"BENIGN_DOT\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_T07"},
		},
		{
			name:           "inner_redacted_marker_trailing_comma_before_dot_sibling_key",
			raw:            `msg="x-api-key: {\"msg\": \"x-api-key: [REDACTED],\", \".x\": \"BENIGN_DOT\", \"key\": \"SEC_T17\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-api-key: [REDACTED],\", \".x\": \"BENIGN_DOT\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_T17"},
		},
		{
			name:           "standalone_escaped_json_empty_header_no_outer_x_api_key",
			raw:            `{"outer": "{\"msg\": \"x-api-key: \", \".x\": \"BENIGN_DOT\"}"}`,
			want:           `{"outer": "{\"msg\": \"x-api-key: \", \".x\": \"BENIGN_DOT\"}"}`,
			checkPlainJSON: true,
		},
		{
			name:           "escaped_json_array_of_strings_empty_header_before_dot_elem",
			raw:            `msg="x-api-key: {\"arr\": [\"x-api-key: \", \".x\"], \"key\": \"SEC_ARR\"}"`,
			want:           `msg="x-api-key: {\"arr\": [\"x-api-key: \", \".x\"], \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_ARR"},
		},
		{
			name:           "indented_escaped_json_empty_object_before_dot_sibling_key",
			raw:            `x-api-key: {"a_payload": "{\n  \"pre\": \"echo \\\"it's on\\\"\",\n  \"msg\": \"x-api-key: {}\",\n  \".x\": \"BENIGN_SIB_74\"\n}", "neighbor": "echo \"it's on\"", "key": "SEC_OUTER_K_74"}`,
			want:           `x-api-key: {"a_payload": "{\n  \"pre\": \"echo \\\"it's on\\\"\",\n  \"msg\": \"x-api-key: {}\",\n  \".x\": \"BENIGN_SIB_74\"\n}", "neighbor": "echo \"it's on\"", "key": "[REDACTED]"}`,
			mustNotContain: []string{"SEC_OUTER_K_74"},
		},
		{
			name:           "indented_escaped_json_depth2_before_dot_sibling_key",
			raw:            `msg="x-api-key: {\"a_payload\": \"{\\n  \\\"msg\\\": \\\"x-api-key: {}\\\",\\n  \\\".x\\\": \\\"BENIGN_D2\\\"\\n}\", \"key\": \"SEC_D2_INDENT\"}"`,
			want:           `msg="x-api-key: {\"a_payload\": \"{\\n  \\\"msg\\\": \\\"x-api-key: {}\\\",\\n  \\\".x\\\": \\\"BENIGN_D2\\\"\\n}\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_D2_INDENT"},
		},
		{
			name:           "indented_escaped_json_array_of_primitive_after_empty_object",
			raw:            `x-api-key: {"a_payload": "[\n  \"x-api-key: {}\",\n  42\n]", "key": "SEC_IND_PRIM"}`,
			want:           `x-api-key: {"a_payload": "[\n  \"x-api-key: {}\",\n  42\n]", "key": "[REDACTED]"}`,
			mustNotContain: []string{"SEC_IND_PRIM"},
		},
		{
			name:           "indented_escaped_json_array_primitive_before_escaped_nl_close",
			raw:            `x-api-key: {"a_payload": "[\n  \"x-api-key: {}\",\n  42\n  ,\n  \".BENIGN_AFTER_42\"\n]", "key": "SEC_IND_PRIM_NL"}`,
			want:           `x-api-key: {"a_payload": "[\n  \"x-api-key: {}\",\n  42\n  ,\n  \".BENIGN_AFTER_42\"\n]", "key": "[REDACTED]"}`,
			mustNotContain: []string{"SEC_IND_PRIM_NL"},
		},
		{
			name:           "long_511b_comma_prefixed_sibling_array_elem_preserved",
			raw:            `msg="x-api-key: {\"arr\": [\"x-api-key: {}\", \",BENIGN_LONG_` + strings.Repeat("x", 498) + `\"], \"key\": \"SEC_LK_ARR_511\"}"`,
			want:           `msg="x-api-key: {\"arr\": [\"x-api-key: {}\", \",BENIGN_LONG_` + strings.Repeat("x", 498) + `\"], \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_LK_ARR_511"},
		},
		{
			name:           "long_1024b_dot_prefixed_sibling_key_preserved",
			raw:            `msg="x-api-key: {\"msg\": \"x-api-key: {}\", \".BENIGN_KEY_` + strings.Repeat("k", 1012) + `\": \"ok\", \"key\": \"SEC_LK_KEY_1024\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-api-key: {}\", \".BENIGN_KEY_` + strings.Repeat("k", 1012) + `\": \"ok\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_LK_KEY_1024"},
		},
		{
			name:           "unclosed_deeper_escaped_quote_stops_at_shallower_enclosing_quote",
			raw:            `msg="x-api-key: {\"msg\": \"x-api-key: {} \\\"SEC_STRAY_D2_93\", \".x\": \"BENIGN_ST3\", \"key\": \"SEC_STRAY_K_93\"}"`,
			want:           `msg="x-api-key: {\"msg\": \"x-api-key: {} [REDACTED]\", \".x\": \"BENIGN_ST3\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_STRAY_D2_93", "SEC_STRAY_K_93"},
		},
		{
			name:           "escaped_quote_wrapping_inner_quoted_secret_plain_json",
			raw:            `{"msg":"x-api-key: \\\" \"SECRET_INNER_PLAIN\" \\\"","ok":"BENIGN_INNER_PLAIN"}`,
			want:           `{"msg":"x-api-key: [REDACTED]","ok":"BENIGN_INNER_PLAIN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_INNER_PLAIN"},
		},
		{
			name:           "escaped_quote_wrapping_adjacent_inner_quoted_secret_no_space",
			raw:            `{"msg":"x-api-key: \\\"\"SECRET_INNER_NOSPACE\"\\\"","ok":"BENIGN_INNER_NS"}`,
			want:           `{"msg":"x-api-key: [REDACTED]","ok":"BENIGN_INNER_NS"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_INNER_NOSPACE"},
		},
		{
			name:           "escaped_quote_wrapping_inner_quoted_secret_after_comma",
			raw:            `{"msg":"x-api-key: FIRST_SECRET_TOK, \\\" \"SECRET_INNER_COMMA\" \\\"","ok":"BENIGN_INNER_CM"}`,
			want:           `{"msg":"x-api-key: [REDACTED], [REDACTED]","ok":"BENIGN_INNER_CM"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"FIRST_SECRET_TOK", "SECRET_INNER_COMMA"},
		},
		{
			name:           "escaped_quote_wrapping_inner_quoted_secret_after_empty_object",
			raw:            `{"msg":"x-api-key: {} \\\" \"SECRET_INNER_OBJ\" \\\"","ok":"BENIGN_INNER_OBJ"}`,
			want:           `{"msg":"x-api-key: {} [REDACTED]","ok":"BENIGN_INNER_OBJ"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_INNER_OBJ"},
		},
		{
			name:           "logfmt_depth3_escaped_quote_wrapping_depth2_quoted_secret",
			raw:            `msg="x-api-key: {\"key\":\"SEC_OUTER_D3\",\"msg\":\"x-api-key: {} \\\\\\\" \\\"SECRET_INNER_D2\\\" \\\\\\\"\"}"`,
			want:           `msg="x-api-key: {\"key\":\"[REDACTED]\",\"msg\":\"x-api-key: {} [REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SEC_OUTER_D3", "SECRET_INNER_D2"},
		},
		{
			name:           "five_backslash_escaped_quote_wrapping_inner_quoted_secret",
			raw:            `{"msg":"x-api-key: \\\\\" \"SECRET_INNER_BS5\" \\\\\"","ok":"BENIGN_BS5_OPEN"}`,
			want:           `{"msg":"x-api-key: [REDACTED]","ok":"BENIGN_BS5_OPEN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_INNER_BS5"},
		},
		{
			name:           "five_backslash_quote_before_deeper_depth2_quote_not_closing",
			raw:            `{"msg":"x-api-key: \\\\\"\\\", \\\"SECRET_BS5_D2_NEST\\\": 1\\\\\"","ok":"BENIGN_BS5_D2"}`,
			want:           `{"msg":"x-api-key: [REDACTED]","ok":"BENIGN_BS5_D2"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_BS5_D2_NEST"},
		},
		{
			name:           "legitimate_bs11_to_bs1_nested_escaped_closing_quote_preserved",
			raw:            `msg="x-api-key: {\"inner\": \"\\\"x-api-key: {}\\\\\\\\\\\"\", \".x\": \"BENIGN_BS11\", \"key\": \"SECRET_BS11\"}"`,
			want:           `msg="x-api-key: {\"inner\": \"\\\"x-api-key: {}\\\\\\\\\\\"\", \".x\": \"BENIGN_BS11\", \"key\": \"[REDACTED]\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SECRET_BS11"},
		},
		{
			name:           "opening_depth1_quote_followed_by_depth2_sibling_key_still_redacted",
			raw:            `{"msg": "x-api-key: \", \\\"SECRET_DEPTH_MISMATCH_D2\\\": 1\"", "ok": "BENIGN_DM_D2"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN_DM_D2"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_DEPTH_MISMATCH_D2"},
		},
		{
			name:           "opening_depth2_quote_followed_by_non_mersenne_bs5_sibling_still_redacted",
			raw:            `{"msg": "x-api-key: \\\", \\\\\"SECRET_DEPTH_MISMATCH_BS5\\\\\": 1\\\"", "ok": "BENIGN_DM_BS5"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN_DM_BS5"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_DEPTH_MISMATCH_BS5"},
		},
		{
			name:           "opening_depth2_quote_followed_by_depth1_sibling_key_still_redacted",
			raw:            `{"msg": "x-api-key: \\\", \"SECRET_DEPTH_MISMATCH_D1\": 1\\\"", "ok": "BENIGN_DM_D1"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN_DM_D1"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_DEPTH_MISMATCH_D1"},
		},
		// Prefixed outer escaped-quoted tokens wrapping shallower inner quoted secrets.
		{
			name:           "prefixed_depth2_token_wrapping_inner_quoted_secret",
			raw:            `{"msg":"x-api-key: \\\"PREFIX \"SECRET_PREF_1\" \\\"","ok":"BENIGN_1"}`,
			want:           `{"msg":"x-api-key: [REDACTED]","ok":"BENIGN_1"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_PREF_1"},
		},
		{
			name:           "prefixed_depth2_token_kv_inner_quoted_secret",
			raw:            `{"msg":"x-api-key: \\\"tok=\"SECRET_PREF_2\"\\\"","ok":"BENIGN_2"}`,
			want:           `{"msg":"x-api-key: [REDACTED]","ok":"BENIGN_2"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_PREF_2"},
		},
		{
			name:           "prefixed_depth2_token_embedded_inner_quoted_secret",
			raw:            `{"msg":"x-api-key: \\\"a\"SECRET_PREF_3\"b\\\"","ok":"BENIGN_3"}`,
			want:           `{"msg":"x-api-key: [REDACTED]","ok":"BENIGN_3"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_PREF_3"},
		},
		{
			name:           "prefixed_depth2_token_after_empty_object_wrapping_inner_secret",
			raw:            `{"msg":"x-api-key: {} \\\"PREFIX \"SECRET_PREF_4\" \\\"","ok":"BENIGN_4"}`,
			want:           `{"msg":"x-api-key: {} [REDACTED]","ok":"BENIGN_4"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_PREF_4"},
		},
		{
			name:           "prefixed_five_backslash_token_wrapping_inner_quoted_secret",
			raw:            `{"msg":"x-api-key: \\\\\"PREFIX \"SECRET_PREF_5\" \\\\\"","ok":"BENIGN_5"}`,
			want:           `{"msg":"x-api-key: [REDACTED]","ok":"BENIGN_5"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_PREF_5"},
		},
		{
			name:           "unclosed_prefixed_depth2_token_wrapping_closed_inner_quoted_secret",
			raw:            `{"msg":"x-api-key: \\\"PREFIX \"SECRET_PREF_8\"","ok":"BENIGN_8"}`,
			want:           `{"msg":"x-api-key: [REDACTED]","ok":"BENIGN_8"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SECRET_PREF_8"},
		},
		{
			name:           "logfmt_json_prefixed_depth3_token_wrapping_depth2_quoted_secret",
			raw:            `msg="x-api-key: {\"msg\":\"x-api-key: \\\\\\\"PREFIX \\\"SECRET_PREF_12\\\" \\\\\\\"\",\"ok\":\"BENIGN_12\"}"`,
			want:           `msg="x-api-key: {\"msg\":\"x-api-key: [REDACTED]\",\"ok\":\"BENIGN_12\"}"`,
			checkLogfmtMsg: true,
			mustNotContain: []string{"SECRET_PREF_12"},
		},
		// Escaped-quote secrets starting with whitespace + ')' or ';'.
		{
			name:           "opening_quote_space_paren_secret_redacted",
			raw:            `{"msg": "x-api-key: \" )SEC_PW_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_PW_1"},
		},
		{
			name:           "opening_quote_space_semicolon_secret_redacted",
			raw:            `{"msg": "x-api-key: \" ;SEC_SW_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_SW_1"},
		},
		{
			name:           "opening_quote_tab_paren_secret_redacted",
			raw:            `{"msg": "x-api-key: \"\t)SEC_TP_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_TP_1"},
		},
		{
			name:           "opening_quote_after_empty_object_space_paren_secret_redacted",
			raw:            `{"msg": "x-api-key: {} \" )SEC_OP_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: {} [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_OP_1"},
		},
		{
			name:           "opening_quote_after_empty_object_space_semicolon_secret_redacted",
			raw:            `{"msg": "x-api-key: {} \" ;SEC_OS_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: {} [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_OS_1"},
		},
		{
			name:           "depth2_opening_quote_space_paren_secret_redacted",
			raw:            `{"outer":"{\"msg\": \"x-api-key: \\\" )SEC_D2P_1\\\"\", \"ok\": \"BENIGN\"}"}`,
			want:           `{"outer":"{\"msg\": \"x-api-key: [REDACTED]\", \"ok\": \"BENIGN\"}"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_D2P_1"},
		},
		{
			name:           "depth2_opening_quote_space_semicolon_secret_redacted",
			raw:            `{"outer":"{\"msg\": \"x-api-key: \\\" ;SEC_D2S_1\\\"\", \"ok\": \"BENIGN\"}"}`,
			want:           `{"outer":"{\"msg\": \"x-api-key: [REDACTED]\", \"ok\": \"BENIGN\"}"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_D2S_1"},
		},
		// Escaped-quote secrets starting with whitespace/newline + '}'/']' + punctuation.
		{
			name:           "opening_quote_space_brace_dash_secret_redacted",
			raw:            `{"msg": "x-api-key: \" }-SEC_BD_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_BD_1"},
		},
		{
			name:           "opening_quote_space_brace_colon_secret_redacted",
			raw:            `{"msg": "x-api-key: \" }:SEC_BC_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_BC_1"},
		},
		{
			name:           "opening_quote_space_bracket_slash_secret_redacted",
			raw:            `{"msg": "x-api-key: \" ]/SEC_BS_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_BS_1"},
		},
		{
			name:           "opening_quote_space_bracket_dot_secret_redacted",
			raw:            `{"msg": "x-api-key: \" ].SEC_BDOT_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_BDOT_1"},
		},
		{
			name:           "opening_quote_after_empty_object_space_brace_dash_secret_redacted",
			raw:            `{"msg": "x-api-key: {} \" }-SEC_OBD_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: {} [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_OBD_1"},
		},
		{
			name:           "opening_quote_escaped_nl_brace_dash_secret_redacted",
			raw:            `{"msg": "x-api-key: \"\n}-SEC_NLB_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_NLB_1"},
		},
		{
			name:           "opening_quote_escaped_nl_bracket_dash_secret_redacted",
			raw:            `{"msg": "x-api-key: \"\n]-SEC_NLK_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_NLK_1"},
		},
		{
			name:           "depth2_opening_quote_space_brace_dash_secret_redacted",
			raw:            `{"outer":"{\"msg\": \"x-api-key: \\\" }-SEC_D2B_1\\\"\", \"ok\": \"BENIGN\"}"}`,
			want:           `{"outer":"{\"msg\": \"x-api-key: [REDACTED]\", \"ok\": \"BENIGN\"}"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_D2B_1"},
		},
		// Escaped-quote secrets starting with ',' or ':' followed by JSON-like fragments.
		{
			name:           "opening_quote_colon_number_comma_secret_redacted",
			raw:            `{"msg": "x-api-key: \":123,SEC_CN_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_CN_1"},
		},
		{
			name:           "opening_quote_colon_bool_brace_secret_redacted",
			raw:            `{"msg": "x-api-key: \":true}SEC_CB_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_CB_1"},
		},
		{
			name:           "opening_quote_colon_null_comma_secret_redacted",
			raw:            `{"msg": "x-api-key: \":null,SEC_CL_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_CL_1"},
		},
		{
			name:           "opening_quote_comma_number_comma_secret_redacted",
			raw:            `{"msg": "x-api-key: \",123,SEC_MN_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_MN_1"},
		},
		{
			name:           "opening_quote_comma_bool_bracket_secret_redacted",
			raw:            `{"msg": "x-api-key: \",true]SEC_MB_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_MB_1"},
		},
		{
			name:           "opening_quote_comma_empty_object_secret_redacted",
			raw:            `{"msg": "x-api-key: \",{}SEC_MO_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_MO_1"},
		},
		{
			name:           "opening_quote_comma_empty_array_secret_redacted",
			raw:            `{"msg": "x-api-key: \",[]SEC_MA_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_MA_1"},
		},
		{
			name:           "opening_quote_comma_nested_bracket_secret_redacted",
			raw:            `{"msg": "x-api-key: \",[[SEC_MAA_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_MAA_1"},
		},
		{
			name:           "opening_quote_after_empty_object_comma_number_secret_redacted",
			raw:            `{"msg": "x-api-key: {} \",123,SEC_OMN_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: {} [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_OMN_1"},
		},
		{
			name:           "opening_quote_after_empty_object_colon_number_secret_redacted",
			raw:            `{"msg": "x-api-key: {} \":123,SEC_OCN_1\"", "ok": "BENIGN"}`,
			want:           `{"msg": "x-api-key: {} [REDACTED]", "ok": "BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_OCN_1"},
		},
		{
			name:           "depth2_opening_quote_comma_number_secret_redacted",
			raw:            `{"outer":"{\"msg\": \"x-api-key: \\\",123,SEC_D2MN_1\\\"\", \"ok\": \"BENIGN\"}"}`,
			want:           `{"outer":"{\"msg\": \"x-api-key: [REDACTED]\", \"ok\": \"BENIGN\"}"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_D2MN_1"},
		},
		{
			name:           "depth2_opening_quote_comma_empty_object_secret_redacted",
			raw:            `{"outer":"{\"msg\": \"x-api-key: \\\",{}SEC_D2MO_1\\\"\", \"ok\": \"BENIGN\"}"}`,
			want:           `{"outer":"{\"msg\": \"x-api-key: [REDACTED]\", \"ok\": \"BENIGN\"}"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_D2MO_1"},
		},
		// Same-depth (active enclosing escaped quote open) defense-in-depth checks.
		{
			name:           "same_depth_mismatched_depth2_sibling_still_redacted",
			raw:            `msg="prefix \" x-api-key: \", \\\"SEC_SD_DM_D2\\\": 1\""`,
			want:           `msg="prefix \" x-api-key: [REDACTED]"`,
			mustNotContain: []string{"SEC_SD_DM_D2"},
		},
		{
			name:           "same_depth_mismatched_bs5_sibling_still_redacted",
			raw:            `msg="prefix \" inner \\\" x-api-key: \\\", \\\\\"SEC_SD_DM_BS5\\\\\": 1\\\""`,
			want:           `msg="prefix \" inner \\\" x-api-key: [REDACTED]"`,
			mustNotContain: []string{"SEC_SD_DM_BS5"},
		},
		{
			name:           "same_depth_space_paren_secret_still_redacted",
			raw:            `msg="prefix \" x-api-key: \" )SEC_SD_PAREN\""`,
			want:           `msg="prefix \" x-api-key: [REDACTED]"`,
			mustNotContain: []string{"SEC_SD_PAREN"},
		},
		{
			name:           "same_depth_space_brace_dash_secret_still_redacted",
			raw:            `msg="prefix \" x-api-key: \" }-SEC_SD_BRACE\""`,
			want:           `msg="prefix \" x-api-key: [REDACTED]"`,
			mustNotContain: []string{"SEC_SD_BRACE"},
		},
		{
			name:           "same_depth_comma_number_trailing_secret_still_redacted",
			raw:            `msg="prefix \" x-api-key: \",123,SEC_SD_PRIM\""`,
			want:           `msg="prefix \" x-api-key: [REDACTED]"`,
			mustNotContain: []string{"SEC_SD_PRIM"},
		},
		{
			name:           "same_depth_comma_empty_object_trailing_secret_still_redacted",
			raw:            `msg="prefix \" x-api-key: \",{}SEC_SD_OBJ\""`,
			want:           `msg="prefix \" x-api-key: [REDACTED]"`,
			mustNotContain: []string{"SEC_SD_OBJ"},
		},
		{
			name:           "same_depth_comma_nested_bracket_trailing_secret_still_redacted",
			raw:            `msg="prefix \" x-api-key: \",[[SEC_SD_ARR\""`,
			want:           `msg="prefix \" x-api-key: [REDACTED]"`,
			mustNotContain: []string{"SEC_SD_ARR"},
		},
		{
			name:           "same_depth_five_backslash_before_deeper_quote_still_redacted",
			raw:            `msg="prefix \" x-api-key: \\\\\"\\\", \\\"SEC_SD_BS5_D2\\\": 1\\\\\""`,
			want:           `msg="prefix \" x-api-key: [REDACTED]"`,
			mustNotContain: []string{"SEC_SD_BS5_D2"},
		},
		{
			name:           "same_depth_three_backslash_wrapping_inner_quoted_secret_redacted",
			raw:            `msg="prefix \" inner \\\" x-api-key: \\\" \"SEC_SD_INNER\" \\\""`,
			want:           `msg="prefix \" inner \\\" x-api-key: [REDACTED]"`,
			mustNotContain: []string{"SEC_SD_INNER"},
		},
		{
			name:           "malformed_nested_object_semicolon_instead_of_colon_still_redacted",
			raw:            `{"m":"\"x-api-key: \":{\"k\";\"SEC_NO_COLON_OBJ\"}}","ok":"BENIGN"}`,
			want:           `{"m":"\"x-api-key: [REDACTED]","ok":"BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_NO_COLON_OBJ"},
		},
		{
			name:           "malformed_nested_object_missing_colon_before_value_still_redacted",
			raw:            `{"m":"\"x-api-key: \":{\"k\" \"SEC_NO_COLON_OBJ\"}}","ok":"BENIGN"}`,
			want:           `{"m":"\"x-api-key: [REDACTED]","ok":"BENIGN"}`,
			checkPlainJSON: true,
			mustNotContain: []string{"SEC_NO_COLON_OBJ"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pass1 := SanitizeCollectorDiagnostics(tc.raw, nil, nil)
			for _, sec := range tc.mustNotContain {
				if strings.Contains(pass1, sec) {
					t.Fatalf("pass1 leaked %q in %q", sec, pass1)
				}
			}
			if pass1 != tc.want {
				t.Fatalf("pass1 mismatch:\n  got:  %q\n  want: %q", pass1, tc.want)
			}
			if tc.checkLogfmtMsg {
				assertValidLogfmtEscapedJSON(t, "pass1", pass1)
			}
			if tc.checkPlainJSON && !json.Valid([]byte(pass1)) {
				t.Fatalf("pass1 plain JSON invalid: %q", pass1)
			}
			pass2 := SanitizeCollectorDiagnostics(pass1, nil, nil)
			if pass2 != pass1 {
				t.Fatalf("not idempotent:\n  pass1=%q\n  pass2=%q", pass1, pass2)
			}

			// Verify non-zero lineOffset parity (e.g. pending final line after prior output).
			const prefixLine = "startup ok...\n"
			prefixed := SanitizeCollectorDiagnostics(prefixLine+tc.raw, nil, nil)
			if prefixed != prefixLine+tc.want {
				t.Fatalf("non-zero lineOffset mismatch:\n  got:  %q\n  want: %q", prefixed, prefixLine+tc.want)
			}
			var buf BoundedDiagBuffer
			_, _ = buf.Write([]byte(prefixLine + tc.raw))
			if streamed := ReadCollectorDiag(&buf); streamed != prefixLine+tc.want {
				t.Fatalf("streamed pending-line mismatch:\n  got:  %q\n  want: %q", streamed, prefixLine+tc.want)
			}
		})
	}

	t.Run("deferred_masks_two_wrapper_cursor_advance_and_nonzero_offset", func(t *testing.T) {
		const prefixLine = "startup ok...\n"
		raw := `x-api-key: [{"key": "X-Api-Key: SECRET0"}, {"key": "X-Api-Key: SECRET1"}, {"msg": "rejected X-Api-Key: SECRET2", "value": "SECRET3"}]`
		want := `x-api-key: [{"key": "[REDACTED]"}, {"key": "[REDACTED]"}, {"msg": "rejected X-Api-Key: [REDACTED]", "value": "[REDACTED]"}]`
		spans := collectColonHTTPAuthSchemeSpansInLine(raw, len(prefixLine), nil)
		if len(spans) != 4 {
			t.Fatalf("expected 4 spans at non-zero lineOffset, got %d: %+v", len(spans), spans)
		}
		for i, sp := range spans {
			if sp.start < len(prefixLine) {
				t.Fatalf("span %d start %d < lineOffset %d", i, sp.start, len(prefixLine))
			}
			if i > 0 && sp.start < spans[i-1].end {
				t.Fatalf("unsorted or overlapping spans at %d: prev=%+v cur=%+v", i, spans[i-1], sp)
			}
		}
		got := SanitizeCollectorDiagnostics(prefixLine+raw, nil, nil)
		if got != prefixLine+want {
			t.Fatalf("two-wrapper deferred-mask mismatch:\n  got:  %q\n  want: %q", got, prefixLine+want)
		}
		if idem := SanitizeCollectorDiagnostics(got, nil, nil); idem != got {
			t.Fatalf("two-wrapper deferred-mask not idempotent:\n  pass1=%q\n  pass2=%q", got, idem)
		}
	})

	t.Run("scan_direct_colon_token_end_distinguishes_closing_and_opening_escaped_quotes", func(t *testing.T) {
		closingLine := `msg="x-api-key: {\"msg\": \"x-api-key: \", \".x\": \"BENIGN_DOT\"}"`
		closingIdx := strings.Index(closingLine, `\", \".x\"`)
		if closingIdx < 0 {
			t.Fatalf("closing pattern missing")
		}
		if got := scanDirectColonAuthHeaderTokenEndWithOuterQuote(closingLine, closingIdx, true, 1); got != closingIdx {
			t.Fatalf("closing escaped quote consumed %q; want stop at %d", closingLine[closingIdx:got], closingIdx)
		}

		openingLine := `{"msg": "x-api-key: {} \"SEC_OPEN\"", "ok": "BENIGN"}`
		openingIdx := strings.Index(openingLine, `\"SEC_OPEN\"`)
		if openingIdx < 0 {
			t.Fatalf("opening pattern missing")
		}
		wantEnd := openingIdx + len(`\"SEC_OPEN\"`)
		if got := scanDirectColonAuthHeaderTokenEndWithOuterQuote(openingLine, openingIdx, true, 0); got != wantEnd {
			t.Fatalf("opening escaped quote end=%d (%q); want %d", got, openingLine[openingIdx:got], wantEnd)
		}

		// Escaped newline or raw space before ')' or ';' must not classify an opening quote as closing.
		nlSemiLine := `msg="x-api-key: {} \"\n; SEC_AFTER_NL"`
		nlSemiIdx := strings.Index(nlSemiLine, `\"\n;`)
		if nlSemiIdx < 0 {
			t.Fatalf("nlSemi pattern missing")
		}
		if isClosingEscapedOuterQuoteOrControlAt(nlSemiLine, nlSemiIdx, 1) {
			t.Fatalf("isClosingEscapedOuterQuoteOrControlAt(%q) = true, want false when escaped whitespace precedes ';'", nlSemiLine[nlSemiIdx:])
		}

		// Escaped newline between a sibling primitive and its closing bracket must still classify the quote as closing.
		primNLLine := `x-api-key: {"a_payload": "[\"x-api-key: {}\", 42\n]"}`
		primNLIdx := strings.Index(primNLLine, `\", 42\n]`)
		if primNLIdx < 0 {
			t.Fatalf("primNL pattern missing")
		}
		if !isClosingEscapedOuterQuoteOrControlAt(primNLLine, primNLIdx, 1) {
			t.Fatalf("isClosingEscapedOuterQuoteOrControlAt(%q) = false, want true when escaped whitespace precedes ']'", primNLLine[primNLIdx:])
		}
		// Depth-0 JSON (outerEscBS == 0) must never classify an escaped quote as closing.
		if isClosingEscapedOuterQuoteOrControlAt(primNLLine, primNLIdx, 0) {
			t.Fatalf("isClosingEscapedOuterQuoteOrControlAt(..., outerEscBS=0) = true, want false")
		}
		// Missing colon after escaped object key inside a container tail must fail closed.
		missingColonLine := `{"m":"\"x-api-key: \":{\"k\";\"SEC_NO_COLON\"}}","ok":"BENIGN"}`
		missingColonIdx := strings.Index(missingColonLine, `\":{`)
		if missingColonIdx < 0 {
			t.Fatalf("missingColon pattern missing")
		}
		if isClosingEscapedOuterQuoteOrControlAt(missingColonLine, missingColonIdx, 1) {
			t.Fatalf("isClosingEscapedOuterQuoteOrControlAt(%q) = true, want false when object key lacks ':'", missingColonLine[missingColonIdx:])
		}
	})
}

func TestColonHTTPAuthEscapedJSONSiblingLookaheadLinearScaling(t *testing.T) {
	buildRepeatedCommaUnclosed := func(n int) string {
		var b strings.Builder
		b.WriteString(`msg="`)
		chunk := `x-api-key: \", \"` + strings.Repeat("a", 24) + ` `
		for b.Len() < n {
			b.WriteString(chunk)
		}
		b.WriteString(`"`)
		return b.String()
	}
	buildLongSiblingKeys := func(n int) string {
		var b strings.Builder
		b.WriteString(`msg="x-api-key: {`)
		keyLen := 600
		for i := 0; b.Len() < n; i++ {
			if i > 0 {
				b.WriteString(`, `)
			}
			b.WriteString(`\"m\": \"x-api-key: {}\", \".k`)
			b.WriteString(strings.Repeat("x", keyLen))
			b.WriteString(`\": \"ok\"`)
		}
		b.WriteString(`}"`)
		return b.String()
	}
	buildMixedDepthCommas := func(n int) string {
		var b strings.Builder
		b.WriteString(`msg="`)
		chunk := `x-api-key: \\\", \\\"` + strings.Repeat("b", 16) + ` x-api-key: \", \"` + strings.Repeat("c", 16) + ` `
		for b.Len() < n {
			b.WriteString(chunk)
		}
		b.WriteString(`"`)
		return b.String()
	}

	shapes := []struct {
		name  string
		build func(int) string
	}{
		{"repeated_comma_unclosed", buildRepeatedCommaUnclosed},
		{"long_sibling_keys_600b", buildLongSiblingKeys},
		{"mixed_depth_commas", buildMixedDepthCommas},
		{
			name: "repeated_comma_primitives_and_unclosed_headers",
			build: func(n int) string {
				var b strings.Builder
				b.WriteString(`msg="prefix \" `)
				chunk := `x-api-key: \",1,2,3,4,5,6,7,8, `
				for b.Len() < n {
					b.WriteString(chunk)
				}
				b.WriteString(`"`)
				return b.String()
			},
		},
		{
			name: "repeated_unclosed_bracket_spoof_with_tail_secret",
			build: func(n int) string {
				return `msg="x-api-key: \",` + strings.Repeat("[", n) + `SEC_TAIL"`
			},
		},
		{
			name: "repeated_deep_valid_nested_staircase_headers",
			build: func(n int) string {
				depth := min(180, max(12, n/64))
				var b strings.Builder
				b.WriteString(`{"outer":"`)
				for range depth {
					b.WriteString(`{\"m\":\"x-api-key: \",\"n\":`)
				}
				b.WriteString(`{\"ok\":\"BENIGN\"}`)
				for range depth {
					b.WriteString(`}`)
				}
				b.WriteString(`"}`)
				return b.String()
			},
		},
		{
			name: "repeated_headers_before_failing_nested_brackets",
			build: func(n int) string {
				var b strings.Builder
				b.WriteString(`msg="prefix \" `)
				chunk := `x-api-key: \",[[[`
				for b.Len() < n/2 {
					b.WriteString(chunk)
				}
				b.WriteString(strings.Repeat("[", n/4))
				b.WriteString(`BAD_TAIL"`)
				return b.String()
			},
		},
		{
			name: "repeated_single_quoted_shell_tokens_before_headers",
			build: func(n int) string {
				var b strings.Builder
				chunk := `tr -d '"' f; echo 'a"b' x-api-key: \"PRE\\"SEC\" `
				for b.Len() < n {
					b.WriteString(chunk)
				}
				return b.String()
			},
		},
	}

	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			small := sh.build(5 * 1024)
			large := sh.build(40 * 1024) // 8x input size; O(N^2) would scale ~64x

			// Warm up once before timing.
			_ = SanitizeCollectorDiagnostics(small, nil, nil)
			_ = SanitizeCollectorDiagnostics(large, nil, nil)

			const rounds = 5
			smallTimes := make([]time.Duration, rounds)
			largeTimes := make([]time.Duration, rounds)
			for i := range rounds {
				t0 := time.Now()
				_ = SanitizeCollectorDiagnostics(small, nil, nil)
				smallTimes[i] = time.Since(t0)

				t1 := time.Now()
				_ = SanitizeCollectorDiagnostics(large, nil, nil)
				largeTimes[i] = time.Since(t1)
			}
			slices.Sort(smallTimes)
			slices.Sort(largeTimes)
			medSmall := smallTimes[rounds/2]
			medLarge := largeTimes[rounds/2]
			// Allow generous CI jitter while still catching O(N^2) (~64x) decisively.
			const maxRatio = 25.0
			const minSmallFloor = 200 * time.Microsecond
			denom := max(medSmall, minSmallFloor)
			ratio := float64(medLarge) / float64(denom)
			t.Logf("%s: 5KiB=%v 40KiB=%v ratio=%.2fx", sh.name, medSmall, medLarge, ratio)
			if ratio > maxRatio && medLarge > 50*time.Millisecond {
				t.Fatalf("%s appears super-linear: 5KiB=%v, 40KiB=%v (ratio=%.2fx > %.1fx)", sh.name, medSmall, medLarge, ratio, maxRatio)
			}
			if medLarge > 500*time.Millisecond {
				t.Fatalf("%s 40KiB line took %v > 500ms", sh.name, medLarge)
			}
		})
	}
}

func TestColonHTTPAuthEscapedJSONTrailingBackslashAndUnclosedDelims(t *testing.T) {
	mustMarshal := func(t *testing.T, v any) string {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		return string(b)
	}

	assertIdempotent := func(t *testing.T, raw string) string {
		t.Helper()
		p1 := SanitizeCollectorDiagnostics(raw, nil, nil)
		p2 := SanitizeCollectorDiagnostics(p1, nil, nil)
		if p2 != p1 {
			t.Fatalf("not idempotent:\n  pass1=%q\n  pass2=%q", p1, p2)
		}
		return p1
	}

	// 1. Unclosed delim/space-prefixed escaped-quote secrets and same-depth inner quotes.
	unclosedCases := []struct {
		name           string
		raw            string
		mustNotContain []string
		mustContain    []string
		checkOuterJSON bool
		checkInnerKey  string
	}{
		{
			name:           "unclosed_space_prefixed_secret",
			raw:            `{"msg": "x-api-key: \" SEC_UNCLOSED_SPACE", "ok": "BENIGN_UNC_SPACE"}`,
			mustNotContain: []string{"SEC_UNCLOSED_SPACE"},
			mustContain:    []string{`"ok": "BENIGN_UNC_SPACE"`},
			checkOuterJSON: true,
		},
		{
			name:           "unclosed_comma_prefixed_secret",
			raw:            `{"msg": "x-api-key: \",SEC_UNCLOSED_COMMA", "ok": "BENIGN_UNC_COMMA"}`,
			mustNotContain: []string{"SEC_UNCLOSED_COMMA"},
			mustContain:    []string{`"ok": "BENIGN_UNC_COMMA"`},
			checkOuterJSON: true,
		},
		{
			name:           "unclosed_space_paren_prefixed_secret",
			raw:            `{"msg": "x-api-key: \" )SEC_UNCLOSED_PAREN", "ok": "BENIGN_UNC_PAREN"}`,
			mustNotContain: []string{"SEC_UNCLOSED_PAREN"},
			mustContain:    []string{`"ok": "BENIGN_UNC_PAREN"`},
			checkOuterJSON: true,
		},
		{
			name:           "unclosed_tight_paren_prefixed_secret",
			raw:            `{"msg": "x-api-key: \")SEC_UNCLOSED_TPAREN", "ok": "BENIGN_UNC_TPAREN"}`,
			mustNotContain: []string{"SEC_UNCLOSED_TPAREN"},
			mustContain:    []string{`"ok": "BENIGN_UNC_TPAREN"`},
			checkOuterJSON: true,
		},
		{
			name:           "unclosed_brace_dash_prefixed_secret",
			raw:            `{"msg": "x-api-key: \" }-SEC_UNCLOSED_BRACE", "ok": "BENIGN_UNC_BRACE"}`,
			mustNotContain: []string{"SEC_UNCLOSED_BRACE"},
			mustContain:    []string{`"ok": "BENIGN_UNC_BRACE"`},
			checkOuterJSON: true,
		},
		{
			name:           "unclosed_unknown_kv_after_escaped_quote",
			raw:            `{"msg": "x-api-key: \" tok=SEC_UNCLOSED_KV", "ok": "BENIGN_UNC_KV"}`,
			mustNotContain: []string{"SEC_UNCLOSED_KV"},
			mustContain:    []string{`"ok": "BENIGN_UNC_KV"`},
			checkOuterJSON: true,
		},
		{
			name:           "unclosed_depth2_space_prefixed_secret_preserves_inner_json",
			raw:            `{"outer": "{\"msg\": \"x-api-key: \\\" SEC_UNCLOSED_D2\", \"ok\": \"BENIGN_UNC_D2\"}"}`,
			mustNotContain: []string{"SEC_UNCLOSED_D2"},
			mustContain:    []string{`BENIGN_UNC_D2`},
			checkOuterJSON: true,
			checkInnerKey:  "outer",
		},
		{
			name:           "closed_depth2_with_same_depth_inner_quoted_key_and_val",
			raw:            `msg="prefix \" x-api-key: \\\", \\\"SEC_SAME_BS_K\\\": 1\\\""`,
			mustNotContain: []string{"SEC_SAME_BS_K"},
			mustContain:    []string{`[REDACTED]`},
		},
		{
			name:           "closed_depth2_with_same_depth_inner_quoted_kv_pair",
			raw:            `msg="prefix \" x-api-key: \\\", \\\"SEC_PAIR_K\\\": \\\"SEC_PAIR_V\\\"\\\""`,
			mustNotContain: []string{"SEC_PAIR_K", "SEC_PAIR_V"},
			mustContain:    []string{`[REDACTED]`},
		},
		{
			name:           "long_unclosed_comma_brackets_tail_secret",
			raw:            `msg="x-api-key: \",` + strings.Repeat("[", 4096) + `SEC_BRACK_TAIL"`,
			mustNotContain: []string{"SEC_BRACK_TAIL"},
			mustContain:    []string{`[REDACTED]`},
		},
		{
			name:           "trailing_escaped_quote_before_outer_quote_preserved",
			raw:            `{"msg": "x-api-key: \"", "ok": "BENIGN_TRAIL_Q"}`,
			mustContain:    []string{`"msg": "x-api-key: \""`, `"ok": "BENIGN_TRAIL_Q"`},
			checkOuterJSON: true,
		},
		{
			name:        "safe_logfmt_kv_after_closing_escaped_quote_preserved",
			raw:         `msg="\"x-api-key: \" component=bq"`,
			mustContain: []string{`component=bq`},
		},
	}

	for _, tc := range unclosedCases {
		t.Run(tc.name, func(t *testing.T) {
			got := assertIdempotent(t, tc.raw)
			for _, sec := range tc.mustNotContain {
				if strings.Contains(got, sec) {
					t.Fatalf("leaked %q in %q", sec, got)
				}
			}
			for _, want := range tc.mustContain {
				if !strings.Contains(got, want) {
					t.Fatalf("missing %q in %q", want, got)
				}
			}
			if tc.checkOuterJSON {
				var outer map[string]string
				if err := json.Unmarshal([]byte(got), &outer); err != nil {
					t.Fatalf("outer JSON invalid: %v (got=%q)", err, got)
				}
				if tc.checkInnerKey != "" && !json.Valid([]byte(outer[tc.checkInnerKey])) {
					t.Fatalf("inner JSON under %q invalid: %q", tc.checkInnerKey, outer[tc.checkInnerKey])
				}
			}
		})
	}

	// 2. Trailing literal escaped backslashes at depths 1 & 2, unclosed inner with
	// trailing backslash, and unwrapHTTPAuthQuoteToken handling.
	t.Run("trailing_literal_backslash_depth1_comma_pair", func(t *testing.T) {
		raw := mustMarshal(t, map[string]string{
			"hdr": `x-api-key: "SECRET_FIRST_8811\\", "SECRET_SECOND_9922"`,
			"ok":  "BENIGN_1A",
		})
		got := assertIdempotent(t, raw)
		for _, sec := range []string{"SECRET_FIRST_8811", "SECRET_SECOND_9922"} {
			if strings.Contains(got, sec) {
				t.Fatalf("leaked %q in %q", sec, got)
			}
		}
		var obj map[string]string
		if err := json.Unmarshal([]byte(got), &obj); err != nil {
			t.Fatalf("invalid JSON: %v (got=%q)", err, got)
		}
		if obj["ok"] != "BENIGN_1A" {
			t.Fatalf("sibling corrupted: got %q", obj["ok"])
		}
	})

	t.Run("trailing_literal_backslash_leading_space_comma_pair", func(t *testing.T) {
		raw := mustMarshal(t, map[string]string{
			"hdr": `x-api-key: " SECRET_SPACE_BS\\", "SECRET_SECOND_SB"`,
			"ok":  "BENIGN_1AS",
		})
		got := assertIdempotent(t, raw)
		for _, sec := range []string{"SECRET_SPACE_BS", "SECRET_SECOND_SB"} {
			if strings.Contains(got, sec) {
				t.Fatalf("leaked %q in %q", sec, got)
			}
		}
		var obj map[string]string
		if err := json.Unmarshal([]byte(got), &obj); err != nil {
			t.Fatalf("invalid JSON: %v (got=%q)", err, got)
		}
		if obj["ok"] != "BENIGN_1AS" {
			t.Fatalf("sibling corrupted: got %q", obj["ok"])
		}
	})

	t.Run("trailing_literal_backslash_depth2_comma_pair", func(t *testing.T) {
		inner := mustMarshal(t, map[string]string{
			"hdr": `x-api-key: "SECRET_FIRST_8811\\", "SECRET_SECOND_9922"`,
			"ok":  "BENIGN_1A",
		})
		raw := mustMarshal(t, map[string]string{
			"msg":   inner,
			"outer": "BENIGN_OUTER",
		})
		got := assertIdempotent(t, raw)
		for _, sec := range []string{"SECRET_FIRST_8811", "SECRET_SECOND_9922"} {
			if strings.Contains(got, sec) {
				t.Fatalf("leaked %q in %q", sec, got)
			}
		}
		var outerObj map[string]string
		if err := json.Unmarshal([]byte(got), &outerObj); err != nil {
			t.Fatalf("outer invalid JSON: %v (got=%q)", err, got)
		}
		var innerObj map[string]string
		if err := json.Unmarshal([]byte(outerObj["msg"]), &innerObj); err != nil {
			t.Fatalf("inner invalid JSON: %v (inner=%q)", err, outerObj["msg"])
		}
		if innerObj["ok"] != "BENIGN_1A" || outerObj["outer"] != "BENIGN_OUTER" {
			t.Fatalf("siblings corrupted: inner=%+v outer=%+v", innerObj, outerObj)
		}
	})

	t.Run("unclosed_inner_quote_with_trailing_literal_backslash_preserves_nested_json", func(t *testing.T) {
		inner := mustMarshal(t, map[string]string{
			"hdr": `x-api-key: "SECRET_UNCLOSED_7733\`,
			"ok":  "BENIGN_1B",
		})
		raw := mustMarshal(t, map[string]string{
			"msg":      inner,
			"outer_ok": "OUTER_BENIGN_1B",
		})
		got := assertIdempotent(t, raw)
		if strings.Contains(got, "SECRET_UNCLOSED_7733") {
			t.Fatalf("leaked SECRET_UNCLOSED_7733 in %q", got)
		}
		var outerObj map[string]string
		if err := json.Unmarshal([]byte(got), &outerObj); err != nil {
			t.Fatalf("outer invalid JSON: %v (got=%q)", err, got)
		}
		var innerObj map[string]string
		if err := json.Unmarshal([]byte(outerObj["msg"]), &innerObj); err != nil {
			t.Fatalf("inner invalid JSON: %v (inner=%q)", err, outerObj["msg"])
		}
		if innerObj["ok"] != "BENIGN_1B" || outerObj["outer_ok"] != "OUTER_BENIGN_1B" {
			t.Fatalf("siblings corrupted: inner=%+v outer=%+v", innerObj, outerObj)
		}
	})

	t.Run("unwrap_http_auth_quote_token_trailing_escaped_backslashes", func(t *testing.T) {
		if inner, ok := unwrapHTTPAuthQuoteToken(`\"k=v\\\\\"`); !ok || inner != `k=v\\\\` {
			t.Fatalf("depth-1 trailing backslash unwrap = (%q, %v), want (%q, true)", inner, ok, `k=v\\\\`)
		}
		if inner, ok := unwrapHTTPAuthQuoteToken(`\\\"k=v\\\\\\\\\\\"`); !ok || inner != `k=v\\\\\\\\` {
			t.Fatalf("depth-2 trailing backslash unwrap = (%q, %v), want (%q, true)", inner, ok, `k=v\\\\\\\\`)
		}
		if inner, ok := unwrapHTTPAuthQuoteToken(`\"\\\\\"`); !ok || inner != `\\\\` {
			t.Fatalf("single escaped backslash unwrap = (%q, %v), want (%q, true)", inner, ok, `\\\\`)
		}
		// Quoted safe-looking KV ending in literal backslash must still be redacted as a quoted secret.
		raw := mustMarshal(t, map[string]string{
			"hdr": `x-api-key: "component=SEC_QUOTED_EQ\\"`,
			"ok":  "BENIGN_EQ",
		})
		got := assertIdempotent(t, raw)
		if strings.Contains(got, "SEC_QUOTED_EQ") {
			t.Fatalf("quoted safe-key secret ending in literal backslash leaked: %q", got)
		}
		if !strings.Contains(got, `"ok":"BENIGN_EQ"`) {
			t.Fatalf("sibling corrupted: %q", got)
		}
	})

	// 3. Long primitive arrays (>= 5 elements) & deep nested closing braces (> 16).
	t.Run("nested_json_array_five_primitives_and_trailing_string_preserved", func(t *testing.T) {
		inner := `{"arr":["x-api-key: ",1,2,3,4,5," 'benign_elem'"],"ok":"BENIGN_2A"}`
		raw := mustMarshal(t, map[string]string{
			"msg":      inner,
			"outer_ok": "OUTER_BENIGN_2A",
		})
		got := assertIdempotent(t, raw)
		var outerObj map[string]string
		if err := json.Unmarshal([]byte(got), &outerObj); err != nil {
			t.Fatalf("outer invalid JSON: %v (got=%q)", err, got)
		}
		var innerObj struct {
			Arr []any  `json:"arr"`
			OK  string `json:"ok"`
		}
		if err := json.Unmarshal([]byte(outerObj["msg"]), &innerObj); err != nil {
			t.Fatalf("inner invalid JSON: %v (inner=%q)", err, outerObj["msg"])
		}
		if len(innerObj.Arr) != 7 || innerObj.Arr[6] != " 'benign_elem'" || innerObj.OK != "BENIGN_2A" {
			t.Fatalf("array elements corrupted: %+v", innerObj)
		}
	})

	t.Run("nested_json_array_five_primitives_before_empty_key_preserved", func(t *testing.T) {
		inner := `{"arr":["x-api-key: ",1,2,3,4,5],"":"BENIGN_EMPTY_KEY"}`
		raw := mustMarshal(t, map[string]string{
			"msg":      inner,
			"outer_ok": "OK",
		})
		got := assertIdempotent(t, raw)
		var outerObj map[string]string
		if err := json.Unmarshal([]byte(got), &outerObj); err != nil {
			t.Fatalf("outer invalid JSON: %v", err)
		}
		var innerObj map[string]any
		if err := json.Unmarshal([]byte(outerObj["msg"]), &innerObj); err != nil {
			t.Fatalf("inner invalid JSON: %v (inner=%q)", err, outerObj["msg"])
		}
		if innerObj[""] != "BENIGN_EMPTY_KEY" {
			t.Fatalf("empty-key sibling corrupted: %+v", innerObj)
		}
	})

	t.Run("nested_json_array_mixed_primitives_ten_plus_preserved", func(t *testing.T) {
		inner := `{"arr":["x-api-key: ",true,false,null,-1.5e2,1,2,3,4,5,6,7,8,9,10],"ok":"BENIGN_2C"}`
		raw := mustMarshal(t, map[string]string{"msg": inner, "outer_ok": "OK"})
		got := assertIdempotent(t, raw)
		var outerObj map[string]string
		if err := json.Unmarshal([]byte(got), &outerObj); err != nil {
			t.Fatalf("outer invalid JSON: %v", err)
		}
		var innerObj struct {
			Arr []any  `json:"arr"`
			OK  string `json:"ok"`
		}
		if err := json.Unmarshal([]byte(outerObj["msg"]), &innerObj); err != nil {
			t.Fatalf("inner invalid JSON: %v (inner=%q)", err, outerObj["msg"])
		}
		if len(innerObj.Arr) != 15 || innerObj.OK != "BENIGN_2C" {
			t.Fatalf("mixed primitive array corrupted: %+v", innerObj)
		}
	})

	t.Run("deep_nested_18_closing_braces_preserved", func(t *testing.T) {
		inner := `{"root":` + strings.Repeat(`{"k":`, 18) + `"x-api-key: "` + strings.Repeat(`}`, 18) + `,"":"BENIGN_DEEP"}`
		raw := mustMarshal(t, map[string]string{"msg": inner, "outer_ok": "OK"})
		got := assertIdempotent(t, raw)
		var outerObj map[string]string
		if err := json.Unmarshal([]byte(got), &outerObj); err != nil {
			t.Fatalf("outer invalid JSON: %v", err)
		}
		var innerObj map[string]any
		if err := json.Unmarshal([]byte(outerObj["msg"]), &innerObj); err != nil {
			t.Fatalf("inner 18-brace JSON invalid: %v (inner=%q)", err, outerObj["msg"])
		}
		if innerObj[""] != "BENIGN_DEEP" {
			t.Fatalf("deep sibling corrupted: %+v", innerObj)
		}
	})

	t.Run("invalid_trailing_secret_after_five_primitives_still_redacted", func(t *testing.T) {
		raw := `{"msg":"{\"arr\":[\"x-api-key: \",1,2,3,4,5,SEC_BAD_PRIM]}"}`
		got := assertIdempotent(t, raw)
		if strings.Contains(got, "SEC_BAD_PRIM") {
			t.Fatalf("leaked SEC_BAD_PRIM in %q", got)
		}
	})

	t.Run("invalid_trailing_secret_after_20_closing_braces_still_redacted", func(t *testing.T) {
		raw := `{"msg":"\"x-api-key: \\\"` + strings.Repeat(`}`, 20) + `SEC_BAD_20B\\\""}`
		got := assertIdempotent(t, raw)
		if strings.Contains(got, "SEC_BAD_20B") {
			t.Fatalf("leaked SEC_BAD_20B in %q", got)
		}
	})

	// 4. Inner-quote pairing, normalized backslash depth, and nested-array sibling coverage.
	t.Run("inner_closed_quote_before_sibling_like_secret_redacted_depth1", func(t *testing.T) {
		raw := `msg="prefix \" x-api-key: \\\"x \"INNER\", \"k\": \"SEC_INNER_D1\""`
		got := assertIdempotent(t, raw)
		if strings.Contains(got, "SEC_INNER_D1") {
			t.Fatalf("leaked SEC_INNER_D1 in %q", got)
		}
	})

	t.Run("inner_closed_quote_before_sibling_like_secret_redacted_depth2", func(t *testing.T) {
		raw := `msg="prefix \" inner \\\" x-api-key: \\\\\\\"PRE \\\"SEC_INNER_A\\\", \\\"SEC_INNER_B\\\": 1\\\\\\\"\""`
		got := assertIdempotent(t, raw)
		for _, sec := range []string{"SEC_INNER_A", "SEC_INNER_B"} {
			if strings.Contains(got, sec) {
				t.Fatalf("leaked %q in %q", sec, got)
			}
		}
	})

	t.Run("inner_five_backslash_quote_pairs_with_single_backslash_close", func(t *testing.T) {
		raw := `msg="prefix \" x-api-key: \\\\\\\"PRE \\\\\"SEC_NORM_A\", \"SEC_NORM_B\": 1\\\\\\\"\""`
		got := assertIdempotent(t, raw)
		for _, sec := range []string{"SEC_NORM_A", "SEC_NORM_B"} {
			if strings.Contains(got, sec) {
				t.Fatalf("leaked %q in %q", sec, got)
			}
		}
	})

	t.Run("nested_array_sibling_element_after_empty_header_preserved", func(t *testing.T) {
		inner := `{"arr":["x-api-key: ",[1]],"":"BENIGN_NESTED_ARR"}`
		raw := mustMarshal(t, map[string]string{"msg": inner})
		got := assertIdempotent(t, raw)
		var outerObj map[string]string
		if err := json.Unmarshal([]byte(got), &outerObj); err != nil {
			t.Fatalf("outer invalid JSON: %v", err)
		}
		var innerObj map[string]any
		if err := json.Unmarshal([]byte(outerObj["msg"]), &innerObj); err != nil {
			t.Fatalf("inner invalid JSON: %v (inner=%q)", err, outerObj["msg"])
		}
		if innerObj[""] != "BENIGN_NESTED_ARR" {
			t.Fatalf("nested array sibling corrupted: %+v", innerObj)
		}
	})

	t.Run("trailing_backslash_depth1_preserves_same_string_suffix", func(t *testing.T) {
		raw := `{"msg":"x-api-key: \"SEC_TRAIL_SFX\\\\\" trailing=BENIGN_AFTER_BS","ok":"BENIGN_OK"}`
		got := assertIdempotent(t, raw)
		if !json.Valid([]byte(got)) {
			t.Fatalf("corrupted JSON: %q", got)
		}
		if strings.Contains(got, "SEC_TRAIL_SFX") {
			t.Fatalf("leaked SEC_TRAIL_SFX in %q", got)
		}
		for _, want := range []string{"BENIGN_AFTER_BS", "BENIGN_OK"} {
			if !strings.Contains(got, want) {
				t.Fatalf("over-redacted %q in %q", want, got)
			}
		}
	})

	t.Run("plain_unquoted_leading_space_trailing_backslash", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			raw     string
			secrets []string
			benign  string
		}{
			{
				name:    "depth1",
				raw:     `x-api-key: \" SEC_PLAIN_BS1A SEC_PLAIN_BS1B\\\\\" ok=BENIGN_PLAIN_BS1`,
				secrets: []string{"SEC_PLAIN_BS1A", "SEC_PLAIN_BS1B"},
				benign:  "BENIGN_PLAIN_BS1",
			},
			{
				name:    "depth2",
				raw:     `x-api-key: \\\" SEC_PLAIN_BS3A SEC_PLAIN_BS3B\\\\\\\\\\\" ok=BENIGN_PLAIN_BS3`,
				secrets: []string{"SEC_PLAIN_BS3A", "SEC_PLAIN_BS3B"},
				benign:  "BENIGN_PLAIN_BS3",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := assertIdempotent(t, tc.raw)
				for _, sec := range tc.secrets {
					if strings.Contains(got, sec) {
						t.Fatalf("leaked %q in %q", sec, got)
					}
				}
				if !strings.Contains(got, tc.benign) {
					t.Fatalf("over-redacted %q in %q", tc.benign, got)
				}
			})
		}
		line := `x-api-key: \\\" SEC_PLAIN_BS3\\\\\\\\\\\" ok=BENIGN`
		afterIdx := strings.Index(line, `\\\"`) + len(`\\\"`)
		wantEnd := strings.Index(line, " ok=BENIGN")
		if gotEnd, ok := matchDirectColonQuotedValueEnd(line, afterIdx, '"', 3, false); !ok || gotEnd != wantEnd {
			t.Fatalf("matchDirectColonQuotedValueEnd(depth2 trailing bs) = (%d, %v), want (%d, true)", gotEnd, ok, wantEnd)
		}
	})

	t.Run("nested_unclosed_delim_prefix_does_not_cross_sibling_escaped_json_key", func(t *testing.T) {
		raw := `{"msg":"{\"k\":\"x-api-key: \\\", SEC_UNCL_SIB\",\"other\":\"v \\\" BENIGN_SIB_VAL\"}"}`
		got := assertIdempotent(t, raw)
		if !json.Valid([]byte(got)) {
			t.Fatalf("corrupted outer JSON: %q", got)
		}
		var outerObj map[string]string
		if err := json.Unmarshal([]byte(got), &outerObj); err != nil {
			t.Fatalf("outer unmarshal failed: %v", err)
		}
		var innerObj map[string]string
		if err := json.Unmarshal([]byte(outerObj["msg"]), &innerObj); err != nil {
			t.Fatalf("inner JSON corrupted: %v (inner=%q)", err, outerObj["msg"])
		}
		if strings.Contains(got, "SEC_UNCL_SIB") {
			t.Fatalf("leaked SEC_UNCL_SIB in %q", got)
		}
		if !strings.Contains(innerObj["other"], "BENIGN_SIB_VAL") {
			t.Fatalf("sibling key corrupted: %+v", innerObj)
		}
	})

	t.Run("depth1_even_backslash_outer_close_preserves_json_and_logfmt", func(t *testing.T) {
		jsonCases := []struct {
			name   string
			val    string
			secret string
		}{
			{
				name:   "empty_escaped_quote_and_one_backslash_bs2",
				val:    `x-api-key: "\`,
				secret: "",
			},
			{
				name:   "unclosed_secret_and_one_backslash_bs2",
				val:    `x-api-key: "SEC_UNCL_BS2\`,
				secret: "SEC_UNCL_BS2",
			},
			{
				name:   "unclosed_space_secret_and_one_backslash_bs2",
				val:    `x-api-key: " SEC_UNCL_SPACE_BS2\`,
				secret: "SEC_UNCL_SPACE_BS2",
			},
			{
				name:   "unclosed_comma_secret_and_one_backslash_bs2",
				val:    `x-api-key: ",SEC_UNCL_COMMA_BS2\`,
				secret: "SEC_UNCL_COMMA_BS2",
			},
			{
				name:   "unclosed_secret_and_two_backslashes_bs4",
				val:    `x-api-key: "SEC_UNCL_BS4\\`,
				secret: "SEC_UNCL_BS4",
			},
			{
				name:   "unclosed_secret_and_three_backslashes_bs6",
				val:    `x-api-key: "SEC_UNCL_BS6\\\`,
				secret: "SEC_UNCL_BS6",
			},
		}
		for _, tc := range jsonCases {
			t.Run("json/"+tc.name, func(t *testing.T) {
				raw := mustMarshal(t, map[string]string{
					"hdr": tc.val,
					"ok":  "BENIGN_EVEN_BS_OK",
				})
				got := assertIdempotent(t, raw)
				if !json.Valid([]byte(got)) {
					t.Fatalf("corrupted JSON:\n  raw=%q\n  got=%q", raw, got)
				}
				var obj map[string]string
				if err := json.Unmarshal([]byte(got), &obj); err != nil {
					t.Fatalf("json.Unmarshal failed: %v (got=%q)", err, got)
				}
				if obj["ok"] != "BENIGN_EVEN_BS_OK" {
					t.Fatalf("sibling field corrupted: %+v", obj)
				}
				if tc.secret != "" && strings.Contains(got, tc.secret) {
					t.Fatalf("leaked %q in %q", tc.secret, got)
				}
			})
		}

		t.Run("json/array_sibling_after_even_backslash_close", func(t *testing.T) {
			raw := `{"items":["12345","x-goog-api-key: \"SEC_UNCL_ARR_BS2\\",[1,2,3,4,5,6],{"k":"SIB_MARKER_NEST_OK"}],"ok":"BENIGN_ARR_EVEN_BS"}`
			got := assertIdempotent(t, raw)
			if !json.Valid([]byte(got)) {
				t.Fatalf("corrupted JSON: %q", got)
			}
			if strings.Contains(got, "SEC_UNCL_ARR_BS2") {
				t.Fatalf("leaked SEC_UNCL_ARR_BS2 in %q", got)
			}
			for _, want := range []string{"[1,2,3,4,5,6]", "SIB_MARKER_NEST_OK", "BENIGN_ARR_EVEN_BS"} {
				if !strings.Contains(got, want) {
					t.Fatalf("over-redacted %q in %q", want, got)
				}
			}
		})

		logfmtCases := []struct {
			name   string
			raw    string
			secret string
		}{
			{
				name:   "bs2",
				raw:    `level=error msg="x-api-key: \"SEC_LOGFMT_BS2\\" component=bq`,
				secret: "SEC_LOGFMT_BS2",
			},
			{
				name:   "bs4",
				raw:    `level=error msg="x-api-key: \"SEC_LOGFMT_BS4\\\\" component=bq`,
				secret: "SEC_LOGFMT_BS4",
			},
			{
				name:   "bs6",
				raw:    `level=error msg="x-api-key: \"SEC_LOGFMT_BS6\\\\\\" component=bq`,
				secret: "SEC_LOGFMT_BS6",
			},
		}
		for _, tc := range logfmtCases {
			t.Run("logfmt/"+tc.name, func(t *testing.T) {
				got := assertIdempotent(t, tc.raw)
				if strings.Contains(got, tc.secret) {
					t.Fatalf("leaked %q in %q", tc.secret, got)
				}
				if !strings.Contains(got, `" component=bq`) {
					t.Fatalf("swallowed outer closing quote or trailing framing field in %q", got)
				}
			})
		}
	})

	t.Run("nested_json_array_twenty_primitives_preserved", func(t *testing.T) {
		inner := `["x-api-key: ",1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,true,false,null,"BENIGN_PRIM_24"]`
		raw := mustMarshal(t, map[string]string{
			"msg": inner,
			"ok":  "BENIGN_PRIM_24_OUTER",
		})
		got := assertIdempotent(t, raw)
		var outerObj map[string]string
		if err := json.Unmarshal([]byte(got), &outerObj); err != nil {
			t.Fatalf("outer JSON invalid: %v (got=%q)", err, got)
		}
		if outerObj["ok"] != "BENIGN_PRIM_24_OUTER" {
			t.Fatalf("outer sibling corrupted: %+v", outerObj)
		}
		var arr []any
		if err := json.Unmarshal([]byte(outerObj["msg"]), &arr); err != nil {
			t.Fatalf("inner JSON array invalid: %v (inner=%q)", err, outerObj["msg"])
		}
		if len(arr) != 26 || arr[len(arr)-1] != "BENIGN_PRIM_24" {
			t.Fatalf("unexpected inner array: len=%d arr=%+v", len(arr), arr)
		}
	})

	t.Run("depth0_unquoted_even_backslash_redacts_trailing_secrets", func(t *testing.T) {
		cases := []struct {
			name    string
			raw     string
			secrets []string
			benign  string
		}{
			{
				name:    "space_after_even_bs",
				raw:     `x-api-key: \"PRE_D0\\" SECRET_D0_SPACE_LEAK`,
				secrets: []string{"PRE_D0", "SECRET_D0_SPACE_LEAK"},
			},
			{
				name:    "concat_after_even_bs",
				raw:     `x-api-key: \"PRE_D0\\"SECRET_D0_CONCAT_LEAK\"`,
				secrets: []string{"PRE_D0", "SECRET_D0_CONCAT_LEAK"},
			},
			{
				name:    "after_closed_double_quote",
				raw:     `echo "it's ok" x-api-key: \"PRE_D0\\" SECRET_D0_AFTER_QUOTE`,
				secrets: []string{"PRE_D0", "SECRET_D0_AFTER_QUOTE"},
				benign:  `echo "it's ok"`,
			},
			{
				name:    "comma_after_even_bs",
				raw:     `x-api-key: \"PRE_D0\\", SECRET_D0_COMMA`,
				secrets: []string{"PRE_D0", "SECRET_D0_COMMA"},
			},
			{
				name:    "four_backslashes_plain",
				raw:     `x-api-key: \"PRE_D0\\\\" SECRET_D0_BS4_LEAK`,
				secrets: []string{"PRE_D0", "SECRET_D0_BS4_LEAK"},
			},
			{
				name:    "balanced_escaped_quotes_before_header",
				raw:     `echo \"it's ok\" x-goog-iap-jwt-assertion: \"PRE_D0\\" SECRET_D0_ESC_PREFIX`,
				secrets: []string{"PRE_D0", "SECRET_D0_ESC_PREFIX"},
				benign:  `echo \"it's ok\"`,
			},
			{
				name:    "two_direct_colon_headers_even_backslash",
				raw:     `x-goog-iap-jwt-assertion: \"SEC_D0_H1\" x-goog-iap-jwt-assertion: \"SEC_D0_H2\\\\"SEC_D0_H3\"`,
				secrets: []string{"SEC_D0_H1", "SEC_D0_H2", "SEC_D0_H3"},
			},
			{
				name:    "two_direct_colon_headers_outer_esc_bs1",
				raw:     `X-Goog-Api-Key: \"SEC_D0_K1\" X-Goog-Api-Key: \\\"SEC_D0_K2 \", \"SEC_D0_K3\": 1`,
				secrets: []string{"SEC_D0_K1", "SEC_D0_K2", "SEC_D0_K3"},
			},
			{
				name:    "unpaired_escaped_quote_prefix",
				raw:     `note=\"unpaired x-goog-iap-jwt-assertion: \"PRE_D0\\"SECRET_D0_UNPAIRED\"`,
				secrets: []string{"PRE_D0", "SECRET_D0_UNPAIRED"},
				benign:  `note=\"unpaired`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := assertIdempotent(t, tc.raw)
				for _, sec := range tc.secrets {
					if strings.Contains(got, sec) {
						t.Fatalf("leaked %q in %q", sec, got)
					}
				}
				if tc.benign != "" && !strings.Contains(got, tc.benign) {
					t.Fatalf("over-redacted %q in %q", tc.benign, got)
				}
			})
		}

		t.Run("positive_control_even_backslash_opens_outer_string", func(t *testing.T) {
			jsonRaw := `{"msg":"x-api-key: \"SEC_D0_JSON_POS\\"}`
			if !json.Valid([]byte(jsonRaw)) {
				t.Fatalf("test fixture must be valid JSON: %q", jsonRaw)
			}
			gotJSON := assertIdempotent(t, jsonRaw)
			if strings.Contains(gotJSON, "SEC_D0_JSON_POS") {
				t.Fatalf("leaked secret in %q", gotJSON)
			}
			if !json.Valid([]byte(gotJSON)) {
				t.Fatalf("invalid JSON after redaction: %q", gotJSON)
			}
			var obj map[string]string
			if err := json.Unmarshal([]byte(gotJSON), &obj); err != nil {
				t.Fatalf("unmarshal %q: %v", gotJSON, err)
			}
			if obj["msg"] != "x-api-key: [REDACTED]" {
				t.Fatalf("decoded msg = %q, want %q (raw=%q)", obj["msg"], "x-api-key: [REDACTED]", gotJSON)
			}

			evenBSRaw := `msg=\\"x-api-key: \"SEC_D0_EVEN_OPEN\\"\"`
			gotEven := assertIdempotent(t, evenBSRaw)
			if strings.Contains(gotEven, "SEC_D0_EVEN_OPEN") {
				t.Fatalf("leaked secret in %q", gotEven)
			}
			if !strings.HasSuffix(gotEven, `"\"`) {
				t.Fatalf("closing outer quote not preserved in %q", gotEven)
			}
		})
	})

	t.Run("nested_escaped_json_deep_containers_and_staircase_arrays", func(t *testing.T) {
		marshalNoHTML := func(t *testing.T, v any) string {
			t.Helper()
			var b strings.Builder
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(v); err != nil {
				t.Fatalf("Encode(%#v): %v", v, err)
			}
			return strings.TrimSuffix(b.String(), "\n")
		}
		marshalIndent := func(t *testing.T, v any) string {
			t.Helper()
			raw, err := json.MarshalIndent(v, "", "  ")
			if err != nil {
				t.Fatalf("MarshalIndent(%#v): %v", v, err)
			}
			return string(raw)
		}
		wrapLayers := func(t *testing.T, inner string, depth int, mode string) string {
			t.Helper()
			cur := inner
			for layer := 1; layer < depth; layer++ {
				payload := map[string]string{
					"a_msg": cur,
					"z_ok":  "SIB_OK",
				}
				switch mode {
				case "compact":
					cur = mustMarshal(t, payload)
				case "nohtml":
					cur = marshalNoHTML(t, payload)
				case "indent":
					// Only indent inner layers so the outer JSON stays single-line while carrying escaped \n.
					if layer == depth-1 {
						cur = mustMarshal(t, payload)
					} else {
						cur = marshalIndent(t, payload)
					}
				}
			}
			return cur
		}
		checkLayers := func(t *testing.T, got string, depth int, marker string) {
			t.Helper()
			cur := got
			for layer := depth - 1; layer >= 1; layer-- {
				if !json.Valid([]byte(cur)) {
					t.Fatalf("layer %d invalid JSON: %q", layer, cur)
				}
				var obj map[string]string
				if err := json.Unmarshal([]byte(cur), &obj); err != nil {
					t.Fatalf("layer %d unmarshal failed: %v (%q)", layer, err, cur)
				}
				if obj["z_ok"] != "SIB_OK" {
					t.Fatalf("layer %d outer sibling corrupted: %+v", layer, obj)
				}
				cur = obj["a_msg"]
			}
			if !json.Valid([]byte(cur)) {
				t.Fatalf("innermost JSON invalid: %q", cur)
			}
			if !strings.Contains(cur, marker) {
				t.Fatalf("innermost marker %q lost in %q", marker, cur)
			}
		}

		shapes := []struct {
			name   string
			inner  string
			marker string
		}{
			{
				name:   "nested_3_bracket_array_sibling_and_key",
				inner:  `{"arr":["x-api-key: ",[[[1]]]],"ok":"BENIGN_3BRACK"}`,
				marker: "BENIGN_3BRACK",
			},
			{
				name:   "staircase_4_level_array",
				inner:  `[[[["x-api-key: "],1],2],"BENIGN_STAIR_ARR4"]`,
				marker: "BENIGN_STAIR_ARR4",
			},
			{
				name:   "deep_10_level_nested_arrays_and_objects",
				inner:  `{"arr":["x-api-key: ",[[[[[[[[[[{"k":"v"}]]]]]]]]]]],"ok":"BENIGN_DEEP10"}`,
				marker: "BENIGN_DEEP10",
			},
			{
				name:   "staircase_6_level_mixed_objects_and_arrays",
				inner:  `{"a":[{"b":{"c":[["x-goog-api-key: ",[[[true]]]],false,null],"d":{"e":1}}}],"ok":"BENIGN_MIX6"}`,
				marker: "BENIGN_MIX6",
			},
		}

		for _, sh := range shapes {
			for _, depth := range []int{2, 3, 4} {
				for _, mode := range []string{"compact", "nohtml", "indent"} {
					name := sh.name + "/d" + string(rune('0'+depth)) + "/" + mode
					t.Run(name, func(t *testing.T) {
						raw := wrapLayers(t, sh.inner, depth, mode)
						got := assertIdempotent(t, raw)
						checkLayers(t, got, depth, sh.marker)
					})
				}
			}
		}
	})

	t.Run("single_quoted_shell_prefix_preserves_depth0_redaction", func(t *testing.T) {
		cases := []struct {
			name    string
			raw     string
			secrets []string
			benign  []string
		}{
			{
				name:    "tr_delete_double_quote_escaped_even_bs",
				raw:     `tr -d '"' f; x-api-key: \"PRE_TR\\"SECRET_TR_LEAK\"`,
				secrets: []string{"PRE_TR", "SECRET_TR_LEAK"},
				benign:  []string{`tr -d '"' f;`},
			},
			{
				name:    "echo_single_quoted_double_quote_escaped_even_bs",
				raw:     `echo 'a"b' x-goog-api-key: \"PRE_EC\\"SECRET_EC_LEAK\"`,
				secrets: []string{"PRE_EC", "SECRET_EC_LEAK"},
				benign:  []string{`echo 'a"b'`},
			},
			{
				name:    "curl_single_quoted_json_prefix_escaped_even_bs",
				raw:     `curl -d '{"a":1}' x-api-key: \"PRE_CU\\"SECRET_CU_LEAK\"`,
				secrets: []string{"PRE_CU", "SECRET_CU_LEAK"},
				benign:  []string{`curl -d '{"a":1}'`},
			},
			{
				name:    "tr_delete_double_quote_plain_space_quoted_secret",
				raw:     `tr -d '"' f; x-api-key: " SECRET_TR_SPACE"`,
				secrets: []string{"SECRET_TR_SPACE"},
				benign:  []string{`tr -d '"' f;`},
			},
			{
				name:    "awk_attached_short_flag_single_quoted_double_quote",
				raw:     `awk -F'"' '{print $1}' x-api-key: " SECRET_AWK_SPACE"`,
				secrets: []string{"SECRET_AWK_SPACE"},
				benign:  []string{`awk -F'"' '{print $1}'`},
			},
			{
				name:    "contraction_before_valid_double_quoted_json_preserved",
				raw:     `note it's ready: {"msg":"x-api-key: \"SEC_CONTR_OK\\""}`,
				secrets: []string{"SEC_CONTR_OK"},
				benign:  []string{`note it's ready:`},
			},
			{
				name:    "single_quoted_inline_json_keeps_inner_double_quote_context",
				raw:     `curl -d '{"msg":"x-api-key: SECRET_IN_SQ_JSON","ok":"BENIGN_SQ_JSON"}'`,
				secrets: []string{"SECRET_IN_SQ_JSON"},
				benign:  []string{`"ok":"BENIGN_SQ_JSON"`},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := assertIdempotent(t, tc.raw)
				for _, sec := range tc.secrets {
					if strings.Contains(got, sec) {
						t.Fatalf("leaked %q in %q", sec, got)
					}
				}
				for _, keep := range tc.benign {
					if !strings.Contains(got, keep) {
						t.Fatalf("over-redacted %q in %q", keep, got)
					}
				}
			})
		}
	})

	t.Run("same_depth_incomplete_sibling_prefix_spoofs_redacted", func(t *testing.T) {
		cases := []struct {
			name   string
			raw    string
			secret string
		}{
			{
				name:   "logfmt_comma_open_brace_quote",
				raw:    `msg="prefix \" x-api-key: \",{\"SEC_CRACK_BRACE_Q\""`,
				secret: "SEC_CRACK_BRACE_Q",
			},
			{
				name:   "json_d1_comma_open_brace_quote",
				raw:    `{"outer":"prefix \" x-api-key: \",{\"SEC_CRACK_D1_JSON\""}`,
				secret: "SEC_CRACK_D1_JSON",
			},
			{
				name:   "json_d2_comma_open_brace_quote",
				raw:    `{"outer":"{\"m\":\"prefix \\\" x-api-key: \\\",{\\\"SEC_CRACK_D2_JSON\\\"\"}"}`,
				secret: "SEC_CRACK_D2_JSON",
			},
			{
				name:   "logfmt_comma_key_colon_bare_secret",
				raw:    `msg="prefix \" x-api-key: \",\"k\":SEC_CRACK_KCOL\""`,
				secret: "SEC_CRACK_KCOL",
			},
			{
				name:   "logfmt_comma_elem_comma_bare_secret",
				raw:    `msg="prefix \" x-api-key: \",\"e1\",SEC_CRACK_ECOM\""`,
				secret: "SEC_CRACK_ECOM",
			},
			{
				name:   "logfmt_colon_val_comma_bare_secret",
				raw:    `msg="prefix \" x-api-key: \":\"v1\",SEC_CRACK_VCOM\""`,
				secret: "SEC_CRACK_VCOM",
			},
			{
				name:   "logfmt_comma_complete_object_without_enclosing_bracket",
				raw:    `msg="prefix \" x-api-key: \",{\"k\":\"SEC_CRACK_UNCLOSED_ARR\"}"`,
				secret: "SEC_CRACK_UNCLOSED_ARR",
			},
			{
				name:   "logfmt_colon_val_without_enclosing_brace",
				raw:    `msg="prefix \" x-api-key: \":\"SEC_CRACK_UNCLOSED_OBJ\""`,
				secret: "SEC_CRACK_UNCLOSED_OBJ",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := assertIdempotent(t, tc.raw)
				if strings.Contains(got, tc.secret) {
					t.Fatalf("leaked %q in %q", tc.secret, got)
				}
			})
		}
	})

	t.Run("multi_header_tail_fail_budget_and_memo_non_poisoning", func(t *testing.T) {
		buildShortFailPrefix := func(count int) map[string]string {
			m := make(map[string]string, count+2)
			for i := 0; i < count; i++ {
				m[fmt.Sprintf("e%02d", i)] = fmt.Sprintf(`p " x-api-key: ","SEC_E%02d`, i)
			}
			m["pad"] = strings.Repeat("P", 400)
			return m
		}

		t.Run("short_failing_fields_do_not_exhaust_budget_for_later_simple_nested_json", func(t *testing.T) {
			m := buildShortFailPrefix(12)
			m["z_valid"] = `{"hdr":"x-api-key: ","ok":"BENIGN_BUDGET_VICTIM_SIMPLE"}`
			rawBytes, err := json.Marshal(m)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			got := assertIdempotent(t, string(rawBytes))
			for i := 0; i < 12; i++ {
				sec := fmt.Sprintf("SEC_E%02d", i)
				if strings.Contains(got, sec) {
					t.Fatalf("leaked %q in %q", sec, got)
				}
			}
			var decoded map[string]string
			if err := json.Unmarshal([]byte(got), &decoded); err != nil {
				t.Fatalf("outer JSON corrupted: %v\ngot=%s", err, got)
			}
			if !json.Valid([]byte(decoded["z_valid"])) {
				t.Fatalf("inner z_valid JSON corrupted: %q", decoded["z_valid"])
			}
			if !strings.Contains(decoded["z_valid"], "BENIGN_BUDGET_VICTIM_SIMPLE") {
				t.Fatalf("over-redacted benign field in z_valid: %q", decoded["z_valid"])
			}
		})

		t.Run("short_failing_fields_do_not_exhaust_budget_for_later_three_bracket_nested_json", func(t *testing.T) {
			m := buildShortFailPrefix(12)
			m["z_valid"] = `{"arr":["x-api-key: ",[[[1]]]],"ok":"BENIGN_BUDGET_VICTIM_3BRACK"}`
			rawBytes, err := json.Marshal(m)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			got := assertIdempotent(t, string(rawBytes))
			for i := 0; i < 12; i++ {
				sec := fmt.Sprintf("SEC_E%02d", i)
				if strings.Contains(got, sec) {
					t.Fatalf("leaked %q in %q", sec, got)
				}
			}
			var decoded map[string]string
			if err := json.Unmarshal([]byte(got), &decoded); err != nil {
				t.Fatalf("outer JSON corrupted: %v\ngot=%s", err, got)
			}
			if !json.Valid([]byte(decoded["z_valid"])) {
				t.Fatalf("inner z_valid JSON corrupted: %q", decoded["z_valid"])
			}
			if !strings.Contains(decoded["z_valid"], "BENIGN_BUDGET_VICTIM_3BRACK") {
				t.Fatalf("over-redacted benign field in z_valid: %q", decoded["z_valid"])
			}
		})

		t.Run("exhausted_budget_preserves_post_budget_cap_and_does_not_poison_tail_memo", func(t *testing.T) {
			// Direct white-box verification under depleted tailFailBudget == 0:
			// 1. A short valid tail (< 256 bytes) still validates via the
			//    post-budget cap instead of hard-failing with zero lookahead.
			// 2. A longer valid tail (> 256 bytes) that aborts on the cap must
			//    not write false into tailMemo for a later header sharing its
			//    suffix (< 256 bytes to closing quote).
			// 3. Exact byte accounting on a short failing string before an outer
			//    quote charges only the bytes actually scanned (not to EOL).
			sharedInner := fmt.Sprintf(
				`{"h1":"x-api-key: ","p1":"%s","h2":"x-api-key: ","ok":"BENIGN_SHARED_TAIL_MEMO","p2":"%s"}`,
				strings.Repeat("a", 150),
				strings.Repeat("b", 100),
			)
			zShared, err := json.Marshal(sharedInner)
			if err != nil {
				t.Fatalf("json.Marshal z_shared: %v", err)
			}
			line := fmt.Sprintf(`{"z_shared":%s}`, string(zShared))
			h1Idx := strings.Index(line, `,\"p1\":`)
			h2Idx := strings.Index(line, `,\"ok\":`)
			if h1Idx < 0 || h2Idx < 0 {
				t.Fatalf("missing shared-tail markers in %q", line)
			}
			st := &colonJSONContainerScanState{
				tailScan: escapedJSONTailScanState{tailFailBudget: 0},
			}
			if validateEscapedJSONTail(line, h1Idx, 1, st) {
				t.Fatalf("expected h1 (>256B tail under 0 budget) to stop at post-budget cap")
			}
			if !validateEscapedJSONTail(line, h2Idx, 1, st) {
				t.Fatalf("h2 (<256B tail) failed after h1 budget cutoff: tailMemo poisoned or post-budget cap missing")
			}

			// Verify exact byte accounting: a short unclosed string before outer '"'
			// on a 2000-byte line must not charge unscanned bytes to EOL.
			shortFailLine := `{"a":"p \" x-api-key: \",\"SEC_SHORT","pad":"` + strings.Repeat("Z", 2000) + `"}`
			shortComma := strings.Index(shortFailLine, `,\"SEC_SHORT`)
			if shortComma < 0 {
				t.Fatalf("missing short-fail comma")
			}
			acctState := newColonJSONContainerScanState(len(shortFailLine))
			beforeBudget := acctState.tailScan.tailFailBudget
			if validateEscapedJSONTail(shortFailLine, shortComma, 1, &acctState) {
				t.Fatalf("expected short unclosed string tail to fail")
			}
			charged := beforeBudget - acctState.tailScan.tailFailBudget
			if charged > 64 {
				t.Fatalf("short unclosed string charged %d bytes (want <= 64); false-EOF overcharge", charged)
			}

			// End-to-end verification that SanitizeCollectorDiagnostics preserves
			// both fields cleanly.
			got := assertIdempotent(t, line)
			var decoded map[string]string
			if err := json.Unmarshal([]byte(got), &decoded); err != nil {
				t.Fatalf("outer JSON corrupted: %v", err)
			}
			if !strings.Contains(decoded["z_shared"], "BENIGN_SHARED_TAIL_MEMO") {
				t.Fatalf("over-redacted z_shared benign value: %q", decoded["z_shared"])
			}
		})
	})

	t.Run("depth2_and_depth3_unclosed_container_transition_spoofs_redacted", func(t *testing.T) {
		cases := []struct {
			name    string
			raw     string
			secrets []string
		}{
			{
				name:    "json_d2_unclosed_object_colon",
				raw:     `{"outer":"{\"m\":\"prefix \\\" x-api-key: \\\":\\\"SEC_D2_UNCLOSED_OBJ\\\"\"}"}`,
				secrets: []string{"SEC_D2_UNCLOSED_OBJ"},
			},
			{
				name:    "json_d2_unclosed_array_comma_object",
				raw:     `{"outer":"{\"m\":\"prefix \\\" x-api-key: \\\",{\\\"k\\\":\\\"SEC_D2_UNCLOSED_ARR\\\"}\"}"}`,
				secrets: []string{"SEC_D2_UNCLOSED_ARR"},
			},
			{
				name:    "logfmt_d2_unclosed_object_colon",
				raw:     `msg="prefix \" inner \\\" x-api-key: \\\":\\\"SEC_LF_D2_OBJ\\\"\""`,
				secrets: []string{"SEC_LF_D2_OBJ"},
			},
			{
				name:    "logfmt_d2_unclosed_array_comma_object",
				raw:     `msg="prefix \" inner \\\" x-api-key: \\\",{\\\"k\\\":\\\"SEC_LF_D2_ARR\\\"}\""`,
				secrets: []string{"SEC_LF_D2_ARR"},
			},
			{
				name:    "json_d3_unclosed_object_colon",
				raw:     `{"outer3":"{\"outer\":\"{\\\"m\\\":\\\"prefix \\\\\\\" x-api-key: \\\\\\\":\\\\\\\"SEC_D3_UNCLOSED_OBJ\\\\\\\"\\\"}\"}"}`,
				secrets: []string{"SEC_D3_UNCLOSED_OBJ"},
			},
			{
				name:    "json_d3_unclosed_array_comma_object",
				raw:     `{"outer3":"{\"outer\":\"{\\\"m\\\":\\\"prefix \\\\\\\" x-api-key: \\\\\\\",{\\\\\\\"k\\\\\\\":\\\\\\\"SEC_D3_UNCLOSED_ARR\\\\\\\"}\\\"}\"}"}`,
				secrets: []string{"SEC_D3_UNCLOSED_ARR"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := assertIdempotent(t, tc.raw)
				for _, sec := range tc.secrets {
					if strings.Contains(got, sec) {
						t.Fatalf("leaked %q in %q", sec, got)
					}
				}
			})
		}
	})

	t.Run("depth2_and_depth3_cross_sibling_string_scan_spoofs_redacted", func(t *testing.T) {
		cases := []struct {
			name   string
			raw    string
			secret string
			benign string
		}{
			{
				name:   "json_d2_cross_sibling_quote_spoof",
				raw:    `{"outer":"{\"a_spoof\":\"p \\\" x-api-key: \\\",{\\\"SEC_D2_CROSS_SIB\",\"b_other\":\"x \\\":1}\"}"}`,
				secret: "SEC_D2_CROSS_SIB",
				benign: "b_other",
			},
			{
				name:   "json_d2_cross_sibling_quote_spoof_closed_array",
				raw:    `{"outer":"{\"a_spoof\":\"p \\\" x-api-key: \\\",{\\\"SEC_D2_CROSS_SIB_ARR\",\"b_other\":\"x \\\":1}]\"}"}`,
				secret: "SEC_D2_CROSS_SIB_ARR",
				benign: "b_other",
			},
			{
				name:   "json_d3_cross_sibling_quote_spoof",
				raw:    `{"outer3":"{\"outer\":\"{\\\"a_spoof\\\":\\\"p \\\\\\\" x-api-key: \\\\\\\",{\\\\\\\"SEC_D3_CROSS_SIB\\\",\\\"b_other\\\":\\\"x \\\\\\\":1}\\\"}\"}"}`,
				secret: "SEC_D3_CROSS_SIB",
				benign: "b_other",
			},
			{
				name:   "json_d3_cross_sibling_quote_spoof_closed_array",
				raw:    `{"outer3":"{\"outer\":\"{\\\"a_spoof\\\":\\\"p \\\\\\\" x-api-key: \\\\\\\",{\\\\\\\"SEC_D3_CROSS_SIB_ARR\\\",\\\"b_other\\\":\\\"x \\\\\\\":1}]\\\"}\"}"}`,
				secret: "SEC_D3_CROSS_SIB_ARR",
				benign: "b_other",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := assertIdempotent(t, tc.raw)
				if strings.Contains(got, tc.secret) {
					t.Fatalf("leaked %q in %q", tc.secret, got)
				}
				if !strings.Contains(got, tc.benign) {
					t.Fatalf("over-redacted %q in %q", tc.benign, got)
				}
			})
		}

		t.Run("json_d2_sibling_string_trailing_literal_backslash_preserved", func(t *testing.T) {
			d0 := `{"hdr":"x-api-key: ","path":"C:\\","ok":"BENIGN_D2_TRAIL_BS"}`
			d1Bytes, err := json.Marshal(d0)
			if err != nil {
				t.Fatalf("json.Marshal d1: %v", err)
			}
			d1Obj := fmt.Sprintf(`{"m":%s}`, string(d1Bytes))
			d2Bytes, err := json.Marshal(d1Obj)
			if err != nil {
				t.Fatalf("json.Marshal d2: %v", err)
			}
			raw := fmt.Sprintf(`{"outer":%s}`, string(d2Bytes))
			got := assertIdempotent(t, raw)
			var outer map[string]string
			if err := json.Unmarshal([]byte(got), &outer); err != nil {
				t.Fatalf("outer JSON corrupted: %v\ngot=%s", err, got)
			}
			var inner map[string]string
			if err := json.Unmarshal([]byte(outer["outer"]), &inner); err != nil {
				t.Fatalf("d1 JSON corrupted: %v\ngot=%q", err, outer["outer"])
			}
			if !json.Valid([]byte(inner["m"])) {
				t.Fatalf("d2 JSON corrupted: %q", inner["m"])
			}
			if !strings.Contains(inner["m"], "BENIGN_D2_TRAIL_BS") {
				t.Fatalf("over-redacted benign field: %q", inner["m"])
			}
		})
	})

	t.Run("deeper_escaped_quote_than_outer_depth_rejected", func(t *testing.T) {
		cases := []struct {
			name   string
			raw    string
			secret string
		}{
			{
				name:   "outer1_base3_unclosed_array_spoof",
				raw:    `{"msg":"x-api-key: \\\",{\\\"k\\\":\\\"SEC_OUTER1_BASE3_SPOOF\\\"}"}`,
				secret: "SEC_OUTER1_BASE3_SPOOF",
			},
			{
				name:   "outer1_base3_closed_array_spoof",
				raw:    `{"msg":"x-api-key: \\\",{\\\"k\\\":\\\"SEC_OUTER1_BASE3_CLOSED_ARR\\\"}]"}`,
				secret: "SEC_OUTER1_BASE3_CLOSED_ARR",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := assertIdempotent(t, tc.raw)
				if strings.Contains(got, tc.secret) {
					t.Fatalf("leaked %q in %q", tc.secret, got)
				}
				if !json.Valid([]byte(got)) {
					t.Fatalf("outer JSON corrupted: %q", got)
				}
				idx := strings.Index(tc.raw, `\\\"`)
				if idx < 0 {
					t.Fatalf("missing triple-backslash quote in %q", tc.raw)
				}
				if isClosingEscapedOuterQuoteOrControlAt(tc.raw, idx, 1) {
					t.Fatalf("isClosingEscapedOuterQuoteOrControlAt(baseBS=3, outerEscBS=1) = true, want false")
				}
			})
		}
	})

	t.Run("post_container_depth2_and_depth3_unclosed_secrets_redacted", func(t *testing.T) {
		cases := []struct {
			name        string
			raw         string
			secrets     []string
			checkJSON   bool
			checkLogfmt bool
		}{
			{
				name:      "json_d2_inner_after_empty_obj_colon_secret",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\":\\\"SECRET_D2_COLON\\\"\"}"}`,
				secrets:   []string{"SECRET_D2_COLON"},
				checkJSON: true,
			},
			{
				name:      "json_d2_inner_after_empty_obj_comma_elem_secret",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\",\\\"SECRET_D2_ELEM\\\"\"}"}`,
				secrets:   []string{"SECRET_D2_ELEM"},
				checkJSON: true,
			},
			{
				name:      "json_d2_inner_after_empty_obj_comma_kv_secret",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\",\\\"token\\\":\\\"SECRET_D2_KV\\\"\"}"}`,
				secrets:   []string{"SECRET_D2_KV"},
				checkJSON: true,
			},
			{
				name:      "json_d2_inner_after_empty_obj_comma_custom_secret_header_value",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\",\\\"secret\\\":\\\"SECRET_CUSTOM_HEADER_VAL\\\"\"}"}`,
				secrets:   []string{"SECRET_CUSTOM_HEADER_VAL"},
				checkJSON: true,
			},
			{
				name:      "d2_empty_arr_comma_kv",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: []\\\",\\\"token\\\":\\\"SEC_ARR_KV\\\"\"}"}`,
				secrets:   []string{"SEC_ARR_KV"},
				checkJSON: true,
			},
			{
				name:      "d3_empty_obj_comma_kv",
				raw:       `{"outer3":"{\"outer\":\"{\\\"m\\\":\\\"inner \\\\\\\"x-api-key: {}\\\\\\\",\\\\\\\"token\\\\\\\":\\\\\\\"SEC_D3_KV\\\\\\\"\\\"}\"}"}`,
				secrets:   []string{"SEC_D3_KV"},
				checkJSON: true,
			},
			{
				name:        "logfmt_d2_after_empty_obj_colon_secret",
				raw:         `msg="x-api-key: {\"m\": \"inner \\\"x-api-key: {}\\\":\\\"SECRET_LF_COLON\\\"\"}"`,
				secrets:     []string{"SECRET_LF_COLON"},
				checkLogfmt: true,
			},
			{
				name:        "logfmt_d2_after_empty_obj_comma_elem_secret",
				raw:         `msg="x-api-key: {\"m\": \"inner \\\"x-api-key: {}\\\",\\\"SECRET_LF_ELEM\\\"\"}"`,
				secrets:     []string{"SECRET_LF_ELEM"},
				checkLogfmt: true,
			},
			{
				name:        "logfmt_d2_empty_arr_comma_kv",
				raw:         `msg="x-api-key: {\"m\": \"inner \\\"x-api-key: []\\\", \\\"token\\\": \\\"SEC_LF_ARR_KV\\\"\"}"`,
				secrets:     []string{"SEC_LF_ARR_KV"},
				checkLogfmt: true,
			},
			{
				name:        "d2_logfmt_like_1505_with_token_secret",
				raw:         `msg="x-api-key: {\"msg\": \"inner \\\"x-api-key: {}\\\", \\\"token\\\": \\\"SEC_1505_TOK\\\"\", \"key\": \"SECRET\"}"`,
				secrets:     []string{"SEC_1505_TOK", "SECRET"},
				checkLogfmt: true,
			},
			{
				name:        "d2_logfmt_dot_key_with_non_benign_secret_value",
				raw:         `msg="x-api-key: {\"msg\": \"inner \\\"x-api-key: {}\\\", \\\".x\\\": \\\"SECRET_DOT_X\\\"\", \"key\": \"SECRET\"}"`,
				secrets:     []string{"SECRET_DOT_X", "SECRET"},
				checkLogfmt: true,
			},
			{
				name:      "d2_comma_leading_space_secret",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\", \\\" SECRET_SPACE\\\"\"}"}`,
				secrets:   []string{"SECRET_SPACE"},
				checkJSON: true,
			},
			{
				name:      "d2_colon_leading_dot_secret",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\":\\\".SECRET_DOT\\\"\"}"}`,
				secrets:   []string{"SECRET_DOT"},
				checkJSON: true,
			},
			{
				name:      "d2_comma_kv_leading_space_secret",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\",\\\"token\\\":\\\" SECRET_KV_SPACE\\\"\"}"}`,
				secrets:   []string{"SECRET_KV_SPACE"},
				checkJSON: true,
			},
			{
				name:      "d2_comma_kv_leading_dot_secret",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\",\\\"token\\\":\\\".SECRET_KV_DOT\\\"\"}"}`,
				secrets:   []string{"SECRET_KV_DOT"},
				checkJSON: true,
			},
			{
				name:      "d2_comma_unclosed_leading_space_secret",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\", \\\" SECRET_UNCLOSED\"}"}`,
				secrets:   []string{"SECRET_UNCLOSED"},
				checkJSON: true,
			},
			{
				name:        "d2_logfmt_benign_first_then_secret_second_pair",
				raw:         `msg="x-api-key: {\"msg\": \"inner \\\"x-api-key: {}\\\", \\\".x\\\": \\\"ok\\\", \\\"token\\\": \\\"LEAK_2ND\\\"\", \"key\": \"SECRET\"}"`,
				secrets:     []string{"LEAK_2ND", "SECRET"},
				checkLogfmt: true,
			},
			{
				name:        "d2_logfmt_sensitive_key_with_prose_word_redacted",
				raw:         `msg="x-api-key: {\"msg\": \"inner \\\"x-api-key: {}\\\", \\\"token\\\": \\\"enabled\\\"\", \"key\": \"SECRET\"}"`,
				secrets:     []string{"enabled", "SECRET"},
				checkLogfmt: true,
			},
			{
				name:      "d2_benign_pair_with_unclosed_outer_tail_redacted",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\", \\\".x\\\": \\\"ok\\\"\", \"LEAK_UNCLOSED_OUTER\""}`,
				secrets:   []string{"LEAK_UNCLOSED_OUTER"},
				checkJSON: true,
			},
			{
				name:      "d2_colon_after_container_with_benign_kv_still_redacted",
				raw:       `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\":\\\".x\\\":\\\"ok\\\"\"}"}`,
				secrets:   []string{`\\\".x\\\":\\\"ok\\\"`},
				checkJSON: true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := assertIdempotent(t, tc.raw)
				for _, sec := range tc.secrets {
					if strings.Contains(got, sec) {
						t.Fatalf("leaked %q in %q", sec, got)
					}
				}
				if tc.checkJSON {
					var outer map[string]string
					if err := json.Unmarshal([]byte(got), &outer); err != nil {
						t.Fatalf("outer JSON corrupted: %v\ngot=%s", err, got)
					}
				}
				if tc.checkLogfmt {
					const prefix = `msg="x-api-key: `
					if !strings.HasPrefix(got, prefix) || !strings.HasSuffix(got, `"`) {
						t.Fatalf("logfmt msg framing corrupted: %q", got)
					}
					unq, err := strconv.Unquote(got[len("msg="):])
					if err != nil {
						t.Fatalf("logfmt msg unquote failed: %v\ngot=%q", err, got)
					}
					jsonPayload := strings.TrimPrefix(unq, "x-api-key: ")
					if !json.Valid([]byte(jsonPayload)) {
						t.Fatalf("inner JSON payload corrupted: %q", jsonPayload)
					}
				}
			})
		}

		t.Run("valid_closed_d2_container_with_benign_sibling_still_preserved", func(t *testing.T) {
			d0 := `{"hdr":"x-api-key: {}","note":"BENIGN_SIB_VAL","ok":true}`
			d1Bytes, err := json.Marshal(d0)
			if err != nil {
				t.Fatalf("json.Marshal d1: %v", err)
			}
			d1Obj := fmt.Sprintf(`{"m":%s,"api_key":"SEC_D1_SIB"}`, string(d1Bytes))
			d2Bytes, err := json.Marshal(d1Obj)
			if err != nil {
				t.Fatalf("json.Marshal d2: %v", err)
			}
			raw := fmt.Sprintf(`{"outer":%s}`, string(d2Bytes))
			got := assertIdempotent(t, raw)
			if strings.Contains(got, "SEC_D1_SIB") {
				t.Fatalf("leaked SEC_D1_SIB in %q", got)
			}
			if !strings.Contains(got, "BENIGN_SIB_VAL") {
				t.Fatalf("over-redacted BENIGN_SIB_VAL in %q", got)
			}
			var outer map[string]string
			if err := json.Unmarshal([]byte(got), &outer); err != nil {
				t.Fatalf("outer JSON corrupted: %v\ngot=%s", err, got)
			}
			var inner map[string]string
			if err := json.Unmarshal([]byte(outer["outer"]), &inner); err != nil {
				t.Fatalf("d1 JSON corrupted: %v\ngot=%q", err, outer["outer"])
			}
			if !json.Valid([]byte(inner["m"])) {
				t.Fatalf("d2 JSON corrupted: %q", inner["m"])
			}

			lfRaw := `msg="x-api-key: {\"m\": \"{\\\"hdr\\\":\\\"x-api-key: {}\\\",\\\"note\\\":\\\"BENIGN_LF_SIB_VAL\\\"}\", \"key\": \"SEC_LF_D1\"}"`
			lfGot := assertIdempotent(t, lfRaw)
			if strings.Contains(lfGot, "SEC_LF_D1") {
				t.Fatalf("leaked SEC_LF_D1 in %q", lfGot)
			}
			if !strings.Contains(lfGot, "BENIGN_LF_SIB_VAL") {
				t.Fatalf("over-redacted BENIGN_LF_SIB_VAL in %q", lfGot)
			}
		})

		t.Run("unbraced_benign_multi_pair_and_primitives_preserved", func(t *testing.T) {
			raw := `msg="x-api-key: {\"msg\": \"inner \\\"x-api-key: {}\\\", \\\".x\\\": \\\"ok\\\", \\\"enabled\\\": true, \\\"empty\\\": null\", \"key\": \"SECRET_MULTI\"}"`
			got := assertIdempotent(t, raw)
			if strings.Contains(got, "SECRET_MULTI") {
				t.Fatalf("leaked SECRET_MULTI in %q", got)
			}
			if !strings.Contains(got, `\\\".x\\\": \\\"ok\\\"`) || !strings.Contains(got, `\\\"enabled\\\": true`) || !strings.Contains(got, `\\\"empty\\\": null`) {
				t.Fatalf("over-redacted benign unbraced siblings in %q", got)
			}
		})

		t.Run("whitespace_straddling_call_limit_does_not_poison_memo", func(t *testing.T) {
			// At baseBS=3, escaped whitespace is \\n (wsBS=2). Enter
			// tailStateExpectObjColon with \\n straddling callLimit so an
			// unguarded whitespace skip would treat '\\' as a deterministic
			// missing-colon syntax failure and poison tailMemo.
			state := &colonJSONContainerScanState{
				tailScan: escapedJSONTailScanState{
					tailFailBudget: escapedJSONTailPostBudgetCap,
				},
			}
			prefix := `:\\\"v\\\",\\\"k\\\"`
			pad := strings.Repeat(" ", escapedJSONTailPostBudgetCap-len(prefix)-2)
			line := prefix + pad + `\\n:\\\"v2\\\"}\"` + `"`
			if validateEscapedJSONTail(line, 0, 3, state) {
				t.Fatalf("expected truncated scan to return false")
			}
			if len(state.tailScan.tailMemo) != 0 {
				t.Fatalf("budget-straddled whitespace wrote tailMemo entries: %v", state.tailScan.tailMemo)
			}
		})

		t.Run("memo_key_isolates_enclosing_object_vs_array_at_same_offset", func(t *testing.T) {
			// Warm tailMemo at the closing ']' offset under enclosing=Array,
			// then validate an object ':' prefix landing on the exact same ']'
			// offset. Memo keys must isolate enclosing kind so ']' still fails
			// under enclosing=Object.
			state := &colonJSONContainerScanState{
				tailScan: newEscapedJSONTailScanState(128),
			}
			arrLine := `,\"a\"]"`
			objLine := `:\"a\"]"`
			if !validateEscapedJSONTail(arrLine, 0, 1, state) {
				t.Fatalf("expected valid array tail %q to pass", arrLine)
			}
			if validateEscapedJSONTail(objLine, 0, 1, state) {
				t.Fatalf("expected mismatched object tail %q to fail despite cached array offset", objLine)
			}
		})

		t.Run("repeated_unbraced_post_container_fragments_scale_linearly", func(t *testing.T) {
			var b strings.Builder
			b.WriteString(`{"outer":"{\"m\":\"`)
			for i := 0; i < 400; i++ {
				b.WriteString(`inner \\\"x-api-key: {}\\\", \\\".x\\\": \\\"SECRET_`)
				b.WriteString(strconv.Itoa(i))
				b.WriteString(`\\\" `)
			}
			b.WriteString(`\"}"}`)
			raw := b.String()
			start := time.Now()
			got := SanitizeCollectorDiagnostics(raw, nil, nil)
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("repeated unbraced post-container redaction took %v, want <2s", elapsed)
			}
			if strings.Contains(got, "SECRET_0") || strings.Contains(got, "SECRET_399") {
				t.Fatalf("leaked secret in repeated unbraced fragment output")
			}
		})

		t.Run("escaped_quote_paren_and_semicolon_do_not_bypass_tail_validation", func(t *testing.T) {
			cases := []struct {
				name   string
				raw    string
				secret string
			}{
				{
					name:   "unbraced_sibling_tail_paren",
					raw:    `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\", \\\".x\\\": \\\"ok\\\"\"); SEC_D2_SIB_PAREN2\""}`,
					secret: "SEC_D2_SIB_PAREN2",
				},
				{
					name:   "unbraced_sibling_tail_semicolon",
					raw:    `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\", \\\".x\\\": \\\"ok\\\"\"; SEC_D2_SIB_SEMI2\""}`,
					secret: "SEC_D2_SIB_SEMI2",
				},
				{
					name:   "validate_tail_paren",
					raw:    `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\"\"); SEC_D2_PAREN\""}`,
					secret: "SEC_D2_PAREN",
				},
				{
					name:   "validate_tail_semicolon",
					raw:    `{"outer":"{\"m\":\"inner \\\"x-api-key: {}\\\"\"; SEC_D2_SEMI\""}`,
					secret: "SEC_D2_SEMI",
				},
				{
					name:   "closing_outer_quote_paren",
					raw:    `{"outer":"{\"m\":\"x-api-key: {}\"); SEC_D2_BYPASS_640\"}"}`,
					secret: "SEC_D2_BYPASS_640",
				},
				{
					name:   "closing_outer_quote_semicolon",
					raw:    `{"outer":"{\"m\":\"x-api-key: {}\"; SEC_D2_BYPASS_SEMI\"}"}`,
					secret: "SEC_D2_BYPASS_SEMI",
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					got := assertIdempotent(t, tc.raw)
					if strings.Contains(got, tc.secret) {
						t.Fatalf("leaked %s in %q", tc.secret, got)
					}
					if !json.Valid([]byte(got)) {
						t.Fatalf("outer JSON corrupted: %q", got)
					}
				})
			}

			rawCall := `call("x-api-key: {}"); status=ok`
			gotCall := assertIdempotent(t, rawCall)
			if !strings.Contains(gotCall, "status=ok") {
				t.Fatalf("over-redacted raw outer call wrapper tail in %q", gotCall)
			}
		})

		t.Run("whitespace_and_compound_delimiter_bridges_redact_and_stay_idempotent", func(t *testing.T) {
			d3Layer1, err := json.Marshal(`{"m": "\"x-api-key: {}\" \".SECRET_D3_DOT\"", "ok": "BENIGN_D3"}`)
			if err != nil {
				t.Fatalf("marshal d3 layer 1: %v", err)
			}
			d3Layer2, err := json.Marshal(fmt.Sprintf(`{"mid":%s}`, string(d3Layer1)))
			if err != nil {
				t.Fatalf("marshal d3 layer 2: %v", err)
			}
			d3Raw := fmt.Sprintf(`{"outer":%s}`, string(d3Layer2))

			cases := []struct {
				name       string
				raw        string
				secret     string
				keep       string
				jsonLayers int
			}{
				{
					name:       "d1_ws_leading_space",
					raw:        `{"m": "\"x-api-key: {}\" \" SECRET_D1_SPACE\"", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_SPACE",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d1_ws_leading_dot",
					raw:        `{"m": "\"x-api-key: {}\" \".SECRET_D1_DOT\"", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_DOT",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d1_ws_leading_colon",
					raw:        `{"m": "\"x-api-key: {}\" \":SECRET_D1_COLON\"", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_COLON",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d1_ws_empty_header_leading_space",
					raw:        `{"m": "\"x-api-key: \" \" SECRET_D1_EMPTY\"", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_EMPTY",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d2_ws_leading_space",
					raw:        `{"outer": "{\"m\": \"\\\"x-api-key: {}\\\" \\\" SECRET_D2_SPACE\\\"\", \"ok\": \"BENIGN_D2\"}"}`,
					secret:     "SECRET_D2_SPACE",
					keep:       "BENIGN_D2",
					jsonLayers: 2,
				},
				{
					name:       "d2_ws_leading_dot",
					raw:        `{"outer": "{\"m\": \"\\\"x-api-key: {}\\\" \\\".SECRET_D2_DOT\\\"\", \"ok\": \"BENIGN_D2\"}"}`,
					secret:     "SECRET_D2_DOT",
					keep:       "BENIGN_D2",
					jsonLayers: 2,
				},
				{
					name:       "d2_ws_leading_colon",
					raw:        `{"outer": "{\"m\": \"\\\"x-api-key: {}\\\" \\\":SECRET_D2_COLON\\\"\", \"ok\": \"BENIGN_D2\"}"}`,
					secret:     "SECRET_D2_COLON",
					keep:       "BENIGN_D2",
					jsonLayers: 2,
				},
				{
					name:       "d2_ws_empty_header_leading_space",
					raw:        `{"outer": "{\"m\": \"\\\"x-api-key: \\\" \\\" SECRET_D2_EMPTY\\\"\", \"ok\": \"BENIGN_D2\"}"}`,
					secret:     "SECRET_D2_EMPTY",
					keep:       "BENIGN_D2",
					jsonLayers: 2,
				},
				{
					name:       "d1_escnl_bridge_leading_space",
					raw:        `{"m": "\"x-api-key: {}\"\n\" SECRET_D1_ESCNL\"", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_ESCNL",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d1_esctab_bridge_leading_dot",
					raw:        `{"m": "\"x-api-key: {}\"\t\".SECRET_D1_ESCTAB\"", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_ESCTAB",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d2_escnl_bridge_leading_space",
					raw:        `{"outer": "{\"m\": \"\\\"x-api-key: {}\\\"\\n\\\" SECRET_D2_ESCNL\\\"\", \"ok\": \"BENIGN_D2\"}"}`,
					secret:     "SECRET_D2_ESCNL",
					keep:       "BENIGN_D2",
					jsonLayers: 2,
				},
				{
					name:       "d1_adjacent_quotes_leading_space",
					raw:        `{"m": "\"x-api-key: {}\"\" SECRET_D1_ADJ\"", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_ADJ",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d2_adjacent_quotes_leading_dot",
					raw:        `{"outer": "{\"m\": \"\\\"x-api-key: {}\\\"\\\".SECRET_D2_ADJ\\\"\", \"ok\": \"BENIGN_D2\"}"}`,
					secret:     "SECRET_D2_ADJ",
					keep:       "BENIGN_D2",
					jsonLayers: 2,
				},
				{
					name:       "d3_ws_leading_dot",
					raw:        d3Raw,
					secret:     "SECRET_D3_DOT",
					keep:       "BENIGN_D3",
					jsonLayers: 3,
				},
				{
					name:       "d1_compound_comma_bracket",
					raw:        `{"m": "\"x-api-key: \", [\" SECRET_D1_COMMA_BRACKET\"]", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_COMMA_BRACKET",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d1_compound_comma_brace",
					raw:        `{"m": "\"x-api-key: \", {\".SECRET_D1_COMMA_BRACE\":1}", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_COMMA_BRACE",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d1_compound_colon_bracket",
					raw:        `{"m": "\"x-api-key: \": [\" SECRET_D1_COLON_BRACKET\"]", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_COLON_BRACKET",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d1_compound_colon_brace",
					raw:        `{"m": "\"x-api-key: \":{\".SECRET_D1_COLON_BRACE\":1}", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_COLON_BRACE",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d1_compound_double_comma",
					raw:        `{"m": "\"x-api-key: \",, \" SECRET_D1_DOUBLE_COMMA\"", "ok": "BENIGN_D1"}`,
					secret:     "SECRET_D1_DOUBLE_COMMA",
					keep:       "BENIGN_D1",
					jsonLayers: 1,
				},
				{
					name:       "d2_compound_comma_bracket",
					raw:        `{"outer": "{\"m\": \"\\\"x-api-key: \\\", [\\\" SECRET_D2_COMMA_BRACKET\\\"]\", \"ok\": \"BENIGN_D2\"}"}`,
					secret:     "SECRET_D2_COMMA_BRACKET",
					keep:       "BENIGN_D2",
					jsonLayers: 2,
				},
				{
					name:       "d2_compound_comma_brace",
					raw:        `{"outer": "{\"m\": \"\\\"x-api-key: \\\", {\\\".SECRET_D2_COMMA_BRACE\\\":1}\", \"ok\": \"BENIGN_D2\"}"}`,
					secret:     "SECRET_D2_COMMA_BRACE",
					keep:       "BENIGN_D2",
					jsonLayers: 2,
				},
				{
					name:       "d2_compound_colon_bracket",
					raw:        `{"outer": "{\"m\": \"\\\"x-api-key: \\\": [\\\" SECRET_D2_COLON_BRACKET\\\"]\", \"ok\": \"BENIGN_D2\"}"}`,
					secret:     "SECRET_D2_COLON_BRACKET",
					keep:       "BENIGN_D2",
					jsonLayers: 2,
				},
				{
					name:       "d2_compound_colon_brace",
					raw:        `{"outer": "{\"m\": \"\\\"x-api-key: \\\":{\\\".SECRET_D2_COLON_BRACE\\\":1}\", \"ok\": \"BENIGN_D2\"}"}`,
					secret:     "SECRET_D2_COLON_BRACE",
					keep:       "BENIGN_D2",
					jsonLayers: 2,
				},
				{
					name:       "d2_compound_double_comma",
					raw:        `{"outer": "{\"m\": \"\\\"x-api-key: \\\",, \\\" SECRET_D2_DOUBLE_COMMA\\\"\", \"ok\": \"BENIGN_D2\"}"}`,
					secret:     "SECRET_D2_DOUBLE_COMMA",
					keep:       "BENIGN_D2",
					jsonLayers: 2,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					got := assertIdempotent(t, tc.raw)
					if strings.Contains(got, tc.secret) {
						t.Fatalf("leaked %s in %q", tc.secret, got)
					}
					if !strings.Contains(got, tc.keep) {
						t.Fatalf("over-redacted %s in %q", tc.keep, got)
					}
					cur := got
					for layer := 0; layer < tc.jsonLayers; layer++ {
						var obj map[string]string
						if err := json.Unmarshal([]byte(cur), &obj); err != nil {
							t.Fatalf("layer %d JSON corrupted: %v\ncur=%q", layer, err, cur)
						}
						if next, ok := obj["outer"]; ok {
							cur = next
						} else if next, ok := obj["mid"]; ok {
							cur = next
						}
					}
				})
			}

			t.Run("positive_controls_literal_quoted_comma_and_safe_logfmt", func(t *testing.T) {
				d1Comma := `{"hdr": "x-api-key: \",\"", "ok": "BENIGN_D1_COMMA_VAL"}`
				gotD1 := assertIdempotent(t, d1Comma)
				if !strings.Contains(gotD1, "BENIGN_D1_COMMA_VAL") || !json.Valid([]byte(gotD1)) {
					t.Fatalf("unexpected d1 literal comma output: %q", gotD1)
				}

				d2Comma := `{"outer": "{\"hdr\": \"x-api-key: \\\",\\\"\", \"ok\": \"BENIGN_D2_COMMA_VAL\"}"}`
				gotD2 := assertIdempotent(t, d2Comma)
				if !strings.Contains(gotD2, "BENIGN_D2_COMMA_VAL") {
					t.Fatalf("over-redacted BENIGN_D2_COMMA_VAL in %q", gotD2)
				}
				var outer map[string]string
				if err := json.Unmarshal([]byte(gotD2), &outer); err != nil {
					t.Fatalf("d2 outer JSON corrupted: %v\ngot=%q", err, gotD2)
				}
				if !json.Valid([]byte(outer["outer"])) {
					t.Fatalf("d2 layer-1 JSON corrupted: %q", outer["outer"])
				}

				safeLF := `msg="x-api-key: \" \" status=\"200\""`
				gotLF := assertIdempotent(t, safeLF)
				if !strings.Contains(gotLF, `status=\"200\"`) {
					t.Fatalf("over-redacted safe logfmt KV in %q", gotLF)
				}

				d1Empty := `{"hdr": "x-api-key: \"\"", "ok": "BENIGN_D1_EMPTY"}`
				gotD1Empty := assertIdempotent(t, d1Empty)
				if gotD1Empty != d1Empty {
					t.Fatalf("unexpected d1 empty quote output: got %q want %q", gotD1Empty, d1Empty)
				}

				d2Empty := `{"outer": "{\"hdr\": \"x-api-key: \\\"\\\"\", \"ok\": \"BENIGN_D2_EMPTY\"}"}`
				gotD2Empty := assertIdempotent(t, d2Empty)
				if gotD2Empty != d2Empty {
					t.Fatalf("unexpected d2 empty quote output: got %q want %q", gotD2Empty, d2Empty)
				}
			})
		})
	})
}

func TestSanitizeEscapedJSONDelimiterFollowUps(t *testing.T) {
	t.Parallel()

	assertIdempotent := func(t *testing.T, raw string) string {
		t.Helper()
		p1 := SanitizeCollectorDiagnostics(raw, nil, nil)
		p2 := SanitizeCollectorDiagnostics(p1, nil, nil)
		if p2 != p1 {
			t.Fatalf("non-idempotent sanitization:\nraw=%q\np1 =%q\np2 =%q", raw, p1, p2)
		}
		return p1
	}

	assertJSONLayersValid := func(t *testing.T, got string, layers int) {
		t.Helper()
		cur := got
		for layer := 0; layer < layers; layer++ {
			var obj map[string]string
			if err := json.Unmarshal([]byte(cur), &obj); err != nil {
				t.Fatalf("layer %d JSON corrupted: %v\ncur=%q", layer, err, cur)
			}
			if next, ok := obj["outer"]; ok {
				cur = next
			} else if next, ok := obj["mid"]; ok {
				cur = next
			}
		}
	}

	wrapDepth3 := func(t *testing.T, innerJSON string) string {
		t.Helper()
		l1, err := json.Marshal(innerJSON)
		if err != nil {
			t.Fatalf("marshal layer 1: %v", err)
		}
		l2, err := json.Marshal(fmt.Sprintf(`{"mid":%s}`, string(l1)))
		if err != nil {
			t.Fatalf("marshal layer 2: %v", err)
		}
		return fmt.Sprintf(`{"outer":%s}`, string(l2))
	}

	type leakCase struct {
		name       string
		raw        string
		secret     string
		keep       string
		jsonLayers int
	}

	cases := []leakCase{
		// Unclosed k=v secrets across escaped-quote bridges.
		{
			name:       "unclosed_kv_d1_space_quoted_k1",
			raw:        `{"m": "\"x-api-key: {}\" \" k1=UNCLOSED_SECRET_K1", "ok": "BENIGN"}`,
			secret:     "UNCLOSED_SECRET_K1",
			keep:       "BENIGN",
			jsonLayers: 1,
		},
		{
			name:       "unclosed_kv_d1_space_quoted_v1",
			raw:        `{"m": "\"x-api-key: {}\" \" v1=SECRET_TOKEN_98765", "ok": "BENIGN"}`,
			secret:     "SECRET_TOKEN_98765",
			keep:       "BENIGN",
			jsonLayers: 1,
		},
		{
			name:       "unclosed_kv_d1_empty_hdr_space_quoted_k1",
			raw:        `{"m": "\"x-api-key: \" \" k1=UNCLOSED_SECRET_EMPTY", "ok": "BENIGN"}`,
			secret:     "UNCLOSED_SECRET_EMPTY",
			keep:       "BENIGN",
			jsonLayers: 1,
		},
		{
			name:       "unclosed_kv_d1_compound_comma_bracket_k1",
			raw:        `{"m": "\"x-api-key: \", [\" k1=UNCLOSED_SECRET_CB", "ok": "BENIGN"}`,
			secret:     "UNCLOSED_SECRET_CB",
			keep:       "BENIGN",
			jsonLayers: 1,
		},
		{
			name:       "unclosed_kv_d1_open_space_quote_direct_k1",
			raw:        `{"m": "x-api-key: \" \" k1=UNCLOSED_SECRET_DIRECT", "ok": "BENIGN"}`,
			secret:     "UNCLOSED_SECRET_DIRECT",
			keep:       "BENIGN",
			jsonLayers: 1,
		},
		{
			name:       "unclosed_kv_d2_space_quoted_k1",
			raw:        `{"outer": "{\"m\": \"\\\"x-api-key: {}\\\" \\\" k1=UNCLOSED_SECRET_D2\", \"ok\": \"BENIGN\"}"}`,
			secret:     "UNCLOSED_SECRET_D2",
			keep:       "BENIGN",
			jsonLayers: 2,
		},
		// Trailing colon or dot directly attached to secret suffixes after quoted tokens.
		{
			name:       "attached_suffix_d1_escaped_tab_colon_secret",
			raw:        `{"a_pre":"echo \"it's on\" && tr -d '\"' f","b_hdr":"grep 'token=' f \"x-api-key: {}\"\\t\":SEC_B1_1\"","c_post":"don't touch status=\"200\" ok"}`,
			secret:     "SEC_B1_1",
			keep:       `status=\"200\"`,
			jsonLayers: 1,
		},
		{
			name:       "attached_suffix_d1_lead_space_word_colon_secret",
			raw:        `{"m": "\"x-api-key: {}\" foo\":SEC_B1_SP_COLON\"", "ok": "BENIGN"}`,
			secret:     "SEC_B1_SP_COLON",
			keep:       "BENIGN",
			jsonLayers: 1,
		},
		{
			name:       "attached_suffix_d1_lead_space_word_dot_secret",
			raw:        `{"m": "\"x-api-key: {}\" foo\".SEC_B1_SP_DOT\"", "ok": "BENIGN"}`,
			secret:     "SEC_B1_SP_DOT",
			keep:       "BENIGN",
			jsonLayers: 1,
		},
		{
			name:       "attached_suffix_d1_lead_comma_word_colon_secret",
			raw:        `{"m": "\"x-api-key: {}\",foo\":SEC_B1_COM_COLON\"", "ok": "BENIGN"}`,
			secret:     "SEC_B1_COM_COLON",
			keep:       "BENIGN",
			jsonLayers: 1,
		},
		{
			name:       "attached_suffix_d1_open_lead_space_word_colon_secret",
			raw:        `{"m": "x-api-key: \" foo\":SEC_B1_OPEN_COLON", "ok": "BENIGN"}`,
			secret:     "SEC_B1_OPEN_COLON",
			keep:       "BENIGN",
			jsonLayers: 1,
		},
		{
			name:       "attached_suffix_d1_open_lead_space_word_dot_secret",
			raw:        `{"m": "x-api-key: \" foo\".SEC_B1_OPEN_DOT", "ok": "BENIGN"}`,
			secret:     "SEC_B1_OPEN_DOT",
			keep:       "BENIGN",
			jsonLayers: 1,
		},
		{
			name:       "attached_suffix_d2_escaped_tab_colon_secret",
			raw:        `{"outer": "{\"m\": \"\\\"x-api-key: {}\\\"\\\\t\\\":SEC_B1_D2\\\"\", \"ok\": \"BENIGN\"}"}`,
			secret:     "SEC_B1_D2",
			keep:       "BENIGN",
			jsonLayers: 2,
		},
		// Safe framing key names holding secrets inside or across escaped quotes.
		{
			name:       "safe_kv_d1_single_quoted_space_status_secret",
			raw:        `{"m":"x-api-key: \" status=SEC_KV_STATUS_99\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_KV_STATUS_99",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "safe_kv_d1_single_quoted_space_msg_secret",
			raw:        `{"m":"x-api-key: \" msg=SEC_KV_MSG_99\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_KV_MSG_99",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "safe_kv_d2_single_quoted_space_status_secret",
			raw:        `{"outer":"{\"m\":\"x-api-key: \\\" status=SEC_KV_STATUS_99\\\"\",\"ok\":\"BENIGN_L2\"}"}`,
			secret:     "SEC_KV_STATUS_99",
			keep:       "BENIGN_L2",
			jsonLayers: 2,
		},
		{
			name:       "safe_kv_d3_single_quoted_space_status_secret",
			raw:        wrapDepth3(t, `{"m":"x-api-key: \" status=SEC_KV_STATUS_D3\"","ok":"BENIGN_L3"}`),
			secret:     "SEC_KV_STATUS_D3",
			keep:       "BENIGN_L3",
			jsonLayers: 3,
		},
		{
			name:       "safe_kv_d1_bridged_space_status_secret",
			raw:        `{"m":"\"x-api-key: {}\" \" status=SEC_KV_STATUS_99\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_KV_STATUS_99",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "safe_kv_d1_adjacent_quotes_status_secret",
			raw:        `{"m":"\"x-api-key: \"\" status=SEC_KV_STATUS_99\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_KV_STATUS_99",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "safe_kv_d1_adjacent_quotes_status_200_then_secret",
			raw:        `{"m":"\"x-api-key: \"\" status=\"200\" SEC_AFTER_ADJ\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_AFTER_ADJ",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "safe_kv_d1_open_space_quote_status_quoted_secret",
			raw:        `{"m":"x-api-key: \" \" status=\"SEC_KV_STATUS_99\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_KV_STATUS_99",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "safe_kv_d1_open_space_quote_status_unquoted_secret",
			raw:        `{"m":"x-api-key: \" \" status=SEC_KV_STATUS_99","ok":"BENIGN_L1"}`,
			secret:     "SEC_KV_STATUS_99",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "safe_kv_d1_open_space_quote_status_200_then_note_secret",
			raw:        `{"m":"x-api-key: \" \" status=\"200\" note=\"SEC_KV_NOTE_OPEN_99\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_KV_NOTE_OPEN_99",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "safe_kv_d1_closed_outer_status_secret",
			raw:        `{"m":"\"x-api-key: \" status=SEC_KV_STATUS_99","ok":"BENIGN_L1"}`,
			secret:     "SEC_KV_STATUS_99",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "safe_kv_d1_closed_outer_status_200_then_note_secret",
			raw:        `{"m":"\"x-api-key: \" status=\"200\" note=\"SEC_KV_NOTE_99\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_KV_NOTE_99",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "safe_kv_d2_compound_comma_bracket_status_secret",
			raw:        `{"outer":"{\"m\":\"\\\"x-api-key: \\\", [\\\" status=SEC_KV_STATUS_99\\\"]\",\"ok\":\"BENIGN_L2\"}"}`,
			secret:     "SEC_KV_STATUS_99",
			keep:       "BENIGN_L2",
			jsonLayers: 2,
		},
		// Pre-escaped JSON whitespace bridges (2^d = baseBS + 1 backslashes).
		{
			name:       "pre_esc_ws_d1_nl_dot_secret",
			raw:        `{"m":"\"x-api-key: {}\"\\n\".SEC_IDEMP_L1\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_IDEMP_L1",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "pre_esc_ws_d1_tab_dot_secret",
			raw:        `{"m":"\"x-api-key: {}\"\\t\".SEC_IDEMP_L1\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_IDEMP_L1",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "pre_esc_ws_d1_cr_dot_secret",
			raw:        `{"m":"\"x-api-key: {}\"\\r\".SEC_IDEMP_L1\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_IDEMP_L1",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "pre_esc_ws_d2_nl_dot_secret",
			raw:        `{"outer":"{\"m\":\"\\\"x-api-key: {}\\\"\\\\n\\\".SEC_IDEMP_L2\\\"\",\"ok\":\"BENIGN_L2\"}"}`,
			secret:     "SEC_IDEMP_L2",
			keep:       "BENIGN_L2",
			jsonLayers: 2,
		},
		{
			name:       "pre_esc_ws_d2_tab_dot_secret",
			raw:        `{"outer":"{\"m\":\"\\\"x-api-key: {}\\\"\\\\t\\\".SEC_IDEMP_L2\\\"\",\"ok\":\"BENIGN_L2\"}"}`,
			secret:     "SEC_IDEMP_L2",
			keep:       "BENIGN_L2",
			jsonLayers: 2,
		},
		{
			name:       "pre_esc_ws_d3_nl_dot_secret",
			raw:        wrapDepth3(t, `{"m":"\"x-api-key: {}\"\\n\".SEC_IDEMP_L3\"","ok":"BENIGN_L3"}`),
			secret:     "SEC_IDEMP_L3",
			keep:       "BENIGN_L3",
			jsonLayers: 3,
		},
		{
			name:       "pre_esc_ws_d1_quoted_nl_then_secret",
			raw:        `{"m":"x-api-key: \"\\n\" \" SEC_C_L1\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_C_L1",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "pre_esc_ws_d2_quoted_nl_then_secret",
			raw:        `{"outer":"{\"m\":\"x-api-key: \\\"\\\\n\\\" \\\" SEC_C_L2\\\"\",\"ok\":\"BENIGN_L2\"}"}`,
			secret:     "SEC_C_L2",
			keep:       "BENIGN_L2",
			jsonLayers: 2,
		},
		// Quote-parity preservation after closing outer escaped quote followed by code text.
		{
			name:       "parity_d1_js_call_tok_assignment",
			raw:        `{"m":"fetch(\"https://example.com\", {headers: \"x-api-key: {}\"}); tok=\" .SEC_E_JS_L1\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_E_JS_L1",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "parity_d2_js_call_tok_assignment",
			raw:        `{"outer":"{\"m\":\"fetch(\\\"https://example.com\\\", {headers: \\\"x-api-key: {}\\\"}); tok=\\\" .SEC_E_JS_L2\\\"\",\"ok\":\"BENIGN_L2\"}"}`,
			secret:     "SEC_E_JS_L2",
			keep:       "BENIGN_L2",
			jsonLayers: 2,
		},
		{
			name:       "parity_d3_js_call_tok_assignment",
			raw:        wrapDepth3(t, `{"m":"fetch(\"https://example.com\", {headers: \"x-api-key: {}\"}); tok=\" .SEC_E_JS_L3\"","ok":"BENIGN_L3"}`),
			secret:     "SEC_E_JS_L3",
			keep:       "BENIGN_L3",
			jsonLayers: 3,
		},
		{
			name:       "parity_d1_js_call_tok_empty_then_secret",
			raw:        `{"m":"fetch(\"https://example.com\", {headers: \"x-api-key: {}\"}); tok=\"\" \" .SEC_E_EMPTY\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_E_EMPTY",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "parity_d1_js_call_space_after_close_then_fn_call",
			raw:        `{"m":"call(\"x-api-key: {}\" ); foo(\" .SEC_E_FN\")","ok":"BENIGN_L1"}`,
			secret:     "SEC_E_FN",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
		{
			name:       "parity_d1_js_call_tok_then_safe_status",
			raw:        `{"m":"call(\"x-api-key: {}\"); tok=\" .SEC_E_KEEP_STATUS\" status=\"200\"","ok":"BENIGN_L1"}`,
			secret:     "SEC_E_KEEP_STATUS",
			keep:       `status=\"200\"`,
			jsonLayers: 1,
		},
		{
			name:       "safe_kv_d1_adjacent_quotes_unclosed_semi_secret",
			raw:        `{"m":"\"x-api-key: {}\"\"; SEC_ADJ_UNCLOSED_SEMI","ok":"BENIGN_L1"}`,
			secret:     "SEC_ADJ_UNCLOSED_SEMI",
			keep:       "BENIGN_L1",
			jsonLayers: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := assertIdempotent(t, tc.raw)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("leaked %s in %q", tc.secret, got)
			}
			if !strings.Contains(got, tc.keep) {
				t.Fatalf("over-redacted %s in %q", tc.keep, got)
			}
			assertJSONLayersValid(t, got, tc.jsonLayers)
		})
	}

	t.Run("skipEscapedJSONWhitespaceBounded_pre_escaped_and_straddle", func(t *testing.T) {
		t.Parallel()

		// Depth 1 (baseBS=1): accepts \n (1 BS) and \\n (2 BS), straddles at limit=2 before 'n'.
		pos, skipped, straddled := skipEscapedJSONWhitespaceBounded(`\\nx`, 0, 1, 4)
		if pos != 3 || !skipped || straddled {
			t.Fatalf("d1 pre-escaped full: got (%d, %v, %v), want (3, true, false)", pos, skipped, straddled)
		}
		pos, skipped, straddled = skipEscapedJSONWhitespaceBounded(`\\nx`, 0, 1, 2)
		if pos != 2 || skipped || !straddled {
			t.Fatalf("d1 pre-escaped straddle: got (%d, %v, %v), want (2, false, true)", pos, skipped, straddled)
		}

		// Depth 2 (baseBS=3): accepts \\n (2 BS) and \\\\n (4 BS), rejects \\\n (3 BS), straddles at limit=4 before 'n'.
		pos, skipped, straddled = skipEscapedJSONWhitespaceBounded(`\\\\nx`, 0, 3, 6)
		if pos != 5 || !skipped || straddled {
			t.Fatalf("d2 pre-escaped full: got (%d, %v, %v), want (5, true, false)", pos, skipped, straddled)
		}
		pos, skipped, straddled = skipEscapedJSONWhitespaceBounded(`\\\nx`, 0, 3, 5)
		if pos != 0 || skipped || straddled {
			t.Fatalf("d2 3-bs non-ws: got (%d, %v, %v), want (0, false, false)", pos, skipped, straddled)
		}
		pos, skipped, straddled = skipEscapedJSONWhitespaceBounded(`\\\\nx`, 0, 3, 4)
		if pos != 4 || skipped || !straddled {
			t.Fatalf("d2 pre-escaped straddle: got (%d, %v, %v), want (4, false, true)", pos, skipped, straddled)
		}
	})

	t.Run("positive_benign_controls", func(t *testing.T) {
		t.Parallel()

		controls := []struct {
			name       string
			raw        string
			mustKeep   []string
			jsonLayers int
		}{
			{
				name:     "logfmt_escaped_space_quote_before_status_200",
				raw:      `msg="x-api-key: \" \" status=\"200\""`,
				mustKeep: []string{`status=\"200\"`},
			},
			{
				name:       "closed_outer_before_escaped_status_200",
				raw:        `{"m":"\"x-api-key: \" status=\"200\"","ok":"BENIGN_CTL"}`,
				mustKeep:   []string{`status=\"200\"`, "BENIGN_CTL"},
				jsonLayers: 1,
			},
			{
				name:       "closed_outer_before_unquoted_status_200_component_bq",
				raw:        `{"m":"\"x-api-key: \" status=200 component=bq","ok":"BENIGN_CTL"}`,
				mustKeep:   []string{"status=200 component=bq", "BENIGN_CTL"},
				jsonLayers: 1,
			},
			{
				name:       "d2_open_space_quote_before_status_200",
				raw:        `{"outer":"{\"m\":\"x-api-key: \\\" \\\" status=\\\"200\\\"\",\"ok\":\"BENIGN_L2\"}"}`,
				mustKeep:   []string{`status=\\\"200\\\"`, "BENIGN_L2"},
				jsonLayers: 2,
			},
			{
				name:       "quoted_word_trailing_sentence_period_before_space",
				raw:        `{"m":"x-api-key: \" foo\". benign_after","ok":"BENIGN_CTL"}`,
				mustKeep:   []string{". benign_after", "BENIGN_CTL"},
				jsonLayers: 1,
			},
		}

		for _, tc := range controls {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				for _, keep := range tc.mustKeep {
					if !strings.Contains(got, keep) {
						t.Fatalf("over-redacted %q in %q", keep, got)
					}
				}
				assertJSONLayersValid(t, got, tc.jsonLayers)
			})
		}
	})

	t.Run("repeated_safe_kv_chain_scales_linearly", func(t *testing.T) {
		t.Parallel()
		var b strings.Builder
		b.WriteString(`{"m":"`)
		for i := 0; i < 300; i++ {
			b.WriteString(`x-api-key: \" \" `)
		}
		for i := 0; i < 300; i++ {
			b.WriteString(`status=200 `)
		}
		b.WriteString(`note=SEC_SCALE_KV_END","ok":"BENIGN_SCALE"}`)
		raw := b.String()
		start := time.Now()
		got := assertIdempotent(t, raw)
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("repeated safe kv chain redaction took %v, want <2s", elapsed)
		}
		if strings.Contains(got, "SEC_SCALE_KV_END") {
			t.Fatalf("leaked SEC_SCALE_KV_END in scaling output")
		}
		if !strings.Contains(got, "BENIGN_SCALE") {
			t.Fatalf("over-redacted BENIGN_SCALE in scaling output")
		}
		assertJSONLayersValid(t, got, 1)
	})
}

func TestSanitizeEscapedJSONHardeningRegressions(t *testing.T) {
	t.Parallel()

	assertIdempotent := func(t *testing.T, raw string) string {
		t.Helper()
		p1 := SanitizeCollectorDiagnostics(raw, nil, nil)
		p2 := SanitizeCollectorDiagnostics(p1, nil, nil)
		if p2 != p1 {
			t.Fatalf("non-idempotent sanitization:\nraw=%q\np1 =%q\np2 =%q", raw, p1, p2)
		}
		return p1
	}

	assertJSONLayersValid := func(t *testing.T, got string, layers int) {
		t.Helper()
		cur := got
		for layer := 0; layer < layers; layer++ {
			var obj map[string]string
			if err := json.Unmarshal([]byte(cur), &obj); err != nil {
				t.Fatalf("layer %d JSON corrupted: %v\ncur=%q", layer, err, cur)
			}
			switch {
			case obj["outer"] != "":
				cur = obj["outer"]
			case obj["mid"] != "":
				cur = obj["mid"]
			case obj["b_hdr"] != "" && layer+1 < layers:
				cur = obj["b_hdr"]
			}
		}
	}

	wrapDepth2 := func(t *testing.T, innerJSON string) string {
		t.Helper()
		l1, err := json.Marshal(innerJSON)
		if err != nil {
			t.Fatalf("marshal layer 1: %v", err)
		}
		return fmt.Sprintf(`{"outer":%s,"tail":"OUTER_OK"}`, string(l1))
	}

	wrapDepth3 := func(t *testing.T, innerJSON string) string {
		t.Helper()
		l1, err := json.Marshal(innerJSON)
		if err != nil {
			t.Fatalf("marshal layer 1: %v", err)
		}
		l2, err := json.Marshal(fmt.Sprintf(`{"mid":%s}`, string(l1)))
		if err != nil {
			t.Fatalf("marshal layer 2: %v", err)
		}
		return fmt.Sprintf(`{"outer":%s}`, string(l2))
	}

	wrapDepthN := func(t *testing.T, innerText string, depth int) string {
		t.Helper()
		b, err := json.Marshal(innerText)
		if err != nil {
			t.Fatalf("marshal inner text: %v", err)
		}
		d1 := fmt.Sprintf(`{"b_hdr":%s,"ok":"KEEP"}`, string(b))
		switch depth {
		case 1:
			return d1
		case 2:
			return wrapDepth2(t, d1)
		case 3:
			return wrapDepth3(t, d1)
		default:
			t.Fatalf("unsupported depth %d", depth)
			return ""
		}
	}

	t.Run("pre_escaped_whitespace_preserves_bridged_quote_and_redacted_marker", func(t *testing.T) {
		t.Parallel()

		leakCases := []struct {
			name       string
			raw        string
			secret     string
			keep       string
			jsonLayers int
		}{
			{
				name:       "d1_double_bs_newline_bridged_note_secret",
				raw:        `{"m":"X-Goog-Iap-Jwt-Assertion: \"{}\"\\n\"!FUZZ_123\" status=\"200\" note=\"SECRET_VAL_123\"","ok":"BENIGN"}`,
				secret:     "SECRET_VAL_123",
				keep:       "BENIGN",
				jsonLayers: 1,
			},
			{
				name:       "d1_double_bs_tab_bridged_note_secret",
				raw:        `{"m":"X-Goog-Iap-Jwt-Assertion: \"{}\"\\t\"!FUZZ_123\" status=\"200\" note=\"SECRET_VAL_123\"","ok":"BENIGN"}`,
				secret:     "SECRET_VAL_123",
				keep:       "BENIGN",
				jsonLayers: 1,
			},
			{
				name:       "d2_quad_bs_newline_bridged_note_secret",
				raw:        `{"outer":"{\"m\":\"X-Goog-Iap-Jwt-Assertion: \\\"{}\\\"\\\\n\\\"!FUZZ_123\\\" status=\\\"200\\\" note=\\\"SECRET_VAL_123\\\"\",\"ok\":\"BENIGN\"}","tail":"OUTER_OK"}`,
				secret:     "SECRET_VAL_123",
				keep:       "OUTER_OK",
				jsonLayers: 2,
			},
		}

		for _, tc := range leakCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if strings.Contains(got, tc.secret) {
					t.Fatalf("leaked %q in %q", tc.secret, got)
				}
				if !strings.Contains(got, tc.keep) {
					t.Fatalf("over-redacted %q in %q", tc.keep, got)
				}
				assertJSONLayersValid(t, got, tc.jsonLayers)
			})
		}

		t.Run("redacted_marker_followed_by_pre_escaped_newline_not_spoofed", func(t *testing.T) {
			t.Parallel()
			raw := `{"m":"X-Goog-Iap-Jwt-Assertion: [REDACTED]\\nbenign_trailer_word","ok":"BENIGN"}`
			got := assertIdempotent(t, raw)
			if got != raw {
				t.Fatalf("over-redacted pre-escaped newline trailer:\ngot:  %q\nwant: %q", got, raw)
			}
			assertJSONLayersValid(t, got, 1)
		})
	})

	t.Run("empty_direct_colon_escaped_quoted_trailing_logfmt", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name       string
			raw        string
			want       string
			secret     string
			jsonLayers int
		}{
			{
				name:       "d1_status_escaped_quoted_preserved",
				raw:        `{"m":"X-Api-Key: status=\"200\"","ok":"BENIGN"}`,
				want:       `{"m":"X-Api-Key: status=\"200\"","ok":"BENIGN"}`,
				jsonLayers: 1,
			},
			{
				name:       "d1_status_escaped_quoted_preserved_and_note_secret_redacted",
				raw:        `{"m":"X-Api-Key: status=\"200\" note=\"SECRET_VAL_123\"","ok":"BENIGN"}`,
				want:       `{"m":"X-Api-Key: status=\"200\" note=\"[REDACTED]\"","ok":"BENIGN"}`,
				secret:     "SECRET_VAL_123",
				jsonLayers: 1,
			},
			{
				name:       "d1_status_unquoted_and_note_escaped_quoted_secret_redacted",
				raw:        `{"m":"X-Api-Key: status=200 note=\"SECRET_VAL_123\"","ok":"BENIGN"}`,
				want:       `{"m":"X-Api-Key: status=200 note=\"[REDACTED]\"","ok":"BENIGN"}`,
				secret:     "SECRET_VAL_123",
				jsonLayers: 1,
			},
			{
				name:       "d1_status_unquoted_and_note_multiword_escaped_quoted_secret_redacted",
				raw:        `{"m":"X-Api-Key: status=200 note=\"foo SECRET_VAL_123\"","ok":"BENIGN"}`,
				want:       `{"m":"X-Api-Key: status=200 note=\"[REDACTED]\"","ok":"BENIGN"}`,
				secret:     "SECRET_VAL_123",
				jsonLayers: 1,
			},
			{
				name:       "d1_detail_hex_escaped_quoted_and_extra_unquoted_secret_redacted",
				raw:        `{"b_hdr":"x-api-key: status=200 detail=\"9f8e7d6c5b4a3928172635449f8e7d6c\" extra=9f8e7d6c5b4a3928172635449f8e7d6c"}`,
				want:       `{"b_hdr":"x-api-key: status=200 detail=\"[REDACTED]\" extra=[REDACTED]"}`,
				secret:     "9f8e7d6c5b4a3928172635449f8e7d6c",
				jsonLayers: 1,
			},
			{
				name:       "d2_status_preserved_and_note_secret_redacted",
				raw:        `{"outer":"{\"m\":\"X-Api-Key: status=\\\"200\\\" note=\\\"SECRET_VAL_123\\\"\",\"ok\":\"BENIGN\"}","tail":"OUTER_OK"}`,
				want:       `{"outer":"{\"m\":\"X-Api-Key: status=\\\"200\\\" note=\\\"[REDACTED]\\\"\",\"ok\":\"BENIGN\"}","tail":"OUTER_OK"}`,
				secret:     "SECRET_VAL_123",
				jsonLayers: 2,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if tc.secret != "" && strings.Contains(got, tc.secret) {
					t.Fatalf("leaked %q in %q", tc.secret, got)
				}
				if got != tc.want {
					t.Fatalf("mismatch:\ngot:  %q\nwant: %q", got, tc.want)
				}
				assertJSONLayersValid(t, got, tc.jsonLayers)
			})
		}
	})

	t.Run("depth0_posix_single_quote_prefix_bridged_secrets_redacted", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name   string
			raw    string
			want   string
			secret string
		}{
			{
				name:   "tr_space_bridged_secret_preserves_trailing_status",
				raw:    `tr -d '"' f "x-api-key: " SEC_PROBE_9f8e7d6c5b4a392817263544" status="200"`,
				want:   `tr -d '"' f "x-api-key: [REDACTED] status="200"`,
				secret: "SEC_PROBE_9f8e7d6c5b4a392817263544",
			},
			{
				name:   "tr_colon_bridged_secret",
				raw:    `tr -d '"' f "x-api-key: ":SEC_PROBE_9f8e7d6c5b4a392817263544.extra_tail"`,
				want:   `tr -d '"' f "x-api-key: [REDACTED]`,
				secret: "SEC_PROBE_9f8e7d6c5b4a392817263544",
			},
			{
				name:   "awk_space_bridged_secret_preserves_trailing_status",
				raw:    `awk -F'"' '{print $1}' "x-api-key: " SEC_PROBE_9f8e7d6c5b4a392817263544" status="200"`,
				want:   `awk -F'"' '{print $1}' "x-api-key: [REDACTED] status="200"`,
				secret: "SEC_PROBE_9f8e7d6c5b4a392817263544",
			},
			{
				name:   "awk_comma_bridged_secret",
				raw:    `awk -F'"' '{print $1}' "x-api-key: ",SEC_PROBE_9f8e7d6c5b4a392817263544"`,
				want:   `awk -F'"' '{print $1}' "x-api-key: [REDACTED]`,
				secret: "SEC_PROBE_9f8e7d6c5b4a392817263544",
			},
			{
				name: "json_with_empty_following_key_not_corrupted",
				raw:  `{"m":"x-api-key: ", 123, "":"KEEP"}`,
				want: `{"m":"x-api-key: ", 123, "":"KEEP"}`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if tc.secret != "" && strings.Contains(got, tc.secret) {
					t.Fatalf("leaked %q in %q", tc.secret, got)
				}
				if got != tc.want {
					t.Fatalf("mismatch:\ngot:  %q\nwant: %q", got, tc.want)
				}
			})
		}
	})

	t.Run("trailing_escaped_whitespace_after_benign_logfmt_preserved_depths_1_to_3", func(t *testing.T) {
		t.Parallel()

		innerLF := `{"b_hdr":"\"x-api-key: \" status=\"200\"\n","ok":"KEEP"}`
		innerCRLF := `{"b_hdr":"\"x-api-key: \" status=\"200\"\r\n","ok":"KEEP"}`
		innerTab := `{"b_hdr":"\"x-api-key: \" status=\"200\"\t","ok":"KEEP"}`
		innerUnquotedLF := `{"b_hdr":"\"x-api-key: \" status=200 component=bq\n","ok":"KEEP"}`

		cases := []struct {
			name       string
			raw        string
			jsonLayers int
		}{
			{name: "d1_lf", raw: innerLF, jsonLayers: 1},
			{name: "d1_crlf", raw: innerCRLF, jsonLayers: 1},
			{name: "d1_tab", raw: innerTab, jsonLayers: 1},
			{name: "d1_unquoted_lf", raw: innerUnquotedLF, jsonLayers: 1},
			{name: "d2_lf", raw: wrapDepth2(t, innerLF), jsonLayers: 2},
			{name: "d2_crlf", raw: wrapDepth2(t, innerCRLF), jsonLayers: 2},
			{name: "d3_lf", raw: wrapDepth3(t, innerLF), jsonLayers: 3},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if got != tc.raw {
					t.Fatalf("over-redacted trailing escaped whitespace:\ngot:  %q\nwant: %q", got, tc.raw)
				}
				assertJSONLayersValid(t, got, tc.jsonLayers)
			})
		}
	})

	t.Run("benign_non_framing_tags_and_long_safe_kv_chains_preserved", func(t *testing.T) {
		t.Parallel()

		shortTagD1 := `{"b_hdr":"\"x-api-key: \" custom_tag=foo component=bq","ok":"KEEP"}`
		shortTagQuotedD1 := `{"b_hdr":"\"x-api-key: \" custom_tag=\"foo\" component=\"bq\"","ok":"KEEP"}`
		longUnquoted := `{"b_hdr":"\"x-api-key: \"` + strings.Repeat(" status=200 component=bq", 26) + `","ok":"KEEP"}`
		longQuoted := `{"b_hdr":"\"x-api-key: \"` + strings.Repeat(` status=\"200\" component=\"bq\"`, 20) + `","ok":"KEEP"}`

		cases := []struct {
			name       string
			raw        string
			jsonLayers int
		}{
			{name: "d1_short_non_framing_tag_before_framing_kv", raw: shortTagD1, jsonLayers: 1},
			{name: "d2_short_non_framing_tag_before_framing_kv", raw: wrapDepth2(t, shortTagD1), jsonLayers: 2},
			{name: "d1_short_quoted_non_framing_tag", raw: shortTagQuotedD1, jsonLayers: 1},
			{name: "d1_long_unquoted_safe_kv_chain_over_512B", raw: longUnquoted, jsonLayers: 1},
			{name: "d2_long_unquoted_safe_kv_chain_over_512B", raw: wrapDepth2(t, longUnquoted), jsonLayers: 2},
			{name: "d3_long_unquoted_safe_kv_chain_over_512B", raw: wrapDepth3(t, longUnquoted), jsonLayers: 3},
			{name: "d1_long_escaped_quoted_safe_kv_chain_over_512B", raw: longQuoted, jsonLayers: 1},
			{name: "d2_long_escaped_quoted_safe_kv_chain_over_512B", raw: wrapDepth2(t, longQuoted), jsonLayers: 2},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if got != tc.raw {
					t.Fatalf("over-redacted benign logfmt tail:\ngot:  %q\nwant: %q", got, tc.raw)
				}
				assertJSONLayersValid(t, got, tc.jsonLayers)
			})
		}

		t.Run("long_safe_kv_chain_scaling_stays_linear", func(t *testing.T) {
			t.Parallel()
			var b strings.Builder
			b.WriteString(`{"m":"`)
			for i := 0; i < 250; i++ {
				b.WriteString(`\"x-api-key: \" `)
			}
			for i := 0; i < 250; i++ {
				b.WriteString(`status=200 component=bq `)
			}
			b.WriteString(`status=200","ok":"BENIGN_LONG_SCALE"}`)
			raw := b.String()
			start := time.Now()
			got := assertIdempotent(t, raw)
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("long safe kv chain redaction took %v, want <2s", elapsed)
			}
			if !strings.Contains(got, "BENIGN_LONG_SCALE") {
				t.Fatalf("over-redacted BENIGN_LONG_SCALE")
			}
			assertJSONLayersValid(t, got, 1)
		})
	})

	t.Run("depth2_and_depth3_single_quoted_auth_respects_outer_escaped_quote", func(t *testing.T) {
		t.Parallel()

		rawD2 := `{"b_hdr":"{\"b_hdr\":\"x-api-key: 'SEC_PROBE_9f8e7d6c5b4a392817263544\",\"c_apos\":\"don't touch\"}","ok":"KEEP"}`
		wantD2 := `{"b_hdr":"{\"b_hdr\":\"x-api-key: [REDACTED]\",\"c_apos\":\"don't touch\"}","ok":"KEEP"}`
		gotD2 := assertIdempotent(t, rawD2)
		if gotD2 != wantD2 {
			t.Fatalf("d2 single-quote mismatch:\ngot:  %q\nwant: %q", gotD2, wantD2)
		}
		assertJSONLayersValid(t, gotD2, 2)

		rawD2Bare := `{"b_hdr":"{\"b_hdr\":\"x-api-key: '\",\"c_apos\":\"don't touch\"}","ok":"KEEP"}`
		gotD2Bare := assertIdempotent(t, rawD2Bare)
		if gotD2Bare != rawD2Bare {
			t.Fatalf("d2 bare single-quote mismatch:\ngot:  %q\nwant: %q", gotD2Bare, rawD2Bare)
		}
		assertJSONLayersValid(t, gotD2Bare, 2)

		innerD2 := `{"b_hdr":"x-api-key: 'SEC_PROBE_9f8e7d6c5b4a392817263544","c_apos":"don't touch"}`
		rawD3 := wrapDepth3(t, innerD2)
		gotD3 := assertIdempotent(t, rawD3)
		if strings.Contains(gotD3, "SEC_PROBE_9f8e7d6c5b4a392817263544") {
			t.Fatalf("d3 leaked secret in %q", gotD3)
		}
		if !strings.Contains(gotD3, "don't touch") {
			t.Fatalf("d3 corrupted neighbor field in %q", gotD3)
		}
		assertJSONLayersValid(t, gotD3, 3)
	})

	t.Run("unclosed_opening_escaped_quote_before_safe_kv_still_redacts", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name   string
			raw    string
			want   string
			secret string
		}{
			{
				name:   "unclosed_opening_escaped_quote_trace_id",
				raw:    `{"m":"x-api-key: \" trace_id=9f8e7d6c5b4a3928172635449f8e7d6c"}`,
				want:   `{"m":"x-api-key: [REDACTED]"}`,
				secret: "9f8e7d6c5b4a3928172635449f8e7d6c",
			},
			{
				name: "unclosed_opening_escaped_quote_status",
				raw:  `{"m":"x-api-key: \" status=200"}`,
				want: `{"m":"x-api-key: [REDACTED]"}`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if tc.secret != "" && strings.Contains(got, tc.secret) {
					t.Fatalf("leaked %q in %q", tc.secret, got)
				}
				if got != tc.want {
					t.Fatalf("mismatch:\ngot:  %q\nwant: %q", got, tc.want)
				}
				assertJSONLayersValid(t, got, 1)
			})
		}
	})

	t.Run("depth0_json_object_and_array_values_not_corrupted", func(t *testing.T) {
		t.Parallel()

		preserveCases := []struct {
			name string
			raw  string
		}{
			{"obj_array_num_space_str", `{"x-api-key: ": [200, " hello"], "ok": "KEEP_A1"}`},
			{"obj_array_true_semi", `{"x-api-key: ": [true, " ;"], "ok": "KEEP_A2"}`},
			{"obj_array_null_space", `{"x-api-key: ": [null, " "], "ok": "KEEP_A3"}`},
			{"obj_array_num_inner_escaped_quote", `{"x-api-key: ": [123, " \"inner\" ok"], "ok": "KEEP_A4"}`},
			{"obj_array_compact_space_str", `{"x-api-key: ":[1," BENIGN_VAL"]}`},
			{"obj_iap_array_compact", `{"x-goog-iap-jwt-assertion: ":[1," hello"]}`},
			{"obj_nested_obj_then_sibling", `{"x-api-key: ": {"a": 1}, "b": " hello"}`},
			{"arr_in_obj_num_space_str", `{"arr": ["x-api-key: ", 200, " hello"], "ok": "KEEP_A8"}`},
			{"arr_in_obj_num_comma_str", `{"arr":["x-api-key: ",123,",bar"]}`},
			{"top_arr_num_space_str", `["x-api-key: ",123," BENIGN_VAL"]`},
			{"top_arr_true_space_str", `["x-api-key: ",true," hello"]`},
			{"top_arr_null_space_str", `["x-api-key: ",null," hello"]`},
			{"top_arr_float_space_str", `["x-api-key: ",1.5," hello"]`},
			{"top_arr_nested_arr_space_str", `["x-api-key: ",[1]," hello"]`},
		}
		for _, tc := range preserveCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if !json.Valid([]byte(got)) {
					t.Fatalf("corrupted JSON:\ngot:  %q\nwant: %q", got, tc.raw)
				}
				if got != tc.raw {
					t.Fatalf("unexpected modification:\ngot:  %q\nwant: %q", got, tc.raw)
				}
			})
		}

		t.Run("posix_non_json_comma_and_bracket_bridged_secrets_still_redacted", func(t *testing.T) {
			t.Parallel()
			const sec = "SEC_PROBE_9f8e7d6c5b4a392817263544"
			for _, raw := range []string{
				`tr -d '"' f "x-api-key: ",` + sec + `"`,
				`tr -d '"' f "x-api-key: ":[` + sec + `]"`,
			} {
				got := assertIdempotent(t, raw)
				if strings.Contains(got, sec) {
					t.Fatalf("leaked %q in %q (raw=%q)", sec, got, raw)
				}
			}
		})
	})

	t.Run("unclosed_opening_quote_on_trailing_logfmt_framing_key_redacted", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name       string
			raw        string
			secret     string
			keep       string
			jsonLayers int
		}{
			{"esc_ghp", `{"m":"x-api-key:  status=\"ghp_1","ok":"KEEP"}`, "ghp_1", "KEEP", 1},
			{"esc_aiza", `{"m":"x-api-key:  status=\"AIza1","ok":"KEEP"}`, "AIza1", "KEEP", 1},
			{"raw_ghp", `x-api-key:  status="ghp_1`, "ghp_1", "", 0},
			{"esc_sec1", `{"m":"x-api-key:  status=\"SEC1","ok":"KEEP"}`, "SEC1", "KEEP", 1},
			{"esc_mysecretkey", `{"m":"x-api-key:  status=\"mysecretkey","ok":"KEEP"}`, "mysecretkey", "KEEP", 1},
			{"esc_secrettoken", `{"m":"x-api-key:  status=\"SECRETTOKEN","ok":"KEEP"}`, "SECRETTOKEN", "KEEP", 1},
			{"raw_secrettok", `x-api-key:  status="SecretTok`, "SecretTok", "", 0},
			{"trailing_unclosed_note_mysecretkey", `{"m":"x-api-key:  status=\"200\" note=\"mysecretkey","ok":"KEEP"}`, "mysecretkey", "KEEP", 1},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if strings.Contains(got, tc.secret) {
					t.Fatalf("leaked %q in %q", tc.secret, got)
				}
				if tc.keep != "" && !strings.Contains(got, tc.keep) {
					t.Fatalf("lost %q in %q", tc.keep, got)
				}
				if tc.jsonLayers > 0 {
					assertJSONLayersValid(t, got, tc.jsonLayers)
				}
			})
		}

		t.Run("closed_benign_status_still_preserved", func(t *testing.T) {
			t.Parallel()
			raw := `{"m":"x-api-key:  status=\"200\"","ok":"KEEP"}`
			got := assertIdempotent(t, raw)
			if got != raw {
				t.Fatalf("closed benign status modified:\ngot:  %q\nwant: %q", got, raw)
			}
			assertJSONLayersValid(t, got, 1)
		})
	})

	t.Run("empty_direct_colon_trailing_logfmt_escaped_tab_and_comma_benign_first", func(t *testing.T) {
		t.Parallel()

		const sec = "SEC_PROBE_9f8e7d6c5b4a392817263544"
		for _, depth := range []int{1, 2, 3} {
			tabInner := "X-Api-Key: status=200\tnote=\"" + sec + "\""
			rawTab := wrapDepthN(t, tabInner, depth)
			t.Run("escaped_tab_depth_"+string(rune('0'+depth)), func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, rawTab)
				if strings.Contains(got, sec) {
					t.Fatalf("depth %d escaped tab leaked %q in %q", depth, sec, got)
				}
				if !strings.Contains(got, "status=200") || !strings.Contains(got, "KEEP") {
					t.Fatalf("depth %d lost benign fields in %q", depth, got)
				}
				assertJSONLayersValid(t, got, depth)
			})

			commaInner := `X-Api-Key: custom_tag="foo", status="200", note="` + sec + `"`
			rawComma := wrapDepthN(t, commaInner, depth)
			t.Run("comma_benign_first_depth_"+string(rune('0'+depth)), func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, rawComma)
				if strings.Contains(got, sec) {
					t.Fatalf("depth %d comma chain leaked %q in %q", depth, sec, got)
				}
				if !strings.Contains(got, "custom_tag=") || !strings.Contains(got, "status=") || !strings.Contains(got, "KEEP") {
					t.Fatalf("depth %d lost benign fields in %q", depth, got)
				}
				assertJSONLayersValid(t, got, depth)
			})

			tabBenignFirstInner := "X-Api-Key: custom_tag=\"foo\"\tstatus=\"200\"\tnote=\"" + sec + "\""
			rawTabBenignFirst := wrapDepthN(t, tabBenignFirstInner, depth)
			t.Run("tab_benign_first_depth_"+string(rune('0'+depth)), func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, rawTabBenignFirst)
				if strings.Contains(got, sec) {
					t.Fatalf("depth %d tab benign-first leaked %q in %q", depth, sec, got)
				}
				if !strings.Contains(got, "custom_tag=") || !strings.Contains(got, "status=") || !strings.Contains(got, "KEEP") {
					t.Fatalf("depth %d lost benign fields in %q", depth, got)
				}
				assertJSONLayersValid(t, got, depth)
			})
		}

		t.Run("comma_benign_first_depth_0", func(t *testing.T) {
			t.Parallel()
			raw := `X-Api-Key: custom_tag="foo", status="200", note="` + sec + `"`
			want := `X-Api-Key: custom_tag="foo", status="200", note="[REDACTED]"`
			got := assertIdempotent(t, raw)
			if got != want {
				t.Fatalf("depth 0 comma benign-first mismatch:\ngot:  %q\nwant: %q", got, want)
			}
		})
	})

	t.Run("benign_only_non_framing_tail_without_framing_kv_fails_closed", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name string
			raw  string
			want string
		}{
			{
				name: "single_non_framing_tag",
				raw:  `{"b_hdr":"\"x-api-key: \" custom_tag=foo","ok":"KEEP"}`,
				want: `{"b_hdr":"\"x-api-key: [REDACTED]","ok":"KEEP"}`,
			},
			{
				name: "two_non_framing_tags_without_framing",
				raw:  `{"b_hdr":"\"x-api-key: \" custom_tag=foo another_tag=bar","ok":"KEEP"}`,
				want: `{"b_hdr":"\"x-api-key: [REDACTED]","ok":"KEEP"}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if got != tc.want {
					t.Fatalf("benign-only non-framing tail mismatch:\ngot:  %q\nwant: %q", got, tc.want)
				}
				assertJSONLayersValid(t, got, 1)
			})
		}
	})

	t.Run("escaped_quoted_trailing_logfmt_trailing_escaped_backslash_preserves_quote", func(t *testing.T) {
		t.Parallel()

		const sec = "SEC_PROBE_9f8e7d6c5b4a392817263544"
		const hexSec = "9f8e7d6c5b4a3928172635449f8e7d6c"
		cases := []struct {
			name       string
			raw        string
			want       string
			secret     string
			jsonLayers int
		}{
			{
				name:       "d1_five_bs_before_close_quote",
				raw:        `{"b_hdr":"X-Api-Key: status=200 note=\"` + sec + `\\\\\"","ok":"KEEP"}`,
				want:       `{"b_hdr":"X-Api-Key: status=200 note=\"[REDACTED]\"","ok":"KEEP"}`,
				secret:     sec,
				jsonLayers: 1,
			},
			{
				name:       "d1_three_bs_before_close_quote",
				raw:        `{"b_hdr":"X-Api-Key: status=200 note=\"` + sec + `\\\"","ok":"KEEP"}`,
				want:       `{"b_hdr":"X-Api-Key: status=200 note=\"[REDACTED]\"","ok":"KEEP"}`,
				secret:     sec,
				jsonLayers: 1,
			},
			{
				name:       "d1_hex_three_bs_before_close_quote",
				raw:        `{"b_hdr":"X-Api-Key: status=200 detail=\"` + hexSec + `\\\"","ok":"KEEP"}`,
				want:       `{"b_hdr":"X-Api-Key: status=200 detail=\"[REDACTED]\"","ok":"KEEP"}`,
				secret:     hexSec,
				jsonLayers: 1,
			},
			{
				name:       "d2_seven_bs_before_close_quote",
				raw:        wrapDepthN(t, `X-Api-Key: status=200 note="`+sec+`\"`, 2),
				secret:     sec,
				jsonLayers: 2,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if strings.Contains(got, tc.secret) {
					t.Fatalf("leaked %q in %q", tc.secret, got)
				}
				if tc.want != "" && got != tc.want {
					t.Fatalf("mismatch:\ngot:  %q\nwant: %q", got, tc.want)
				}
				if !strings.Contains(got, "KEEP") {
					t.Fatalf("lost KEEP in %q", got)
				}
				assertJSONLayersValid(t, got, tc.jsonLayers)
			})
		}
	})

	t.Run("depth0_spaced_json_punctuation_and_adjacent_quoted_secrets", func(t *testing.T) {
		t.Parallel()

		preserveCases := []struct {
			name    string
			raw     string
			isArray bool
		}{
			{
				name: "obj_space_before_colon_array",
				raw:  `{"x-api-key: " : [200, " hello"], "ok": "KEEP_F1"}`,
			},
			{
				name: "obj_tab_around_colon_array",
				raw:  "{\"x-api-key: \"\t:\t[200, \" hello\"], \"ok\": \"KEEP_F1\"}",
			},
			{
				name:    "arr_obj_space_before_close_brace",
				raw:     `[{"k": "x-api-key: " }, 200, " hello"]`,
				isArray: true,
			},
			{
				name:    "arr_nested_space_before_close_bracket",
				raw:     `[["x-api-key: " ], 200, " hello"]`,
				isArray: true,
			},
			{
				name: "arr_in_obj_space_before_comma",
				raw:  `{"arr": ["x-api-key: " , 200, " hello"], "ok": "KEEP_F1"}`,
			},
			{
				name: "obj_empty_string_value",
				raw:  `{"x-api-key: ": "", "ok": "KEEP_F1"}`,
			},
			{
				name:    "arr_empty_string_element",
				raw:     `["x-api-key: ", ""]`,
				isArray: true,
			},
		}
		for _, tc := range preserveCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if tc.isArray {
					var arr []any
					if err := json.Unmarshal([]byte(got), &arr); err != nil {
						t.Fatalf("corrupted JSON array: %v\ngot:  %q\nwant: %q", err, got, tc.raw)
					}
				} else {
					var obj map[string]any
					if err := json.Unmarshal([]byte(got), &obj); err != nil {
						t.Fatalf("corrupted JSON object: %v\ngot:  %q\nwant: %q", err, got, tc.raw)
					}
				}
				if got != tc.raw {
					t.Fatalf("unexpected modification:\ngot:  %q\nwant: %q", got, tc.raw)
				}
			})
		}

		t.Run("spaced_close_brace_and_bracket_before_trailing_quote_preserved", func(t *testing.T) {
			t.Parallel()
			for _, raw := range []string{
				`{"k": "x-api-key: " } ok"`,
				`["x-api-key: " ] ok"`,
				`{"x-api-key: ": 200} ok"`,
				"{\"x-api-key: \": [200,\r\" hello\"], \"ok\": \"KEEP_CR\"}",
				"{\"x-api-key: \"\r:\r[200,\r\" hello\"], \"ok\": \"KEEP_CR\"}",
				"{\"k\": \"x-api-key: \"\r} ok\"",
				"{\"x-api-key: \": 200\r} ok\"",
			} {
				got := assertIdempotent(t, raw)
				if got != raw {
					t.Fatalf("corrupted spaced closer or CR JSON:\ngot:  %q\nwant: %q", got, raw)
				}
				if strings.Contains(raw, "KEEP_CR") && !json.Valid([]byte(got)) {
					t.Fatalf("invalid CR JSON: %q", got)
				}
			}
		})

		const sec = "SEC_ADJ_9f8e7d6c5b4a3928"
		redactCases := []struct {
			name      string
			raw       string
			want      string
			checkJSON bool
		}{
			{
				name:      "doc_comment_double_closing_quote_bridged_secret",
				raw:       `{"a":"x-api-key: " ` + sec + `""}`,
				want:      `{"a":"x-api-key: [REDACTED]"}`,
				checkJSON: true,
			},
			{
				name:      "adjacent_space_separated_quoted_secret_in_json_line",
				raw:       `{"a":"x-api-key: " "` + sec + `"}`,
				want:      `{"a":"x-api-key: [REDACTED]"}`,
				checkJSON: true,
			},
			{
				name: "posix_shell_adjacent_space_separated_quoted_secret",
				raw:  `tr -d '"' f "x-api-key: " "` + sec + `"`,
				want: `tr -d '"' f "x-api-key: [REDACTED]"`,
			},
			{
				name:      "adjacent_quoted_single_eq_base64_secret",
				raw:       `{"a":"x-api-key: " "` + sec + `=","ok":"KEEP_TAG"}`,
				want:      `{"a":"x-api-key: [REDACTED]","ok":"KEEP_TAG"}`,
				checkJSON: true,
			},
			{
				name:      "adjacent_quoted_key_eq_secret",
				raw:       `{"a":"x-api-key: " "key=` + sec + `","ok":"KEEP_TAG"}`,
				want:      `{"a":"x-api-key: [REDACTED]","ok":"KEEP_TAG"}`,
				checkJSON: true,
			},
			{
				name:      "adjacent_quoted_token_eq_secret",
				raw:       `{"a":"x-api-key: " "token=` + sec + `","ok":"KEEP_TAG"}`,
				want:      `{"a":"x-api-key: [REDACTED]","ok":"KEEP_TAG"}`,
				checkJSON: true,
			},
			{
				name:      "adjacent_quoted_status_note_eq_secret",
				raw:       `{"a":"x-api-key: " "status=200 note=` + sec + `","ok":"KEEP_TAG"}`,
				want:      `{"a":"x-api-key: [REDACTED]","ok":"KEEP_TAG"}`,
				checkJSON: true,
			},
			{
				name: "posix_tr_adjacent_quoted_status_note_eq_secret",
				raw:  `tr -d '"' f "x-api-key: " "status=200 note=` + sec + `"`,
				want: `tr -d '"' f "x-api-key: [REDACTED]"`,
			},
			{
				name: "adjacent_quoted_secret_preserves_downstream_valid_json_idempotent",
				raw:  `echo "x-api-key: " "` + sec + `" && printf '{"x-api-key: ": [200, " hello"]}'`,
				want: `echo "x-api-key: [REDACTED]" && printf '{"x-api-key: ": [200, " hello"]}'`,
			},
			{
				name: "adjacent_quoted_secret_preserves_downstream_empty_pair_idempotent",
				raw:  `echo "x-api-key: " "` + sec + `" && echo "x-api-key: ", ""`,
				want: `echo "x-api-key: [REDACTED]" && echo "x-api-key: ", ""`,
			},
			{
				name: "adjacent_quoted_single_eq_preserves_downstream_quoted_command",
				raw:  `echo "x-api-key: " "` + sec + `=" && echo "KEEP_ME"`,
				want: `echo "x-api-key: [REDACTED]" && echo "KEEP_ME"`,
			},
			{
				name: "adjacent_quoted_single_eq_preserves_following_quoted_arg",
				raw:  `echo "x-api-key: " "` + sec + `=" "KEEP_ARG"`,
				want: `echo "x-api-key: [REDACTED]" "KEEP_ARG"`,
			},
		}
		for _, tc := range redactCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				if strings.Contains(got, sec) {
					t.Fatalf("leaked %q in %q", sec, got)
				}
				if tc.want != "" && got != tc.want {
					t.Fatalf("mismatch:\ngot:  %q\nwant: %q", got, tc.want)
				}
				if tc.checkJSON {
					assertJSONLayersValid(t, got, 1)
				}
			})
		}
	})

	t.Run("trailing_logfmt_power_of_two_escaped_tab_symmetry_depths_0_to_3", func(t *testing.T) {
		t.Parallel()

		const sec = "SEC_PROBE_9f8e7d6c5b4a392817263544"
		const hexSec = "9f8e7d6c5b4a3928172635449f8e7d6c"
		cases := []struct {
			name       string
			raw        string
			secrets    []string
			jsonLayers int
			keep       string
		}{
			{
				name:    "d0_double_bs_tab_after_hex_detail",
				raw:     `X-Api-Key: status=200 detail=` + hexSec + `\\textra=` + sec,
				secrets: []string{hexSec, sec},
			},
			{
				name:    "d0_double_bs_tab_before_quoted_note",
				raw:     `X-Api-Key: status=200\\tnote="` + sec + `"`,
				secrets: []string{sec},
			},
			{
				name:       "d1_quad_bs_tab_after_hex_detail_with_apostrophes",
				raw:        `{"a_pre":"don't_drop_d1","b_hdr":"X-Api-Key: status=200 detail=` + hexSec + `\\\\textra=` + sec + `","c_apos":"it's on","ok":"KEEP_D1"}`,
				secrets:    []string{hexSec, sec},
				jsonLayers: 1,
				keep:       "KEEP_D1",
			},
			{
				name:       "d2_preescaped_tab_after_hex_detail",
				raw:        wrapDepthN(t, `X-Api-Key: status=200 detail=`+hexSec+`\\textra=`+sec, 2),
				secrets:    []string{hexSec, sec},
				jsonLayers: 2,
				keep:       "KEEP",
			},
			{
				name:       "d3_preescaped_tab_after_hex_detail",
				raw:        wrapDepthN(t, `X-Api-Key: status=200 detail=`+hexSec+`\\textra=`+sec, 3),
				secrets:    []string{hexSec, sec},
				jsonLayers: 3,
				keep:       "KEEP",
			},
			{
				name:       "d1_nested_inner_quoted_header_tab",
				raw:        wrapDepthN(t, "\"X-Api-Key: status=200\tnote=\\\""+sec+"\\\"\"", 1),
				secrets:    []string{sec},
				jsonLayers: 1,
				keep:       "KEEP",
			},
			{
				name:       "d2_nested_inner_quoted_header_tab",
				raw:        wrapDepthN(t, "\"X-Api-Key: status=200\tnote=\\\""+sec+"\\\"\"", 2),
				secrets:    []string{sec},
				jsonLayers: 2,
				keep:       "KEEP",
			},
			{
				name:       "d3_nested_inner_quoted_header_tab",
				raw:        wrapDepthN(t, "\"X-Api-Key: status=200\tnote=\\\""+sec+"\\\"\"", 3),
				secrets:    []string{sec},
				jsonLayers: 3,
				keep:       "KEEP",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				for _, s := range tc.secrets {
					if strings.Contains(got, s) {
						t.Fatalf("leaked %q in %q", s, got)
					}
				}
				if tc.keep != "" && !strings.Contains(got, tc.keep) {
					t.Fatalf("lost %q in %q", tc.keep, got)
				}
				if tc.jsonLayers > 0 {
					assertJSONLayersValid(t, got, tc.jsonLayers)
				}
			})
		}
	})

	t.Run("unclosed_opening_quote_before_same_line_secret_kv_depths_0_to_3", func(t *testing.T) {
		t.Parallel()

		const sec = "SEC_PROBE_9f8e7d6c5b4a392817263544"
		cases := []struct {
			name       string
			raw        string
			jsonLayers int
			keep       string
		}{
			{
				name: "d0_single_space_double_quote",
				raw:  `x-api-key: status="200 note="` + sec + `"`,
			},
			{
				name: "d0_single_space_single_quote",
				raw:  `x-api-key: status='200 note='` + sec + `'`,
			},
			{
				name: "d0_single_space_double_quote_with_trailing_framing",
				raw:  `x-api-key: status="200 note="` + sec + `" component=bq`,
				keep: "component=bq",
			},
			{
				name: "d0_single_space_double_quote_unterminated_tail",
				raw:  `x-api-key: status="200 note="` + sec,
			},
			{
				name: "d0_multi_space_double_quote",
				raw:  `x-api-key:  status="200 note="` + sec + `"`,
			},
			{
				name: "d0_second_field_double_quote",
				raw:  `x-api-key: status="200" status="200 note="` + sec + `"`,
			},
			{
				name: "d0_ts_interior_double_quote_secret",
				raw:  `x-api-key: status="200" ts="2026-01-01T00:00:00Z note="mysecretkey"`,
			},
			{
				name: "d0_ts_interior_single_quote_secret",
				raw:  `x-api-key: status='200' ts='2026-01-01T00:00:00Z note='mysecretkey'`,
			},
			{
				name: "d0_rejected_unclosed_first_kv_trailing_extra",
				raw:  `x-api-key: status="200 note=" extra="` + sec + `"`,
			},
			{
				name: "d0_rejected_single_quote_unclosed_first_kv_trailing_extra",
				raw:  `x-api-key: status='200 note=' extra="` + sec + `"`,
			},
			{
				name: "d0_rejected_unsafe_first_kv_trailing_extra",
				raw:  `x-api-key: status="200 extra_unsafe" extra="` + sec + `"`,
			},
			{
				name: "d0_rejected_multispace_tag_eq_trailing_note",
				raw:  `x-api-key:  status="200 tag=foo" note="` + sec + `"`,
			},
			{
				name: "d0_multispace_escaped_quote_msg_preserved_trailing_note_redacted",
				raw:  `x-api-key:  msg="hello \"world\"" note="` + sec + `"`,
				keep: `msg="hello \"world\""`,
			},
			{
				name: "d0_3kv_unclosed_tag_trailing_note",
				raw:  `x-api-key: status="200 tag="foo" note="` + sec + `"`,
			},
			{
				name: "d0_unquoted_hex_first_kv_escaped_tab_trailing_note",
				raw:  `X-Api-Key: detail=9f8e7d6c5b4a3928172635449f8e7d6c\tnote="` + sec + `"`,
			},
			{
				name:       "d1_single_quote_nested",
				raw:        wrapDepthN(t, `x-api-key: status='200 note='`+sec+`'`, 1),
				jsonLayers: 1,
				keep:       "KEEP",
			},
			{
				name:       "d1_single_quote_unclosed_first_kv_trailing_extra",
				raw:        wrapDepthN(t, `x-api-key: status='200 note=' extra="`+sec+`"`, 1),
				jsonLayers: 1,
				keep:       "KEEP",
			},
		}
		for _, depth := range []int{1, 2, 3} {
			cases = append(cases,
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_rejected_unclosed_first_kv_trailing_extra", depth),
					raw:        wrapDepthN(t, `x-api-key: status="200 note=" extra="`+sec+`"`, depth),
					jsonLayers: depth,
					keep:       "KEEP",
				},
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_rejected_unclosed_first_kv_comma_trailing_extra", depth),
					raw:        wrapDepthN(t, `x-api-key: status="200 note=", extra="`+sec+`"`, depth),
					jsonLayers: depth,
					keep:       "KEEP",
				},
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_rejected_unsafe_first_kv_trailing_extra", depth),
					raw:        wrapDepthN(t, `x-api-key: status="200 extra_unsafe" extra="`+sec+`"`, depth),
					jsonLayers: depth,
					keep:       "KEEP",
				},
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_3kv_unclosed_tag_trailing_note", depth),
					raw:        wrapDepthN(t, `x-api-key: status="200 tag="foo" note="`+sec+`"`, depth),
					jsonLayers: depth,
					keep:       "KEEP",
				},
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_unquoted_hex_first_kv_escaped_tab_trailing_note", depth),
					raw:        wrapDepthN(t, `X-Api-Key: detail=9f8e7d6c5b4a3928172635449f8e7d6c\tnote="`+sec+`"`, depth),
					jsonLayers: depth,
					keep:       "KEEP",
				},
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_multispace_escaped_quote_msg_preserved_trailing_note_redacted", depth),
					raw:        wrapDepthN(t, `x-api-key:  msg="hello \"world\"" note="`+sec+`"`, depth),
					jsonLayers: depth,
					keep:       "world",
				},
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_single_space_escaped_quote", depth),
					raw:        wrapDepthN(t, `x-api-key: status="200 note="`+sec+`"`, depth),
					jsonLayers: depth,
					keep:       "KEEP",
				},
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_multi_space_escaped_quote", depth),
					raw:        wrapDepthN(t, `x-api-key:  status="200 note="`+sec+`"`, depth),
					jsonLayers: depth,
					keep:       "KEEP",
				},
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_second_field_escaped_quote", depth),
					raw:        wrapDepthN(t, `x-api-key: status="200" status="200 note="`+sec+`"`, depth),
					jsonLayers: depth,
					keep:       "KEEP",
				},
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_second_field_escaped_quote_lowercase_secret", depth),
					raw:        wrapDepthN(t, `x-api-key: status="200" status="200 note="mysecretkey"`, depth),
					jsonLayers: depth,
					keep:       "KEEP",
				},
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_ts_interior_escaped_quote_secret", depth),
					raw:        wrapDepthN(t, `x-api-key: status="200" ts="2026-01-01T00:00:00Z note="mysecretkey"`, depth),
					jsonLayers: depth,
					keep:       "KEEP",
				},
				struct {
					name       string
					raw        string
					jsonLayers int
					keep       string
				}{
					name:       fmt.Sprintf("d%d_clean_quoted_eq_secret_value", depth),
					raw:        wrapDepthN(t, `x-api-key: status="200" note="ok k=opaqueval"`, depth),
					jsonLayers: depth,
					keep:       "KEEP",
				},
			)
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				secretToCheck := sec
				switch {
				case strings.Contains(tc.raw, "mysecretkey"):
					secretToCheck = "mysecretkey"
				case strings.Contains(tc.raw, "opaqueval"):
					secretToCheck = "opaqueval"
				}
				if strings.Contains(got, secretToCheck) {
					t.Fatalf("leaked %q in %q", secretToCheck, got)
				}
				if tc.keep != "" && !strings.Contains(got, tc.keep) {
					t.Fatalf("lost %q in %q", tc.keep, got)
				}
				if tc.jsonLayers > 0 {
					assertJSONLayersValid(t, got, tc.jsonLayers)
				}
			})
		}
	})

	t.Run("trailing_backslash_hex_and_short_flag_quote_boundaries", func(t *testing.T) {
		t.Parallel()

		t.Run("d1_hex_five_bs_before_close_quote", func(t *testing.T) {
			t.Parallel()
			for _, hexSec := range []string{
				"9f8e7d6c5b4a3928172635449f8e7d6c",
				"deadbeef",
			} {
				raw := `{"b_hdr":"X-Api-Key: status=200 detail=\"` + hexSec + `\\\\\"","ok":"KEEP"}`
				want := `{"b_hdr":"X-Api-Key: status=200 detail=\"[REDACTED]\"","ok":"KEEP"}`
				got := assertIdempotent(t, raw)
				if strings.Contains(got, hexSec) {
					t.Fatalf("leaked %q in %q", hexSec, got)
				}
				if got != want {
					t.Fatalf("mismatch:\ngot:  %q\nwant: %q", got, want)
				}
				assertJSONLayersValid(t, got, 1)
			}
		})

		t.Run("awk_short_flag_single_quoted_double_quote", func(t *testing.T) {
			t.Parallel()
			raw := `awk -F'"' '{print $1}' msg="x-api-key: " status="200"`
			got := assertIdempotent(t, raw)
			if got != raw {
				t.Fatalf("unexpected modification:\ngot:  %q\nwant: %q", got, raw)
			}
			const sec = "SEC_SHORT_9f8e7d6c5b4a3928"
			jsonLine := `awk -F'"' '{print $1}' {"msg":"x-api-key: \"` + sec + `\"","ok":"KEEP"}`
			wantJSONLine := `awk -F'"' '{print $1}' {"msg":"x-api-key: [REDACTED]","ok":"KEEP"}`
			gotJSON := assertIdempotent(t, jsonLine)
			if strings.Contains(gotJSON, sec) {
				t.Fatalf("leaked %q in %q", sec, gotJSON)
			}
			if gotJSON != wantJSONLine {
				t.Fatalf("awk short-flag JSON line mismatch:\ngot:  %q\nwant: %q", gotJSON, wantJSONLine)
			}
			// Also test a bridged secret after awk -F'"' so disabling isShortFlagBefore
			// flips outer-quote parity and fails to redact or corrupts the line.
			bridged := `awk -F'"' '{print $1}' "x-api-key: " "` + sec + `"`
			gotBridged := assertIdempotent(t, bridged)
			if strings.Contains(gotBridged, sec) {
				t.Fatalf("awk short-flag bridged secret leaked %q in %q", sec, gotBridged)
			}
		})
	})

	wrapAtDepth := func(t *testing.T, payload string, depth int) string {
		t.Helper()
		if depth == 0 {
			return payload
		}
		enc, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		d1 := fmt.Sprintf(`{"b_hdr":%s,"ok":"KEEP"}`, string(enc))
		switch depth {
		case 1:
			return d1
		case 2:
			return wrapDepth2(t, d1)
		case 3:
			return wrapDepth3(t, d1)
		default:
			t.Fatalf("unsupported depth %d", depth)
			return ""
		}
	}

	t.Run("comma_escaped_tab_after_rejected_first_logfmt_kv", func(t *testing.T) {
		t.Parallel()
		const sec = "SEC_ESC_TAB_9f8e7d6c5b4a392817263544"
		const firstHex = "deadbeef"
		for depth := 0; depth <= 3; depth++ {
			for _, tc := range []struct {
				name    string
				payload string
				leaks   []string
			}{
				{
					name:    "unsafe_hex_comma_raw_tab_json_escaped",
					payload: "X-Api-Key: k=" + firstHex + ",\tnote=\"" + sec + "\" component=bq",
					leaks:   []string{firstHex, sec},
				},
				{
					name:    "unsafe_hex_comma_esc_tab",
					payload: `X-Api-Key: k=` + firstHex + `,\tnote="` + sec + `" component=bq`,
					leaks:   []string{firstHex, sec},
				},
				{
					name:    "unsafe_hex_comma_space_esc_tab",
					payload: `X-Api-Key: k=` + firstHex + `, \tnote="` + sec + `" component=bq`,
					leaks:   []string{firstHex, sec},
				},
				{
					name:    "unsafe_hex_comma_double_bs_tab",
					payload: `X-Api-Key: k=` + firstHex + `,\\tnote="` + sec + `" component=bq`,
					leaks:   []string{firstHex, sec},
				},
				{
					name:    "rejected_eq_quoted_first_kv_comma_raw_tab_json_escaped",
					payload: "X-Api-Key: k=\"a=b\",\tnote=\"" + sec + "\" component=bq",
					leaks:   []string{sec},
				},
				{
					name:    "rejected_eq_quoted_first_kv_comma_esc_tab",
					payload: `X-Api-Key: k="a=b",\tnote="` + sec + `" component=bq`,
					leaks:   []string{sec},
				},
				{
					name:    "unsafe_hex_comma_quad_bs_tab",
					payload: `X-Api-Key: k=` + firstHex + `,\\\\tnote="` + sec + `" component=bq`,
					leaks:   []string{firstHex, sec},
				},
			} {
				t.Run(fmt.Sprintf("d%d_%s", depth, tc.name), func(t *testing.T) {
					t.Parallel()
					raw := wrapAtDepth(t, tc.payload, depth)
					got := assertIdempotent(t, raw)
					for _, leak := range tc.leaks {
						if strings.Contains(got, leak) {
							t.Fatalf("leaked %q at depth=%d:\nin:  %s\nout: %s", leak, depth, raw, got)
						}
					}
					if !strings.Contains(got, "component=bq") {
						t.Fatalf("corrupted component=bq at depth=%d:\nout: %s", depth, got)
					}
					if depth > 0 {
						if !strings.Contains(got, "KEEP") {
							t.Fatalf("corrupted sibling KEEP at depth=%d:\nout: %s", depth, got)
						}
						assertJSONLayersValid(t, got, depth)
					}
				})
			}
		}
	})

	t.Run("adjacent_quoted_http_headers_depth0", func(t *testing.T) {
		t.Parallel()
		const sec = "SEC_ADJ_HDR_9f8e7d6c5b4a392817263544"
		for _, tc := range []struct {
			name    string
			raw     string
			want    string
			noLeaks []string
		}{
			{
				name: "benign_curl_content_type",
				raw:  `curl -v "x-api-key: " "Content-Type: application/json"`,
				want: `curl -v "x-api-key: " "Content-Type: application/json"`,
			},
			{
				name: "benign_double_empty_x_api_key",
				raw:  `echo "x-api-key: " "x-api-key: "`,
				want: `echo "x-api-key: " "x-api-key: "`,
			},
			{
				name: "benign_bracket_content_type",
				raw:  `["x-api-key: " "Content-Type: application/json"]`,
				want: `["x-api-key: " "Content-Type: application/json"]`,
			},
			{
				name: "benign_empty_x_api_key_then_empty_bearer",
				raw:  `echo "x-api-key: " "Authorization: Bearer "`,
				want: `echo "x-api-key: " "Authorization: Bearer "`,
			},
			{
				name: "benign_tab_after_colon_header",
				raw:  "curl -v \"x-api-key: \" \"Content-Type:\tapplication/json\"",
				want: "curl -v \"x-api-key: \" \"Content-Type:\tapplication/json\"",
			},
			{
				name:    "chained_empty_x_api_key_then_secret",
				raw:     `echo "x-api-key: " "x-api-key: " "` + sec + `"`,
				want:    `echo "x-api-key: " "x-api-key: [REDACTED]"`,
				noLeaks: []string{sec},
			},
			{
				name:    "chained_x_api_key_then_x_goog_api_key_then_secret",
				raw:     `echo "x-api-key: " "x-goog-api-key: " "` + sec + `"`,
				want:    `echo "x-api-key: " "x-goog-api-key: [REDACTED]"`,
				noLeaks: []string{sec},
			},
			{
				name:    "chained_x_api_key_then_inline_bearer_secret",
				raw:     `echo "x-api-key: " "Authorization: Bearer ` + sec + `"`,
				want:    `echo "x-api-key: " "Authorization: Bearer [REDACTED]"`,
				noLeaks: []string{sec},
			},
			{
				name:    "chained_x_api_key_then_inline_x_api_key_secret",
				raw:     `echo "x-api-key: " "x-api-key: ` + sec + `"`,
				want:    `echo "x-api-key: " "x-api-key: [REDACTED]"`,
				noLeaks: []string{sec},
			},
			{
				name:    "compact_user_password_stays_redacted",
				raw:     `echo "x-api-key: " "admin:s3cr3tPass!"`,
				want:    `echo "x-api-key: [REDACTED]"`,
				noLeaks: []string{"admin:s3cr3tPass!", "s3cr3tPass!"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				got := assertIdempotent(t, tc.raw)
				for _, leak := range tc.noLeaks {
					if strings.Contains(got, leak) {
						t.Fatalf("leaked %q:\nin:  %s\nout: %s", leak, tc.raw, got)
					}
				}
				if got != tc.want {
					t.Fatalf("mismatch:\ngot:  %q\nwant: %q", got, tc.want)
				}
			})
		}
	})

	t.Run("safe_logfmt_nested_escaped_quote_secret_unwrap", func(t *testing.T) {
		t.Parallel()
		skLiveToken := strings.Join([]string{"sk", "live", "9f8e7d6c5b4a392817263544"}, "_")
		for depth := 0; depth <= 3; depth++ {
			for _, tc := range []struct {
				name    string
				payload string
				leak    string
			}{
				{
					name:    "hex32_nested_escaped_quotes",
					payload: `x-api-key:  msg="\"9f8e7d6c5b4a3928172635449f8e7d6c\"" component=bq`,
					leak:    "9f8e7d6c5b4a3928172635449f8e7d6c",
				},
				{
					name:    "sk_live_nested_escaped_quotes",
					payload: `x-api-key:  msg="\"` + skLiveToken + `\"" component=bq`,
					leak:    skLiveToken,
				},
				{
					name:    "hex8_trailing_backslashes_nested_escaped_quotes",
					payload: `x-api-key:  msg="\"deadbeef\\\\\"" component=bq`,
					leak:    "deadbeef",
				},
			} {
				t.Run(fmt.Sprintf("d%d_%s", depth, tc.name), func(t *testing.T) {
					t.Parallel()
					raw := wrapAtDepth(t, tc.payload, depth)
					got := assertIdempotent(t, raw)
					if strings.Contains(got, tc.leak) {
						t.Fatalf("leaked %q at depth=%d:\nin:  %s\nout: %s", tc.leak, depth, raw, got)
					}
					if !strings.Contains(got, "component=bq") {
						t.Fatalf("corrupted component=bq at depth=%d:\nout: %s", depth, got)
					}
					if depth > 0 {
						if !strings.Contains(got, "KEEP") {
							t.Fatalf("corrupted sibling KEEP at depth=%d:\nout: %s", depth, got)
						}
						assertJSONLayersValid(t, got, depth)
					}
				})
			}
		}
	})
}
