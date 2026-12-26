// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"regexp"
	"strings"
	"testing"
)

func assertFastPrefixParity(t *testing.T, s string) {
	t.Helper()

	wantLoc := reDiagPathOpPrefix.FindStringIndex(s)
	gotStart, gotEnd, gotOK := findNextDiagPathOpPrefix(s)
	if wantLoc == nil {
		if gotOK {
			t.Fatalf("findNextDiagPathOpPrefix(%q) = (%d, %d, true), want (_, _, false)", s, gotStart, gotEnd)
		}
	} else if !gotOK || gotStart != wantLoc[0] || gotEnd != wantLoc[1] {
		t.Fatalf("findNextDiagPathOpPrefix(%q) = (%d, %d, %v), want (%d, %d, true)", s, gotStart, gotEnd, gotOK, wantLoc[0], wantLoc[1])
	}

	for _, tc := range []struct {
		name    string
		escaped bool
		re      *regexp.Regexp
	}{
		{name: "plain", escaped: false, re: reDiagCredFileQuotedPlainPrefix},
		{name: "escaped", escaped: true, re: reDiagCredFileQuotedEscapedPrefix},
	} {
		wantStartLoc := tc.re.FindStringIndex(s)
		wantStarts := wantStartLoc != nil && wantStartLoc[0] == 0
		if gotStarts := startsWithDiagCredFileQuotedPrefix(s, tc.escaped); gotStarts != wantStarts {
			t.Fatalf("startsWithDiagCredFileQuotedPrefix(%q, %s) = %v, want %v", s, tc.name, gotStarts, wantStarts)
		}

		wantM := tc.re.FindStringSubmatchIndex(s)
		gotVal, gotValOK := findNextDiagCredFileQuotedValStart(s, 0, tc.escaped)
		if wantM == nil {
			if gotValOK {
				t.Fatalf("findNextDiagCredFileQuotedValStart(%q, 0, %s) = (%d, true), want (0, false)", s, tc.name, gotVal)
			}
		} else if !gotValOK || gotVal != wantM[1] {
			t.Fatalf("findNextDiagCredFileQuotedValStart(%q, 0, %s) = (%d, %v), want (%d, true)", s, tc.name, gotVal, gotValOK, wantM[1])
		}
	}
}

func TestFastDiagPrefixScannersParity(t *testing.T) {
	t.Parallel()

	cases := []string{
		"",
		"a",
		"open",
		"stat",
		"lstat",
		"CreateFile",
		"open ",
		"open\t\n\f\r /etc/secret",
		"stat /tmp/a",
		"lstat /tmp/a",
		"olstat /tmp/a",
		"lstatX stat /tmp/a",
		"CreateFile C:\\secret.json",
		"createfile C:\\secret.json",
		"OPEN /tmp/a",
		"STAT /tmp/a",
		"LSTAT /tmp/a",
		"open\v/tmp/a",
		"open\u00a0/tmp/a",
		"open\u2000/tmp/a",
		"stat\v/tmp/a",
		"lstat\v/tmp/a",
		"CreateFile\v/tmp/a",
		"credentials file /tmp/key.json",
		"credentials\t\n\f\rfile: /tmp/key.json",
		"credentials.file /tmp/key.json",
		"credentials.file:\t\r\n/tmp/key.json",
		"credentials.file:: /tmp/key.json",
		"credentials\vfile /tmp/key.json",
		"credentials file\v/tmp/key.json",
		"credentials file\u00a0/tmp/key.json",
		"credentialsfile /tmp/key.json",
		"credentials.fil /tmp/key.json",
		"credentials .file /tmp/key.json",
		"reading credentials file /tmp/key.json",
		"parsing\t\ncredentials.file: /tmp/key.json",
		"loading\f\rcredentials file:\t/tmp/key.json",
		"reading\vcredentials file /tmp/key.json",
		"readingcredentials file /tmp/key.json",
		"reading open /tmp/key.json",
		"loading lstat /tmp/key.json",
		"loading stat /tmp/key.json",
		"parsing CreateFile C:\\a",
		"reading credentials  reading credentials file /tmp/a",
		"reading credentials fileX credentials.file: /tmp/a",
		`credentials file "/tmp/key.json"`,
		`credentials.file: "/tmp/key.json"`,
		`reading credentials file "/tmp/key.json"`,
		`parsing credentials.file: "/tmp/key.json"`,
		`loading   credentials   file:   "/tmp/key.json"`,
		`credentials file \"/tmp/key.json\"`,
		`credentials.file: \"/tmp/key.json\"`,
		`reading credentials file \"/tmp/key.json\"`,
		`parsing credentials.file: \"/tmp/key.json\"`,
		`loading credentials file: \"/tmp/key.json\"`,
		`credentials file \\"/tmp/key.json"`,
		`credentials file \ "/tmp/key.json"`,
		`credentials file \"`,
		`credentials file "`,
		`credentials file \`,
		`prefix credentials foo credentials file "/tmp/a" credentials.file: \"/tmp/b\"`,
		`reading credentials "x" loading credentials.file: \"/tmp/b\"`,
		`prefix reading credentials file "/tmp/a"`,
		`open credentials file "/tmp/a"`,
		`credentials file: ` + "\v" + `"/tmp/a"`,
		`credentials file: ` + "\u00a0" + `"/tmp/a"`,
		`{"msg":"open /tmp/secret: no such file or directory"}`,
		`{"msg":"reading credentials file \"/tmp/secret.json\": permission denied"}`,
	}

	for _, tc := range cases {
		assertFastPrefixParity(t, tc)

		// Exhaustively verify every cursor offset against raw[cursor:] regex calls.
		for cursor := 0; cursor <= len(tc); cursor++ {
			for _, esc := range []bool{false, true} {
				re := reDiagCredFileQuotedPlainPrefix
				if esc {
					re = reDiagCredFileQuotedEscapedPrefix
				}
				wantM := re.FindStringSubmatchIndex(tc[cursor:])
				gotVal, gotOK := findNextDiagCredFileQuotedValStart(tc, cursor, esc)
				if wantM == nil {
					if gotOK {
						t.Fatalf("cursor=%d esc=%v raw=%q: got (%d, true), want (0, false)", cursor, esc, tc, gotVal)
					}
				} else if !gotOK || gotVal != cursor+wantM[1] {
					t.Fatalf("cursor=%d esc=%v raw=%q: got (%d, %v), want (%d, true)", cursor, esc, tc, gotVal, gotOK, cursor+wantM[1])
				}
			}
		}
	}

	// Verify out-of-range cursors fail closed without panicking.
	if v, ok := findNextDiagCredFileQuotedValStart(`credentials file "x"`, -1, false); ok || v != 0 {
		t.Fatalf("negative cursor = (%d, %v), want (0, false)", v, ok)
	}
	if v, ok := findNextDiagCredFileQuotedValStart(`credentials file "x"`, 100, true); ok || v != 0 {
		t.Fatalf("oversized cursor = (%d, %v), want (0, false)", v, ok)
	}
}

func TestFastDiagPrefixScannersCartesianParity(t *testing.T) {
	t.Parallel()

	verbs := []string{"", "reading", "parsing", "loading", "Reading"}
	ws1Choices := []string{"", " ", "\t\n\f\r", "\v"}
	fileForms := []string{" file", ".file", "file", ".fil"}
	colons := []string{"", ":", "::"}
	ws2Choices := []string{"", " ", "\r\n", "\v", "\u00a0"}
	quotes := []string{"", `"`, `\"`, `\\"`}

	for _, verb := range verbs {
		for _, ws1 := range ws1Choices {
			for _, ff := range fileForms {
				for _, colon := range colons {
					for _, ws2 := range ws2Choices {
						for _, q := range quotes {
							s := verb + ws1 + "credentials" + ff + colon + ws2 + q + "payload"
							assertFastPrefixParity(t, s)
							assertFastPrefixParity(t, "xx "+s)
						}
					}
				}
			}
		}
	}
}

func TestFastDiagPrefixScannersEndToEndSanitization(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		in     string
		secret string
	}{
		{
			name:   "path_op_open",
			in:     "credentials: err=open /tmp/secret-open.json: no such file\n",
			secret: "/tmp/secret-open.json",
		},
		{
			name:   "path_op_lstat",
			in:     "credentials: lstat /tmp/secret-lstat.json: permission denied\n",
			secret: "/tmp/secret-lstat.json",
		},
		{
			name:   "path_op_createfile",
			in:     `credentials: CreateFile C:\secrets\cred.json: access denied` + "\n",
			secret: `C:\secrets\cred.json`,
		},
		{
			name:   "quoted_plain_cred_file",
			in:     `error reading credentials file "/tmp/plain-cred.json": invalid` + "\n",
			secret: "/tmp/plain-cred.json",
		},
		{
			name:   "quoted_escaped_cred_file",
			in:     `{"msg":"parsing credentials.file: \"/tmp/escaped-cred.json\": invalid"}` + "\n",
			secret: "/tmp/escaped-cred.json",
		},
		{
			name:   "logfmt_suffix_filename_op",
			in:     "level=error msg=\"loading credentials.file: /tmp/logfmt-cred.json\"\n",
			secret: "/tmp/logfmt-cred.json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := sanitizeCollectorDiagnosticsWithExporterID(tc.in, nil, nil)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("secret %q leaked in sanitized output: %q", tc.secret, got)
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("expected [REDACTED] in sanitized output: %q", got)
			}
		})
	}
}

func TestFastDiagPrefixScannersRegexDriftPins(t *testing.T) {
	t.Parallel()

	// The hand-written ASCII scanners in fast_prefix_scanners.go mirror these
	// exact RE2 patterns. Update fast_prefix_scanners.go in lockstep whenever
	// any of these patterns change.
	pins := []struct {
		name string
		re   *regexp.Regexp
		want string
	}{
		{
			name: "reDiagPathOpPrefix",
			re:   reDiagPathOpPrefix,
			want: `(?:open|lstat|stat|CreateFile|(?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?)\s+`,
		},
		{
			name: "reDiagCredFileQuotedPlainPrefix",
			re:   reDiagCredFileQuotedPlainPrefix,
			want: `((?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?\s+)"`,
		},
		{
			name: "reDiagCredFileQuotedEscapedPrefix",
			re:   reDiagCredFileQuotedEscapedPrefix,
			want: `((?:(?:reading|parsing|loading)\s+)?credentials(?:\s+file|\.file):?\s+)\\"`,
		},
	}

	for _, tc := range pins {
		if got := tc.re.String(); got != tc.want {
			t.Fatalf("%s pattern drifted:\n got: %s\nwant: %s\nupdate fast_prefix_scanners.go in lockstep", tc.name, got, tc.want)
		}
	}
}

func TestStartsWithQuotedDiagSecretPrefixWiring(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		in          string
		escapedJSON bool
		want        bool
	}{
		{name: "empty_plain", in: "", escapedJSON: false, want: false},
		{name: "empty_escaped", in: "", escapedJSON: true, want: false},
		{name: "cred_file_plain_match", in: `credentials file "secret"`, escapedJSON: false, want: true},
		{name: "cred_file_plain_verb_match", in: `reading credentials.file: "secret"`, escapedJSON: false, want: true},
		{name: "cred_file_plain_rejects_escaped", in: `credentials file \"secret\"`, escapedJSON: false, want: false},
		{name: "cred_file_escaped_match", in: `credentials file \"secret\"`, escapedJSON: true, want: true},
		{name: "cred_file_escaped_verb_match", in: `parsing credentials.file: \"secret\"`, escapedJSON: true, want: true},
		{name: "cred_file_escaped_rejects_plain", in: `credentials file "secret"`, escapedJSON: true, want: false},
		{name: "cred_file_unanchored_plain", in: `err: credentials file "secret"`, escapedJSON: false, want: false},
		{name: "cred_file_unanchored_escaped", in: `err: credentials file \"secret\"`, escapedJSON: true, want: false},
		{name: "unsupported_type_plain_match", in: `unsupported type "secret"`, escapedJSON: false, want: true},
		{name: "unsupported_type_plain_rejects_escaped", in: `unsupported type \"secret\"`, escapedJSON: false, want: false},
		{name: "unsupported_type_escaped_match", in: `unsupported type \"secret\"`, escapedJSON: true, want: true},
		{name: "unsupported_type_escaped_rejects_plain", in: `unsupported type "secret"`, escapedJSON: true, want: false},
		{name: "json_secret_key_plain_match", in: `"access_token":"secret"`, escapedJSON: false, want: true},
		{name: "json_secret_key_escaped_match", in: `\"access_token\":\"secret\"`, escapedJSON: true, want: true},
		{name: "unrelated_plain", in: `status "ok"`, escapedJSON: false, want: false},
		{name: "unrelated_escaped", in: `status \"ok\"`, escapedJSON: true, want: false},
	}

	for _, tc := range cases {
		if got := startsWithQuotedDiagSecretPrefix(tc.in, tc.escapedJSON); got != tc.want {
			t.Fatalf("%s: startsWithQuotedDiagSecretPrefix(%q, %v) = %v, want %v", tc.name, tc.in, tc.escapedJSON, got, tc.want)
		}
	}
}

func TestHasUnsafeLogfmtFilenameOperandInSuffixWiring(t *testing.T) {
	t.Parallel()

	// All inputs intentionally omit '/', Windows drive prefixes, backslash paths,
	// and disallowed file extensions so execution reaches the fast path-op scan
	// inside hasUnsafeLogfmtFilenameOperandInSuffix.
	cases := []struct {
		name string
		key  string
		val  string
		want bool
	}{
		{name: "open_bare_operand", key: "msg", val: "open mysecret", want: true},
		{name: "prefix_open_quoted_operand", key: "msg", val: `err: open "mysecret"`, want: true},
		{name: "cred_file_quoted_operand", key: "msg", val: `reading credentials.file: "mysecret"`, want: true},
		{name: "open_trailing_space_only", key: "msg", val: "open ", want: false},
		{name: "cred_file_trailing_space_only", key: "msg", val: "credentials file ", want: false},
		{name: "nested_inner_path_op", key: "msg", val: "open open mysecret", want: false},
		{name: "no_path_op_prefix", key: "msg", val: "plain status ok", want: false},
	}

	for _, tc := range cases {
		if got := hasUnsafeLogfmtFilenameOperandInSuffix(tc.key, tc.val); got != tc.want {
			t.Fatalf("%s: hasUnsafeLogfmtFilenameOperandInSuffix(%q, %q) = %v, want %v", tc.name, tc.key, tc.val, got, tc.want)
		}
	}
}

func TestCollectQuotedDiagSpansCredFileWiring(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		raw         string
		prefixRe    *regexp.Regexp
		escapedJSON bool
		wantText    string
	}{
		{
			name:        "plain_matches_plain_secret",
			raw:         `error reading credentials file "/tmp/plain-cred.json": invalid`,
			prefixRe:    reDiagCredFileQuotedPlainPrefix,
			escapedJSON: false,
			wantText:    "/tmp/plain-cred.json",
		},
		{
			name:        "plain_ignores_escaped",
			raw:         `{"msg":"parsing credentials.file: \"/tmp/escaped-cred.json\": invalid"}`,
			prefixRe:    reDiagCredFileQuotedPlainPrefix,
			escapedJSON: false,
			wantText:    "",
		},
		{
			name:        "escaped_matches_escaped_secret",
			raw:         `{"msg":"parsing credentials.file: \"/tmp/escaped-cred.json\": invalid"}`,
			prefixRe:    reDiagCredFileQuotedEscapedPrefix,
			escapedJSON: true,
			wantText:    "/tmp/escaped-cred.json",
		},
		{
			name:        "escaped_ignores_plain",
			raw:         `error reading credentials file "/tmp/plain-cred.json": invalid`,
			prefixRe:    reDiagCredFileQuotedEscapedPrefix,
			escapedJSON: true,
			wantText:    "",
		},
	}

	for _, tc := range cases {
		spans, _, _ := collectQuotedDiagSpansWithEntryKnownStateWithCacheAuthAndEnvelopes(
			tc.raw, tc.prefixRe, tc.escapedJSON, false, false, true, true, nil, false,
		)
		if tc.wantText == "" {
			if len(spans) != 0 {
				t.Fatalf("%s: got %d spans %+v, want 0", tc.name, len(spans), spans)
			}
			continue
		}
		if len(spans) != 1 || tc.raw[spans[0].start:spans[0].end] != tc.wantText {
			t.Fatalf("%s: got spans %+v, want single span covering %q", tc.name, spans, tc.wantText)
		}
	}
}

func TestFastDiagPrefixScannersZeroAllocs(t *testing.T) {
	// Not parallel: testing.AllocsPerRun requires sequential execution.
	pathSample := `err="reading credentials   nope" msg="lstat /tmp/secret/key.json: no such file"`
	credPlainSample := `prefix credentials nope reading credentials.file: "/tmp/secret/key.json"`
	credEscapedSample := `prefix credentials nope loading credentials file: \"/tmp/secret/key.json\"`
	credStartPlain := `parsing credentials file: "/tmp/secret/key.json"`
	credStartEscaped := `reading credentials.file \"/tmp/secret/key.json\"`

	pathMismatch := false
	if allocs := testing.AllocsPerRun(200, func() {
		s, e, ok := findNextDiagPathOpPrefix(pathSample)
		if !ok || s < 0 || e <= s {
			pathMismatch = true
		}
	}); pathMismatch {
		t.Fatalf("findNextDiagPathOpPrefix(%q) unexpectedly mismatched", pathSample)
	} else if allocs != 0 {
		t.Fatalf("findNextDiagPathOpPrefix allocs = %.1f, want 0", allocs)
	}

	valStartMismatch := false
	if allocs := testing.AllocsPerRun(200, func() {
		v, ok := findNextDiagCredFileQuotedValStart(credPlainSample, 0, false)
		if !ok || v <= 0 {
			valStartMismatch = true
		}
		v, ok = findNextDiagCredFileQuotedValStart(credEscapedSample, 0, true)
		if !ok || v <= 0 {
			valStartMismatch = true
		}
	}); valStartMismatch {
		t.Fatalf("findNextDiagCredFileQuotedValStart unexpectedly mismatched")
	} else if allocs != 0 {
		t.Fatalf("findNextDiagCredFileQuotedValStart allocs = %.1f, want 0", allocs)
	}

	startsWithMismatch := false
	if allocs := testing.AllocsPerRun(200, func() {
		if !startsWithDiagCredFileQuotedPrefix(credStartPlain, false) {
			startsWithMismatch = true
		}
		if !startsWithDiagCredFileQuotedPrefix(credStartEscaped, true) {
			startsWithMismatch = true
		}
	}); startsWithMismatch {
		t.Fatalf("startsWithDiagCredFileQuotedPrefix unexpectedly mismatched")
	} else if allocs != 0 {
		t.Fatalf("startsWithDiagCredFileQuotedPrefix allocs = %.1f, want 0", allocs)
	}
}

func TestFastDiagPrefixScannersAdversarialLinearParity(t *testing.T) {
	t.Parallel()

	inputs := []string{
		strings.Repeat("reading ", 2000) + "open /tmp/secret",
		strings.Repeat("reading   credentials   ", 1000) + `credentials.file: "/tmp/secret"`,
		"reading" + strings.Repeat(" ", 10000) + "credentials" + strings.Repeat(" ", 10000) + "nope",
		strings.Repeat("credentials ", 2000) + `credentials file \"/tmp/secret\"`,
		strings.Repeat("loading ", 2000) + "lstat /tmp/secret",
		strings.Repeat("open", 5000),
		strings.Repeat("CreateFile", 2000) + "CreateFile C:\\secret",
	}

	for _, in := range inputs {
		assertFastPrefixParity(t, in)
	}
}

func FuzzFastDiagPrefixScannersParity(f *testing.F) {
	seeds := []string{
		"",
		"open /tmp/a",
		"lstat /tmp/a",
		"stat /tmp/a",
		"CreateFile C:\\a",
		`reading credentials file "/tmp/a"`,
		`parsing credentials.file: \"/tmp/a\"`,
		`loading   credentials   file:  "/tmp/a"`,
		`reading credentials  open /tmp/a`,
		"open\v/tmp/a",
		"credentials file\u00a0\"/tmp/a\"",
		`credentials file \\"/tmp/a"`,
	}
	for _, s := range seeds {
		f.Add(s, uint16(0))
	}
	f.Fuzz(func(t *testing.T, s string, cursorHint uint16) {
		assertFastPrefixParity(t, s)
		if len(s) > 0 {
			cursor := int(cursorHint) % len(s)
			for _, esc := range []bool{false, true} {
				re := reDiagCredFileQuotedPlainPrefix
				if esc {
					re = reDiagCredFileQuotedEscapedPrefix
				}
				wantM := re.FindStringSubmatchIndex(s[cursor:])
				gotVal, gotOK := findNextDiagCredFileQuotedValStart(s, cursor, esc)
				if wantM == nil {
					if gotOK {
						t.Fatalf("cursor=%d esc=%v s=%q: got (%d, true), want (0, false)", cursor, esc, s, gotVal)
					}
				} else if !gotOK || gotVal != cursor+wantM[1] {
					t.Fatalf("cursor=%d esc=%v s=%q: got (%d, %v), want (%d, true)", cursor, esc, s, gotVal, gotOK, cursor+wantM[1])
				}
			}
		}
	})
}
