// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func TestIssue199DiagRedactionFollowUpsPart2(t *testing.T) {
	paritySteps := []int{0, 1, 3, 7, 64}
	assertParity := func(t *testing.T, name, line string, extraSecrets []string, forbidden, required []string, wantExact string) string {
		t.Helper()
		direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(line, extraSecrets, nil))
		if wantExact != "" && direct != wantExact {
			t.Fatalf("%s whole output = %q, want %q", name, direct, wantExact)
		}
		for _, bad := range forbidden {
			if strings.Contains(direct, bad) {
				t.Fatalf("%s whole output leaked %q:\n%s", name, bad, direct)
			}
		}
		for _, req := range required {
			if !strings.Contains(direct, req) {
				t.Fatalf("%s whole output missing %q:\n%s", name, req, direct)
			}
		}
		for _, step := range diagParityChunkSteps(len(line), paritySteps) {
			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, extraSecrets...)
			writeDiagBoundaryChunks(t, &buf, line, step)
			got := buf.String()
			if got != direct {
				t.Fatalf("%s chunk parity mismatch (step=%d):\ngot:\n%s\nwant:\n%s", name, step, got, direct)
			}
		}
		return direct
	}

	_ = paritySteps
	_ = assertParity

	t.Run("18_s9_review_regressions", func(t *testing.T) {
		steps := []int{0, 1, 7, 11, 64}
		assertAllModes := func(t *testing.T, name, input string, mlSecrets []string, exporterID string, forbidden, requiredDirect, requiredStream []string) {
			t.Helper()
			exporterForms := buildExporterIDRedactionForms(exporterID)
			direct := sanitizeCollectorDiagnosticsWithExporterID(input, mlSecrets, exporterForms)
			for _, bad := range forbidden {
				if strings.Contains(direct, bad) {
					t.Fatalf("%s direct leaked %q in:\n%s", name, bad, direct)
				}
			}
			for _, req := range requiredDirect {
				if !strings.Contains(direct, req) {
					t.Fatalf("%s direct missing %q in:\n%s", name, req, direct)
				}
			}
			runSteps := steps
			if len(input) > 64*1024 {
				runSteps = []int{0, 1, 7, 64}
			}
			for _, step := range diagParityChunkSteps(len(input), runSteps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecrets...)
				if exporterID != "" {
					buf.SetExporterIDRedaction(exporterID)
				}
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				for _, bad := range forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("%s stream(step=%d) leaked %q in:\n%s", name, step, bad, got)
					}
				}
				for _, req := range requiredStream {
					if !strings.Contains(got, req) {
						t.Fatalf("%s stream(step=%d) missing %q in:\n%s", name, step, req, got)
					}
				}
			}
		}

		t.Run("non_cred_blocked_inside_redacted_spans", func(t *testing.T) {
			t.Parallel()
			inEscCred := `"{\"access_token\":\" {inner_tok_part1` + "\n" + `\"}\",\"note\":\"ok\"}"` + "\n" + `token_json={"k":"AFTER_ESC_CRED_BRACE_SEC"}` + "\n"
			assertAllModes(
				t,
				"escaped_cred_opening_brace_does_not_suppress_next_line",
				inEscCred,
				nil,
				"",
				[]string{"inner_tok_part1", "AFTER_ESC_CRED_BRACE_SEC"},
				[]string{`token_json=[REDACTED]`},
				[]string{`token_json=[REDACTED]`},
			)

			inPathErrSameLine := `open {"foo":"bar=1"}` + "\n" + `token_json={"k":"AFTER_PATH_ERR_BRACE_SEC"}` + "\n"
			assertAllModes(
				t,
				"path_error_open_brace_does_not_suppress_next_line",
				inPathErrSameLine,
				nil,
				"",
				[]string{"AFTER_PATH_ERR_BRACE_SEC"},
				[]string{`open [REDACTED]`, `token_json=[REDACTED]`},
				[]string{`open [REDACTED]`, `token_json=[REDACTED]`},
			)

			inCreateFile := `CreateFile {"a":"b=1"}` + "\n" + `token_json={"k":"AFTER_CREATEFILE_BRACE_SEC"}` + "\n"
			assertAllModes(
				t,
				"createfile_brace_does_not_suppress_next_line",
				inCreateFile,
				nil,
				"",
				[]string{"AFTER_CREATEFILE_BRACE_SEC"},
				[]string{`CreateFile [REDACTED]`, `token_json=[REDACTED]`},
				[]string{`CreateFile [REDACTED]`, `token_json=[REDACTED]`},
			)

			overlongPathErr := `open {"a":"` + strings.Repeat("p", collectorMaxPendingDiagLineBytes+4096) + `"}` + "\n" + `token_json={"k":"OVERLONG_OPEN_BRACE_NEXT_SEC"}` + "\n"
			assertAllModes(
				t,
				"overlong_path_error_open_brace_does_not_suppress_next_line",
				overlongPathErr,
				nil,
				"",
				[]string{"OVERLONG_OPEN_BRACE_NEXT_SEC"},
				[]string{`token_json=[REDACTED]`},
				[]string{`token_json=[REDACTED]`},
			)

			litSecret := `LIT={a=1,"msg":"ok"`
			inLit := litSecret + "\n" + `token_json={"k":"AFTER_LIT_BRACE_SEC"}` + "\n"
			assertAllModes(
				t,
				"literal_secret_brace_does_not_suppress_next_line",
				inLit,
				[]string{litSecret},
				"",
				[]string{"AFTER_LIT_BRACE_SEC"},
				[]string{`token_json=[REDACTED]`},
				[]string{`token_json=[REDACTED]`},
			)

			expForm := `bigquery/{x=1,"k":"v"`
			inExp := expForm + "\n" + `token_json={"k":"AFTER_EXP_BRACE_SEC"}` + "\n"
			assertAllModes(
				t,
				"exporter_id_brace_does_not_suppress_next_line",
				inExp,
				nil,
				expForm,
				[]string{"AFTER_EXP_BRACE_SEC"},
				[]string{`token_json=[REDACTED]`},
				[]string{`token_json=[REDACTED]`},
			)

			inColonAuthBrace := `Authorization: Digest realm="r", nonce={"note":"ok` + "\n" + `token_json={"k":"AFTER_DIGEST_BRACE_SEC"}` + "\n"
			assertAllModes(
				t,
				"colon_http_auth_brace_does_not_suppress_next_line",
				inColonAuthBrace,
				nil,
				"",
				[]string{`realm="r"`, "AFTER_DIGEST_BRACE_SEC"},
				[]string{`Authorization: [REDACTED]`, `token_json=[REDACTED]`},
				[]string{`Authorization: [REDACTED]`, `token_json=[REDACTED]`},
			)

			inPEMBrace := "-----BEGIN PRIVATE KEY----- {\"note\":\"x=1\nPEM_BODY\n-----END PRIVATE KEY-----\ntoken_json={\"k\":\"AFTER_PEM_BRACE_SEC\"}\n"
			assertAllModes(
				t,
				"pem_header_brace_does_not_suppress_next_line",
				inPEMBrace,
				nil,
				"",
				[]string{"PEM_BODY", "AFTER_PEM_BRACE_SEC"},
				[]string{`token_json=[REDACTED]`},
				[]string{`token_json=[REDACTED]`},
			)

			inBenign := `{"note":"a=b` + "\n" + `  token_json={"}` + "\n"
			assertAllModes(
				t,
				"genuine_benign_json_note_preserved",
				inBenign,
				nil,
				"",
				nil,
				[]string{`  token_json={"}`},
				[]string{`  token_json={"}`},
			)
		})

		t.Run("multiline_quoted_and_auth_close_at_eol", func(t *testing.T) {
			t.Parallel()
			inPlainCloseEOL := "{\"api_key\":\"part1\npart2\"\n,\"note\":\"a=b\n  token_json={\"}\n"
			assertAllModes(
				t,
				"plain_quoted_secret_closes_at_eol_then_non_cred_note",
				inPlainCloseEOL,
				nil,
				"",
				[]string{"part1", "part2"},
				[]string{`{"api_key":"[REDACTED]`, `  token_json={"}`},
				[]string{`{"api_key":"[REDACTED]`, `  token_json={"}`},
			)

			inPlainCloseEOLThenSec := "{\"api_key\":\"part1\npart2\"\n}\ntoken_json={\"k\":\"AFTER_PLAIN_EOL_SEC\"}\n"
			assertAllModes(
				t,
				"plain_quoted_secret_closes_at_eol_then_token_json",
				inPlainCloseEOLThenSec,
				nil,
				"",
				[]string{"part1", "part2", "AFTER_PLAIN_EOL_SEC"},
				[]string{`token_json=[REDACTED]`},
				[]string{`token_json=[REDACTED]`},
			)

			inEscOuterCloseEOL := "{\"log\":\"{\\\"api_key\\\":\\\"part1\npart2\"\n,\"note\":\"a=b\n  token_json={\"}\n"
			assertAllModes(
				t,
				"escaped_outer_bare_close_at_eol_then_non_cred_note",
				inEscOuterCloseEOL,
				nil,
				"",
				[]string{"part1", "part2"},
				[]string{`  token_json={"}`},
				[]string{`  token_json={"}`},
			)

			inAuthLogfmtBareClose := `{"note":"ok` + "\n" + `"` + "\n" + `msg="{\"Authorization\":\"Bearer ab` + "\n" + `  cd"` + "\n" + `token_json={"k":"AFTER_LOGFMT_AUTH_BARE_CLOSE_SEC"}` + "\n"
			assertAllModes(
				t,
				"escaped_logfmt_auth_bare_close_at_eol_resets_non_cred",
				inAuthLogfmtBareClose,
				nil,
				"",
				[]string{"ab", "cd", "AFTER_LOGFMT_AUTH_BARE_CLOSE_SEC"},
				[]string{`token_json=[REDACTED]`},
				[]string{`token_json=[REDACTED]`},
			)
		})

		t.Run("deep_secret_array_o1_stack_and_scaling", func(t *testing.T) {
			const nestDepth = 35
			deepNested := `{"api_key":` + strings.Repeat("[", 40) + strings.Repeat(`{"api_key":[`, nestDepth) + `"DEEP_110_SEC"` + strings.Repeat(`]}`, nestDepth) + strings.Repeat("]", 40) + `,"after":"CLEAN_VAL"}` + "\n"
			assertAllModes(
				t,
				"deep_110_secret_array_push_and_pop_parity",
				deepNested,
				nil,
				"",
				[]string{"DEEP_110_SEC"},
				[]string{`[REDACTED]`, `"after":"CLEAN_VAL"`},
				[]string{`[REDACTED]`, `"after":"CLEAN_VAL"`},
			)

			s := diagSecretArrayState{kind: diagOpenQuotePlain, depth: 1}
			if !s.active() || s.topFrame() != diagJSONFrameSecretArr || s.topIsObjectOrBenign() {
				t.Fatalf("expected depth-1 zero inlineFrames to decode as secret array frame, got top=%v", s.topFrame())
			}

			openLine := `{"api_key":` + strings.Repeat("[", 500000) + "\n"
			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			writeDiagBoundaryChunks(t, &buf, openLine, 0)

			elemLine := []byte("1,\n")
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			for range 1000 {
				if _, err := buf.Write(elemLine); err != nil {
					t.Fatalf("Write elemLine: %v", err)
				}
			}
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)

			allocDelta := after.TotalAlloc - before.TotalAlloc
			const maxAllowedAlloc = 32 * 1024 * 1024
			if allocDelta > maxAllowedAlloc {
				t.Fatalf("deep secret array per-line write allocated %d bytes (> %d ceiling), suspected non-O(1) stack cloning", allocDelta, maxAllowedAlloc)
			}
			if elapsed > 10*time.Second {
				t.Fatalf("1000 short writes inside 500k deep secret array took %v (> 10s)", elapsed)
			}

			tailSec := `"DEEP_500K_TAIL_SEC"` + "\n"
			writeDiagBoundaryChunks(t, &buf, tailSec, 7)
			got := buf.String()
			if strings.Contains(got, "DEEP_500K_TAIL_SEC") {
				t.Fatalf("expected deep 500k secret array tail element to be redacted, got:\n%s", got)
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("expected [REDACTED] in deep 500k secret array output, got:\n%s", got)
			}
		})

		t.Run("overlong_explicit_folded_short_bearer_all_disproofs", func(t *testing.T) {
			t.Parallel()
			overlongPad := strings.Repeat("p", collectorMaxPendingDiagLineBytes+4096)
			overlongWS := strings.Repeat(" ", 512) + "\t   "

			in3LinePlain := `{"Authorization":"Bearer ab` + "\n" + `  cd` + "\n" + `  e","pad":"` + overlongPad + `"}` + "\n"
			assertAllModes(
				t,
				"overlong_3line_explicit_folded_bearer_plain_quote",
				in3LinePlain,
				nil,
				"",
				[]string{"Bearer ab", "  cd\n"},
				[]string{`{"Authorization":"Bearer [REDACTED]`, `[REDACTED]`},
				[]string{`{"Authorization":"Bearer [REDACTED]`},
			)

			in4LineEsc := `{"log":"{\"Authorization\":\"Bearer ab` + "\n" + `  c` + "\n" + `  d` + "\n" + `  e\",\"pad\":\"` + overlongPad + `\"}"}` + "\n"
			assertAllModes(
				t,
				"overlong_4line_explicit_folded_bearer_escaped_quote",
				in4LineEsc,
				nil,
				"",
				[]string{"Bearer ab", "  c\n", "  d\n"},
				[]string{`\"Authorization\":\"Bearer [REDACTED]`},
				[]string{`\"Authorization\":\"Bearer [REDACTED]`},
			)

			inTrailingWSQuote := `{"Authorization":"Bearer ab` + "\n" + `  cd` + "\n" + `  e` + overlongWS + `","pad":"` + overlongPad + `"}` + "\n"
			assertAllModes(
				t,
				"overlong_explicit_folded_bearer_trailing_ws_before_quote",
				inTrailingWSQuote,
				nil,
				"",
				[]string{"Bearer ab", "  cd\n"},
				[]string{`{"Authorization":"Bearer [REDACTED]`},
				[]string{`{"Authorization":"Bearer [REDACTED]`},
			)

			inTrailingWSEscQuote := `msg="{\"Authorization\":\"Bearer ab` + "\n" + `  cd` + "\n" + `  e` + overlongWS + `\" , \"pad\":\"` + overlongPad + `\"}"` + "\n"
			assertAllModes(
				t,
				"overlong_explicit_folded_bearer_trailing_ws_before_escaped_quote",
				inTrailingWSEscQuote,
				nil,
				"",
				[]string{"Bearer ab", "  cd\n"},
				[]string{`\"Authorization\":\"Bearer [REDACTED]`},
				[]string{`\"Authorization\":\"Bearer [REDACTED]`},
			)

			pemBody := strings.Repeat("M", collectorMaxPendingDiagLineBytes+4096)
			inSingleLinePEMOverlong := `{"log":"Authorization: Bearer ab` + "\n" + `  cd` + "\n" + `  ef -----BEGIN PRIVATE KEY-----` + pemBody + `-----END PRIVATE KEY-----"}` + "\n"
			assertAllModes(
				t,
				"overlong_explicit_folded_bearer_same_line_inline_pem",
				inSingleLinePEMOverlong,
				nil,
				"",
				[]string{"Bearer ab", "  cd\n", pemBody[:64]},
				[]string{`Authorization: Bearer [REDACTED]`},
				[]string{`Authorization: Bearer [REDACTED]`, `[REDACTED_PRIVATE_KEY]`},
			)

			inSpaceOverlongBeforePEM := `{"log":"Authorization: Bearer ab` + "\n" + `  cd` + "\n" + `  ef` + overlongWS + strings.Repeat(" ", collectorMaxPendingDiagLineBytes+4096) + `-----BEGIN PRIVATE KEY-----` + "PEM_AFTER_SPACES" + `-----END PRIVATE KEY-----"}` + "\n"
			assertAllModes(
				t,
				"overlong_explicit_folded_bearer_spaces_before_pem",
				inSpaceOverlongBeforePEM,
				nil,
				"",
				[]string{"Bearer ab", "  cd\n", "PEM_AFTER_SPACES"},
				[]string{`Authorization: Bearer [REDACTED]`},
				[]string{`Authorization: Bearer [REDACTED]`},
			)

			inEOFSpacesQuote := `{"Authorization":"Bearer ab` + "\n" + `  cd` + "\n" + `  e` + strings.Repeat(" ", collectorMaxPendingDiagLineBytes+4096) + `"`
			assertAllModes(
				t,
				"overlong_explicit_folded_bearer_eof_dropping_spaces_quote",
				inEOFSpacesQuote,
				nil,
				"",
				[]string{"Bearer ab", "  cd\n", "  e "},
				[]string{`{"Authorization":"Bearer [REDACTED]`},
				[]string{`{"Authorization":"Bearer [REDACTED]`},
			)

			inEOFMidLinePEM := `{"log":"Authorization: Bearer ab` + "\n" + `  cd` + "\n" + `  ef -----BEGIN PRIVATE KEY-----` + pemBody
			assertAllModes(
				t,
				"overlong_explicit_folded_bearer_eof_dropping_midline_pem",
				inEOFMidLinePEM,
				nil,
				"",
				[]string{"Bearer ab", "  cd", pemBody[:64]},
				[]string{`Authorization: Bearer [REDACTED]`},
				[]string{`Authorization: Bearer [REDACTED]`},
			)

			inNonClosingEsc := `msg="{\"log\":\"Authorization: Bearer ab` + "\n" + `  cd` + "\n" + `  e\" safe_next=keep_me ` + overlongPad + `"` + "\n"
			directNonClose := sanitizeCollectorDiagnosticsWithExporterID(inNonClosingEsc, nil, nil)
			if !strings.Contains(directNonClose, "safe_next=keep_me") || !strings.Contains(directNonClose, `  e\"`) {
				t.Fatalf("non_closing_esc_overlong direct unexpectedly altered trailing prose:\n%s", directNonClose)
			}
			for _, step := range diagParityChunkSteps(len(inNonClosingEsc), []int{0, 1, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, inNonClosingEsc, step)
				got := buf.String()
				if strings.Contains(got, "\n  [REDACTED]") {
					t.Fatalf("non_closing_esc_overlong step=%d falsely resolved short fold on odd quote prose:\n%s", step, got)
				}
			}
		})

		t.Run("nested_secret_array_colon_newline_and_escaped_ws", func(t *testing.T) {
			t.Parallel()
			inSameColonNL := `{"api_key":[{"nested_api_key":` + "\n" + `[` + "\n" + `"NESTED_COLON_NL_SEC"` + "\n" + `]` + "\n" + `}]}` + "\n"
			assertAllModes(
				t,
				"nested_secret_array_colon_then_newline",
				inSameColonNL,
				nil,
				"",
				[]string{"NESTED_COLON_NL_SEC"},
				[]string{`"[REDACTED]"`},
				[]string{`"[REDACTED]"`},
			)

			inKeyNLColonNL := `{"api_key":[{"nested_api_key"` + "\n" + `:` + "\n" + `[` + "\n" + `"NESTED_KEY_NL_COLON_NL_SEC"` + "\n" + `]` + "\n" + `}]}` + "\n"
			assertAllModes(
				t,
				"nested_secret_array_key_newline_colon_newline",
				inKeyNLColonNL,
				nil,
				"",
				[]string{"NESTED_KEY_NL_COLON_NL_SEC"},
				[]string{`"[REDACTED]"`},
				[]string{`"[REDACTED]"`},
			)

			overlongPad := strings.Repeat("a", collectorMaxPendingDiagLineBytes+4096)
			inOverlongNested := `{"api_key":["` + overlongPad + `",{"nested_api_key":` + "\n" + `[` + "\n" + `"NESTED_OVERLONG_COLON_NL_SEC"` + "\n" + `]` + "\n" + `}]}` + "\n"
			assertAllModes(
				t,
				"nested_secret_array_overlong_colon_newline",
				inOverlongNested,
				nil,
				"",
				[]string{"NESTED_OVERLONG_COLON_NL_SEC"},
				[]string{`"[REDACTED]"`},
				[]string{`"[REDACTED]"`},
			)

			inEscNested := `msg="{\"api_key\":[{\"nested_api_key\":` + "\n" + `[` + "\n" + `\"NESTED_ESC_COLON_NL_SEC\"` + "\n" + `]}]}" component=bq` + "\n"
			assertAllModes(
				t,
				"nested_secret_array_escaped_logfmt_colon_newline",
				inEscNested,
				nil,
				"",
				[]string{"NESTED_ESC_COLON_NL_SEC"},
				[]string{`\"[REDACTED]\"`},
				[]string{`\"[REDACTED]\"`},
			)

			inBenignNested := `{"api_key":[{"tags":` + "\n" + `[` + "\n" + `"safe_nested_tag"` + "\n" + `]` + "\n" + `}]}` + "\n"
			assertAllModes(
				t,
				"nested_benign_array_colon_newline_preserved",
				inBenignNested,
				nil,
				"",
				nil,
				[]string{`"safe_nested_tag"`},
				[]string{`"safe_nested_tag"`},
			)
		})

		t.Run("explicit_folded_bearer_close_quote_trailer_hardening", func(t *testing.T) {
			t.Parallel()
			if hasExplicitFoldedBearerCloseQuoteTrailer(`  cd\" safe_next=keep_me`, 4) {
				t.Fatalf("odd backslash quote followed by prose must not qualify as explicit Bearer close-quote")
			}
			if hasExplicitFoldedBearerCloseQuoteTrailer(`  cd\\\" }`, 4) {
				t.Fatalf("triple backslash inner escaped quote must not qualify as explicit Bearer close-quote")
			}
			for _, valid := range []string{`  cd"`, `  cd  "`, `  cd\"`, `  cd\"  }`, `  cd\", "ok":1`, `  cd\" ]`, `  cd\\"  `} {
				if !hasExplicitFoldedBearerCloseQuoteTrailer(valid, 4) {
					t.Fatalf("expected %q to qualify as explicit Bearer close-quote trailer", valid)
				}
			}

			inProse := `msg="{\"log\":\"Authorization: Bearer ab` + "\n" + `  cd\" safe_next=keep_me` + "\n"
			assertAllModes(
				t,
				"odd_backslash_quote_before_prose_does_not_expand_fold",
				inProse,
				nil,
				"",
				nil,
				[]string{`safe_next=keep_me`, `  cd`},
				[]string{`safe_next=keep_me`, `  cd`},
			)
		})
	})

	t.Run("19_s10_review_regressions", func(t *testing.T) {
		steps := []int{0, 1, 7, 11, 64}
		assertAllModes := func(t *testing.T, name, input string, mlSecrets []string, exporterID string, forbidden, requiredDirect, requiredStream []string) {
			t.Helper()
			exporterForms := buildExporterIDRedactionForms(exporterID)
			direct := sanitizeCollectorDiagnosticsWithExporterID(input, mlSecrets, exporterForms)
			for _, bad := range forbidden {
				if strings.Contains(direct, bad) {
					t.Fatalf("%s direct leaked %q in:\n%s", name, bad, direct)
				}
			}
			for _, req := range requiredDirect {
				if !strings.Contains(direct, req) {
					t.Fatalf("%s direct missing %q in:\n%s", name, req, direct)
				}
			}
			runSteps := steps
			if len(input) > 64*1024 {
				runSteps = []int{0, 1, 7, 64}
			}
			for _, step := range diagParityChunkSteps(len(input), runSteps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecrets...)
				if exporterID != "" {
					buf.SetExporterIDRedaction(exporterID)
				}
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				for _, bad := range forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("%s stream(step=%d) leaked %q in:\n%s", name, step, bad, got)
					}
				}
				for _, req := range requiredStream {
					if !strings.Contains(got, req) {
						t.Fatalf("%s stream(step=%d) missing %q in:\n%s", name, step, req, got)
					}
				}
			}
		}

		assertExactParity := func(t *testing.T, name, input string, mlSecrets []string, exporterID string, forbidden, required []string) {
			t.Helper()
			exporterForms := buildExporterIDRedactionForms(exporterID)
			direct := sanitizeCollectorDiagnosticsWithExporterID(input, mlSecrets, exporterForms)
			for _, bad := range forbidden {
				if strings.Contains(direct, bad) {
					t.Fatalf("%s direct leaked %q in:\n%s", name, bad, direct)
				}
			}
			for _, req := range required {
				if !strings.Contains(direct, req) {
					t.Fatalf("%s direct missing %q in:\n%s", name, req, direct)
				}
			}
			for _, step := range diagParityChunkSteps(len(input), steps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecrets...)
				if exporterID != "" {
					buf.SetExporterIDRedaction(exporterID)
				}
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				if got != strings.TrimSpace(direct) {
					t.Fatalf("%s direct/stream(step=%d) mismatch:\ndirect:\n%s\nstream:\n%s", name, step, strings.TrimSpace(direct), got)
				}
			}
		}

		t.Run("overlong_explicit_folded_bearer_boundary_completion", func(t *testing.T) {
			t.Parallel()
			overlongPad := strings.Repeat("p", collectorMaxPendingDiagLineBytes+4096)

			for _, tc := range []struct {
				name string
				sep  string
			}{
				{name: "raw_vt", sep: "\v"},
				{name: "raw_ff", sep: "\f"},
				{name: "esc_v", sep: `\v`},
				{name: "esc_f", sep: `\f`},
				{name: "esc_u000b", sep: `\u000b`},
				{name: "esc_u000c", sep: `\u000c`},
				{name: "esc_quote", sep: `\"`},
				{name: "deferred_65bs_quote", sep: strings.Repeat(`\`, 65) + `"`},
				{name: "deferred_65bs_v", sep: strings.Repeat(`\`, 65) + `v`},
			} {
				t.Run(tc.name, func(t *testing.T) {
					in := "Authorization: Bearer ab\n  cd\n  efgh" + tc.sep + " safe_next=keep_me " + overlongPad + "\n"
					assertAllModes(
						t,
						"overlong_3line_boundary_"+tc.name,
						in,
						nil,
						"",
						[]string{"Bearer ab", "  cd\n"},
						[]string{"Authorization: Bearer [REDACTED]"},
						[]string{"Authorization: Bearer [REDACTED]", "  [REDACTED]"},
					)
				})
			}

			inEOFVT := "Authorization: Bearer ab\n  cd\n  efgh\v" + strings.Repeat(" ", collectorMaxPendingDiagLineBytes+4096)
			assertAllModes(
				t,
				"overlong_3line_vt_trailing_ws_eof",
				inEOFVT,
				nil,
				"",
				[]string{"Bearer ab", "  cd"},
				[]string{"Authorization: Bearer [REDACTED]"},
				[]string{"Authorization: Bearer [REDACTED]", "  [REDACTED]"},
			)

			inSpaceProse2Line := "Authorization: Bearer abcde\n  fgh prose_word " + overlongPad + "\n"
			assertAllModes(
				t,
				"overlong_2line_explicit_space_prose",
				inSpaceProse2Line,
				nil,
				"",
				[]string{"Bearer abcde"},
				[]string{"Authorization: Bearer [REDACTED]"},
				[]string{"Authorization: Bearer [REDACTED]"},
			)

			// Escaped close-quote suffix alignment: standalone \r, \u000d, and \\\n are not valid close-quote
			// trailers in direct mode, so streaming must not over-redact deferred short continuation lines.
			for _, tc := range []struct {
				name   string
				suffix string
			}{
				{name: "standalone_esc_r", suffix: `\r`},
				{name: "standalone_esc_u000d", suffix: `\u000d`},
				{name: "triple_bs_n", suffix: `\\\n`},
				{name: "deferred_67bs_n", suffix: strings.Repeat(`\`, 67) + `n`},
			} {
				t.Run("non_closing_esc_suffix_"+tc.name, func(t *testing.T) {
					in := `msg="{\"log\":\"Authorization: Bearer ab` + "\n" + `  cd` + "\n" + `  e\"` + tc.suffix + ` safe_next=keep_me ` + overlongPad + `"` + "\n"
					direct := sanitizeCollectorDiagnosticsWithExporterID(in, nil, nil)
					if !strings.Contains(direct, "  cd\n") {
						t.Fatalf("%s expected direct mode to preserve deferred short continuation, got:\n%s", tc.name, direct)
					}
					for _, step := range diagParityChunkSteps(len(in), []int{0, 1, 7, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, in, step)
						got := buf.String()
						if !strings.Contains(got, "  cd\n") || strings.Contains(got, "  [REDACTED]\n") {
							t.Fatalf("%s stream(step=%d) over-redacted deferred short continuation:\n%s", tc.name, step, got)
						}
					}
				})
			}

			for _, tc := range []struct {
				name   string
				suffix string
			}{
				{name: "esc_n", suffix: `\n`},
				{name: "esc_rn", suffix: `\r\n`},
				{name: "double_bs_n", suffix: `\\n`},
				{name: "esc_u000a", suffix: `\u000a`},
				{name: "esc_u000d_u000a", suffix: `\u000d\u000a`},
			} {
				t.Run("valid_closing_esc_suffix_"+tc.name, func(t *testing.T) {
					in := `msg="{\"log\":\"Authorization: Bearer ab` + "\n" + `  cd` + "\n" + `  e\"` + tc.suffix + ` safe_next=keep_me ` + overlongPad + `"` + "\n"
					assertAllModes(
						t,
						"valid_esc_close_"+tc.name,
						in,
						nil,
						"",
						[]string{"Bearer ab", "  cd\n"},
						[]string{`Authorization: Bearer [REDACTED]`},
						[]string{`Authorization: Bearer [REDACTED]`, "  [REDACTED]"},
					)
				})
			}
		})

		t.Run("overlong_non_cred_suppressed_in_cred_path_auth_literal_exporter", func(t *testing.T) {
			t.Parallel()
			overlongPad := strings.Repeat("p", collectorMaxPendingDiagLineBytes+4096)

			assertAllModes(
				t,
				"overlong_logfmt_authorization_array",
				`level=info authorization=["`+overlongPad+`", "`+"\n"+`password=LEAK_AUTH_ARR_PW"`+"\n"+"]\n",
				nil,
				"",
				[]string{"LEAK_AUTH_ARR_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)

			assertAllModes(
				t,
				"overlong_logfmt_proxy_authorization_array",
				`level=info proxy-authorization=["`+overlongPad+`", "`+"\n"+`password=LEAK_PROXY_AUTH_ARR_PW"`+"\n"+"]\n",
				nil,
				"",
				[]string{"LEAK_PROXY_AUTH_ARR_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)

			assertAllModes(
				t,
				"overlong_logfmt_token_array",
				`level=info token=["`+overlongPad+`", "`+"\n"+`token_json={"k":"LEAK_TOKEN_ARR_SEC"}"`+"\n"+"]\n",
				nil,
				"",
				[]string{"LEAK_TOKEN_ARR_SEC"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)

			assertAllModes(
				t,
				"overlong_logfmt_auth_object",
				`level=info auth={"note":"`+overlongPad+"\n"+`password=LEAK_AUTH_OBJ_PW`+"\n"+`"}`+"\n",
				nil,
				"",
				[]string{"LEAK_AUTH_OBJ_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)

			assertAllModes(
				t,
				"overlong_logfmt_truncated_key_object",
				`level=info `+strings.Repeat("k", 132)+`_api_key={"note":"`+overlongPad+"\n"+`password=LEAK_TRUNC_KEY_PW`+"\n"+`"}`+"\n",
				nil,
				"",
				[]string{"LEAK_TRUNC_KEY_PW"},
				[]string{"_api_key=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]\n[REDACTED]\n[REDACTED]"},
			)

			assertAllModes(
				t,
				"overlong_path_op_open_bracket",
				`credentials: open ["a","`+overlongPad+"\n"+`token_json={"k":"LEAK_OPEN_BRK_SEC"}`+"\n",
				nil,
				"",
				[]string{"LEAK_OPEN_BRK_SEC"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)

			assertAllModes(
				t,
				"overlong_path_op_credentials_file_bracket",
				`credentials file: ["a","`+overlongPad+"\n"+`token_json={"k":"LEAK_CREDFILE_BRK_SEC"}`+"\n",
				nil,
				"",
				[]string{"LEAK_CREDFILE_BRK_SEC"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)

			assertAllModes(
				t,
				"overlong_colon_http_auth_digest",
				`Authorization: Digest realm="r", nonce={"note":"`+overlongPad+"\n"+`token_json={"k":"LEAK_DIGEST_COLON_SEC"}`+"\n",
				nil,
				"",
				[]string{"LEAK_DIGEST_COLON_SEC"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)

			assertAllModes(
				t,
				"overlong_colon_http_proxy_auth_digest",
				`Proxy-Authorization: Digest realm="r", nonce={"note":"`+overlongPad+"\n"+`password=LEAK_PROXY_DIGEST_PW`+"\n",
				nil,
				"",
				[]string{"LEAK_PROXY_DIGEST_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)

			assertAllModes(
				t,
				"overlong_logfmt_http_auth_digest",
				`authorization=Digest realm="r", nonce={"note":"`+overlongPad+"\n"+`token_json={"k":"LEAK_DIGEST_LOGFMT_SEC"}`+"\n",
				nil,
				"",
				[]string{"LEAK_DIGEST_LOGFMT_SEC"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)

			litBrace := `LIT={"msg":"ok`
			assertAllModes(
				t,
				"overlong_literal_secret_brace",
				litBrace+overlongPad+"\n"+`token_json={"k":"LEAK_OVERLONG_LIT_BRACE_SEC"}`+"\n",
				[]string{litBrace},
				"",
				[]string{"LEAK_OVERLONG_LIT_BRACE_SEC"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)

			litBracket := `LIT=["a","`
			assertAllModes(
				t,
				"overlong_literal_secret_bracket_midline",
				`prefix `+litBracket+overlongPad+"\n"+`password=LEAK_OVERLONG_LIT_BRK_PW`+"\n",
				[]string{litBracket},
				"",
				[]string{"LEAK_OVERLONG_LIT_BRK_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)

			litQuote := `"LIT_OVERLONG_QUOTE`
			assertAllModes(
				t,
				"overlong_literal_secret_quote_under_active_non_cred",
				"{\"note\":\n"+litQuote+overlongPad+"\npassword=LEAK_OVERLONG_LIT_QUOTE_PW\n",
				[]string{litQuote},
				"",
				[]string{"LEAK_OVERLONG_LIT_QUOTE_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)

			expBrace := `exp={"msg":"ok`
			assertAllModes(
				t,
				"overlong_exporter_id_brace",
				expBrace+" "+overlongPad+"\n"+`token_json={"k":"LEAK_OVERLONG_EXP_BRACE_SEC"}`+"\n",
				nil,
				expBrace,
				[]string{"LEAK_OVERLONG_EXP_BRACE_SEC"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)

			assertAllModes(
				t,
				"overlong_benign_non_cred_preserved_with_unrelated_secret",
				`{"note":"`+overlongPad+"\n"+`  token_json={"}`+"\n",
				[]string{litBrace},
				"bigquery/safe-exporter",
				nil,
				[]string{`  token_json={"}`},
				[]string{`  token_json={"}`},
			)
		})

		t.Run("pending_fold_resolve_linear_alloc_scaling", func(t *testing.T) {
			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			if _, err := buf.Write([]byte("{\"Authorization\":\"Bearer \n")); err != nil {
				t.Fatalf("Write header: %v", err)
			}
			const lineCount = 15000
			chunk := []byte(strings.Repeat("a\n", lineCount))
			if _, err := buf.Write(chunk); err != nil {
				t.Fatalf("Write body: %v", err)
			}
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			if _, err := buf.Write([]byte("\"}\n")); err != nil {
				t.Fatalf("Write close: %v", err)
			}
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)

			allocDelta := after.TotalAlloc - before.TotalAlloc
			const maxAllowedAlloc = 32 * 1024 * 1024
			if allocDelta > maxAllowedAlloc {
				t.Fatalf("resolvePendingFoldSliceLocked allocated %d bytes (> %d ceiling), suspected quadratic string(buf) allocation", allocDelta, maxAllowedAlloc)
			}
			if elapsed > 5*time.Second {
				t.Fatalf("resolvePendingFoldSliceLocked took %v (> 5s)", elapsed)
			}
			got := buf.String()
			if strings.Contains(got, "\na\n") {
				t.Fatalf("expected folded bearer continuation lines to be redacted, got sample: %q", got[:min(len(got), 200)])
			}
			if !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("expected [REDACTED] in resolved output")
			}
		})

		t.Run("active_non_cred_json_respects_blocked_masks", func(t *testing.T) {
			t.Parallel()
			inStrNoNL := "{\"note\":\n\"LIT_UNCLOSED_STR\npassword=ACTIVE_NONCRED_PENDING_PW"
			assertAllModes(
				t,
				"active_non_cred_blocked_unclosed_string_no_trailing_nl",
				inStrNoNL,
				[]string{`"LIT_UNCLOSED_STR`},
				"",
				[]string{"LIT_UNCLOSED_STR", "ACTIVE_NONCRED_PENDING_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)

			inObjNL := "{\"note\":\n{\"a\":\"LIT_OBJ\ntoken_json={\"k\":\"ACTIVE_NONCRED_OBJ_SEC\"}\n"
			assertAllModes(
				t,
				"active_non_cred_blocked_object_value",
				inObjNL,
				[]string{`{"a":"LIT_OBJ`},
				"",
				[]string{"LIT_OBJ", "ACTIVE_NONCRED_OBJ_SEC"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)

			inKeyNL := "{\n\"LIT_KEY_OPEN\npassword=ACTIVE_NONCRED_KEY_PW\n"
			assertAllModes(
				t,
				"active_non_cred_blocked_expect_key",
				inKeyNL,
				[]string{`"LIT_KEY_OPEN`},
				"",
				[]string{"LIT_KEY_OPEN", "ACTIVE_NONCRED_KEY_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)

			inTrailBS := "{\"note\":\"prefix LIT_BS\\\"\npassword=ACTIVE_NONCRED_BS_PW\n"
			assertAllModes(
				t,
				"active_non_cred_blocked_trailing_backslash_before_quote",
				inTrailBS,
				[]string{`LIT_BS\`},
				"",
				[]string{"LIT_BS", "ACTIVE_NONCRED_BS_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)

			assertAllModes(
				t,
				"active_non_cred_secret_array_scalar_then_benign_note",
				"{\"api_key\":[123,\"ARR_STR_SEC\"],\"note\":\"a=b\n  token_json={\"}\n",
				nil,
				"",
				[]string{"ARR_STR_SEC"},
				[]string{`  token_json={"}`},
				[]string{`  token_json={"}`},
			)

			assertAllModes(
				t,
				"active_non_cred_quoted_literal_value_then_benign_note",
				"{\"note\":\"LIT_QUOTED_VAL\",\"other\":\"a=b\n  token_json={\"}\n",
				[]string{`"LIT_QUOTED_VAL"`},
				"",
				[]string{"LIT_QUOTED_VAL"},
				[]string{`  token_json={"}`},
				[]string{`  token_json={"}`},
			)
		})

		t.Run("overlong_secret_array_keys_gt_512_bytes", func(t *testing.T) {
			t.Parallel()
			for _, key := range []string{
				"",
				"api_key",
				"API_KEY",
				"normal_field",
				"foo.api_key",
				"foo.api_key.0",
				"foo.api_key.0.1",
				"foo.api_key[0]",
				"foo.api_key[123]",
				"foo.api_key[]",
				"foo.api_key[0]x",
				"foo.api_key.0[1]",
				"foo.api_key[0].1",
				".api_key",
				"foo..api_key",
				"api_key.",
				"[0]",
				strings.Repeat("x", 40) + "_api_key",
				strings.Repeat("x", 41) + "_api_key",
				strings.Repeat("x", 42) + "_api_key",
				strings.Repeat("x", 500) + "_api_key",
				strings.Repeat("x", 512) + "_api_key",
				strings.Repeat("x", 520) + "_API_KEY",
				strings.Repeat("x", 520) + "_api_key[0]",
				strings.Repeat("x", 520) + "_api_key.0",
				strings.Repeat("x", 520) + ".api_key",
				strings.Repeat("x", 520) + "api_key",
				strings.Repeat("x", 520) + "_normal_field",
				strings.Repeat("x", 520) + "!_api_key",
				strings.Repeat("x", 520) + " _api_key",
				strings.Repeat("a.", 300) + "client_secret",
				strings.Repeat("a.", 300) + "normal_field",
				"x_y_z_" + strings.Repeat("p", 520) + "_credentials_json",
				"impersonate_service_account",
				strings.Repeat("x", 520) + "impersonate_service_account",
			} {
				var tr overlongSecretKeyTracker
				tr.start()
				for i := 0; i < len(key); i++ {
					tr.stepByte(key[i])
				}
				want := classifyDiagJSONKey(key) == overlongKeyMatchSecret
				if got := tr.matches(); got != want {
					t.Fatalf("overlongSecretKeyTracker mismatch for key len=%d (%q): got=%v want=%v", len(key), key[:min(len(key), 64)], got, want)
				}
			}

			overlongPad := strings.Repeat("a", collectorMaxPendingDiagLineBytes+4096)
			longKey := strings.Repeat("x", 520) + "_api_key"
			longNormalKey := strings.Repeat("x", 520) + "_normal_field"

			assertAllModes(
				t,
				"nested_gt512_plain_colon_newline",
				`{"api_key":["`+overlongPad+`",{"`+longKey+`":`+"\n[\n"+`"LONG_520_KEY_SECRET"`+"\n]\n}]}\n",
				nil,
				"",
				[]string{"LONG_520_KEY_SECRET"},
				[]string{`"[REDACTED]"`},
				[]string{`"[REDACTED]"`},
			)

			assertAllModes(
				t,
				"nested_gt512_plain_same_line_bracket",
				`{"api_key":["`+overlongPad+`",{"`+longKey+`":[`+"\n"+`"LONG_520_SAMELINE_SEC"`+"\n]\n}]}\n",
				nil,
				"",
				[]string{"LONG_520_SAMELINE_SEC"},
				[]string{`"[REDACTED]"`},
				[]string{`"[REDACTED]"`},
			)

			assertAllModes(
				t,
				"nested_gt512_escaped_colon_newline",
				`msg="{\"api_key\":[\"`+overlongPad+`\",{\"`+longKey+`\":`+"\n[\n"+`\"LONG_520_ESC_SEC\"`+"\n]}]}\"\n",
				nil,
				"",
				[]string{"LONG_520_ESC_SEC"},
				[]string{`\"[REDACTED]\"`},
				[]string{`\"[REDACTED]\"`},
			)

			assertAllModes(
				t,
				"nested_gt512_escaped_same_line_bracket",
				`msg="{\"api_key\":[\"`+overlongPad+`\",{\"`+longKey+`\":[`+"\n"+`\"LONG_520_ESC_SAMELINE_SEC\"`+"\n]}]}\"\n",
				nil,
				"",
				[]string{"LONG_520_ESC_SAMELINE_SEC"},
				[]string{`\"[REDACTED]\"`},
				[]string{`\"[REDACTED]\"`},
			)

			assertAllModes(
				t,
				"top_level_gt512_plain_same_line_bracket",
				`{"pad":"`+overlongPad+`","`+longKey+`":[`+"\n"+`"TOP_520_KEY_SEC"`+"\n]}\n",
				nil,
				"",
				[]string{"TOP_520_KEY_SEC"},
				[]string{`"[REDACTED]"`},
				[]string{`"[REDACTED]"`},
			)

			assertAllModes(
				t,
				"top_level_gt512_escaped_same_line_bracket",
				`msg="{\"pad\":\"`+overlongPad+`\",\"`+longKey+`\":[`+"\n"+`\"TOP_520_ESC_KEY_SEC\"`+"\n]}\"\n",
				nil,
				"",
				[]string{"TOP_520_ESC_KEY_SEC"},
				[]string{`\"[REDACTED]\"`},
				[]string{`\"[REDACTED]\"`},
			)

			assertAllModes(
				t,
				"nested_gt512_benign_key_preserved",
				`{"api_key":["`+overlongPad+`",{"`+longNormalKey+`":`+"\n[\n"+`"SAFE_LONG_KEY_VAL"`+"\n]\n}]}\n",
				nil,
				"",
				nil,
				[]string{`"SAFE_LONG_KEY_VAL"`},
				[]string{`"SAFE_LONG_KEY_VAL"`},
			)
		})

		t.Run("midline_cred_container_exit_direct_streaming_parity", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"exit_then_noncred_json_note_with_token_json",
				"token_json={a\nb} {\"note\":\"line1\n  token_json={\"k\":\"VAL_PARITY\"}\n\"}\n",
				nil,
				"",
				nil,
				[]string{`token_json=[REDACTED]`, `  token_json={"k":"VAL_PARITY"}`},
			)

			assertExactParity(
				t,
				"exit_then_note_with_api_key_and_open_path",
				"token_json={a\nb} {\"note\":\"line1\n  api_key=NOTE_API_KEY\n  open /etc/safe.conf: no such file\n\"}\n",
				nil,
				"",
				nil,
				[]string{`token_json=[REDACTED]`, `  api_key=NOTE_API_KEY`, `  open /etc/safe.conf: no such file`},
			)

			assertExactParity(
				t,
				"double_midline_exit_then_note",
				"token_json={a\nb} token_json={c\nd} {\"note\":\"line1\n  token_json={\"k\":\"V\"}\n\"}\n",
				nil,
				"",
				nil,
				[]string{`  token_json={"k":"V"}`},
			)

			assertExactParity(
				t,
				"quoted_cred_container_exit_then_note",
				"token_json={\"a\":\"1\"\n} {\"note\":\"a=b\n  token_json={\"}\n",
				nil,
				"",
				nil,
				[]string{`  token_json={"}`},
			)

			assertExactParity(
				t,
				"exit_then_path_op_brace_still_redacts_next_line",
				"token_json={a\nb} open {\"a\":\"b=1\"}\ntoken_json={\"k\":\"AFTER_MIDLINE_OPEN_SEC\"}\n",
				nil,
				"",
				[]string{"AFTER_MIDLINE_OPEN_SEC"},
				[]string{`open [REDACTED]`, `token_json=[REDACTED]`},
			)
		})

		t.Run("escaped_secret_array_bare_close_non_cred_parity", func(t *testing.T) {
			t.Parallel()
			assertExactParity(
				t,
				"escaped_json_secret_array_bare_close_preserves_outer_non_cred_note",
				"{\"log\":\"{\\\"api_key\\\":[\n\\\"SEC1\\\"\"\n,\"note\":\"a=b\n  token_json={\"}\n",
				nil,
				"",
				[]string{"SEC1"},
				[]string{`\"[REDACTED]\"`, `  token_json={"}`},
			)

			assertExactParity(
				t,
				"escaped_logfmt_secret_array_bare_close_resets_non_cred",
				"msg=\"{\\\"api_key\\\":[\n\\\"SEC1\\\"\"\npassword=AFTER_LOGFMT_ARR_BARE_CLOSE_PW\n",
				nil,
				"",
				[]string{"SEC1", "AFTER_LOGFMT_ARR_BARE_CLOSE_PW"},
				[]string{`password=[REDACTED]`},
			)
		})
	})

	t.Run("20_s11_review_regressions", func(t *testing.T) {
		t.Parallel()
		steps := []int{0, 1, 7, 64}
		overlongPad := strings.Repeat("p", collectorMaxPendingDiagLineBytes+4096)

		assertAllModes := func(t *testing.T, name, input string, mlSecrets []string, exporterID string, forbidden, requiredDirect, requiredStream []string) {
			t.Helper()
			preparedSecrets := collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, mlSecrets...)
			exporterForms := buildExporterIDRedactionForms(exporterID)
			direct := sanitizeCollectorDiagnosticsWithExporterID(input, preparedSecrets, exporterForms)
			for _, bad := range forbidden {
				if strings.Contains(direct, bad) {
					t.Fatalf("%s direct leaked %q in:\n%s", name, bad, direct)
				}
			}
			for _, req := range requiredDirect {
				if !strings.Contains(direct, req) {
					t.Fatalf("%s direct missing %q in:\n%s", name, req, direct)
				}
			}
			for _, step := range diagParityChunkSteps(len(input), steps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecrets...)
				if exporterID != "" {
					buf.SetExporterIDRedaction(exporterID)
				}
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				for _, bad := range forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("%s stream(step=%d) leaked %q in:\n%s", name, step, bad, got)
					}
				}
				for _, req := range requiredStream {
					if !strings.Contains(got, req) {
						t.Fatalf("%s stream(step=%d) missing %q in:\n%s", name, step, req, got)
					}
				}
			}
		}

		assertExactParity := func(t *testing.T, name, input string, mlSecrets []string, exporterID string, forbidden, required []string) {
			t.Helper()
			preparedSecrets := collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, mlSecrets...)
			exporterForms := buildExporterIDRedactionForms(exporterID)
			direct := sanitizeCollectorDiagnosticsWithExporterID(input, preparedSecrets, exporterForms)
			for _, bad := range forbidden {
				if strings.Contains(direct, bad) {
					t.Fatalf("%s direct leaked %q in:\n%s", name, bad, direct)
				}
			}
			for _, req := range required {
				if !strings.Contains(direct, req) {
					t.Fatalf("%s direct missing %q in:\n%s", name, req, direct)
				}
			}
			for _, step := range diagParityChunkSteps(len(input), steps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecrets...)
				if exporterID != "" {
					buf.SetExporterIDRedaction(exporterID)
				}
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				if got != strings.TrimSpace(direct) {
					t.Fatalf("%s direct/stream(step=%d) mismatch:\ndirect:\n%s\nstream:\n%s", name, step, strings.TrimSpace(direct), got)
				}
			}
		}

		t.Run("noncred_key_escaped_quote_roll_compaction", func(t *testing.T) {
			// Compute exact alignment so '\' lands at plainRoll[351] and '"' at plainRoll[352],
			// followed by 160 benign bytes that trigger 512->160 compaction and drop the '\'.
			basePrefix := `{"pad":"` + overlongPad + `","`
			// Each byte of basePrefix is non-whitespace; track roll length modulo compaction period 352.
			rollLen := len(basePrefix)
			for rollLen >= overlongQuoteRollCapBytes {
				rollLen -= overlongQuoteRollCapBytes - overlongQuoteRollKeepBytes
			}
			// Want '\' at roll[351]: need (351 - rollLen) bytes mod 352 before '\'.
			period := overlongQuoteRollCapBytes - overlongQuoteRollKeepBytes
			needBeforeBS := (period - 1 - rollLen) % period
			if needBeforeBS < 0 {
				needBeforeBS += period
			}
			if needBeforeBS < len("credentials_") {
				needBeforeBS += period
			}
			for _, delta := range []int{-1, 0, 1} {
				padLen := needBeforeBS - len("credentials_") + delta
				keyCred := "credentials_" + strings.Repeat("a", padLen) + `\"` + strings.Repeat("b", overlongQuoteRollKeepBytes)
				inCred := basePrefix + keyCred + `":"line1` + "\n" + `  token_json={"k":"LEAK_ROLL_ESC_KEY"}` + "\n\"}\n"
				assertAllModes(
					t,
					fmt.Sprintf("cred_key_esc_compaction_delta_%d", delta),
					inCred,
					nil,
					"",
					[]string{"LEAK_ROLL_ESC_KEY"},
					[]string{"token_json=[REDACTED]"},
					[]string{"[overlong diagnostic line omitted]", "token_json=[REDACTED]"},
				)

				keyBenignEsc := "benign_" + strings.Repeat("a", padLen+len("credentials_")-len("benign_")) + `\"` + strings.Repeat("b", overlongQuoteRollKeepBytes)
				inBenignEsc := basePrefix + keyBenignEsc + `":"line1` + "\n" + `  token_json={"k":"LEAK_ROLL_ESC_BENIGN_NAME"}` + "\n\"}\n"
				assertAllModes(
					t,
					fmt.Sprintf("benign_key_with_esc_compaction_delta_%d", delta),
					inBenignEsc,
					nil,
					"",
					[]string{"LEAK_ROLL_ESC_BENIGN_NAME"},
					[]string{"token_json=[REDACTED]"},
					[]string{"[overlong diagnostic line omitted]", "token_json=[REDACTED]"},
				)
			}

			inClean := `{"pad":"` + overlongPad + `","note":"line1` + "\n" + `  token_json={"k":"KEEP_CLEAN_NOTE_KEY"}` + "\n\"}\n"
			assertAllModes(
				t,
				"clean_noncred_key_control",
				inClean,
				nil,
				"",
				nil,
				[]string{"KEEP_CLEAN_NOTE_KEY"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_CLEAN_NOTE_KEY"},
			)
		})

		t.Run("overlong_path_op_and_comma_noncred_parity", func(t *testing.T) {
			assertAllModes(
				t,
				"path_op_operand_before_object_cred_prefix",
				`credentials: open /sec/k.json {"note":"`+overlongPad+"\n"+`  token_json={"k":"LEAK_PATHOP_OBJ"}`+"\n\"}\n",
				nil,
				"",
				[]string{"LEAK_PATHOP_OBJ"},
				[]string{"token_json=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "token_json=[REDACTED]"},
			)
			assertAllModes(
				t,
				"credentials_file_operand_before_array",
				`credentials file: /sec/k.json [{"note":"`+overlongPad+"\n"+`  password=LEAK_CREDFILE_ARR`+"\n\"}]\n",
				nil,
				"",
				[]string{"LEAK_CREDFILE_ARR"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"path_op_operand_cred_ctx_after_open_brace",
				`open /sec/k.json {"note":"`+overlongPad+" credentials\n"+`  token_json={"k":"LEAK_PATHOP_CRED_AFTER"}`+"\n\"}\n",
				nil,
				"",
				[]string{"LEAK_PATHOP_CRED_AFTER"},
				[]string{"token_json=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "token_json=[REDACTED]"},
			)
			assertAllModes(
				t,
				"path_op_operand_before_logfmt_eq_object",
				`credentials: open /sec/k.json foo={"note":"`+overlongPad+"\n"+`  token_json={"k":"LEAK_PATHOP_EQ_OBJ"}`+"\n\"}\n",
				nil,
				"",
				[]string{"LEAK_PATHOP_EQ_OBJ"},
				[]string{"token_json=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "token_json=[REDACTED]"},
			)
			assertAllModes(
				t,
				"comma_preceded_object_not_noncred",
				`msg="ok",{"note":"`+overlongPad+"\n"+`  password=LEAK_COMMA_OBJ`+"\n\"}\n",
				nil,
				"",
				[]string{"LEAK_COMMA_OBJ"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"comma_preceded_array_not_noncred",
				`msg="ok",[{"note":"`+overlongPad+"\n"+`  password=LEAK_COMMA_ARR`+"\n\"}]\n",
				nil,
				"",
				[]string{"LEAK_COMMA_ARR"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"malformed_comma_preceded_object_not_noncred",
				`unquoted_tok,{"note":"`+overlongPad+"\n"+`  password=LEAK_MALFORMED_COMMA_OBJ`+"\n\"}\n",
				nil,
				"",
				[]string{"LEAK_MALFORMED_COMMA_OBJ"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"benign_open_without_cred_ctx_preserves_noncred",
				`open /var/log/app.log {"note":"`+overlongPad+"\n"+`  token_json={"k":"KEEP_BENIGN_OPEN"}`+"\n\"}\n",
				nil,
				"",
				nil,
				[]string{"KEEP_BENIGN_OPEN"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_BENIGN_OPEN"},
			)
		})

		t.Run("literal_and_exporter_noncred_and_same_line_cred_container", func(t *testing.T) {
			assertAllModes(
				t,
				"overlong_literal_comma_in_active_noncred",
				"{\"api_key\":\n1234,\"note\":\""+overlongPad+"\npassword=LEAK_LIT_COMMA_PW\n",
				[]string{"1234,"},
				"",
				[]string{"1234,", "LEAK_LIT_COMMA_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"overlong_literal_close_bracket_comma_in_active_noncred",
				"{\"api_key\":[\n1234],\"note\":\""+overlongPad+"\npassword=LEAK_LIT_CLOSEBRK_PW\n",
				[]string{"1234],"},
				"",
				[]string{"1234],", "LEAK_LIT_CLOSEBRK_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"overlong_literal_comma_space_reopen_blocked",
				"{\"api_key\":\n1234, {\"note\":\""+overlongPad+"\npassword=LEAK_LIT_COMMA_SP_PW\n",
				[]string{"1234,"},
				"",
				[]string{"1234,", "LEAK_LIT_COMMA_SP_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"overlong_literal_comma_space_inside_cred_array_reopen_blocked",
				"{\"api_key\":[\n1234, {\"note\":\""+overlongPad+"\npassword=LEAK_LIT_COMMA_ARR_OBJ_PW\n\"}]}\n",
				[]string{"1234,"},
				"",
				[]string{"1234,", "LEAK_LIT_COMMA_ARR_OBJ_PW"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"overlong_literal_brace_before_same_line_cred_container",
				`LIT={"msg":"ok `+overlongPad+" token_json={a\nSECRET_LINE2_IN_CONT}\n",
				[]string{`LIT={"msg":"ok`},
				"",
				[]string{"SECRET_LINE2_IN_CONT"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"overlong_double_literal_brace_before_same_line_cred_container",
				`LIT={"msg":"ok `+overlongPad+` LIT={"msg":"ok token_json={a`+"\nSECRET_LINE2_DOUBLE_LIT}\n",
				[]string{`LIT={"msg":"ok`},
				"",
				[]string{"SECRET_LINE2_DOUBLE_LIT"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"overlong_exporter_brace_before_same_line_cred_container",
				`exp={"msg":"ok `+overlongPad+" token_json={a\nSECRET_LINE2_EXP_CONT}\n",
				nil,
				`exp={"msg":"ok`,
				[]string{"SECRET_LINE2_EXP_CONT"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertExactParity(
				t,
				"short_direct_literal_brace_before_same_line_cred_container",
				"LIT={\"msg\":\"ok token_json={\"k\":\"part1\npart2_SHORT_LINE_CONT\"}\n",
				[]string{`LIT={"msg":"ok`},
				"",
				[]string{"part1", "part2_SHORT_LINE_CONT"},
				[]string{"[REDACTED] token_json=[REDACTED]"},
			)
			assertExactParity(
				t,
				"short_direct_val_only_literal_brace_before_cred_container",
				"LIT={\"msg\":\"ok token_json={\"k\":\"part1\npart2_SHORT_VAL_ONLY\"}\n",
				[]string{`{"msg":"ok`},
				"",
				[]string{"part1", "part2_SHORT_VAL_ONLY"},
				[]string{"LIT=[REDACTED] token_json=[REDACTED]"},
			)
			assertExactParity(
				t,
				"literal_prefix_of_cred_key_value_still_redacts_full_value",
				"api_key=123456\n",
				[]string{"api_key=123"},
				"",
				[]string{"123", "456"},
				[]string{"[REDACTED]"},
			)
			assertExactParity(
				t,
				"literal_prefix_of_quoted_cred_still_redacts_tail",
				"api_key=\"part1 part2_TAIL\"\n",
				[]string{`api_key="part1`},
				"",
				[]string{"part1", "part2_TAIL"},
				[]string{"[REDACTED]"},
			)
			assertExactParity(
				t,
				"literal_prefix_of_cred_key_name_still_redacts_value",
				"api_key=VAL_KEY_PREFIX\n",
				[]string{"api_"},
				"",
				[]string{"api_", "VAL_KEY_PREFIX"},
				[]string{"[REDACTED]"},
			)

			// Closed-string literal/exporter matches must preserve trailing nonCredJSON parity.
			assertAllModes(
				t,
				"overlong_string_neutral_secret_brace_preserves_trailing_note",
				`{"err":"SEC_{_1","note":"`+overlongPad+"\n"+`  token_json={"k":"KEEP_F2A"}`+"\n\"}\n",
				[]string{"SEC_{_1"},
				"",
				[]string{"SEC_{_1"},
				[]string{"KEEP_F2A"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_F2A"},
			)
			assertAllModes(
				t,
				"overlong_string_neutral_secret_bracket_preserves_trailing_note",
				`{"err":"SEC_[_1","note":"`+overlongPad+"\n"+`  token_json={"k":"KEEP_F2B"}`+"\n\"}\n",
				[]string{"SEC_[_1"},
				"",
				[]string{"SEC_[_1"},
				[]string{"KEEP_F2B"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_F2B"},
			)
			assertAllModes(
				t,
				"overlong_string_neutral_secret_escaped_quote_preserves_trailing_note",
				`{"err":"SEC_\"_1","note":"`+overlongPad+"\n"+`  token_json={"k":"KEEP_F2C"}`+"\n\"}\n",
				[]string{`SEC_"_1`},
				"",
				[]string{`SEC_\"_1`},
				[]string{"KEEP_F2C"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_F2C"},
			)
			assertAllModes(
				t,
				"overlong_string_neutral_exporter_brace_preserves_trailing_note",
				`{"err":"exp_{_id","note":"`+overlongPad+"\n"+`  token_json={"k":"KEEP_F2D"}`+"\n\"}\n",
				nil,
				"exp_{_id",
				[]string{"exp_{_id"},
				[]string{"KEEP_F2D"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_F2D"},
			)
			assertAllModes(
				t,
				"overlong_string_neutral_secret_brace_preserves_logfmt_in_note",
				`{"err":"SEC_{_1","note":"`+overlongPad+"\n"+`  api_key=KEEP_F2E`+"\n\"}\n",
				[]string{"SEC_{_1"},
				"",
				[]string{"SEC_{_1"},
				[]string{"KEEP_F2E"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_F2E"},
			)

			// Fail-closed guard: unescaped quote inside literal secret must NOT be skipped in findClosingDoubleQuoteOnLineWithBlocked.
			assertExactParity(
				t,
				"blocked_quote_closing_noncred_string_same_line_fails_closed",
				"{\"note\":\"prefix LIT_Q\" password=LEAK_CLOSE_Q_SAME_LINE\n",
				[]string{`LIT_Q"`},
				"",
				[]string{"LIT_Q", "LEAK_CLOSE_Q_SAME_LINE"},
				[]string{"password=[REDACTED]"},
			)
			assertExactParity(
				t,
				"blocked_quote_closing_noncred_string_next_line_fails_closed",
				"{\"note\":\"prefix LIT_Q\"\npassword=LEAK_CLOSE_Q_NEXT_LINE\n",
				[]string{`LIT_Q"`},
				"",
				[]string{"LIT_Q", "LEAK_CLOSE_Q_NEXT_LINE"},
				[]string{"password=[REDACTED]"},
			)
			assertExactParity(
				t,
				"blocked_mid_quote_in_secret_next_line_fails_closed",
				"{\"note\":\"prefix secret\"val\npassword=LEAK_MID_Q_NEXT_LINE\n",
				[]string{`secret"val`},
				"",
				[]string{`secret"val`, "LEAK_MID_Q_NEXT_LINE"},
				[]string{"password=[REDACTED]"},
			)
		})

		t.Run("multiline_secret_noncred_unflushed_pending_snapshot", func(t *testing.T) {
			assertExactParity(
				t,
				"unflushed_pending_after_ml_secret_collapses_noncred_opener",
				"{\"note\":\"x\nLINE2_ML\npassword=LEAK_ML_SNAP_PW",
				[]string{"{\"note\":\"x\nLINE2_ML"},
				"",
				[]string{"LINE2_ML", "LEAK_ML_SNAP_PW"},
				[]string{"[REDACTED]\npassword=[REDACTED]"},
			)
			assertExactParity(
				t,
				"unflushed_pending_same_line_after_ml_secret_collapses_noncred_opener",
				"{\"note\":\"x\nLINE2_ML password=LEAK_ML_COLLAPSE_PW",
				[]string{"{\"note\":\"x\nLINE2_ML"},
				"",
				[]string{"LINE2_ML", "LEAK_ML_COLLAPSE_PW"},
				[]string{"[REDACTED] password=[REDACTED]"},
			)
			assertExactParity(
				t,
				"unflushed_pending_preserved_when_ml_secret_inside_earlier_closed_field",
				"{\"a\":\"ML_A\nML_B\",\"note\":\"line2\n  password=KEEP_ML_IN_NOTE",
				[]string{"ML_A\nML_B"},
				"",
				[]string{"ML_A", "ML_B"},
				[]string{"KEEP_ML_IN_NOTE"},
			)
		})

		t.Run("overlong_gt512_auth_keys_adjacent_quotes_and_formfeed", func(t *testing.T) {
			pad17K := strings.Repeat("z", 17*1024)
			key520Auth := strings.Repeat("x", 520) + "_authorization"
			key17KAuth := strings.Repeat("x", 17*1024) + "_authorization"
			key520API := strings.Repeat("x", 520) + "_api_key"

			assertAllModes(
				t,
				"plain_520B_17KB_basic",
				`{"pad":"`+overlongPad+`","`+key520Auth+`":"Basic `+pad17K+"\nSECRET_P1A\"}\n",
				nil,
				"",
				[]string{"SECRET_P1A"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"plain_17KB_key_basic",
				`{"pad":"`+overlongPad+`","`+key17KAuth+`":"Basic tok1`+"\nSECRET_P1B\"}\n",
				nil,
				"",
				[]string{"SECRET_P1B"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"escaped_520B_17KB_basic",
				`{"pad":"`+overlongPad+`","log":"{\"a\":1,\"`+key520Auth+`\":\"Basic `+pad17K+"\nSECRET_P1C\\\"}\"}\n",
				nil,
				"",
				[]string{"SECRET_P1C"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"escaped_17KB_key_basic",
				`{"pad":"`+overlongPad+`","log":"{\"a\":1,\"`+key17KAuth+`\":\"Basic tok1`+"\nSECRET_P1D\\\"}\"}\n",
				nil,
				"",
				[]string{"SECRET_P1D"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"plain_17KB_key_bearer_fold_short",
				`{"pad":"`+overlongPad+`","`+key17KAuth+`":"Bearer `+"\n  ab\n  cd\"}\n",
				nil,
				"",
				[]string{"ab", "cd"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"plain_520B_auth_indexed_dot_and_bracket",
				`{"pad":"`+overlongPad+`","`+key520Auth+`[0]":"Basic `+pad17K+"\nSECRET_AUTH_IDX0\"}\n",
				nil,
				"",
				[]string{"SECRET_AUTH_IDX0"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"plain_520B_auth_indexed_dot",
				`{"pad":"`+overlongPad+`","`+key520Auth+`.0":"Basic `+pad17K+"\nSECRET_AUTH_DOT0\"}\n",
				nil,
				"",
				[]string{"SECRET_AUTH_DOT0"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"adjacent_quotes_plain_gt512_array",
				`"hello world `+overlongPad+`""`+key520API+`":[`+"\n\"SEC_NO_COMMA\"\n]\n",
				nil,
				"",
				[]string{"SEC_NO_COMMA"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"adjacent_quotes_escaped_gt512_array",
				`msg="\"hello world `+overlongPad+`\"\"`+key520API+`\":[`+"\n\\\"SEC_ESC_NO_COMMA\\\"\n]\"\n",
				nil,
				"",
				[]string{"SEC_ESC_NO_COMMA"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"formfeed_before_and_after_colon_gt512_plain",
				`{"pad":"`+overlongPad+`","`+key520API+"\"\f:\f\""+pad17K+"\nLEAK_FF_A\"}\n",
				nil,
				"",
				[]string{"LEAK_FF_A"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"formfeed_after_colon_gt512_plain",
				`{"pad":"`+overlongPad+`","`+key520API+"\":\f\""+pad17K+"\nLEAK_FF_B\"}\n",
				nil,
				"",
				[]string{"LEAK_FF_B"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
		})

		t.Run("auth_fold_inline_closed_pem_preservation_and_rebuild", func(t *testing.T) {
			line2 := "  tok1 -----BEGIN PRIVATE KEY-----PEM_INLINE_BODY-----END PRIVATE KEY----- tok2_secret"
			inInlinePEM := "{\"authorization\":\"Bearer \n" + line2 + "\n  tok3\"}\n"
			assertAllModes(
				t,
				"inline_closed_pem_preserves_marker_and_redacts_trailing_tok",
				inInlinePEM,
				nil,
				"",
				[]string{"tok1", "PEM_INLINE_BODY", "tok2_secret", "tok3"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "[REDACTED]"},
			)
			var rawCheckBuf BoundedDiagBuffer
			rawCheckBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "DUMMY_ML_A\nDUMMY_ML_B")
			if _, err := rawCheckBuf.Write([]byte(inInlinePEM)); err != nil {
				t.Fatalf("Write: %v", err)
			}
			if len(rawCheckBuf.rawLines) < 2 {
				t.Fatalf("expected >= 2 rawLines, got %d", len(rawCheckBuf.rawLines))
			}
			if rawCheckBuf.rawLines[1].resolvedShortFoldEnd != len(line2) {
				t.Fatalf("inline closed PEM resolvedShortFoldEnd=%d, want %d (must cover trailing tok2_secret)", rawCheckBuf.rawLines[1].resolvedShortFoldEnd, len(line2))
			}
			inInlinePEMWithML := "ML_PRE_A\nML_PRE_B {\"authorization\":\"Bearer \n  tok1 -----BEGIN PRIVATE KEY-----PEM_ML_BODY-----END PRIVATE KEY----- tok2_rebuild_secret\n  tok3\"}\nML_POST_A\nML_POST_B\n"
			assertAllModes(
				t,
				"inline_closed_pem_with_multiline_rebuild",
				inInlinePEMWithML,
				[]string{"ML_PRE_A\nML_PRE_B", "ML_POST_A\nML_POST_B"},
				"",
				[]string{"ML_PRE_A", "ML_POST_B", "tok1", "PEM_ML_BODY", "tok2_rebuild_secret", "tok3"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "[REDACTED]"},
			)
		})

		t.Run("overlong_logfmt_key_gt128_cred_container", func(t *testing.T) {
			assertAllModes(
				t,
				"logfmt_key_gt128_suffix_token_json",
				strings.Repeat("k", 130)+`_token_json={"big":"`+overlongPad+"\",\n  \"k2\":\"LEAK_LONG_LOGFMT_KEY\"\n}\n",
				nil,
				"",
				[]string{"LEAK_LONG_LOGFMT_KEY"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"logfmt_key_gt128_dot_password",
				strings.Repeat("k", 130)+`.password={"big":"`+overlongPad+"\",\n  \"k2\":\"LEAK_LONG_LOGFMT_DOT_PW\"\n}\n",
				nil,
				"",
				[]string{"LEAK_LONG_LOGFMT_DOT_PW"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"logfmt_key_gt128_early_secret_substr_in_cred_ctx",
				`credentials: my_secret_`+strings.Repeat("k", 130)+`={"big":"`+overlongPad+"\",\n  \"k2\":\"LEAK_LONG_LOGFMT_EARLY_SEC\"\n}\n",
				nil,
				"",
				[]string{"LEAK_LONG_LOGFMT_EARLY_SEC"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
		})

		t.Run("overlong_top_level_colon_newline_secret_array_and_quoted", func(t *testing.T) {
			key520API := strings.Repeat("x", 520) + "_api_key"
			assertAllModes(
				t,
				"short_plain_key_colon_newline_array",
				`{"pad":"`+overlongPad+`","api_key":`+"\n[\n\"SEC_SHORT_COLON_NL\"\n]}\n",
				nil,
				"",
				[]string{"SEC_SHORT_COLON_NL"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"gt512_plain_key_colon_newline_array",
				`{"pad":"`+overlongPad+`","`+key520API+`":`+"\n[\n\"SEC_GT512_COLON_NL\"\n]}\n",
				nil,
				"",
				[]string{"SEC_GT512_COLON_NL"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"gt512_escaped_key_colon_newline_array",
				`msg="{\"pad\":\"`+overlongPad+`\",\"`+key520API+`\":`+"\n[\n\\\"SEC_ESC_COLON_NL\\\"\n]}\"\n",
				nil,
				"",
				[]string{"SEC_ESC_COLON_NL"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"plain_key_colon_blank_line_array",
				`{"pad":"`+overlongPad+`","api_key":`+"\n\n  [\n\"SEC_BLANK_COLON_NL\"\n]}\n",
				nil,
				"",
				[]string{"SEC_BLANK_COLON_NL"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"gt512_plain_key_colon_newline_quoted_value",
				`{"pad":"`+overlongPad+`","`+key520API+`":`+"\n\"SEC_QUOTED_COLON_NL\"\n}\n",
				nil,
				"",
				[]string{"SEC_QUOTED_COLON_NL"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"plain_key_colon_newline_scalar_clears_pending_colon",
				`{"pad":"`+overlongPad+`","api_key":`+"\n123,\n\"note\":\"KEEP_AFTER_SCALAR\"}\n",
				nil,
				"",
				nil,
				[]string{"KEEP_AFTER_SCALAR"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_AFTER_SCALAR"},
			)
		})
	})

	t.Run("21_s12_review_regressions", func(t *testing.T) {
		t.Parallel()
		overlongPad := strings.Repeat("a", collectorMaxPendingDiagLineBytes+2048)

		assertAllModes := func(t *testing.T, name, input string, secrets []string, exporter string, mustNotContain, directMustContain, streamMustContain []string) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				preparedSecrets := collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, secrets...)
				exporterForms := buildExporterIDRedactionForms(exporter)
				direct := sanitizeCollectorDiagnosticsWithExporterID(input, preparedSecrets, exporterForms)
				for _, forbidden := range mustNotContain {
					if strings.Contains(direct, forbidden) {
						t.Fatalf("direct output leaked %q:\n%s", forbidden, direct)
					}
				}
				for _, want := range directMustContain {
					if !strings.Contains(direct, want) {
						t.Fatalf("direct output missing %q:\n%s", want, direct)
					}
				}
				steps := []int{0, 64, 7}
				if len(input) < 4096 {
					steps = []int{0, 1, 7, 64}
				}
				for _, step := range diagParityChunkSteps(len(input), steps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
					if exporter != "" {
						buf.SetExporterIDRedaction(exporter)
					}
					writeDiagBoundaryChunks(t, &buf, input, step)
					stream := buf.String()
					for _, forbidden := range mustNotContain {
						if strings.Contains(stream, forbidden) {
							t.Fatalf("stream(step=%d) output leaked %q:\n%s", step, forbidden, stream)
						}
					}
					for _, want := range streamMustContain {
						if !strings.Contains(stream, want) {
							t.Fatalf("stream(step=%d) output missing %q:\n%s", step, want, stream)
						}
					}
				}
			})
		}

		t.Run("pending_colon_closed_value_no_hijack_and_crlf", func(t *testing.T) {
			assertAllModes(
				t,
				"plain_pending_colon_inner_escaped_secret_no_quote_hijack",
				`{"pad":"`+overlongPad+`","api_key":`+"\n"+`"prefix \"password\":\"unclosed" "api_key":"REAL_PART1`+"\n"+`PART2_A\" REAL_SECRET_LEAK_ON_LINE3"}`+"\n",
				nil,
				"",
				[]string{"REAL_PART1", "PART2_A", "REAL_SECRET_LEAK_ON_LINE3"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"escaped_pending_colon_inner_plain_secret_no_quote_hijack",
				`msg="{\"pad\":\"`+overlongPad+`\",\"api_key\":`+"\n"+`\"prefix "password":"unclosed\" \"api_key\":\"REAL_ESC_PART1`+"\n"+`PART2_B" REAL_ESC_LEAK_ON_LINE3\"}"`+"\n",
				nil,
				"",
				[]string{"REAL_ESC_PART1", "PART2_B", "REAL_ESC_LEAK_ON_LINE3"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			t.Run("plain_pending_colon_inner_secret_no_spurious_line3_redaction", func(t *testing.T) {
				input := `{"pad":"` + overlongPad + `","api_key":` + "\n" + `"prefix \"password\":\"unclosed" "note":"KEEP_LINE2_NOTE` + "\n" + `KEEP_LINE3_BENIGN"}` + "\n"
				for _, step := range diagParityChunkSteps(len(input), []int{0, 64, 7}) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, input, step)
					stream := buf.String()
					if strings.Contains(stream, "unclosed") {
						t.Fatalf("stream(step=%d) leaked unclosed secret:\n%s", step, stream)
					}
					if !strings.Contains(stream, "KEEP_LINE2_NOTE") || !strings.Contains(stream, "KEEP_LINE3_BENIGN") {
						t.Fatalf("stream(step=%d) spuriously redacted benign lines:\n%s", step, stream)
					}
				}
			})
			assertAllModes(
				t,
				"plain_pending_colon_transitions_noncred_json_tail",
				`{"pad":"`+overlongPad+`","api_key":`+"\n"+`"SECRET_COLON_VAL", "note":"line1`+"\n"+`  token_json={"k":"KEEP_IN_NONCRED_AFTER_COLON"}`+"\n"+`"}`+"\n",
				nil,
				"",
				[]string{"SECRET_COLON_VAL"},
				[]string{"KEEP_IN_NONCRED_AFTER_COLON"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_IN_NONCRED_AFTER_COLON"},
			)
			t.Run("pending_colon_unclosed_preserves_trailing_cr", func(t *testing.T) {
				plainEntry := diagSecretArrayState{kind: diagOpenQuotePlain, pendingKeyState: diagSecretArrPendingColon}
				plainRaw := "\"UNCLOSED_CRLF_PART1\r"
				plainSpans, plainQuote, _, _, _ := collectStructuralCredentialSpansCoreWithCarry(
					plainRaw, false, false, false, plainEntry, diagCredContainerState{}, false, true, nil, diagNonCredJSONState{}, true, nil,
				)
				if plainQuote != diagOpenQuotePlain {
					t.Fatalf("expected diagOpenQuotePlain, got %v", plainQuote)
				}
				if got := applyDiagRedactionSpans(plainRaw, plainSpans); got != "\"[REDACTED]\r" {
					t.Fatalf("plain pending-colon unclosed CRLF mismatch: got %q, want %q", got, "\"[REDACTED]\r")
				}

				escEntry := diagSecretArrayState{kind: diagOpenQuoteEscaped, pendingKeyState: diagSecretArrPendingColon}
				escRaw := "\\\"UNCLOSED_ESC_CRLF_1\r"
				escSpans, escQuote, _, _, _ := collectStructuralCredentialSpansCoreWithCarry(
					escRaw, false, false, false, escEntry, diagCredContainerState{}, false, true, nil, diagNonCredJSONState{}, true, nil,
				)
				if escQuote != diagOpenQuoteEscaped {
					t.Fatalf("expected diagOpenQuoteEscaped, got %v", escQuote)
				}
				if got := applyDiagRedactionSpans(escRaw, escSpans); got != "\\\"[REDACTED]\r" {
					t.Fatalf("escaped pending-colon unclosed CRLF mismatch: got %q, want %q", got, "\\\"[REDACTED]\r")
				}
			})
			assertAllModes(
				t,
				"plain_pending_colon_unclosed_crlf_end_to_end",
				`{"pad":"`+overlongPad+`","api_key":`+"\n"+`"UNCLOSED_CRLF_PART1`+"\r\n"+`UNCLOSED_CRLF_PART2"}`+"\r\n",
				nil,
				"",
				[]string{"UNCLOSED_CRLF_PART1", "UNCLOSED_CRLF_PART2"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "\"[REDACTED]"},
			)
			assertAllModes(
				t,
				"escaped_pending_colon_unclosed_crlf_end_to_end",
				`msg="{\"pad\":\"`+overlongPad+`\",\"api_key\":`+"\n"+`\"UNCLOSED_ESC_CRLF_1`+"\r\n"+`UNCLOSED_ESC_CRLF_2\"}"`+"\r\n",
				nil,
				"",
				[]string{"UNCLOSED_ESC_CRLF_1", "UNCLOSED_ESC_CRLF_2"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "\\\"[REDACTED]"},
			)
		})

		t.Run("overlong_pathop_cred_ctx_inside_quoted_secret", func(t *testing.T) {
			assertAllModes(
				t,
				"plain_quoted_secret_contains_credentials_after_pathop",
				`open /sec/k.json {"note":"`+overlongPad+`","password":"x credentials","note2":"line1`+"\n"+`  token_json={"k":"LEAK_AFTER_PATHOP_CRED"}`+"\n"+`"}`+"\n",
				nil,
				"",
				[]string{"LEAK_AFTER_PATHOP_CRED"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"plain_and_escaped_open_fastpath_contains_credentials_after_pathop",
				`open /sec/k.json {"note":"`+overlongPad+`","password":"{\"secret\":\"x credentials\"}","note2":"line1`+"\n"+`  token_json={"k":"LEAK_AFTER_PATHOP_FASTPATH"}`+"\n"+`"}`+"\n",
				nil,
				"",
				[]string{"LEAK_AFTER_PATHOP_FASTPATH"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
		})

		t.Run("literal_and_exporter_logfmt_mask_shapes", func(t *testing.T) {
			assertAllModes(
				t,
				"non_standalone_key_literal_flushed",
				"secret_note={\"msg\":\"ok token_json={\"k\":\"part1\npart2_FLUSHED_B2\"}\n",
				[]string{`secret_note={"msg":"ok`},
				"",
				[]string{"part1", "part2_FLUSHED_B2"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertAllModes(
				t,
				"non_standalone_key_literal_unflushed_pending_raw",
				"secret_note={\"msg\":\"ok token_json={\"k\":\"part1\npart2_UNFLUSHED_B2\"}",
				[]string{`secret_note={"msg":"ok`},
				"",
				[]string{"part1", "part2_UNFLUSHED_B2"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertAllModes(
				t,
				"non_standalone_key_value_only_literal",
				"file_data={\"msg\":\"ok token_json={\"k\":\"part1\npart2_B2b\"}\n",
				[]string{`{"msg":"ok`},
				"",
				[]string{"part1", "part2_B2b"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertAllModes(
				t,
				"trailing_punctuation_literal_unflushed",
				"LIT={\"msg\":\"ok! token_json={\"k\":\"part1\npart2_UNFLUSHED_B1\"}",
				[]string{`LIT={"msg":"ok`},
				"",
				[]string{"part1", "part2_UNFLUSHED_B1"},
				[]string{"[REDACTED]!"},
				[]string{"[REDACTED]!"},
			)
			assertAllModes(
				t,
				"trailing_punctuation_value_only_literal",
				"LIT={\"msg\":\"ok; token_json={\"k\":\"part1\npart2_SEMI\"}\n",
				[]string{`{"msg":"ok`},
				"",
				[]string{"part1", "part2_SEMI"},
				[]string{"[REDACTED];"},
				[]string{"[REDACTED];"},
			)
			assertAllModes(
				t,
				"trailing_punctuation_exporter_id",
				"exp={\"msg\":\"ok! token_json={\"k\":\"part1\npart2_B5\"}\n",
				nil,
				`exp={"msg":"ok`,
				[]string{"part1", "part2_B5"},
				[]string{"<interpolated-exporter>!"},
				[]string{"<interpolated-exporter>!"},
			)
			assertAllModes(
				t,
				"non_whitespace_prefix_before_literal",
				"prefix:LIT={\"msg\":\"ok token_json={\"k\":\"part1\npart2_B4\"}\n",
				[]string{`LIT={"msg":"ok`},
				"",
				[]string{"part1", "part2_B4"},
				[]string{"prefix:[REDACTED]"},
				[]string{"prefix:[REDACTED]"},
			)
			assertAllModes(
				t,
				"prefix_colon_val_only_literal_flushed",
				"prefix:LIT={\"msg\":\"ok token_json={\"k\":\"part1\npart2_4A\"}\n",
				[]string{`{"msg":"ok`},
				"",
				[]string{"part1", "part2_4A"},
				[]string{"prefix:LIT=[REDACTED]"},
				[]string{"prefix:LIT=[REDACTED]"},
			)
			assertAllModes(
				t,
				"prefix_colon_val_only_literal_unflushed_pending_raw",
				"prefix:LIT={\"msg\":\"ok token_json={\"k\":\"part1\npart2_4AU\"}",
				[]string{`{"msg":"ok`},
				"",
				[]string{"part1", "part2_4AU"},
				[]string{"prefix:LIT=[REDACTED]"},
				[]string{"prefix:LIT=[REDACTED]"},
			)
			assertAllModes(
				t,
				"prefix_colon_val_only_exporter_id",
				"prefix:exp={\"msg\":\"ok token_json={\"k\":\"part1\npart2_4AEXP\"}\n",
				nil,
				`{"msg":"ok`,
				[]string{"part1", "part2_4AEXP"},
				[]string{"prefix:exp=<interpolated-exporter>"},
				[]string{"prefix:exp=<interpolated-exporter>"},
			)
			assertAllModes(
				t,
				"cred_ctx_prefix_colon_val_only_literal",
				"credentials: prefix:LIT={\"msg\":\"ok token_json={\"k\":\"part1\npart2_4H2\"}\n",
				[]string{`{"msg":"ok`},
				"",
				[]string{"part1", "part2_4H2"},
				[]string{"prefix:LIT=[REDACTED]"},
				[]string{"prefix:LIT=[REDACTED]"},
			)
			assertAllModes(
				t,
				"interior_malformed_json_literal_with_trailing_bang",
				"foo={\"msg\":\"ok! token_json={\"k\":\"part1\npart2_INTERIOR\"}\n",
				[]string{`"msg":"ok`},
				"",
				[]string{"part1", "part2_INTERIOR"},
				[]string{"[REDACTED]!"},
				[]string{"[REDACTED]!"},
			)
			assertAllModes(
				t,
				"partial_secret_inside_standalone_cred_value_still_redacts_all",
				"api_key=123456 api_key=\"part1 part2\"\n",
				[]string{"123", `"part1`},
				"",
				[]string{"123", "456", "part1", "part2"},
				[]string{"api_key=[REDACTED]"},
				[]string{"api_key=[REDACTED]"},
			)
			assertAllModes(
				t,
				"key_prefix_and_exact_key_literal_still_redacts_value",
				"api_key=FULL_KEY_VAL_1 api_key=FULL_KEY_VAL_2\n",
				[]string{"api_", "api_key"},
				"",
				[]string{"FULL_KEY_VAL_1", "FULL_KEY_VAL_2"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertAllModes(
				t,
				"cred_context_secret_note_and_file_data_still_redact_multiline",
				"credentials: secret_note={\"msg\":\"ok\nLEAK_CRED_CTX_NOTE\"}\ncredentials: file_data={\"msg\":\"ok\nLEAK_CRED_CTX_FILE\"}\n",
				[]string{`secret_note={"msg":"ok`, `{"msg":"ok`},
				"",
				[]string{"LEAK_CRED_CTX_NOTE", "LEAK_CRED_CTX_FILE"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
		})

		t.Run("overlong_midline_pem_and_cr_cred_container", func(t *testing.T) {
			assertAllModes(
				t,
				"midline_closed_pem_then_overlong_token_json",
				"-----BEGIN PRIVATE KEY-----BODY-----END PRIVATE KEY----- "+overlongPad+" token_json={a\nSECRET_C4_PLAIN}\n",
				nil,
				"",
				[]string{"BODY", "SECRET_C4_PLAIN"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"midline_closed_pem_then_literal_brace_and_overlong_token_json",
				"-----BEGIN PRIVATE KEY-----BODY-----END PRIVATE KEY----- LIT={\"msg\":\"ok "+overlongPad+" token_json={a\nSECRET_C4_AFTER_PEM}\n",
				[]string{`LIT={"msg":"ok`},
				"",
				[]string{"BODY", "SECRET_C4_AFTER_PEM"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"midline_cr_then_literal_brace_and_overlong_token_json",
				"foo\rLIT={\"msg\":\"ok "+overlongPad+" token_json={a\nSECRET_C5_CR}\n",
				[]string{`LIT={"msg":"ok`},
				"",
				[]string{"SECRET_C5_CR"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"midline_cr_then_nonliteral_brace_and_overlong_token_json",
				"foo\rbar={\"msg\":\"ok "+overlongPad+" token_json={a\nSECRET_C5_NONLIT}\n",
				nil,
				"",
				[]string{"SECRET_C5_NONLIT"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"midline_pem_inside_outer_logfmt_quote_never_opens_noncred_json",
				`msg="prefix -----BEGIN PRIVATE KEY-----BODY-----END PRIVATE KEY----- {"note":"`+overlongPad+"\n"+`  token_json={"k":"LEAK_AFTER_QUOTED_PEM"}`+"\n",
				nil,
				"",
				[]string{"BODY", "LEAK_AFTER_QUOTED_PEM"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "[overlong diagnostic line omitted]", "[REDACTED]"},
			)
		})

		t.Run("overlong_logfmt_indexed_leaf_gt128", func(t *testing.T) {
			zeros130 := strings.Repeat("0", 130)
			cases := []struct {
				name   string
				prefix string
				open   string
				close  string
				secret string
			}{
				{"password_bracket_130_obj", "password[" + zeros130 + "]=", `{"big":"`, `}`, "LEAK_PW_BRACKET"},
				{"password_bracket_130_arr", "password[" + zeros130 + "]=", `["`, `]`, "LEAK_PW_ARR"},
				{"authorization_bracket_130_obj", "authorization[" + zeros130 + "]=", `{"big":"`, `}`, "LEAK_AUTH_BRACKET"},
				{"cookie_bracket_130_obj", "cookie[" + zeros130 + "]=", `{"big":"`, `}`, "LEAK_COOKIE_BRACKET"},
				{"jwt_bracket_130_obj", "jwt[" + zeros130 + "]=", `{"big":"`, `}`, "LEAK_JWT_BRACKET"},
				{"bearer_bracket_130_obj", "bearer[" + zeros130 + "]=", `{"big":"`, `}`, "LEAK_BEARER_BRACKET"},
				{"impersonate_bracket_130_obj", "impersonate[" + zeros130 + "]=", `{"big":"`, `}`, "LEAK_IMP_BRACKET"},
				{"http_headers_authorization_bracket_130", "http.headers.authorization[" + zeros130 + "]=", `{"big":"`, `}`, "LEAK_HTTP_AUTH_BRACKET"},
				{"http_headers_cookie_bracket_130", "http.headers.cookie[" + zeros130 + "]=", `{"big":"`, `}`, "LEAK_HTTP_COOKIE_BRACKET"},
				{"credentials_ctx_auth_bracket_130", "credentials: auth[" + zeros130 + "]=", `{"big":"`, `}`, "LEAK_CRED_AUTH_BRACKET"},
				{"password_dot_130_digits", "password." + zeros130 + "=", `{"big":"`, `}`, "LEAK_PW_DOT130"},
				{"http_headers_authorization_dot_130", "http.headers.authorization." + zeros130 + "=", `{"big":"`, `}`, "LEAK_HTTP_AUTH_DOT130"},
				{"http_headers_cookie_chained_dots", "http.headers.cookie" + strings.Repeat(".0", 70) + "=", `{"big":"`, `}`, "LEAK_HTTP_COOKIE_DOTS"},
				{"password_dot_and_bracket_130", "password.0[" + zeros130 + "]=", `{"big":"`, `}`, "LEAK_PW_DOT_BRACKET"},
			}
			for _, tc := range cases {
				input := tc.prefix + tc.open + overlongPad + "\",\n  \"k2\":\"" + tc.secret + "\"\n" + tc.close + "\n"
				assertAllModes(
					t,
					tc.name,
					input,
					nil,
					"",
					[]string{tc.secret},
					[]string{"[REDACTED]"},
					[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
				)
			}
			assertAllModes(
				t,
				"benign_note_bracket_130_preserved",
				"note["+zeros130+"]={\"big\":\""+overlongPad+"\",\n  \"k2\":\"KEEP_NOTE_BRACKET\"\n}\n",
				nil,
				"",
				nil,
				[]string{"KEEP_NOTE_BRACKET"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_NOTE_BRACKET"},
			)
		})

		t.Run("overlong_fastpath_lineBytePos_and_pem_stringNeutral", func(t *testing.T) {
			assertAllModes(
				t,
				"pem_kmp_respects_stringNeutral_inside_noncred_json_string",
				`{"pad":"`+overlongPad+`","note":"-----BEGIN PRIVATE KEY-----SEC_{_1-----END PRIVATE KEY----- line1`+"\n"+`  token_json={"k":"KEEP_PEM_LIT"}`+"\n"+`"}`+"\n",
				[]string{"SEC_{_1"},
				"",
				[]string{"SEC_{_1"},
				[]string{"[REDACTED]", "KEEP_PEM_LIT"},
				[]string{"[REDACTED_PRIVATE_KEY]", "[overlong diagnostic line omitted]", "KEEP_PEM_LIT"},
			)
			t.Run("plain_and_escaped_open_fastpath_updates_lineBytePos_and_prevByte", func(t *testing.T) {
				var tr overlongQuotedSecretTracker
				// Entry diagOpenQuotePlain sets plainOpen=true and logfmtPhase=logfmtOuterInvalid;
				// opening escapedOpen enters the plainOpen && escapedOpen fast path.
				tr.resetWithContainerAndNonCredJSONState(diagOpenQuotePlain, false, diagSecretArrayState{}, diagCredContainerState{}, diagNonCredJSONState{})
				openSeq := []byte(`{\"secret\":\"`)
				tr.feed(openSeq)
				if !tr.plainOpen || !tr.escapedOpen || tr.logfmtPhase != logfmtOuterInvalid {
					t.Fatalf("expected fast-path state, got plainOpen=%v escapedOpen=%v logfmtPhase=%v", tr.plainOpen, tr.escapedOpen, tr.logfmtPhase)
				}
				skipChunk := []byte("abcdefghij123456789Z")
				tr.feed(skipChunk)
				wantPos := int64(len(openSeq) + len(skipChunk))
				if tr.lineBytePos != wantPos || !tr.hasPrevByte || tr.prevByte != 'Z' {
					t.Fatalf("fast-path skip failed to advance lineBytePos/prevByte: got pos=%d (want %d), hasPrev=%v prev=%q",
						tr.lineBytePos, wantPos, tr.hasPrevByte, tr.prevByte)
				}
				skipWithStop := []byte("hello_world\\")
				tr.feed(skipWithStop)
				wantPos += int64(len(skipWithStop))
				if tr.lineBytePos != wantPos || !tr.hasPrevByte || tr.prevByte != '\\' {
					t.Fatalf("fast-path partial skip failed to advance lineBytePos/prevByte: got pos=%d (want %d), hasPrev=%v prev=%q",
						tr.lineBytePos, wantPos, tr.hasPrevByte, tr.prevByte)
				}
			})
		})

		t.Run("scan_likely_json_container_budget_linear_time", func(t *testing.T) {
			for _, tc := range []struct {
				name  string
				input string
			}{
				{
					"unterminated_scalar_dash",
					"a=1 " + strings.Repeat("[ ", 30000) + "- token_json={\"k\":\"SECRET_LINEAR\"}\n",
				},
				{
					"unterminated_string_quote_at_eol",
					"a=1 " + strings.Repeat("[ ", 30000) + "\"\n2026-11-30T00:00:00Z INFO token_json={\"k\":\"SECRET_LINEAR\"}\n",
				},
				{
					"unterminated_object_key",
					"a=1 " + strings.Repeat("[ ", 30000) + "{\"a\" token_json={\"k\":\"SECRET_LINEAR\"}\n",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					if strings.Contains(direct, "SECRET_LINEAR") {
						t.Fatalf("direct output leaked SECRET_LINEAR")
					}
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, tc.input, 0)
					stream := buf.String()
					if strings.Contains(stream, "SECRET_LINEAR") {
						t.Fatalf("stream output leaked SECRET_LINEAR")
					}
				})
			}
		})

		t.Run("overlong_logfmt_phase_during_and_after_nonlogfmt_quotes", func(t *testing.T) {
			assertAllModes(
				t,
				"carried_plain_quote_close_then_overlong_token_json",
				`{"password":"part1`+"\n"+`part2"} token_json={"big":"`+overlongPad+"\",\n  \"k2\":\"SECRET_LINE3_LEAK\"\n}\n",
				nil,
				"",
				[]string{"part1", "part2", "SECRET_LINE3_LEAK"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"plain_secret_interior_foo_eq_does_not_poison_logfmt_quote",
				`2026-11-30 INFO "password": "a foo="`+overlongPad+" token_json={\"k\":\"v1\n  \"k2\":\"SECRET_INTERIOR_FOO\"\n}\n",
				nil,
				"",
				[]string{"SECRET_INTERIOR_FOO"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"carried_auth_open_quote_interior_foo_eq_does_not_poison_logfmt_quote",
				"\"Authorization\": \"Bearer \n  tok1 foo=\""+overlongPad+" token_json={\"k\":\"v1\n  \"k2\":\"SECRET_AUTH_FOO\"\n}\n",
				nil,
				"",
				[]string{"SECRET_AUTH_FOO"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"bare_close_tail_failure_does_not_block_later_overlong_token_json",
				`msg="{\"password\":\"part1`+"\n"+`part2" bad_tail `+overlongPad+" token_json={\"k\":\"v1\n  \"k2\":\"SECRET_BARE_TAIL\"\n}\n",
				nil,
				"",
				[]string{"SECRET_BARE_TAIL"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"benign_noncred_json_preserved_after_closed_plain_secret_on_overlong_line",
				`{"pad":"`+overlongPad+`","password":"sec","note":"line1`+"\n"+`  token_json={"k":"KEEP_AFTER_PLAIN_SEC"}`+"\n"+`"}`+"\n",
				nil,
				"",
				[]string{`"sec"`},
				[]string{"KEEP_AFTER_PLAIN_SEC"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_AFTER_PLAIN_SEC"},
			)
		})

		t.Run("filter_safe_logfmt_blocked_masks_interior_cred_key", func(t *testing.T) {
			assertAllModes(
				t,
				"interior_api_key_literal_still_redacts_full_value",
				"x{ api_key=123456\n",
				[]string{"x{ api_key=123"},
				"",
				[]string{"123", "456"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertAllModes(
				t,
				"interior_token_json_literal_still_opens_cred_container",
				"x{ token_json={\"a\":\"1\"\n  \"k2\":\"SECRET_LINE2_INTERIOR_CONT\"\n}\n",
				[]string{`x{ token_json={"a":"1"`},
				"",
				[]string{"SECRET_LINE2_INTERIOR_CONT"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertAllModes(
				t,
				"interior_truncated_key_prefix_before_eq_still_redacts_value",
				"x{ api_key=123456\n",
				[]string{"x{ api_"},
				"",
				[]string{"123456"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
		})

		t.Run("overlong_finish_auth_bearer_incomplete_escape_at_eol", func(t *testing.T) {
			ws1200 := strings.Repeat(" ", 1200)
			assertAllModes(
				t,
				"plain_bearer_trailing_backslash_at_eol",
				`{"pad":"`+overlongPad+`","Authorization":"Bearer`+ws1200+`\`+"\n"+`SECRET_TRAIL_BS_LINE2`+"\n"+`2026-11-30T00:00:00Z INFO ok=1`+"\n",
				nil,
				"",
				[]string{"SECRET_TRAIL_BS_LINE2"},
				[]string{"[REDACTED]", "ok=1"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]", "ok=1"},
			)
			assertAllModes(
				t,
				"plain_bearer_incomplete_unicode_escape_at_eol",
				`{"pad":"`+overlongPad+`","Authorization":"Bearer`+ws1200+`\u00`+"\n"+`SECRET_TRAIL_UNI_LINE2`+"\n"+`2026-11-30T00:00:00Z INFO ok=1`+"\n",
				nil,
				"",
				[]string{"SECRET_TRAIL_UNI_LINE2"},
				[]string{"[REDACTED]", "ok=1"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]", "ok=1"},
			)
			assertAllModes(
				t,
				"escaped_bearer_trailing_double_backslash_at_eol",
				`msg="{\"pad\":\"`+overlongPad+`\",\"Authorization\":\"Bearer`+ws1200+`\\`+"\n"+`SECRET_ESC_TRAIL_BS_LINE2`+"\n"+`2026-11-30T00:00:00Z INFO ok=1`+"\n",
				nil,
				"",
				[]string{"SECRET_ESC_TRAIL_BS_LINE2"},
				[]string{"[REDACTED]", "ok=1"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]", "ok=1"},
			)
		})

		t.Run("short_bearer_fold_preserves_pending_auth_fold_same_line", func(t *testing.T) {
			assertAllModes(
				t,
				"unindented_auth_line_with_short_bearer_fold_after_overlong_header",
				`{"pad":"`+overlongPad+`","Authorization": "Bearer `+"\n  first_tok_ok\nUNINDENTED_SECRET_PART Bearer ab\n  cdefgh\n\"}\n",
				nil,
				"",
				[]string{"first_tok_ok", "UNINDENTED_SECRET_PART", "cdefgh"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"unindented_auth_line_with_short_bearer_fold_and_multiline_literal_recovery",
				`{"pad":"`+overlongPad+`","Authorization": "Bearer `+"\n  first_tok_ok\nUNINDENTED_SECRET_ML Bearer ab\n  cdefgh\n\"}\nML_PART_1\nML_PART_2\n",
				[]string{"ML_PART_1\nML_PART_2"},
				"",
				[]string{"first_tok_ok", "UNINDENTED_SECRET_ML", "cdefgh", "ML_PART_1", "ML_PART_2"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"unindented_auth_line_with_short_bearer_fold_and_same_line_multiline_recovery",
				`{"pad":"`+overlongPad+`","Authorization": "Bearer `+"\n  first_tok_ok\nML_HEAD_1\nML_HEAD_2 UNINDENTED_SECRET_ML2 Bearer ab\n  cdefgh\n\"}\n",
				[]string{"ML_HEAD_1\nML_HEAD_2"},
				"",
				[]string{"first_tok_ok", "ML_HEAD_1", "ML_HEAD_2", "UNINDENTED_SECRET_ML2", "cdefgh"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"unindented_auth_line_with_short_bearer_fold_after_earlier_multiline_recovery",
				`{"pad":"`+overlongPad+`","Authorization": "Bearer `+"\n  first_tok_ok\nML_PRE_1\nML_PRE_2\nUNINDENTED_SECRET_ML3 Bearer ab\n  cdefgh\n\"}\n",
				[]string{"ML_PRE_1\nML_PRE_2"},
				"",
				[]string{"first_tok_ok", "ML_PRE_1", "ML_PRE_2", "UNINDENTED_SECRET_ML3", "cdefgh"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
		})

		t.Run("overlong_midline_pem_noncred_json_and_prevbyte", func(t *testing.T) {
			assertAllModes(
				t,
				"midline_pem_in_expect_val_then_unclosed_quote",
				`{"note": -----BEGIN PRIVATE KEY-----`+overlongPad+`-----END PRIVATE KEY----- "unclosed`+"\npassword=SECRET_PEM_EXPVAL\n",
				nil,
				"",
				[]string{"SECRET_PEM_EXPVAL"},
				[]string{"password=[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"midline_pem_in_expect_comma_then_note_unclosed",
				`{"a": 1 -----BEGIN PRIVATE KEY-----`+overlongPad+`-----END PRIVATE KEY----- ,"note":"unclosed`+"\npassword=SECRET_PEM_EXPCOMMA\n",
				nil,
				"",
				[]string{"SECRET_PEM_EXPCOMMA"},
				[]string{"password=[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"colon_before_midline_pem_sets_prevbyte_dash_blocking_noncred",
				`:-----BEGIN PRIVATE KEY-----`+overlongPad+`-----END PRIVATE KEY-----{"note":"unclosed`+"\npassword=SECRET_PEM_COLON\n",
				nil,
				"",
				[]string{"SECRET_PEM_COLON"},
				[]string{"password=[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
		})
	})

	t.Run("22_s14_review_regressions", func(t *testing.T) {
		t.Parallel()
		overlongPad := strings.Repeat("a", collectorMaxPendingDiagLineBytes+2048)

		assertAllModes := func(t *testing.T, name, input string, secrets []string, exporter string, mustNotContain, directMustContain, streamMustContain []string) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				preparedSecrets := collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, secrets...)
				exporterForms := buildExporterIDRedactionForms(exporter)
				direct := sanitizeCollectorDiagnosticsWithExporterID(input, preparedSecrets, exporterForms)
				for _, forbidden := range mustNotContain {
					if strings.Contains(direct, forbidden) {
						t.Fatalf("direct output leaked %q:\n%s", forbidden, direct)
					}
				}
				for _, want := range directMustContain {
					if !strings.Contains(direct, want) {
						t.Fatalf("direct output missing %q:\n%s", want, direct)
					}
				}
				steps := []int{0, 64, 7}
				if len(input) < 4096 {
					steps = []int{0, 1, 7, 64}
				}
				for _, step := range diagParityChunkSteps(len(input), steps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
					if exporter != "" {
						buf.SetExporterIDRedaction(exporter)
					}
					writeDiagBoundaryChunks(t, &buf, input, step)
					stream := buf.String()
					for _, forbidden := range mustNotContain {
						if strings.Contains(stream, forbidden) {
							t.Fatalf("stream(step=%d) output leaked %q:\n%s", step, forbidden, stream)
						}
					}
					for _, want := range streamMustContain {
						if !strings.Contains(stream, want) {
							t.Fatalf("stream(step=%d) output missing %q:\n%s", step, want, stream)
						}
					}
				}
			})
		}

		t.Run("filter_safe_logfmt_blocked_masks_noncred_trailing_key", func(t *testing.T) {
			assertAllModes(
				t,
				"noncred_trailing_key_before_eq_flushed",
				`LIT={"msg":"ok foo=bar token_json={"k":"part1`+"\n"+`part2_FOO_FLUSHED"}`+"\n",
				[]string{`LIT={"msg":"ok foo`},
				"",
				[]string{"part1", "part2_FOO_FLUSHED"},
				[]string{"[REDACTED]=bar token_json=[REDACTED]"},
				[]string{"[REDACTED]=bar token_json=[REDACTED]"},
			)
			assertAllModes(
				t,
				"noncred_trailing_key_before_eq_unflushed",
				`LIT={"msg":"ok foo=bar token_json={"k":"part1`+"\n"+`part2_FOO_UNFLUSHED"}`,
				[]string{`LIT={"msg":"ok foo`},
				"",
				[]string{"part1", "part2_FOO_UNFLUSHED"},
				[]string{"[REDACTED]=bar token_json=[REDACTED]"},
				[]string{"[REDACTED]=bar token_json=[REDACTED]"},
			)
			assertAllModes(
				t,
				"noncred_trailing_key_prefix_val_only",
				`LIT={"msg":"ok note_abc=1 token_json={"k":"part1`+"\n"+`part2_NOTE_VAL"}`+"\n",
				[]string{`{"msg":"ok note_`},
				"",
				[]string{"part1", "part2_NOTE_VAL"},
				[]string{"LIT=[REDACTED]abc=1 token_json=[REDACTED]"},
				[]string{"LIT=[REDACTED]abc=1 token_json=[REDACTED]"},
			)
			assertAllModes(
				t,
				"cred_trailing_key_prefix_still_excluded",
				"x{ api_key=123456\n",
				[]string{"x{ api_"},
				"",
				[]string{"123456"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
		})

		t.Run("malformed_logfmt_token_no_speculative_json_quote_skip", func(t *testing.T) {
			assertAllModes(
				t,
				"stray_quote_before_secret_colon_value",
				`level=info "hello secret=":VAL_SECRET_ONE"`+"\n",
				nil,
				"",
				[]string{"VAL_SECRET_ONE"},
				[]string{`secret="[REDACTED]"`},
				[]string{`secret="[REDACTED]"`},
			)
			assertAllModes(
				t,
				"double_quote_before_password_colon_value",
				`level=info msg="foo"" password=":MY_SECRET_TWO"`+"\n",
				nil,
				"",
				[]string{"MY_SECRET_TWO"},
				[]string{`password="[REDACTED]"`},
				[]string{`password="[REDACTED]"`},
			)
			assertAllModes(
				t,
				"literal_secret_masked_prefix_before_secret_colon_value",
				`level=info msg="ok" secret=":VAL_SECRET_THREE"`+"\n",
				[]string{`msg="ok`},
				"",
				[]string{"VAL_SECRET_THREE"},
				[]string{`secret="[REDACTED]"`},
				[]string{`secret="[REDACTED]"`},
			)
			assertAllModes(
				t,
				"stray_quote_colon_outside_json_container",
				`level=info foo": "bar password=MY_SECRET_FOUR"`+"\n",
				nil,
				"",
				[]string{"MY_SECRET_FOUR"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"stray_quoted_key_colon_outside_json_container",
				`level=info "foo": "bar password=MY_SECRET_FIVE"`+"\n",
				nil,
				"",
				[]string{"MY_SECRET_FIVE"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)
		})

		t.Run("step_noncred_json_rejects_partial_blocked_masks", func(t *testing.T) {
			assertAllModes(
				t,
				"unclosed_obj_literal_secret_in_expect_val",
				`{"note": {"a":"LIT_OBJ, "other": "x`+"\npassword=REAL_SECRET_PARTIAL_OBJ\n",
				[]string{`{"a":"LIT_OBJ`},
				"",
				[]string{"LIT_OBJ", "REAL_SECRET_PARTIAL_OBJ"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"unclosed_string_literal_secret_in_expect_val",
				`{"note": "LIT_STR, "other": "x`+"\npassword=REAL_SECRET_PARTIAL_STR\n",
				[]string{`"LIT_STR`},
				"",
				[]string{"LIT_STR", "REAL_SECRET_PARTIAL_STR"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"two_json_items_in_one_blocked_span_rejected",
				`{"note": "a", "b", "other": "x`+"\npassword=REAL_SECRET_MULTI_ITEM\n",
				[]string{`"a", "b"`},
				"",
				[]string{"REAL_SECRET_MULTI_ITEM"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"balanced_json_literal_secret_in_expect_val_benign_control",
				`{"note": {"a":"LIT_BAL"}, "other": "x`+"\npassword=KEEP_BENIGN_IN_NOTE\n\"}\n",
				[]string{`{"a":"LIT_BAL"}`},
				"",
				[]string{"LIT_BAL"},
				[]string{"KEEP_BENIGN_IN_NOTE"},
				[]string{"KEEP_BENIGN_IN_NOTE"},
			)
		})

		t.Run("overlong_fast_path_plain_and_escaped_open_cred_ctx", func(t *testing.T) {
			assertAllModes(
				t,
				"credentials_inside_plain_and_escaped_open_overlong_line",
				`{"password":"line1`+"\n"+`{\"secret\":\"`+overlongPad+` credentials\"}"} token={"k":"v`+"\n  \"k2\":\"SECRET_LINE3_FASTPATH\"\n}\n",
				nil,
				"",
				[]string{"SECRET_LINE3_FASTPATH"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			t.Run("credentials_case_insensitive_split_across_chunks", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				chunks := []string{
					"{\"password\":\"line1\n{\\\"secret\\\":\\\"" + overlongPad + " Creden",
					"tials\\\"}\"} token={\"k\":\"v\n  \"k2\":\"SECRET_LINE3_SPLIT\"\n}\n",
				}
				for _, ch := range chunks {
					if _, err := buf.Write([]byte(ch)); err != nil {
						t.Fatalf("Write: %v", err)
					}
				}
				out := buf.String()
				if strings.Contains(out, "SECRET_LINE3_SPLIT") {
					t.Fatalf("stream output leaked SECRET_LINE3_SPLIT:\n%s", out)
				}
				if !strings.Contains(out, "[overlong diagnostic line omitted]") {
					t.Fatalf("expected omitted marker:\n%s", out)
				}
			})
			t.Run("open_brace_cred_ctx_split_across_chunks", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				chunks := []string{
					"{\"password\":\"line1\n{\\\"secret\\\":\\\"" + overlongPad + " open ",
					"{\\\"}\"} token={\"k\":\"v\n  \"k2\":\"SECRET_LINE3_OPEN_BRACE\"\n}\n",
				}
				for _, ch := range chunks {
					if _, err := buf.Write([]byte(ch)); err != nil {
						t.Fatalf("Write: %v", err)
					}
				}
				out := buf.String()
				if strings.Contains(out, "SECRET_LINE3_OPEN_BRACE") {
					t.Fatalf("stream output leaked SECRET_LINE3_OPEN_BRACE:\n%s", out)
				}
				if !strings.Contains(out, "[overlong diagnostic line omitted]") {
					t.Fatalf("expected omitted marker:\n%s", out)
				}
			})
		})

		t.Run("multiline_pem_resets_nonstring_noncred_json", func(t *testing.T) {
			assertAllModes(
				t,
				"overlong_multiline_pem_expect_val_resets_noncred",
				`{"note": -----BEGIN PRIVATE KEY-----`+overlongPad+"\n-----END PRIVATE KEY----- \"unclosed\npassword=SECRET_OVERLONG_MLPEM\n",
				nil,
				"",
				[]string{"SECRET_OVERLONG_MLPEM"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"overlong_multiline_pem_expect_comma_resets_noncred",
				`{"note": -----BEGIN PRIVATE KEY-----`+overlongPad+"\n-----END PRIVATE KEY----- ,\"note2\":\"unclosed\npassword=SECRET_OVERLONG_MLPEM_COMMA\n",
				nil,
				"",
				[]string{"SECRET_OVERLONG_MLPEM_COMMA"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"normal_multiline_pem_expect_val_resets_noncred",
				"{\"note\": -----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY----- ,\"note2\":\"unclosed\npassword=SECRET_NORM_MLPEM\n",
				nil,
				"",
				[]string{"SECRET_NORM_MLPEM"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"normal_multiline_pem_end_glued_to_brace_blocks_noncred",
				"-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----{\"note\":\"unclosed\npassword=SECRET_GLUED_MLPEM\n",
				nil,
				"",
				[]string{"SECRET_GLUED_MLPEM"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"normal_multiline_pem_end_glued_to_same_line_json_blocks_noncred",
				"-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----{\"note\":\"ok password=SECRET_GLUED_SAMELINE\"}\n",
				nil,
				"",
				[]string{"SECRET_GLUED_SAMELINE"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"multiline_pem_inside_open_noncred_string_benign_control",
				"{\"note\": \"prefix -----BEGIN PRIVATE KEY-----\nBODY_KEY_SECRET\n-----END PRIVATE KEY-----\", \"note2\": \"still_open\npassword=KEEP_IN_OPEN_NOTE\n\"}\n",
				nil,
				"",
				[]string{"BODY_KEY_SECRET"},
				[]string{"KEEP_IN_OPEN_NOTE"},
				[]string{"KEEP_IN_OPEN_NOTE"},
			)
		})

		t.Run("multiline_recovery_cred_container_and_interpolated_exporter", func(t *testing.T) {
			assertAllModes(
				t,
				"flushed_cred_container_after_multiline_secret_in_noncred_json",
				"{\"note\":\"x\nLINE2_ML token_json={\"a\":\"1\",\n  \"k2\":\"SECRET_VAL_ML_CONT\"\n}\n",
				[]string{"{\"note\":\"x\nLINE2_ML"},
				"",
				[]string{"LINE2_ML", "SECRET_VAL_ML_CONT"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)
			assertAllModes(
				t,
				"unflushed_cred_container_pending_after_multiline_secret",
				"{\"note\":\"x\nLINE2_ML token_json={1,\n  2, \"k2\":\"SECRET_VAL_ML_UNFL\"",
				[]string{"{\"note\":\"x\nLINE2_ML"},
				"",
				[]string{"LINE2_ML", "SECRET_VAL_ML_UNFL"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)
			t.Run("overflow_materialized_cred_container_after_multiline_secret", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "{\"note\":\"x\nLINE2_ML")
				fillLine := "info msg=" + strings.Repeat("p", 50) + "\n"
				for iter := 0; iter < 2000 && buf.retained.Len()+len(fillLine)+60 < collectorMaxDiagBytes; iter++ {
					if _, err := buf.Write([]byte(fillLine)); err != nil {
						t.Fatalf("Write filler: %v", err)
					}
				}
				part1 := "{\"note\":\"x\nLINE2_ML token_json={\"a\":\"1\",\n"
				part2 := "  \"k2\":\"SECRET_VAL_ML_OVERFLOW\"\n}\n"
				if _, err := buf.Write([]byte(part1)); err != nil {
					t.Fatalf("Write part1: %v", err)
				}
				if _, err := buf.Write([]byte(part2)); err != nil {
					t.Fatalf("Write part2: %v", err)
				}
				out := buf.String()
				if strings.Contains(out, "SECRET_VAL_ML_OVERFLOW") {
					t.Fatalf("overflow stream leaked SECRET_VAL_ML_OVERFLOW:\n%s", out)
				}
			})
			assertAllModes(
				t,
				"interpolated_exporter_in_cred_frame_preserves_pending_redaction",
				"{\"credentials\": {\"exp\": bq/secret-exp, \"sub\": {\n  \"other_obj\": {\"note\": \"unclosed\n  password=SECRET_PENDING_EXP",
				[]string{"UNRELATED_ML_1\nUNRELATED_ML_2"},
				"bq/secret-exp",
				[]string{"bq/secret-exp", "SECRET_PENDING_EXP"},
				[]string{"<interpolated-exporter>", `"note": "[REDACTED]`},
				[]string{"<interpolated-exporter>", `"note": "[REDACTED]`},
			)
			assertAllModes(
				t,
				"interpolated_exporter_in_cred_frame_with_earlier_matched_multiline_secret",
				"MATCHED_ML_1\nMATCHED_ML_2\n{\"credentials\": {\"exp\": bq/secret-exp, \"sub\": {\n  \"other_obj\": {\"note\": \"unclosed\n  password=SECRET_PENDING_EXP_MATCHED",
				[]string{"MATCHED_ML_1\nMATCHED_ML_2"},
				"bq/secret-exp",
				[]string{"MATCHED_ML_1", "MATCHED_ML_2", "bq/secret-exp", "SECRET_PENDING_EXP_MATCHED"},
				[]string{"<interpolated-exporter>", `"note": "[REDACTED]`},
				[]string{"<interpolated-exporter>", `"note": "[REDACTED]`},
			)
		})
	})

	t.Run("23_s15_review_regressions", func(t *testing.T) {
		t.Parallel()
		overlongPad := strings.Repeat("a", collectorMaxPendingDiagLineBytes+2048)

		assertAllModes := func(t *testing.T, name, input string, secrets []string, exporter string, mustNotContain, directMustContain, streamMustContain []string) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				preparedSecrets := collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, secrets...)
				exporterForms := buildExporterIDRedactionForms(exporter)
				direct := sanitizeCollectorDiagnosticsWithExporterID(input, preparedSecrets, exporterForms)
				for _, forbidden := range mustNotContain {
					if strings.Contains(direct, forbidden) {
						t.Fatalf("direct output leaked %q:\n%s", forbidden, direct)
					}
				}
				for _, want := range directMustContain {
					if !strings.Contains(direct, want) {
						t.Fatalf("direct output missing %q:\n%s", want, direct)
					}
				}
				steps := []int{0, 64, 7}
				if len(input) < 4096 {
					steps = []int{0, 1, 7, 64}
				}
				for _, step := range diagParityChunkSteps(len(input), steps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
					if exporter != "" {
						buf.SetExporterIDRedaction(exporter)
					}
					writeDiagBoundaryChunks(t, &buf, input, step)
					stream := buf.String()
					for _, forbidden := range mustNotContain {
						if strings.Contains(stream, forbidden) {
							t.Fatalf("stream(step=%d) output leaked %q:\n%s", step, forbidden, stream)
						}
					}
					for _, want := range streamMustContain {
						if !strings.Contains(stream, want) {
							t.Fatalf("stream(step=%d) output missing %q:\n%s", step, want, stream)
						}
					}
				}
			})
		}

		t.Run("overlong_cred_bearing_json_frame_logfmt_cred_container", func(t *testing.T) {
			assertAllModes(
				t,
				"credentials_frame_overlong_trailing_token_json",
				`{"credentials":{"a":"`+overlongPad+`", "msg":"prefix token_json={`+"\n  \"k2\":\"SECRET_LINE2_CRED_FRAME\"\n}\n",
				nil,
				"",
				[]string{"SECRET_LINE2_CRED_FRAME"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"password_frame_overlong_trailing_token_json",
				`{"password":{"a":"`+overlongPad+`", "msg":"prefix token_json={`+"\n  \"k2\":\"SECRET_LINE2_PASS_FRAME\"\n}\n",
				nil,
				"",
				[]string{"SECRET_LINE2_PASS_FRAME"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"credentials_frame_overlong_early_token_json_before_pad",
				`{"credentials":{"a":"prefix token_json={\"big\":\"`+overlongPad+`\",`+"\n  \"k2\":\"SECRET_LINE2_EARLY_CONT\"\n}\n",
				nil,
				"",
				[]string{"SECRET_LINE2_EARLY_CONT"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"benign_noncred_frame_overlong_preserves_note_control",
				`{"note":{"a":"`+overlongPad+`", "msg":"prefix token_json={`+"\n  \"k2\":\"KEEP_BENIGN_NOTE_CONT\"\n\"}\n",
				nil,
				"",
				nil,
				[]string{"KEEP_BENIGN_NOTE_CONT"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_BENIGN_NOTE_CONT"},
			)
		})

		t.Run("json_secret_key_colon_newline_normal_and_nested_array", func(t *testing.T) {
			assertAllModesAndRetained := func(t *testing.T, name, input string, mustNotContain, want []string) {
				t.Helper()
				assertAllModes(t, name, input, nil, "", mustNotContain, want, want)
				t.Run(name+"_retained_clean_during_write", func(t *testing.T) {
					for _, step := range diagParityChunkSteps(len(input), []int{0, 1, 7, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, input, step)
						retained := buf.retained.String()
						for _, forbidden := range mustNotContain {
							if strings.Contains(retained, forbidden) {
								t.Fatalf("retained(step=%d) leaked %q before String():\n%s", step, forbidden, retained)
							}
						}
						for _, w := range want {
							if !strings.Contains(retained, w) {
								t.Fatalf("retained(step=%d) missing %q before String():\n%s", step, w, retained)
							}
						}
					}
				})
			}
			assertAllModesAndRetained(
				t,
				"normal_pretty_printed_secret_string",
				"{\"api_key\":\n\"SECRET_PRETTY_STR\"\n}\n",
				[]string{"SECRET_PRETTY_STR"},
				[]string{`"[REDACTED]"`},
			)
			assertAllModesAndRetained(
				t,
				"normal_pretty_printed_secret_array",
				"{\"api_key\":\n[\n\"SECRET_PRETTY_ARR\"\n]\n}\n",
				[]string{"SECRET_PRETTY_ARR"},
				[]string{`"[REDACTED]"`},
			)
			assertAllModesAndRetained(
				t,
				"normal_pretty_printed_secret_string_multiline_unclosed",
				"{\"api_key\":\n\"SECRET_PRETTY_P1\nSECRET_PRETTY_P2\"\n}\n",
				[]string{"SECRET_PRETTY_P1", "SECRET_PRETTY_P2"},
				[]string{"[REDACTED]"},
			)
			assertAllModesAndRetained(
				t,
				"normal_escaped_pretty_printed_secret_string",
				"msg=\"{\\\"api_key\\\":\n\\\"SECRET_ESC_PRETTY\\\"}\"\n",
				[]string{"SECRET_ESC_PRETTY"},
				[]string{`\"[REDACTED]\"`},
			)
			assertAllModesAndRetained(
				t,
				"normal_escaped_pretty_printed_secret_array",
				"msg=\"{\\\"api_key\\\":\n[\n\\\"SECRET_ESC_ARR\\\"\n]}\"\n",
				[]string{"SECRET_ESC_ARR"},
				[]string{`\"[REDACTED]\"`},
			)
			assertAllModesAndRetained(
				t,
				"nested_object_in_secret_array_colon_newline_string",
				"{\"X-API-Key\": [\n  {\"nested_api_key\":\n  \"SECRET_NESTED_STR\"}\n]}\n",
				[]string{"SECRET_NESTED_STR"},
				[]string{`"[REDACTED]"`},
			)
			assertAllModesAndRetained(
				t,
				"nested_object_in_secret_array_colon_newline_multiline_string",
				"{\"X-API-Key\": [\n  {\"nested_api_key\":\n  \"SECRET_NESTED_P1\n  SECRET_NESTED_P2\"}\n]}\n",
				[]string{"SECRET_NESTED_P1", "SECRET_NESTED_P2"},
				[]string{"[REDACTED]"},
			)
			assertAllModes(
				t,
				"normal_pretty_printed_secret_string_across_overlong_line",
				"{\"api_key\":\n\""+overlongPad+"\nSECRET_PRETTY_OVERLONG_STR\"\n}\n",
				nil,
				"",
				[]string{"SECRET_PRETTY_OVERLONG_STR"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"normal_pretty_printed_secret_array_across_overlong_line",
				"{\"api_key\":\n[\""+overlongPad+"\",\n\"SECRET_PRETTY_OVERLONG_ARR\"\n]\n}\n",
				nil,
				"",
				[]string{"SECRET_PRETTY_OVERLONG_ARR"},
				[]string{`"[REDACTED]"`},
				[]string{"[overlong diagnostic line omitted]", `"[REDACTED]"`},
			)
			assertAllModes(
				t,
				"nested_object_in_secret_array_overlong_colon_newline_string",
				"{\"X-API-Key\": [\n  {\"nested_api_key\":\n  \""+overlongPad+"\n  SECRET_NESTED_OVERLONG\"}\n]}\n",
				nil,
				"",
				[]string{"SECRET_NESTED_OVERLONG"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"normal_pretty_printed_secret_number_benign_control",
				"{\"api_key\":\n  12345,\n  \"status\":\"OK_KEEP_STATUS\"\n}\n",
				nil,
				"",
				nil,
				[]string{"OK_KEEP_STATUS"},
				[]string{"OK_KEEP_STATUS"},
			)
		})

		t.Run("multiline_recovery_noncred_depth_next_line_and_overlong", func(t *testing.T) {
			assertAllModes(
				t,
				"depth_change_resanitizes_pending_raw",
				"{\"a\": \"ML_1\"\n, \"x\": {\"y\": \"ML_2\n\"}, \"note\": \"k password=LEAK_SECRET_DEPTH",
				[]string{"ML_1\"\n, \"x\": {\"y\": \"ML_2"},
				"",
				[]string{"ML_1", "ML_2", "LEAK_SECRET_DEPTH"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)
			assertAllModes(
				t,
				"next_line_quoted_token_json_unflushed_pending",
				"{\"note\":\"x\nLINE2_ML\ntoken_json={\"a\":\"1\",\n  \"k2\":\"SECRET_NEXTLINE_QUOTED\"}",
				[]string{"{\"note\":\"x\nLINE2_ML"},
				"",
				[]string{"LINE2_ML", "SECRET_NEXTLINE_QUOTED"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)
			assertAllModes(
				t,
				"next_line_unquoted_token_json_unflushed_pending",
				"{\"note\":\"x\nLINE2_ML\ntoken_json={1,\n  2, SECRET_NEXTLINE_UNQUOTED}",
				[]string{"{\"note\":\"x\nLINE2_ML"},
				"",
				[]string{"LINE2_ML", "SECRET_NEXTLINE_UNQUOTED"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]"},
			)
			assertAllModes(
				t,
				"same_line_token_json_followed_by_overlong_continuation",
				"{\"note\":\"x\nLINE2_ML token_json={\"a\":\"1\",\n  \"big\":\""+overlongPad+"\",\n  \"k2\":\"SECRET_SAME_OVERLONG\"\n}\n",
				[]string{"{\"note\":\"x\nLINE2_ML"},
				"",
				[]string{"LINE2_ML", "SECRET_SAME_OVERLONG"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]", "[overlong diagnostic line omitted]"},
			)
			assertAllModes(
				t,
				"next_line_overlong_token_json_after_multiline_secret",
				"{\"note\":\"x\nLINE2_ML\ntoken_json={\"big\":\""+overlongPad+"\",\n  \"k2\":\"SECRET_NEXT_OVERLONG\"\n}\n",
				[]string{"{\"note\":\"x\nLINE2_ML"},
				"",
				[]string{"LINE2_ML", "SECRET_NEXT_OVERLONG"},
				[]string{"token_json=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
		})

		t.Run("overlong_severed_msg_trailing_bearer_auth_and_header", func(t *testing.T) {
			assertAllModes(
				t,
				"credentials_then_auth_bearer_overlong",
				`level=info msg="{\"token\":\"`+overlongPad+`CrEdEnTiAlS done\"}" auth="Bearer `+"\n  TOK_PRE_AUTH_CR\n\"\n",
				nil,
				"",
				[]string{"TOK_PRE_AUTH_CR"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"credentials_then_auth_bearer_normal_line",
				`level=info msg="{\"token\":\"CrEdEnTiAlS done\"}" auth="Bearer `+"\n  TOK_NORMAL_AUTH_CR\n\"\n",
				nil,
				"",
				[]string{"TOK_NORMAL_AUTH_CR"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertAllModes(
				t,
				"authorization_quoted_bearer_normal_line",
				`level=info msg="ok" authorization="Bearer `+"\n  TOK_NORMAL_AUTHZ_Q\n\"\n",
				nil,
				"",
				[]string{"TOK_NORMAL_AUTHZ_Q"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertAllModes(
				t,
				"createfile_then_header_bearer_overlong",
				`level=info msg="{\"pad\":\"`+overlongPad+`CreateFile { done\"}" header="Bearer `+"\n  TOK_PRE_HDR_CF\n\"\n",
				nil,
				"",
				[]string{"TOK_PRE_HDR_CF"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertAllModes(
				t,
				"open_brace_then_header_bearer_overlong",
				`level=info msg="{\"pad\":\"`+overlongPad+`open { done\"}" header="Bearer `+"\n  TOK_PRE_HDR_OPEN\n\"\n",
				nil,
				"",
				[]string{"TOK_PRE_HDR_OPEN"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			t.Run("literal_bearer_secret_still_disarms_overlong_pending", func(t *testing.T) {
				input := "pad=" + overlongPad + " foo: Bearer \n  KEEP_AFTER_DISARMED_BEARER\n"
				for _, step := range diagParityChunkSteps(len(input), []int{0, 64, 7}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "Bearer ")
					writeDiagBoundaryChunks(t, &buf, input, step)
					out := buf.String()
					if !strings.Contains(out, "KEEP_AFTER_DISARMED_BEARER") {
						t.Fatalf("stream(step=%d) unexpectedly redacted disarmed bearer continuation:\n%s", step, out)
					}
				}
			})
		})

		t.Run("overlong_crlf_pend_cont_check_parity", func(t *testing.T) {
			assertAllModes(
				t,
				"overlong_line_ending_in_open_brace_crlf_preserves_noncred_json",
				"msg="+overlongPad+" {\r\n  \"note\": \"keep password=KEEP_CRLF_OBJ\"\r\n}\r\n",
				nil,
				"",
				nil,
				[]string{"KEEP_CRLF_OBJ"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_CRLF_OBJ"},
			)
			assertAllModes(
				t,
				"overlong_line_ending_in_payload_array_crlf_preserves_noncred_json",
				"msg="+overlongPad+" payload=[\r\n  \"keep password=KEEP_CRLF_ARR\"\r\n]\r\n",
				nil,
				"",
				nil,
				[]string{"KEEP_CRLF_ARR"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_CRLF_ARR"},
			)
			assertAllModes(
				t,
				"overlong_line_midline_cr_after_open_brace_does_not_open_noncred",
				"msg="+overlongPad+" {\rjunk\r\npassword=SECRET_AFTER_MIDLINE_CR\r\n",
				nil,
				"",
				[]string{"SECRET_AFTER_MIDLINE_CR"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
		})
	})

	t.Run("24_s16_review_regressions", func(t *testing.T) {
		t.Parallel()
		overlongPad := strings.Repeat("a", collectorMaxPendingDiagLineBytes+2048)
		assertParity := func(t *testing.T, name, payload string, extraSecrets []string, steps []int, forbidden, preservedDirect, preservedStream []string) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				preparedSecrets := collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, extraSecrets...)
				direct := sanitizeCollectorDiagnosticsWithExporterID(payload, preparedSecrets, nil)
				for _, bad := range forbidden {
					if strings.Contains(direct, bad) {
						t.Fatalf("direct leaked %q:\n%s", bad, direct[max(0, len(direct)-400):])
					}
				}
				for _, keep := range preservedDirect {
					if !strings.Contains(direct, keep) {
						t.Fatalf("direct missing %q:\n%s", keep, direct[max(0, len(direct)-400):])
					}
				}
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					if len(extraSecrets) > 0 {
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, extraSecrets...)
					}
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range forbidden {
						if strings.Contains(got, bad) {
							t.Fatalf("stream(step=%d) leaked %q:\n%s", step, bad, got[max(0, len(got)-400):])
						}
					}
					for _, keep := range preservedStream {
						if !strings.Contains(got, keep) {
							t.Fatalf("stream(step=%d) missing %q:\n%s", step, keep, got[max(0, len(got)-400):])
						}
					}
				}
			})
		}

		t.Run("p1_1_evict_multiline_noncred_refresh", func(t *testing.T) {
			pemFiller := "-----BEGIN PRIVATE KEY-----\n" +
				strings.Repeat(strings.Repeat("A", 500)+"\n", 160) +
				"-----END PRIVATE KEY-----\n"
			mlSec := "{\"note\":\"x\nLINE2_ML"
			assertParity(
				t,
				"f1_evict_partial_mat_overlong_token_json",
				mlSec+"\n"+pemFiller+"token_json={\"big\":\""+overlongPad+"\",\n  \"k2\":\"SECRET_F1_EVICT_OVERLONG\"\n}\n",
				[]string{mlSec},
				[]int{0, 64, 4096},
				[]string{"SECRET_F1_EVICT_OVERLONG", "LINE2_ML"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]", "[REDACTED_PRIVATE_KEY]", "[overlong diagnostic line omitted]"},
			)
			assertParity(
				t,
				"f1b_evict_partial_mat_unflushed_pending",
				mlSec+"\n"+pemFiller+"password=SECRET_F1B_EVICT_UNFL",
				[]string{mlSec},
				[]int{0, 64, 4096},
				[]string{"SECRET_F1B_EVICT_UNFL", "LINE2_ML"},
				[]string{"[REDACTED]", "password=[REDACTED]"},
				[]string{"[REDACTED]", "[REDACTED_PRIVATE_KEY]", "password=[REDACTED]"},
			)
			pemFillerKEnd := "-----BEGIN PRIVATE KEY-----\n" +
				strings.Repeat(strings.Repeat("A", 500)+"\n", 130) +
				"-----END PRIVATE KEY-----\n"
			mlSecKEnd := "{\"note\":\"" + strings.Repeat("x", 450) + "\nLINE2_ML"
			assertParity(
				t,
				"f1c_evict_full_mat_kEnd_pending",
				pemFillerKEnd+mlSecKEnd+"\npassword=LEAK_EVICT_PENDING",
				[]string{mlSecKEnd},
				[]int{0, 64, 4096},
				[]string{"LEAK_EVICT_PENDING", "LINE2_ML"},
				[]string{"[REDACTED]", "password=[REDACTED]"},
				[]string{"[REDACTED]", "[REDACTED_PRIVATE_KEY]", "password=[REDACTED]"},
			)
			assertParity(
				t,
				"f1c_evict_full_mat_kEnd_overlong",
				pemFillerKEnd+mlSecKEnd+"\ntoken_json={\"big\":\""+overlongPad+"\",\n  \"k2\":\"SECRET_F1C_KEND_OVERLONG\"\n}\n",
				[]string{mlSecKEnd},
				[]int{0, 64, 4096},
				[]string{"SECRET_F1C_KEND_OVERLONG", "LINE2_ML"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]", "[REDACTED_PRIVATE_KEY]", "[overlong diagnostic line omitted]"},
			)
			mlInner := "ML_INNER_1\nML_INNER_2"
			assertParity(
				t,
				"f1d_benign_multiline_secret_inside_open_noncred_preserves_outer",
				"{\"note\":\"keep_outer\n"+mlInner+"\n"+pemFiller+"password=KEEP_STILL_IN_NOTE\n\"}\n",
				[]string{mlInner},
				[]int{0, 64, 4096},
				[]string{"ML_INNER_1", "ML_INNER_2"},
				[]string{"KEEP_STILL_IN_NOTE", "[REDACTED]"},
				[]string{"KEEP_STILL_IN_NOTE", "[REDACTED_PRIVATE_KEY]"},
			)
		})

		t.Run("p1_2_trailing_bearer_all_keys_and_vtab_ff", func(t *testing.T) {
			steps := []int{0, 1, 7, 64}
			assertParity(
				t,
				"api_key_quoted_bearer",
				"level=info msg=\"ok\" api_key=\"Bearer \n  TOK_F2_APIKEY\n\"\n",
				nil,
				steps,
				[]string{"TOK_F2_APIKEY"},
				[]string{"api_key=\"[REDACTED]", "[REDACTED]"},
				[]string{"api_key=\"[REDACTED]", "[REDACTED]"},
			)
			assertParity(
				t,
				"password_quoted_bearer",
				"level=info msg=\"ok\" password=\"Bearer \n  TOK_F2_PASSWORD\n\"\n",
				nil,
				steps,
				[]string{"TOK_F2_PASSWORD"},
				[]string{"password=\"[REDACTED]", "[REDACTED]"},
				[]string{"password=\"[REDACTED]", "[REDACTED]"},
			)
			assertParity(
				t,
				"quoted_authorization_bearer_trailing_vtab",
				"authorization=\"Bearer \v\n  TOK5V\"\n",
				nil,
				steps,
				[]string{"TOK5V"},
				[]string{"authorization=\"Bearer", "[REDACTED]"},
				[]string{"authorization=\"Bearer", "[REDACTED]"},
			)
			assertParity(
				t,
				"quoted_authorization_bearer_trailing_ff",
				"authorization=\"Bearer \f\n  TOK5F\"\n",
				nil,
				steps,
				[]string{"TOK5F"},
				[]string{"authorization=\"Bearer", "[REDACTED]"},
				[]string{"authorization=\"Bearer", "[REDACTED]"},
			)
			assertParity(
				t,
				"quoted_cred_auth_bearer_trailing_vtab",
				"credentials_ctx=1 auth=\"Bearer \v\n  TOK5G\"\n",
				nil,
				steps,
				[]string{"TOK5G"},
				[]string{"auth=\"Bearer", "[REDACTED]"},
				[]string{"auth=\"Bearer", "[REDACTED]"},
			)
			assertParity(
				t,
				"unquoted_authorization_bearer_trailing_vtab",
				"authorization=Bearer \v\n  TOK5C\n",
				nil,
				steps,
				[]string{"TOK5C"},
				[]string{"authorization=Bearer", "[REDACTED]"},
				[]string{"authorization=Bearer", "[REDACTED]"},
			)
			assertParity(
				t,
				"unquoted_authorization_bearer_direct_vtab",
				"authorization=Bearer\v\n  TOK5D\n",
				nil,
				steps,
				[]string{"TOK5D"},
				[]string{"authorization=Bearer", "[REDACTED]"},
				[]string{"authorization=Bearer", "[REDACTED]"},
			)
			assertParity(
				t,
				"unquoted_api_key_bearer_trailing_space",
				"level=info msg=\"ok\" api_key=Bearer \n  TOK_F2_UNQ_APIKEY\n",
				nil,
				steps,
				[]string{"TOK_F2_UNQ_APIKEY"},
				[]string{"api_key=[REDACTED]", "[REDACTED]"},
				[]string{"api_key=[REDACTED]", "[REDACTED]"},
			)
			assertParity(
				t,
				"unquoted_password_bearer_trailing_vtab",
				"level=info msg=\"ok\" password=Bearer \v\n  TOK_F2_UNQ_PASS\n",
				nil,
				steps,
				[]string{"TOK_F2_UNQ_PASS"},
				[]string{"password=[REDACTED]", "[REDACTED]"},
				[]string{"password=[REDACTED]", "[REDACTED]"},
			)
			assertParity(
				t,
				"inline_quoted_bearer_secret_still_redacted",
				"level=info msg=\"ok\" api_key=\"Bearer SECRET_INLINE_1\ncredentials_ctx=1 auth=\"Bearer SECRET_INLINE_2\n",
				nil,
				steps,
				[]string{"SECRET_INLINE_1", "SECRET_INLINE_2"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
		})

		t.Run("p1_3_pem_inside_open_noncred_json_string_quote", func(t *testing.T) {
			steps := []int{0, 1, 7, 64}
			assertParity(
				t,
				"normal_multiline_pem_quote_in_body",
				"{\"note\":\"truncated: -----BEGIN PRIVATE KEY-----\nMIIE_TRUNCATED\"}\nother -----END PRIVATE KEY-----\npassword=LEAK_TRUNCATED_PEM_SECRET\n",
				nil,
				steps,
				[]string{"LEAK_TRUNCATED_PEM_SECRET", "MIIE_TRUNCATED"},
				[]string{"[REDACTED]", "password=[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "password=[REDACTED]"},
			)
			assertParity(
				t,
				"normal_multiline_pem_quote_before_end_marker",
				"{\"note\":\"truncated: -----BEGIN PRIVATE KEY-----\nMIIE_BODY\nMIIE_END\"} -----END PRIVATE KEY-----\npassword=LEAK_PEM_END_LINE_QUOTE\n",
				nil,
				steps,
				[]string{"LEAK_PEM_END_LINE_QUOTE", "MIIE_BODY", "MIIE_END"},
				[]string{"[REDACTED]", "password=[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "password=[REDACTED]"},
			)
			assertParity(
				t,
				"overlong_midline_pem_quote_in_body",
				"{\"note\":\"prefix -----BEGIN PRIVATE KEY-----\""+overlongPad+"-----END PRIVATE KEY-----\npassword=LEAK_OVERLONG_PEM_QUOTE\n",
				nil,
				[]int{0, 1, 7, 64, 4096},
				[]string{"LEAK_OVERLONG_PEM_QUOTE"},
				[]string{"[REDACTED]", "password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertParity(
				t,
				"normal_to_overlong_pem_quote_in_body",
				"{\"note\":\"prefix -----BEGIN PRIVATE KEY-----\nMIIE_TRUNCATED\""+overlongPad+"-----END PRIVATE KEY-----\npassword=LEAK_CROSS_OVERLONG_PEM_QUOTE\n",
				nil,
				[]int{0, 1, 7, 64, 4096},
				[]string{"LEAK_CROSS_OVERLONG_PEM_QUOTE", "MIIE_TRUNCATED"},
				[]string{"[REDACTED]", "password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertParity(
				t,
				"benign_pem_without_quote_preserves_open_noncred_normal",
				"{\"note\": \"prefix -----BEGIN PRIVATE KEY-----\nBODY_KEY_SECRET\n-----END PRIVATE KEY-----\", \"note2\": \"still_open\npassword=KEEP_IN_OPEN_NOTE\n\"}\n",
				nil,
				steps,
				[]string{"BODY_KEY_SECRET"},
				[]string{"[REDACTED]", "KEEP_IN_OPEN_NOTE"},
				[]string{"[REDACTED_PRIVATE_KEY]", "KEEP_IN_OPEN_NOTE"},
			)
			assertParity(
				t,
				"benign_pem_without_quote_preserves_open_noncred_overlong",
				"{\"note\": \"prefix -----BEGIN PRIVATE KEY-----"+overlongPad+"-----END PRIVATE KEY-----\", \"note2\": \"still_open\npassword=KEEP_IN_OPEN_NOTE_OVERLONG\n\"}\n",
				nil,
				[]int{0, 7, 64, 4096},
				nil,
				[]string{"[REDACTED]", "KEEP_IN_OPEN_NOTE_OVERLONG"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_IN_OPEN_NOTE_OVERLONG"},
			)
		})

		t.Run("p1_4_overlong_logfmt_outer_container_bracket_indexed_cred_key", func(t *testing.T) {
			steps := []int{0, 1, 7, 64, 4096}
			assertParity(
				t,
				"bracket_indexed_token_json_inside_outer_container",
				"credentials: open /sec/k {\"a\": "+overlongPad+" token_json[0]={\"k1\":\"v1\",\n  \"k2\":\"LEAK_BRACKET_INDEX_CONT\"\n}\n",
				nil,
				steps,
				[]string{"LEAK_BRACKET_INDEX_CONT"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"bracket_indexed_multi_digit_inside_outer_container",
				"credentials: open /sec/k {\"a\": "+overlongPad+" http.request.header.token_json[12]={\"k1\":\"v1\",\n  \"k2\":\"LEAK_BRACKET_INDEX_MULTI\"\n}\n",
				nil,
				steps,
				[]string{"LEAK_BRACKET_INDEX_MULTI"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"non_key_bracket_array_control_balanced",
				"credentials: open /sec/k {\"a\": x[0, 1], \"b\": y[], \"c\": "+overlongPad+"} level=info msg=\"KEEP_AFTER_BALANCED_ARR\"\nlevel=info msg=\"KEEP_NEXT_LINE_AFTER_ARR\"\n",
				nil,
				steps,
				nil,
				[]string{"KEEP_NEXT_LINE_AFTER_ARR"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_NEXT_LINE_AFTER_ARR"},
			)
		})

		t.Run("p1_5_overlong_cred_container_noncred_and_inner_quote_sync", func(t *testing.T) {
			steps := []int{0, 1, 7, 64, 4096}
			assertParity(
				t,
				"cred_container_inside_noncred_json_close_root",
				"{\"credentials\":{\"a\":\"prefix\n  token_json={"+overlongPad+"\"}} foo=1\n  \"k2\":\"SECRET_CC_NONCRED_CLOSE\"\n}\n",
				nil,
				steps,
				[]string{"SECRET_CC_NONCRED_CLOSE"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"cred_container_inside_noncred_json_abort",
				"{\"credentials\":{\"msg\":\"line1\n  token_json={\"big\":\""+overlongPad+"\",\n  \"k2\":\"SECRET_CC_NONCRED_ABORT\"\n}\n",
				nil,
				steps,
				[]string{"SECRET_CC_NONCRED_ABORT"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"cred_container_inner_secret_quote_parity",
				"level=info token_json={\"api_key\":\""+overlongPad+"\",\n  \"note\":\"a}b\",\n  \"k2\":\"SECRET_CC_INNER_QUOTE\"\n}\n",
				nil,
				steps,
				[]string{"SECRET_CC_INNER_QUOTE"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"cred_container_inner_secret_quote_closes_same_line_benign_next",
				"level=info token_json={\"api_key\":\""+overlongPad+"\"} foo=1\nlevel=info msg=\"KEEP_BENIGN_AFTER_CLOSED_CC\"\n",
				nil,
				steps,
				nil,
				[]string{"KEEP_BENIGN_AFTER_CLOSED_CC"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_BENIGN_AFTER_CLOSED_CC"},
			)
		})

		t.Run("p2_1_mid_overlong_redaction_update_no_kmp_panic", func(t *testing.T) {
			t.Run("equal_len_shorter_secret_no_panic", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "{long_secret_pattern_12345")
				if _, err := buf.Write([]byte(strings.Repeat("x", collectorMaxPendingDiagLineBytes+32) + "{long_secret_pattern_")); err != nil {
					t.Fatalf("Write prefix: %v", err)
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "{short")
				if _, err := buf.Write([]byte("12345\npassword=SECRET_AFTER_KMP_UPDATE\n")); err != nil {
					t.Fatalf("Write suffix: %v", err)
				}
				got := buf.String()
				if strings.Contains(got, "SECRET_AFTER_KMP_UPDATE") {
					t.Fatalf("leaked secret after KMP update:\n%s", got)
				}
				if !strings.Contains(got, "password=[REDACTED]") {
					t.Fatalf("expected password=[REDACTED], got:\n%s", got)
				}
			})
			t.Run("equal_len_shorter_exporter_id_no_panic", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetExporterIDRedaction("bigquery/long_exporter_id_pattern_12345")
				if _, err := buf.Write([]byte(strings.Repeat("x", collectorMaxPendingDiagLineBytes+32) + "bigquery/long_exporter_id_pattern_")); err != nil {
					t.Fatalf("Write prefix: %v", err)
				}
				buf.SetExporterIDRedaction("bigquery/s1")
				if _, err := buf.Write([]byte("tail\npassword=SECRET_AFTER_EXP_UPDATE\n")); err != nil {
					t.Fatalf("Write suffix: %v", err)
				}
				got := buf.String()
				if strings.Contains(got, "SECRET_AFTER_EXP_UPDATE") {
					t.Fatalf("leaked secret after exporter update:\n%s", got)
				}
				if !strings.Contains(got, "password=[REDACTED]") {
					t.Fatalf("expected password=[REDACTED], got:\n%s", got)
				}
			})
			t.Run("equal_len_shorter_multiline_overlong_pat_no_panic", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, strings.Repeat("Q", 100)+"\nLINE2_ML")
				if _, err := buf.Write([]byte(strings.Repeat("x", collectorMaxPendingDiagLineBytes+32) + strings.Repeat("Q", 80))); err != nil {
					t.Fatalf("Write prefix: %v", err)
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, strings.Repeat("Q", 50)+"\nLINE2_ML")
				if _, err := buf.Write([]byte("tail\npassword=SECRET_AFTER_ML_UPDATE\n")); err != nil {
					t.Fatalf("Write suffix: %v", err)
				}
				got := buf.String()
				if strings.Contains(got, "SECRET_AFTER_ML_UPDATE") {
					t.Fatalf("leaked secret after multiline KMP update:\n%s", got)
				}
				if !strings.Contains(got, "password=[REDACTED]") {
					t.Fatalf("expected password=[REDACTED], got:\n%s", got)
				}
			})
		})
	})

	t.Run("25_s17_review_regressions", func(t *testing.T) {
		t.Parallel()
		overlongPad := strings.Repeat("a", collectorMaxPendingDiagLineBytes+2048)
		assertParity := func(t *testing.T, name, payload string, extraSecrets []string, steps []int, forbidden, preservedDirect, preservedStream []string) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				preparedSecrets := collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, extraSecrets...)
				direct := sanitizeCollectorDiagnosticsWithExporterID(payload, preparedSecrets, nil)
				for _, bad := range forbidden {
					if strings.Contains(direct, bad) {
						t.Fatalf("direct leaked %q:\n%s", bad, direct[max(0, len(direct)-400):])
					}
				}
				for _, keep := range preservedDirect {
					if !strings.Contains(direct, keep) {
						t.Fatalf("direct missing %q:\n%s", keep, direct[max(0, len(direct)-400):])
					}
				}
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					if len(extraSecrets) > 0 {
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, extraSecrets...)
					}
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range forbidden {
						if strings.Contains(got, bad) {
							t.Fatalf("stream(step=%d) leaked %q:\n%s", step, bad, got[max(0, len(got)-400):])
						}
					}
					for _, keep := range preservedStream {
						if !strings.Contains(got, keep) {
							t.Fatalf("stream(step=%d) missing %q:\n%s", step, keep, got[max(0, len(got)-400):])
						}
					}
				}
			})
		}

		t.Run("p1_1_evict_matCount_lt_kEnd_credContainer_pem", func(t *testing.T) {
			mlSec := "{\"note\":\"x\nLINE2_ML"
			pemBody := strings.Repeat(strings.Repeat("A", 500)+"\n", 160)
			prefix := mlSec + "\ntoken_json={\"a\":\"1\",\n-----BEGIN PRIVATE KEY-----\n" + pemBody + "-----END PRIVATE KEY-----\n"
			assertParity(
				t,
				"a1f_normal_line_after",
				prefix+"  \"k2\":\"SECRET_A1F_NORM\"}\n",
				[]string{mlSec},
				[]int{0, 64, 4096},
				[]string{"SECRET_A1F_NORM", "LINE2_ML"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]", "[REDACTED_PRIVATE_KEY]"},
			)
			assertParity(
				t,
				"a1d_unflushed_tail_after",
				prefix+"  \"k2\":\"SECRET_CONT_A1D\"}",
				[]string{mlSec},
				[]int{0, 64, 4096},
				[]string{"SECRET_CONT_A1D", "LINE2_ML"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]", "[REDACTED_PRIVATE_KEY]"},
			)
			assertParity(
				t,
				"a1e_overlong_and_next_line_after",
				prefix+"  \"big\":\""+overlongPad+"\",\n  \"k2\":\"SECRET_CONT_A1E\"}\n",
				[]string{mlSec},
				[]int{0, 64, 4096},
				[]string{"SECRET_CONT_A1E", "LINE2_ML"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]", "[REDACTED_PRIVATE_KEY]", "[overlong diagnostic line omitted]"},
			)
			pkPrefix := mlSec + "\ntoken_json={\"a\":\"1\",\n\"pk\":\"-----BEGIN PRIVATE KEY-----\n" + pemBody + "-----END PRIVATE KEY-----\",\n"
			assertParity(
				t,
				"a1g_nested_pem_in_cred_container_pk_field",
				pkPrefix+"  \"k2\":\"SECRET_A1G_PK\"\n}\n",
				[]string{mlSec},
				[]int{0, 64, 4096},
				[]string{"SECRET_A1G_PK", "LINE2_ML"},
				[]string{"token_json=[REDACTED]"},
				[]string{"token_json=[REDACTED]", "[REDACTED_PRIVATE_KEY]"},
			)
		})

		t.Run("p1_2_multiline_secret_completes_on_overlong_line", func(t *testing.T) {
			mlSec := "{\"note\":\"x\nLINE2_ML"
			assertParity(
				t,
				"stale_noncred_password_line3",
				"{\"note\":\"x\nLINE2_ML "+overlongPad+"\npassword=LEAK_ON_LINE3\n",
				[]string{mlSec},
				[]int{0, 1, 7, 64, 4096},
				[]string{"LEAK_ON_LINE3", "LINE2_ML"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			assertParity(
				t,
				"missed_cred_container_on_overlong_line",
				"{\"note\":\"x\nLINE2_ML token_json={\"big\":\""+overlongPad+"\",\n  \"k2\":\"SECRET_LINE3_LEAK\"\n}\n",
				[]string{mlSec},
				[]int{0, 1, 7, 64, 4096},
				[]string{"SECRET_LINE3_LEAK", "LINE2_ML"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			overlongMid := strings.Repeat("M", collectorMaxPendingDiagLineBytes+64)
			ml3 := "{\"note\":\"x\n" + overlongMid + "\nLINE3_ML"
			assertParity(
				t,
				"three_line_secret_exact_overlong_middle",
				"{\"note\":\"x\n"+overlongMid+"\nLINE3_ML\npassword=SECRET_3LINE_OVERLONG\n",
				[]string{ml3},
				[]int{0, 64, 4096},
				[]string{"SECRET_3LINE_OVERLONG", "LINE3_ML"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
			mlSafe := "ML_SAFE_1\nML_SAFE_2"
			assertParity(
				t,
				"benign_non_delimiter_ml_secret_preserves_noncred",
				"{\"note\":\"keep\nML_SAFE_1\nML_SAFE_2 "+overlongPad+"\npassword=KEEP_SAFE_NONCRED\n\"}\n",
				[]string{mlSafe},
				[]int{0, 64, 4096},
				[]string{"ML_SAFE_1", "ML_SAFE_2"},
				[]string{"KEEP_SAFE_NONCRED"},
				[]string{"[overlong diagnostic line omitted]", "KEEP_SAFE_NONCRED"},
			)
		})

		t.Run("p1_3_multiline_recovery_suppressed_pem_quote_resets_noncred", func(t *testing.T) {
			mlSec := "ML_1\nML_2"
			steps := []int{0, 1, 7, 64}
			assertParity(
				t,
				"suppressed_pem_body_quote_after_ml_match",
				"{\"a\":\"ML_1\nML_2\",\"note\":\"prefix -----BEGIN PRIVATE KEY-----\nMIIE_BODY\"\n-----END PRIVATE KEY-----\npassword=SECRET_LEAK_AFTER_ML_PEM_QUOTE\n",
				[]string{mlSec},
				steps,
				[]string{"SECRET_LEAK_AFTER_ML_PEM_QUOTE", "ML_1", "ML_2", "MIIE_BODY"},
				[]string{"password=[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "password=[REDACTED]"},
			)
			assertParity(
				t,
				"suppressed_pem_end_line_quote_after_ml_match",
				"{\"a\":\"ML_1\nML_2\",\"note\":\"prefix -----BEGIN PRIVATE KEY-----\nMIIE_BODY\nMIIE_END\" -----END PRIVATE KEY-----\npassword=SECRET_LEAK_AFTER_ML_PEM_END_QUOTE\n",
				[]string{mlSec},
				steps,
				[]string{"SECRET_LEAK_AFTER_ML_PEM_END_QUOTE", "ML_1", "ML_2", "MIIE_END"},
				[]string{"password=[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "password=[REDACTED]"},
			)
			assertParity(
				t,
				"suppressed_pem_body_quote_unflushed_after_ml_match",
				"{\"a\":\"ML_1\nML_2\",\"note\":\"prefix -----BEGIN PRIVATE KEY-----\nMIIE_BODY\"\n-----END PRIVATE KEY-----\npassword=SECRET_LEAK_UNFL_ML_PEM",
				[]string{mlSec},
				steps,
				[]string{"SECRET_LEAK_UNFL_ML_PEM", "ML_1", "ML_2"},
				[]string{"password=[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "password=[REDACTED]"},
			)
			assertParity(
				t,
				"benign_pem_without_quote_after_ml_match",
				"{\"a\":\"ML_1\nML_2\",\"note\":\"prefix -----BEGIN PRIVATE KEY-----\nMIIE_SAFE_BODY\n-----END PRIVATE KEY-----\",\"note2\":\"open\npassword=KEEP_BENIGN_AFTER_ML_PEM\n\"}\n",
				[]string{mlSec},
				steps,
				[]string{"ML_1", "ML_2", "MIIE_SAFE_BODY"},
				[]string{"KEEP_BENIGN_AFTER_ML_PEM"},
				[]string{"[REDACTED_PRIVATE_KEY]", "KEEP_BENIGN_AFTER_ML_PEM"},
			)
		})

		t.Run("p1_4_unquoted_inline_pem_resets_noncred", func(t *testing.T) {
			assertParity(
				t,
				"normal_unquoted_inline_pem_resets_noncred",
				"{\"note\": -----BEGIN PRIVATE KEY-----MIIE_BODY-----END PRIVATE KEY----- , \"note2\": \"unclosed\npassword=SECRET_LEAK_INLINE_PEM\n",
				nil,
				[]int{0, 1, 7, 64},
				[]string{"SECRET_LEAK_INLINE_PEM", "MIIE_BODY"},
				[]string{"password=[REDACTED]"},
				[]string{"[REDACTED_PRIVATE_KEY]", "password=[REDACTED]"},
			)
			assertParity(
				t,
				"overlong_unquoted_inline_pem_resets_noncred",
				"{\"note\": -----BEGIN PRIVATE KEY-----"+overlongPad+"-----END PRIVATE KEY----- , \"note2\": \"unclosed\npassword=SECRET_LEAK_OVERLONG_INLINE_PEM\n",
				nil,
				[]int{0, 1, 7, 64, 4096},
				[]string{"SECRET_LEAK_OVERLONG_INLINE_PEM"},
				[]string{"password=[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "password=[REDACTED]"},
			)
		})

		t.Run("p1_5_cred_container_skips_pem_span_quotes_and_braces", func(t *testing.T) {
			steps := []int{0, 1, 7, 64}
			assertParity(
				t,
				"multiline_pem_with_quote_brace_inside_cred_container",
				"level=info token_json={\"pk\":\"-----BEGIN PRIVATE KEY-----\n\"}\"\n-----END PRIVATE KEY-----\",\n  \"k2\": \"SECRET_PEM_BRACE_ML\"\n}\nlevel=info msg=\"KEEP_AFTER_PEM_CC_ML\"\n",
				nil,
				steps,
				[]string{"SECRET_PEM_BRACE_ML"},
				[]string{"token_json=[REDACTED]", "KEEP_AFTER_PEM_CC_ML"},
				[]string{"token_json=[REDACTED_PRIVATE_KEY]", "KEEP_AFTER_PEM_CC_ML"},
			)
			assertParity(
				t,
				"single_line_pem_with_quote_brace_inside_cred_container_line1",
				"level=info token_json={\"pk\":\"-----BEGIN PRIVATE KEY-----\"}\"-----END PRIVATE KEY-----\",\n  \"k2\": \"SECRET_PEM_BRACE_L1\"\n}\nlevel=info msg=\"KEEP_AFTER_PEM_CC_L1\"\n",
				nil,
				steps,
				[]string{"SECRET_PEM_BRACE_L1"},
				[]string{"token_json=[REDACTED]", "KEEP_AFTER_PEM_CC_L1"},
				[]string{"token_json=[REDACTED_PRIVATE_KEY]", "KEEP_AFTER_PEM_CC_L1"},
			)
			assertParity(
				t,
				"single_line_pem_with_quote_brace_inside_cred_container_line2",
				"level=info token_json={\"a\":\"1\",\n  \"pk\":\"-----BEGIN PRIVATE KEY-----\"}\"-----END PRIVATE KEY-----\",\n  \"k2\": \"SECRET_PEM_BRACE_L2\"\n}\nlevel=info msg=\"KEEP_AFTER_PEM_CC_L2\"\n",
				nil,
				steps,
				[]string{"SECRET_PEM_BRACE_L2"},
				[]string{"token_json=[REDACTED]", "KEEP_AFTER_PEM_CC_L2"},
				[]string{"token_json=[REDACTED]", "KEEP_AFTER_PEM_CC_L2"},
			)
			assertParity(
				t,
				"overlong_pem_with_quote_brace_inside_cred_container",
				"level=info token_json={\"pk\":\"-----BEGIN PRIVATE KEY-----\"}\""+overlongPad+"-----END PRIVATE KEY-----\",\n  \"k2\": \"SECRET_PEM_BRACE_OV\"\n}\nlevel=info msg=\"KEEP_AFTER_PEM_CC_OV\"\n",
				nil,
				[]int{0, 7, 64, 4096},
				[]string{"SECRET_PEM_BRACE_OV"},
				[]string{"token_json=[REDACTED]", "KEEP_AFTER_PEM_CC_OV"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]", "KEEP_AFTER_PEM_CC_OV"},
			)
		})

		t.Run("p1_6_non_auth_cred_keys_and_trailing_backslash_bearer", func(t *testing.T) {
			steps := []int{0, 1, 7, 11, 64}
			assertParity(
				t,
				"api_key_unquoted_bearer_short_tok_and_next_line",
				"api_key=Bearer \n  TOK5K\nlevel=info ok=1\n",
				nil,
				steps,
				[]string{"Bearer", "TOK5K"},
				[]string{"api_key=[REDACTED]", "level=info ok=1"},
				[]string{"api_key=[REDACTED]", "level=info ok=1"},
			)
			assertParity(
				t,
				"api_key_quoted_bearer_short_tok",
				"api_key=\"Bearer \n  s3cr3t\"\n",
				nil,
				steps,
				[]string{"Bearer", "s3cr3t"},
				[]string{"api_key=\"[REDACTED]"},
				[]string{"api_key=\"[REDACTED]"},
			)
			assertParity(
				t,
				"x_api_key_quoted_bearer_short_tok",
				"x-api-key=\"Bearer \n  TOK5X\"\n",
				nil,
				steps,
				[]string{"Bearer", "TOK5X"},
				[]string{"x-api-key=\"[REDACTED]"},
				[]string{"x-api-key=\"[REDACTED]"},
			)
			assertParity(
				t,
				"access_token_quoted_bearer_short_tok",
				"access_token=\"Bearer \n  TOK5AT\"\n",
				nil,
				steps,
				[]string{"Bearer", "TOK5AT"},
				[]string{"access_token=\"[REDACTED]"},
				[]string{"access_token=\"[REDACTED]"},
			)
			assertParity(
				t,
				"cred_ctx_password_unquoted_bearer_short_tok",
				"credentials_ctx=1 password=Bearer \n  pw123\n",
				nil,
				steps,
				[]string{"Bearer", "pw123"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)
			assertParity(
				t,
				"password_unquoted_bearer_next_key_line",
				"password=Bearer \nnext_key=ok\n",
				nil,
				steps,
				[]string{"Bearer"},
				[]string{"password=[REDACTED]"},
				[]string{"password=[REDACTED]"},
			)
			assertParity(
				t,
				"api_key_quoted_bearer_long_tok",
				"level=info msg=\"ok\" api_key=\"Bearer \n  TOK_F2_APIKEY\n\"\n",
				nil,
				steps,
				[]string{"Bearer", "TOK_F2_APIKEY"},
				[]string{"api_key=\"[REDACTED]"},
				[]string{"api_key=\"[REDACTED]"},
			)
			assertParity(
				t,
				"password_quoted_bearer_long_tok",
				"level=info msg=\"ok\" password=\"Bearer \n  TOK_F2_PASSWORD\n\"\n",
				nil,
				steps,
				[]string{"Bearer", "TOK_F2_PASSWORD"},
				[]string{"password=\"[REDACTED]"},
				[]string{"password=\"[REDACTED]"},
			)
			assertParity(
				t,
				"authorization_quoted_bearer_trailing_backslash_short",
				"authorization=\"Bearer \\\n  TOKBKS\n\"\n",
				nil,
				steps,
				[]string{"TOKBKS"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertParity(
				t,
				"authorization_quoted_bearer_trailing_backslash_long",
				"authorization=\"Bearer \\\n  SECRET_BKS_12345\n\"\n",
				nil,
				steps,
				[]string{"SECRET_BKS_12345"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertParity(
				t,
				"authorization_quoted_bearer_trailing_backslash_crlf",
				"authorization=\"Bearer \\\r\n  TOKBCR\r\n\"\r\n",
				nil,
				steps,
				[]string{"TOKBCR"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertParity(
				t,
				"cred_ctx_auth_quoted_bearer_trailing_backslash",
				"credentials_ctx=1 auth=\"Bearer \\\n  TOKBK2\n\"\n",
				nil,
				steps,
				[]string{"TOKBK2"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertParity(
				t,
				"overlong_authorization_quoted_bearer_trailing_backslash",
				"msg="+overlongPad+" authorization=\"Bearer \\\n  TOKBOV\n\"\n",
				nil,
				[]int{0, 1, 7, 64, 4096},
				[]string{"TOKBOV"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
		})

		t.Run("p1_7_bearer_suffix_followups", func(t *testing.T) {
			steps := []int{0, 1, 7, 11, 64}
			ovSteps := []int{0, 1, 7, 64, 4096}
			// 1. Overlong Bearer\ without space (LF, CRLF, chunk splits, deferred long runs).
			assertParity(
				t,
				"overlong_http_header_bearer_nospace_backslash_lf",
				"msg="+overlongPad+" Authorization: Bearer\\\n  SECRET_LONG_BEARER_TOKEN_12345\n",
				nil,
				ovSteps,
				[]string{"SECRET_LONG_BEARER_TOKEN_12345"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"overlong_auth_quoted_bearer_nospace_backslash_lf",
				"msg="+overlongPad+" authorization=\"Bearer\\\n  SECRET_LONG_LOGFMT_12345\"\n",
				nil,
				ovSteps,
				[]string{"SECRET_LONG_LOGFMT_12345"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"overlong_api_key_quoted_bearer_nospace_backslash_lf",
				"msg="+overlongPad+" api_key=\"Bearer\\\n  TOK5AK\"\n",
				nil,
				ovSteps,
				[]string{"TOK5AK"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"overlong_auth_quoted_bearer_nospace_backslash_crlf",
				"msg="+overlongPad+" authorization=\"Bearer\\\r\n  TOK5NS\"\r\n",
				nil,
				ovSteps,
				[]string{"TOK5NS"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"overlong_auth_unquoted_bearer_nospace_backslash_crlf_short",
				"msg="+overlongPad+" authorization=Bearer\\\r\n  TOK_OV_BS_CR\n",
				nil,
				ovSteps,
				[]string{"TOK_OV_BS_CR"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"overlong_auth_unquoted_bearer_nospace_backslash_crlf_long",
				"msg="+overlongPad+" authorization=Bearer\\\r\n  SECRET_OV_BS_CR_123\n",
				nil,
				ovSteps,
				[]string{"SECRET_OV_BS_CR_123"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			t.Run("overlong_chunk_split_bearer_bs_cr_lf", func(t *testing.T) {
				var buf BoundedDiagBuffer
				for _, chunk := range []string{
					"msg=" + overlongPad + " authorization=Bearer",
					"\\",
					"\r",
					"\n  TOK_SPLIT_BSCR\n",
				} {
					if _, err := buf.Write([]byte(chunk)); err != nil {
						t.Fatalf("Write failed: %v", err)
					}
				}
				got := buf.String()
				if strings.Contains(got, "TOK_SPLIT_BSCR") {
					t.Fatalf("stream leaked TOK_SPLIT_BSCR: %q", got)
				}
				if !strings.Contains(got, "[overlong diagnostic line omitted]") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("unexpected stream output: %q", got)
				}
			})
			t.Run("overlong_chunk_split_bearer_200bs_cr_lf", func(t *testing.T) {
				var buf BoundedDiagBuffer
				for _, chunk := range []string{
					"msg=" + overlongPad + " authorization=Bearer" + strings.Repeat("\\", 200),
					"\r",
					"\n  TOK_SPLIT_200BS\n",
				} {
					if _, err := buf.Write([]byte(chunk)); err != nil {
						t.Fatalf("Write failed: %v", err)
					}
				}
				got := buf.String()
				if strings.Contains(got, "TOK_SPLIT_200BS") {
					t.Fatalf("stream leaked TOK_SPLIT_200BS: %q", got)
				}
				if !strings.Contains(got, "[overlong diagnostic line omitted]") || !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("unexpected stream output: %q", got)
				}
			})

			// 2. credContext caller="Bearer / caller=Bearer parity in pendingBearerHeaderSurvives.
			assertParity(
				t,
				"cred_ctx_caller_quoted_bearer_long_tok",
				"level=error msg=\"credentials load failed\" caller=\"Bearer \n  SECRET_CALLER_BEARER_12345\"\n",
				nil,
				steps,
				[]string{"Bearer", "SECRET_CALLER_BEARER_12345"},
				[]string{"caller=\"[REDACTED]", "[REDACTED]"},
				[]string{"caller=\"[REDACTED]", "[REDACTED]"},
			)
			assertParity(
				t,
				"cred_ctx_caller_unquoted_bearer_long_tok",
				"level=error msg=\"credentials load failed\" caller=Bearer \n  SECRET_UNQ_CALLER_12345\n",
				nil,
				steps,
				[]string{"Bearer", "SECRET_UNQ_CALLER_12345"},
				[]string{"caller=[REDACTED]", "[REDACTED]"},
				[]string{"caller=[REDACTED]", "[REDACTED]"},
			)
			assertParity(
				t,
				"cred_ctx_caller_quoted_bearer_short_non_secret_control",
				"level=error msg=\"credentials load failed\" caller=\"Bearer \n  okval\"\n",
				nil,
				steps,
				[]string{"Bearer"},
				[]string{"caller=\"[REDACTED]", "okval"},
				[]string{"caller=\"[REDACTED]", "okval"},
			)

			// 3. Leaf-indexed auth[0] / my.auth[0] / http.request.header.auth[0] / arr[0].api_key / x[0].password.
			assertParity(
				t,
				"http_request_header_auth_idx_quoted_bearer",
				"http.request.header.auth[0]=\"Bearer \n  TOK5H\"\n",
				nil,
				steps,
				[]string{"Bearer", "TOK5H"},
				[]string{"http.request.header.auth[0]=\"[REDACTED]"},
				[]string{"http.request.header.auth[0]=\"[REDACTED]"},
			)
			assertParity(
				t,
				"auth_idx_quoted_bearer",
				"auth[0]=\"Bearer \n  TOK5A\"\n",
				nil,
				steps,
				[]string{"TOK5A"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertParity(
				t,
				"auth_idx_unquoted_bearer",
				"auth[0]=Bearer \n  TOK5U\nlevel=info ok=1\n",
				nil,
				steps,
				[]string{"TOK5U"},
				[]string{"[REDACTED]", "level=info ok=1"},
				[]string{"[REDACTED]", "level=info ok=1"},
			)
			assertParity(
				t,
				"my_auth_idx_quoted_bearer",
				"my.auth[0]=\"Bearer \n  TOK5M\"\n",
				nil,
				steps,
				[]string{"TOK5M"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertParity(
				t,
				"arr_idx_api_key_quoted_bearer",
				"arr[0].api_key=\"Bearer \n  s3cr3t\"\n",
				nil,
				steps,
				[]string{"Bearer", "s3cr3t"},
				[]string{"arr[0].api_key=\"[REDACTED]"},
				[]string{"arr[0].api_key=\"[REDACTED]"},
			)
			assertParity(
				t,
				"x_idx_password_unquoted_bearer",
				"x[0].password=Bearer \n  pw123\nlevel=info ok=1\n",
				nil,
				steps,
				[]string{"Bearer", "pw123"},
				[]string{"x[0].password=[REDACTED]", "level=info ok=1"},
				[]string{"x[0].password=[REDACTED]", "level=info ok=1"},
			)
			assertParity(
				t,
				"overlong_arr_idx_api_key_quoted_bearer",
				"msg="+overlongPad+" arr[0].api_key=\"Bearer \n  TOK5OA\"\n",
				nil,
				ovSteps,
				[]string{"TOK5OA"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"overlong_auth_idx_quoted_bearer",
				"msg="+overlongPad+" auth[0]=\"Bearer \n  TOK5OI\"\n",
				nil,
				ovSteps,
				[]string{"TOK5OI"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)

			// 4. Doubled/multi trailing backslash before newline + negative controls.
			assertParity(
				t,
				"authorization_quoted_bearer_double_backslash_lf",
				"authorization=\"Bearer \\\\\n  SECRET_2BS_12345\n\"\n",
				nil,
				steps,
				[]string{"SECRET_2BS_12345"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertParity(
				t,
				"authorization_quoted_bearer_double_backslash_crlf",
				"authorization=\"Bearer \\\\\r\n  TOK_2BS_CR\r\n\"\r\n",
				nil,
				steps,
				[]string{"TOK_2BS_CR"},
				[]string{"[REDACTED]"},
				[]string{"[REDACTED]"},
			)
			assertParity(
				t,
				"overlong_authorization_quoted_bearer_double_backslash_lf",
				"msg="+overlongPad+" authorization=\"Bearer \\\\\n  TOK_OV_2BS\n\"\n",
				nil,
				ovSteps,
				[]string{"TOK_OV_2BS"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"overlong_authorization_quoted_bearer_nospace_double_backslash_crlf",
				"msg="+overlongPad+" authorization=\"Bearer\\\\\r\n  TOK_OV_NS2BS\"\r\n",
				nil,
				ovSteps,
				[]string{"TOK_OV_NS2BS"},
				[]string{"[REDACTED]"},
				[]string{"[overlong diagnostic line omitted]", "[REDACTED]"},
			)
			assertParity(
				t,
				"negative_closed_quote_double_backslash_preserves_next_line",
				"authorization=\"Bearer \\\\\"\n  BENIGN_NEXT_12345\n",
				nil,
				steps,
				[]string{"Bearer"},
				[]string{"authorization=\"[REDACTED]\"", "BENIGN_NEXT_12345"},
				[]string{"authorization=\"[REDACTED]\"", "BENIGN_NEXT_12345"},
			)
			assertParity(
				t,
				"negative_double_backslash_standalone_line_drops_pending_bearer",
				"\\\"Authorization\\\":\n  \\\"Bearer\n  \\\\\n  qk\\\"\n",
				nil,
				steps,
				nil,
				[]string{"qk"},
				[]string{"qk"},
			)
			assertParity(
				t,
				"short_fold_overlong_bearer_1100bs_crlf_preserves_abcd_redacts_line3",
				"foo Bearer abcd\n  "+strings.Repeat(" ", 262144)+"Bearer"+strings.Repeat("\\", 1100)+"\r\n  SECRET_LINE3_1100BS\r\n",
				nil,
				[]int{0, 1, 4096},
				[]string{"SECRET_LINE3_1100BS"},
				[]string{"foo Bearer abcd", "[REDACTED]"},
				[]string{"foo Bearer abcd\n[overlong diagnostic line omitted]\n  [REDACTED]"},
			)
			assertParity(
				t,
				"short_fold_overlong_bearer_2bs_crlf_preserves_abcd_redacts_line3",
				"foo Bearer abcd\n  "+strings.Repeat(" ", 262144)+"Bearer\\\\\r\n  SECRET_LINE3_2BS\r\n",
				nil,
				[]int{0, 1, 4096},
				[]string{"SECRET_LINE3_2BS"},
				[]string{"foo Bearer abcd", "[REDACTED]"},
				[]string{"foo Bearer abcd\n[overlong diagnostic line omitted]\n  [REDACTED]"},
			)
			assertParity(
				t,
				"short_fold_overlong_bearer_1100bs_unterminated_cr_preserves_abcd",
				"foo Bearer abcd\n  "+strings.Repeat(" ", 262144)+"Bearer"+strings.Repeat("\\", 1100)+"\r",
				nil,
				[]int{0, 1, 4096},
				nil,
				[]string{"foo Bearer abcd"},
				[]string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
			)
		})
	})

}
