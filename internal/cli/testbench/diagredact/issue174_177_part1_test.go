// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"cmp"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/config/configopaque"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func TestIssue174And177DiagRedactionPart1(t *testing.T) {
	paritySteps := []int{0, 1, 7, 4096}
	writeChunks := writeDiagBoundaryChunks
	_ = paritySteps
	_ = writeChunks

	t.Run("i174_4_overlong_bearer_escaped_whitespace_parity", func(t *testing.T) {
		t.Parallel()
		overlongPrefix := strings.Repeat("p", collectorMaxPendingDiagLineBytes+64)
		for _, tc := range []struct {
			name    string
			payload string
		}{
			{
				name:    "600_escaped_tabs_after_overlong_bearer",
				payload: overlongPrefix + " Authorization: Bearer " + strings.Repeat(`\t`, 600) + "\nSECRET_AFTER_600_TABS\nvisible_after\n",
			},
			{
				name:    "mixed_escaped_whitespace_u0009_v_f_r_after_overlong_bearer",
				payload: overlongPrefix + " Authorization: Bearer " + strings.Repeat(`\v\f\u0009`, 200) + `\r` + "\nSECRET_AFTER_MIXED_ESC\nvisible_after\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil)
				for _, bad := range []string{"SECRET_AFTER_600_TABS", "SECRET_AFTER_MIXED_ESC"} {
					if strings.Contains(directGot, bad) {
						t.Fatalf("direct leaked %q in %q", bad, directGot)
					}
				}
				if !strings.Contains(directGot, "visible_after") {
					t.Fatalf("direct dropped visible_after: %q", directGot)
				}
				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					writeChunks(t, &buf, tc.payload, step)
					got := buf.String()
					for _, bad := range []string{"SECRET_AFTER_600_TABS", "SECRET_AFTER_MIXED_ESC"} {
						if strings.Contains(got, bad) {
							t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_after") {
						t.Fatalf("stream(step=%d) dropped visible_after: %q", step, got)
					}
				}
			})
		}
	})

	t.Run("i177_o2_folded_json_delimiter_and_serialized_tab_short_header", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			secs      []string
			payload   string
			forbidden []string
			wantSub   []string
		}{
			{
				name:      "folded_continuation_before_json_closing_quote",
				payload:   "{\"auth\":\"Authorization: Bearer tok_head_1234\n  tok_tail_secret_5678\"}\nvisible_after\n",
				forbidden: []string{"tok_head_1234", "tok_tail_secret_5678"},
				wantSub:   []string{`[REDACTED]"}`, "visible_after"},
			},
			{
				name:      "folded_continuation_before_escaped_json_closing_quote",
				payload:   `{"outer":"Authorization: Bearer tok_esc_head\n  tok_esc_tail\"}"}` + "\nvisible_after\n",
				forbidden: []string{"tok_esc_head", "tok_esc_tail"},
				wantSub:   []string{`[REDACTED]\"}`, "visible_after"},
			},
			{
				name:      "short_header_serialized_tab_with_partial_bearer_literal",
				secs:      []string{"Authorization: Bear"},
				payload:   "Authorization: Bearer\\t\nSECRET_AFTER_SHORT_HEADER_TAB\nvisible_after\n",
				forbidden: []string{"SECRET_AFTER_SHORT_HEADER_TAB"},
				wantSub:   []string{"[REDACTED]", "visible_after"},
			},
			{
				name:      "short_json_header_serialized_u0009_with_full_bearer_literal",
				secs:      []string{`: "Bearer`},
				payload:   `{"Authorization": "Bearer\u0009` + "\nSECRET_AFTER_U0009_TAB\nvisible_after\n",
				forbidden: []string{"SECRET_AFTER_U0009_TAB"},
				wantSub:   []string{"[REDACTED]", "visible_after"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, tc.secs, nil)
				for _, bad := range tc.forbidden {
					if strings.Contains(directGot, bad) {
						t.Fatalf("direct leaked %q in %q", bad, directGot)
					}
				}
				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secs...)
					writeChunks(t, &buf, tc.payload, step)
					got := buf.String()
					for _, bad := range tc.forbidden {
						if strings.Contains(got, bad) {
							t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, got)
						}
					}
					for _, sub := range tc.wantSub {
						if !strings.Contains(got, sub) {
							t.Fatalf("stream(step=%d) missing %q in %q", step, sub, got)
						}
					}
				}
			})
		}
	})

	t.Run("i177_o3_pem_quoted_suffix_and_cross_omitted_literal", func(t *testing.T) {
		t.Parallel()
		t.Run("unterminated_and_closed_quoted_suffix_after_multiline_pem", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				payload   string
				forbidden []string
				wantSub   []string
			}{
				{
					name: "unterminated_plain_quote_after_multiline_pem",
					payload: "{\"private_key\":\"-----BEGIN PRIVATE KEY-----\n" +
						"MII_PEM_BODY_LINE\n" +
						"-----END PRIVATE KEY-----\n" +
						"UNTERMINATED_AFTER_PEM_SECRET",
					forbidden: []string{"MII_PEM_BODY_LINE", "UNTERMINATED_AFTER_PEM_SECRET"},
					wantSub:   []string{"[REDACTED]"},
				},
				{
					name: "same_line_end_pem_quoted_suffix",
					payload: "{\"client_secret\":\"-----BEGIN PRIVATE KEY-----\n" +
						"MII_PEM_BODY_LINE2\n" +
						"-----END PRIVATE KEY-----SAME_LINE_POST_PEM_SECRET\"}\nvisible_after\n",
					forbidden: []string{"MII_PEM_BODY_LINE2", "SAME_LINE_POST_PEM_SECRET"},
					wantSub:   []string{"[REDACTED]", "visible_after"},
				},
				{
					name: "multiline_escaped_quote_across_multiline_pem",
					payload: "{\"msg\":\"{\\\"client_secret\\\":\\\"-----BEGIN PRIVATE KEY-----\n" +
						"MII_PEM_ESC_BODY\n" +
						"-----END PRIVATE KEY-----\n" +
						`AFTER_ESC_PEM_SECRET\"}"}` + "\nvisible_after\n",
					forbidden: []string{"MII_PEM_ESC_BODY", "AFTER_ESC_PEM_SECRET"},
					wantSub:   []string{`[REDACTED]\"}`, "visible_after"},
				},
				{
					name: "overlong_line_inside_pem_inside_open_quoted_secret",
					payload: "{\"client_secret\":\"-----BEGIN PRIVATE KEY-----\n" +
						strings.Repeat("B", collectorMaxPendingDiagLineBytes+256) + "\n" +
						"-----END PRIVATE KEY-----\n" +
						"AFTER_OVERLONG_PEM_SECRET\"}\nvisible_after\n",
					forbidden: []string{"AFTER_OVERLONG_PEM_SECRET"},
					wantSub:   []string{`[REDACTED]"}`, "visible_after"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if !strings.Contains(tc.payload, strings.Repeat("B", collectorMaxPendingDiagLineBytes+256)) {
						directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil)
						for _, bad := range tc.forbidden {
							if strings.Contains(directGot, bad) {
								t.Fatalf("direct leaked %q in %q", bad, directGot)
							}
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, got)
							}
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("stream(step=%d) missing %q in %q", step, sub, got)
							}
						}
					}
				})
			}
		})

		t.Run("registered_literal_around_omitted_middle_line_and_pending", func(t *testing.T) {
			midOverlong := strings.Repeat("M", collectorMaxPendingDiagLineBytes+512)
			secAroundOverlong := "SECRET_BEFORE_OMIT_L1\n" + midOverlong + "\nSECRET_AFTER_OMIT_L3"
			payloadPending := "visible_head\nSECRET_BEFORE_OMIT_L1\n" + midOverlong + "\nSECRET_AFTER_OMIT_L3"
			payloadTerminated := payloadPending + "\nvisible_tail\n"
			for _, payload := range []string{payloadPending, payloadTerminated} {
				directGot := sanitizeCollectorDiagnosticsWithExporterID(payload, []string{secAroundOverlong}, nil)
				for _, bad := range []string{"SECRET_BEFORE_OMIT_L1", "SECRET_AFTER_OMIT_L3"} {
					if strings.Contains(directGot, bad) {
						t.Fatalf("direct leaked %q", bad)
					}
				}
				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secAroundOverlong)
					writeChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"SECRET_BEFORE_OMIT_L1", "SECRET_AFTER_OMIT_L3"} {
						if strings.Contains(got, bad) {
							t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_head") || !strings.Contains(got, "[overlong diagnostic line omitted]") {
						t.Fatalf("stream(step=%d) missing expected markers in %q", step, got)
					}
				}
			}
		})
	})

	t.Run("i177_c1_crlf_output_after_64kib_eviction", func(t *testing.T) {
		t.Parallel()
		credsJSON := "{\n  \"type\": \"service_account\",\n  \"project_id\": \"secret-proj-crlf-c1\",\n  \"private_key_id\": \"kid-crlf-c1\"\n}"
		creds := bigqueryexporter.CredentialsConfig{JSON: configopaque.String(credsJSON)}
		credsCRLF := strings.ReplaceAll(credsJSON, "\n", "\r\n") + "\r\n"
		bearerCRLF := "Authorization: Bearer " + strings.Repeat("c", 1850) + "\r\n"
		payload := credsCRLF + strings.Repeat(bearerCRLF, 40) + "visible_after_crlf_evict\r\n"

		for _, step := range paritySteps {
			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(creds)
			writeChunks(t, &buf, payload, step)
			got := buf.String()
			for _, bad := range []string{"secret-proj-crlf-c1", "kid-crlf-c1", strings.Repeat("c", 16)} {
				if strings.Contains(got, bad) {
					t.Fatalf("step=%d CRLF eviction leaked %q", step, bad)
				}
			}
			if !strings.Contains(got, "visible_after_crlf_evict") {
				t.Fatalf("step=%d CRLF missing visible_after_crlf_evict", step)
			}
		}
	})

	t.Run("i177_c2_overlapping_registered_literals_across_eviction_boundary", func(t *testing.T) {
		t.Parallel()
		t.Run("overlap_with_leading_bearer_flood", func(t *testing.T) {
			litAB := "OVERLAP_LINE_A\nOVERLAP_LINE_B"
			litBC := "OVERLAP_LINE_B\nOVERLAP_LINE_C"
			padSec := strings.Repeat("p", 65000) + "\n" + strings.Repeat("q", 10)
			bearerLine := "Authorization: Bearer " + strings.Repeat("x", 1850) + "\n"
			payload := strings.Repeat(bearerLine, 35) + "OVERLAP_LINE_A\nOVERLAP_LINE_B\nOVERLAP_LINE_C\nvisible_after_overlap\n"

			directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, []string{litAB, litBC, padSec}, nil))
			for _, step := range paritySteps {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, litAB, litBC, padSec)
				writeChunks(t, &buf, payload, step)
				got := buf.String()
				for _, bad := range []string{"OVERLAP_LINE_A", "OVERLAP_LINE_B", "OVERLAP_LINE_C"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked %q in %q", step, bad, got)
					}
				}
				if got != directGot {
					t.Fatalf("step=%d mismatch:\ngot=%q\nwant=%q", step, got, directGot)
				}
			}
		})

		t.Run("overlap_large_A_B_crossing_64kib_before_C", func(t *testing.T) {
			lineA := "A_" + strings.Repeat("a", 35*1024)
			lineB := "B_" + strings.Repeat("b", 35*1024)
			lineC := "C_SECRET_AFTER_LARGE_OVERLAP"
			litAB := lineA + "\n" + lineB
			litBC := lineB + "\n" + lineC
			payload := lineA + "\n" + lineB + "\n" + lineC + "\nvisible_after_large_overlap\n"

			for _, step := range paritySteps {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, litAB, litBC)
				writeChunks(t, &buf, payload, step)
				got := buf.String()
				for _, bad := range []string{lineA[:32], lineB[:32], lineC} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked %q in %q", step, bad, got)
					}
				}
				if strings.Count(got, "[REDACTED]") != 1 || !strings.Contains(got, "visible_after_large_overlap") {
					t.Fatalf("step=%d unexpected collapsed markers or tail: %q", step, got)
				}
			}
		})
	})

	t.Run("i177_c3_single_line_over_64kib_ending_in_cred_brace", func(t *testing.T) {
		t.Parallel()
		credsJSON := "{\n  \"type\": \"service_account\",\n  \"project_id\": \"secret-proj-66kb-c3\",\n  \"private_key_id\": \"kid-66kb-c3\"\n}"
		creds := bigqueryexporter.CredentialsConfig{JSON: configopaque.String(credsJSON)}
		for _, tc := range []struct {
			name    string
			payload string
		}{
			{
				name: "66kb_pem_end_before_opening_brace",
				payload: "-----BEGIN PRIVATE KEY-----\n" +
					strings.Repeat("B", 66*1024) + "-----END PRIVATE KEY-----{\n" +
					credsJSON[2:] + "\nvisible_after_66kb_pem\n",
			},
			{
				name: "66kb_bearer_token_before_opening_brace",
				payload: "Authorization: Bearer " + strings.Repeat("T", 66*1024) + " {\n" +
					credsJSON[2:] + "\nvisible_after_66kb_bearer\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(creds)
					writeChunks(t, &buf, tc.payload, step)
					if buf.rawBytes > collectorMaxDiagBytes {
						t.Fatalf("step=%d rawBytes=%d > collectorMaxDiagBytes=%d", step, buf.rawBytes, collectorMaxDiagBytes)
					}
					got := buf.String()
					for _, bad := range []string{"secret-proj-66kb-c3", "kid-66kb-c3", "BBBBBBBB", "TTTTTTTT"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q", step, bad)
						}
					}
					if !strings.Contains(got, "visible_after_66kb_") {
						t.Fatalf("step=%d missing tail marker in %q", step, got)
					}
				}
			})
		}
	})

	t.Run("i177_c4_omitted_json_object_inside_wrapped_escaped_secret", func(t *testing.T) {
		t.Parallel()
		obj270K := `{"big_key":"` + strings.Repeat("z", 270*1024) + `"}`
		payload := "{\"msg\":\"{\\\"client_secret\\\":\\\"part1\n" +
			obj270K + "\n" +
			`FOLLOWING_LINE_INSIDE_SECRET\"}"}` + "\nvisible_after\n"

		for _, step := range paritySteps {
			var buf BoundedDiagBuffer
			writeChunks(t, &buf, payload, step)
			got := buf.String()
			for _, bad := range []string{"part1", "big_key", "FOLLOWING_LINE_INSIDE_SECRET", strings.Repeat("z", 32)} {
				if strings.Contains(got, bad) {
					t.Fatalf("step=%d leaked %q in %q", step, bad, got)
				}
			}
			if !strings.Contains(got, "[overlong diagnostic line omitted]") || !strings.Contains(got, "visible_after") {
				t.Fatalf("step=%d missing expected output markers in %q", step, got)
			}
		}
	})

	t.Run("i177_c5_and_s1_logfmt_punctuated_cred_ext_and_caller_go_line", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			payload   string
			wantExact string
			forbidden []string
		}{
			{
				name:      "c5_extra_prod_pem_colon_permission_denied",
				payload:   `msg="credentials: open /secret/key.json: permission denied" extra="prod.pem: permission denied" component=exporter` + "\n",
				forbidden: []string{"/secret/key.json", "prod.pem"},
			},
			{
				name:      "c5_extra_prod_key_json_comma_rotated",
				payload:   `msg="credentials: open /secret/key.json: permission denied" extra="prod-key.json, rotated" component=exporter` + "\n",
				forbidden: []string{"/secret/key.json", "prod-key.json"},
			},
			{
				name:      "c5_extra_sentence_period_key",
				payload:   `msg="credentials: open /secret/key.json: permission denied" extra="failed reading prod.key." component=exporter` + "\n",
				forbidden: []string{"/secret/key.json", "prod.key"},
			},
			{
				name:      "s1_caller_service_collector_go_42_preserved",
				payload:   `caller=service/collector.go:42 msg="credentials: open /secret/key.json: permission denied" component=exporter` + "\n",
				wantExact: `caller=service/collector.go:42 msg="credentials: open [REDACTED]: permission denied" component=exporter`,
				forbidden: []string{"/secret/key.json"},
			},
			{
				name:      "s1_quoted_caller_service_collector_go_42_preserved",
				payload:   `caller="service/collector.go:42" msg="credentials: open /secret/key.json: permission denied" component=exporter` + "\n",
				wantExact: `caller="service/collector.go:42" msg="credentials: open [REDACTED]: permission denied" component=exporter`,
				forbidden: []string{"/secret/key.json"},
			},
			{
				name:      "s1_negative_control_caller_secret_key_json_rejected",
				payload:   `caller=/secret/key.json msg="credentials: open /secret/key2.json: permission denied" component=exporter` + "\n",
				wantExact: `caller=[REDACTED] msg="credentials: open [REDACTED]: permission denied" component=exporter`,
				forbidden: []string{"/secret/key.json", "/secret/key2.json"},
			},
			{
				name:      "s1_negative_control_caller_creds_after_msg_redacted",
				payload:   `msg="credentials: open /secret/key2.json: permission denied" caller=dir/creds.json component=exporter` + "\n",
				wantExact: `msg="credentials: open [REDACTED]: permission denied" caller=[REDACTED] component=exporter`,
				forbidden: []string{"/secret/key2.json", "dir/creds.json"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
				if tc.wantExact != "" && directGot != tc.wantExact {
					t.Fatalf("direct = %q, want %q", directGot, tc.wantExact)
				}
				for _, bad := range tc.forbidden {
					if strings.Contains(directGot, bad) {
						t.Fatalf("direct leaked %q in %q", bad, directGot)
					}
				}
				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					writeChunks(t, &buf, tc.payload, step)
					got := buf.String()
					if tc.wantExact != "" && got != tc.wantExact {
						t.Fatalf("stream(step=%d) = %q, want %q", step, got, tc.wantExact)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(got, bad) {
							t.Fatalf("stream(step=%d) leaked %q in %q", step, bad, got)
						}
					}
				}
			})
		}
	})

	t.Run("i177_s2_escaped_secret_inside_truncated_closed_logfmt_msg", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			payload   string
			wantExact string
		}{
			{
				name:      "single_line_truncated_json_in_logfmt_msg",
				payload:   "level=error msg=\"{\\\"client_secret\\\":\\\"super_secret_trunc\" component=exporter\nnext_visible_record=ok\n",
				wantExact: "level=error msg=\"{\\\"client_secret\\\":\\\"[REDACTED]\" component=exporter\nnext_visible_record=ok",
			},
			{
				name:      "multiline_truncated_json_in_logfmt_msg",
				payload:   "level=error msg=\"{\\\"client_secret\\\":\\\"part1_trunc\npart2_trunc\" component=\"bq exporter\"\nnext_visible_record=ok\n",
				wantExact: "level=error msg=\"{\\\"client_secret\\\":\\\"[REDACTED]\" component=\"bq exporter\"\nnext_visible_record=ok",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
				if directGot != tc.wantExact {
					t.Fatalf("direct = %q, want %q", directGot, tc.wantExact)
				}
				for _, step := range paritySteps {
					var buf BoundedDiagBuffer
					writeChunks(t, &buf, tc.payload, step)
					if got := buf.String(); got != tc.wantExact {
						t.Fatalf("stream(step=%d) = %q, want %q", step, got, tc.wantExact)
					}
				}
			})
		}
	})

	t.Run("i177_s3_overlong_multiline_literal_short_write_alloc_budget", func(t *testing.T) {
		overlongSec := strings.Repeat("S", 40*1024) + "\n" + strings.Repeat("T", 40*1024) + "_END_TOKEN"
		fillLine := "Authorization: Bearer " + strings.Repeat("a", 1850) + "\n"
		shortChunk := []byte(strings.Repeat("2026-11-27T00:00:00Z info status=ok worker=01 dataset=otel_logs padding=0000000000000000000000000000000000\n", 40))

		runShortWriteTrial := func(secrets ...string) float64 {
			const writesPerTrial = 16
			var b BoundedDiagBuffer
			b.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			for range 40 {
				if _, err := b.Write([]byte(fillLine)); err != nil {
					t.Fatalf("prefill Write: %v", err)
				}
			}
			if _, err := b.Write(shortChunk); err != nil {
				t.Fatalf("warmup Write: %v", err)
			}
			bytesPerWrite, err := func() (float64, error) {
				defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
				runtime.GC()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				for range writesPerTrial {
					if _, err := b.Write(shortChunk); err != nil {
						return 0, err
					}
				}
				runtime.ReadMemStats(&after)
				return float64(after.TotalAlloc-before.TotalAlloc) / float64(writesPerTrial), nil
			}()
			if err != nil {
				t.Fatalf("Write: %v", err)
			}
			return bytesPerWrite
		}

		const trials = 5
		type allocPair struct {
			baseline float64
			overlong float64
			diff     float64
		}
		pairs := make([]allocPair, trials)
		for trial := range trials {
			bAlloc := runShortWriteTrial()
			oAlloc := runShortWriteTrial(overlongSec)
			pairs[trial] = allocPair{
				baseline: bAlloc,
				overlong: oAlloc,
				diff:     oAlloc - bAlloc,
			}
		}
		slices.SortFunc(pairs, func(a, b allocPair) int {
			return cmp.Compare(a.diff, b.diff)
		})
		med := pairs[len(pairs)/2]
		baselineAlloc, allocPerWrite, overhead := med.baseline, med.overlong, med.diff
		t.Logf("i177_s3 4KiB write alloc with 80KiB multiline secret: %.0f bytes/write (baseline=%.0f overhead=%.0f)", allocPerWrite, baselineAlloc, overhead)
		if overhead > 64*1024 {
			t.Fatalf("allocation overhead during eviction with >64KiB multiline secret: %.0f bytes/write (baseline=%.0f total=%.0f want overhead <= 65536)", overhead, baselineAlloc, allocPerWrite)
		}
		if allocPerWrite > 1024*1024 {
			t.Fatalf("allocation blowup during eviction with >64KiB multiline secret: %.0f bytes/write (want <= 1048576)", allocPerWrite)
		}
		var verifyBuf BoundedDiagBuffer
		verifyBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, overlongSec)
		for range 40 {
			if _, err := verifyBuf.Write([]byte(fillLine)); err != nil {
				t.Fatalf("verifyBuf prefill Write: %v", err)
			}
		}
		for range 4 {
			if _, err := verifyBuf.Write(shortChunk); err != nil {
				t.Fatalf("verifyBuf short Write: %v", err)
			}
		}
		if _, err := verifyBuf.Write([]byte(overlongSec + "\nvisible_end\n")); err != nil {
			t.Fatalf("secret Write: %v", err)
		}
		got := verifyBuf.String()
		if strings.Contains(got, "_END_TOKEN") || !strings.Contains(got, "visible_end") {
			t.Fatalf("failed to redact >64KiB multiline secret or lost tail: len=%d", len(got))
		}
	})

	t.Run("i177_c2_1_partial_unsupported_credentials_type", func(t *testing.T) {
		t.Parallel()
		t.Run("partial_write_after_escaped_quote_masked_and_resumed", func(t *testing.T) {
			part1 := `unsupported credentials type "SECRET_UNSUPPORTED_PREFIX\"`
			part2 := `SECRET_UNSUPPORTED_SUFFIX" trailing_visible` + "\n"
			for _, step := range paritySteps {
				var buf BoundedDiagBuffer
				writeChunks(t, &buf, part1, step)
				mid := buf.String()
				if strings.Contains(mid, "SECRET_UNSUPPORTED_PREFIX") || !strings.Contains(mid, "[REDACTED]") {
					t.Fatalf("step=%d partial write leaked type prefix: %q", step, mid)
				}
				writeChunks(t, &buf, part2, step)
				full := buf.String()
				want := `unsupported credentials type "[REDACTED]" trailing_visible`
				if full != want {
					t.Fatalf("step=%d completed write = %q, want %q", step, full, want)
				}
			}
		})

		t.Run("newline_after_escaped_quote_stays_masked_through_next_line", func(t *testing.T) {
			payload := "unsupported credentials type \"SECRET_TYPE_L1\\\"\nSECRET_TYPE_L2\" visible_after_type\n"
			directGot := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, nil, nil))
			if strings.Contains(directGot, "SECRET_TYPE_L1") || strings.Contains(directGot, "SECRET_TYPE_L2") || !strings.Contains(directGot, "visible_after_type") {
				t.Fatalf("direct unexpected: %q", directGot)
			}
			for _, step := range paritySteps {
				var buf BoundedDiagBuffer
				writeChunks(t, &buf, payload, step)
				got := buf.String()
				if got != directGot {
					t.Fatalf("step=%d got %q, want %q", step, got, directGot)
				}
			}
		})
	})

	t.Run("i177_c2_4_writeDiagBoundaryChunks_grid_alignment", func(t *testing.T) {
		t.Parallel()
		assertAlignedGrid := func(t *testing.T, payload string, step, wantCut int) {
			t.Helper()
			var boundaries []int
			var reassembled strings.Builder
			off := 0
			writeDiagBoundaryChunksWithWriter(t, func(p []byte) (int, error) {
				off += len(p)
				boundaries = append(boundaries, off)
				reassembled.Write(p)
				return len(p), nil
			}, payload, step)
			if reassembled.String() != payload {
				t.Fatalf("reassembled len=%d != payload len=%d", reassembled.Len(), len(payload))
			}
			sawWantCut := false
			for i, b := range boundaries {
				if i < len(boundaries)-1 && b%step != 0 {
					t.Fatalf("step=%d non-grid boundary %d at chunk %d", step, b, i)
				}
				if b == wantCut {
					sawWantCut = true
				}
			}
			if !sawWantCut {
				t.Fatalf("step=%d missing expected grid boundary at offset %d", step, wantCut)
			}
		}

		// Exact credentials_config_json_only_pem_boundary_all_chunks shape: step=7 must cut at byte 9023 inside closing PEM delimiter.
		credsJSON := "{\n  \"project_id\": \"LEAKED_PROJ_ID_S23_EVICT_BOUNDARY\",\n  \"type\": \"service_account\",\n  \"client_id\": \"1234567890\"\n}"
		var pemPB strings.Builder
		pemPB.WriteString("-----BEGIN PRIVATE KEY-----\n")
		pemPB.WriteString(strings.Repeat("A", 4065) + "\n")
		pemPB.WriteString(strings.Repeat("B", 4925) + "-----END PRIVATE KEY-----{\n")
		pemPB.WriteString(credsJSON[2:] + "\n")
		for range 58 {
			pemPB.WriteString(strings.Repeat("P", 999) + "\n")
		}
		pemPB.WriteString("visible_after_creds_json_pem\n")
		assertAlignedGrid(t, pemPB.String(), 7, 9023)

		// Backslash-quote cut at byte 276500 (39500 * 7) following long filler run.
		escPB := `{"msg":"{\"secret\":\"` + strings.Repeat("Z", 276477) + `\"}"}` + "\n"
		if escPB[276499] != '\\' || escPB[276500] != '"' {
			t.Fatalf("unexpected fixture bytes around 276500: %q", escPB[276498:276502])
		}
		assertAlignedGrid(t, escPB, 7, 276500)
	})

	t.Run("i177_s2_review_followups", func(t *testing.T) {
		t.Parallel()
		bearerFillLine := "Authorization: Bearer " + strings.Repeat("a", 1850) + "\n"

		t.Run("1_evict_match_dirty_preserved", func(t *testing.T) {
			t.Run("1b_curStart_gt_zero_preserves_dirty", func(t *testing.T) {
				var buf BoundedDiagBuffer
				seg1P1 := strings.Repeat("S1A_", 600)
				seg1P2 := strings.Repeat("S1B_", 600)
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "SEG0_PART1\nSEG0_PART2", seg1P1+"\n"+seg1P2)
				mustWrite := func(s string) {
					t.Helper()
					if _, err := buf.Write([]byte(s)); err != nil {
						t.Fatalf("Write failed: %v", err)
					}
				}
				mustWrite("Bearer INLINE_TOK_0 SEG0_PART1\n")
				mustWrite("SEG0_PART2\n")
				mustWrite(strings.Repeat("O", 260*1024) + "\n")
				// Keep b.retained near collectorMaxDiagBytes (~62.0 KiB) while rawBytes stays under eviction hysteresis,
				// so seg1P1\nseg1P2 overflows b.retained (curStart > 0) and then bearerFillLines push seg0 eviction.
				mustWrite(strings.Repeat("2026-11-27T00:00:00Z info filler=seg1_pad_line_00000000000000000000\n", 850))
				mustWrite(seg1P1 + "\n")
				mustWrite(seg1P2 + "\n")
				mustWrite(strings.Repeat(bearerFillLine, 12) + "visible_1b_end\n")
				got := buf.String()
				for _, bad := range []string{"INLINE_TOK_0", "SEG0_PART1", "SEG0_PART2", seg1P1, seg1P2} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked %q in output (len=%d)", bad, len(got))
					}
				}
				if !strings.Contains(got, "visible_1b_end") {
					t.Fatalf("missing visible_1b_end in tail %q", got[max(0, len(got)-200):])
				}
			})

			t.Run("1a_normalized_scanTarget_and_cross_segment", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "LATE_SEG0_1\nLATE_SEG0_2", "SEG1_CROSS_1\nSEG1_CROSS_2")
				payload := strings.Repeat(bearerFillLine, 12) +
					"LATE_SEG0_1\nLATE_SEG0_2\n" +
					strings.Repeat(bearerFillLine, 40) +
					strings.Repeat("Q", 260*1024) + "\n" +
					"SEG1_CROSS_1\nSEG1_CROSS_2\n" +
					strings.Repeat(bearerFillLine, 40) +
					"visible_1a_end\n"
				writeDiagBoundaryChunks(t, &buf, payload, 4096)
				got := buf.String()
				for _, bad := range []string{"LATE_SEG0_1", "LATE_SEG0_2", "SEG1_CROSS_1", "SEG1_CROSS_2"} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked %q", bad)
					}
				}
				if !strings.Contains(got, "visible_1a_end") {
					t.Fatalf("missing visible_1a_end in tail %q", got[max(0, len(got)-200):])
				}
			})
		})

		t.Run("2_apply_extra_spans_preserved_tail", func(t *testing.T) {
			t.Run("overlap_preserved_clean_shorter_than_raw", func(t *testing.T) {
				var buf BoundedDiagBuffer
				sharedTail := "SHARED_TAIL_" + strings.Repeat("Z", 350)
				cSecret := strings.Repeat("C", 1000)
				buf.SetCredentialRedactions(
					bigqueryexporter.CredentialsConfig{},
					"A_LINE\nSHARED_HEAD",
					"SHARED_HEAD "+sharedTail+"\n"+cSecret,
				)
				fillerBefore := strings.Repeat(bearerFillLine, 37)
				for _, s := range []string{fillerBefore, "A_LINE\n", "SHARED_HEAD " + sharedTail + "\n"} {
					if _, err := buf.Write([]byte(s)); err != nil {
						t.Fatalf("Write failed: %v", err)
					}
				}
				if _, err := buf.Write([]byte(cSecret + "\nvisible_after_2a\n")); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
				got := buf.String()
				for _, bad := range []string{"A_LINE", "SHARED_HEAD", "SHARED_TAIL_", cSecret} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked %q in %q", bad, got)
					}
				}
				if !strings.Contains(got, "visible_after_2a") {
					t.Fatalf("missing visible_after_2a in %q", got)
				}
			})

			t.Run("trimmed_tail_structural_bearer_overlap", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "Bearer INLINE_TOK PART_A_AFTER\nPART_B_NEXT_LINE")
				longLine := "Authorization: Bearer " + strings.Repeat("a", 64*1024+500) + " Bearer INLINE_TOK PART_A_AFTER\n"
				if _, err := buf.Write([]byte(longLine)); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
				if _, err := buf.Write([]byte("PART_B_NEXT_LINE\n")); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
				if _, err := buf.Write([]byte(strings.Repeat("2026-11-27T00:00:00Z info pad_2b=00000000000000000000000000000000\n", 70) + "visible_2b\n")); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
				got := buf.String()
				for _, bad := range []string{"INLINE_TOK", "PART_A_AFTER", "PART_B_NEXT_LINE"} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked %q in %q", bad, got)
					}
				}
				if !strings.Contains(got, "Authorization: Bearer [REDACTED]") || !strings.Contains(got, "visible_2b") {
					t.Fatalf("unexpected output: %q", got)
				}
			})
		})

		t.Run("3_overlong_cross_omitted_redactions", func(t *testing.T) {
			steps := []int{0, 7, 4096}
			t.Run("3a_multiline_short_suffix_and_pending", func(t *testing.T) {
				over := strings.Repeat("S", 260*1024)
				secTerm := over + "\nSECRET_SHORT_1\nSECRET_SHORT_2"
				secPend := over + "\nSECRET_SHORT_1\nSECRET_SHORT_2_PEND"
				payloadTerm := over + "\nSECRET_SHORT_1\nSECRET_SHORT_2\nvisible_3a\n"
				payloadPend := over + "\nSECRET_SHORT_1\nSECRET_SHORT_2_PEND"
				for _, step := range steps {
					var b1 BoundedDiagBuffer
					b1.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secTerm)
					writeDiagBoundaryChunks(t, &b1, payloadTerm, step)
					got1 := b1.String()
					for _, bad := range []string{"SECRET_SHORT_1", "SECRET_SHORT_2"} {
						if strings.Contains(got1, bad) {
							t.Fatalf("term step=%d leaked %q in %q", step, bad, got1)
						}
					}
					if !strings.Contains(got1, "visible_3a") {
						t.Fatalf("term step=%d missing visible_3a in %q", step, got1)
					}

					var b2 BoundedDiagBuffer
					b2.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secPend)
					writeDiagBoundaryChunks(t, &b2, payloadPend, step)
					got2 := b2.String()
					for _, bad := range []string{"SECRET_SHORT_1", "SECRET_SHORT_2_PEND"} {
						if strings.Contains(got2, bad) {
							t.Fatalf("pend step=%d leaked %q in %q", step, bad, got2)
						}
					}
				}
			})

			t.Run("3b_overlong1_short_overlong2", func(t *testing.T) {
				over1 := strings.Repeat("A", 260*1024)
				over2 := strings.Repeat("B", 260*1024)
				sec := over1 + "\nSHORT_MID_3B\n" + over2
				payload := "pre_3b\n" + sec + "\npost_3b\n"
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "SHORT_MID_3B") {
						t.Fatalf("step=%d leaked SHORT_MID_3B in %q", step, got)
					}
					if strings.Count(got, "[overlong diagnostic line omitted]") != 2 {
						t.Fatalf("step=%d omitted count != 2 in %q", step, got)
					}
					if !strings.Contains(got, "pre_3b") || !strings.Contains(got, "post_3b") {
						t.Fatalf("step=%d lost boundary lines in %q", step, got)
					}
				}
			})

			t.Run("3c_kFirst_gt_1_evicted_segRaws", func(t *testing.T) {
				sec := "CR_H0\nCR_H1\n" + strings.Repeat("M", 256*1024+64) + "\nCR_T0"
				filler := strings.Repeat(bearerFillLine, 42)
				payload := filler + "CR_H0\nCR_H1\n" + strings.Repeat("M", 256*1024+64) + "\nCR_T0 trailing_3c\n"
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"CR_H0", "CR_H1", "CR_T0"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "trailing_3c") {
						t.Fatalf("step=%d missing trailing_3c in tail %q", step, got[max(0, len(got)-200):])
					}
				}
			})

			t.Run("3d_short_multiline_touching_omitted", func(t *testing.T) {
				sec := "SHORT_OMIT_A\nSHORT_OMIT_B"
				payloadSuffix := strings.Repeat("x", 260*1024) + " SHORT_OMIT_A\nSHORT_OMIT_B visible_3d_suffix\n"
				payloadPrefix := "visible_3d_pre SHORT_OMIT_A\nSHORT_OMIT_B " + strings.Repeat("y", 260*1024) + "\nvisible_3d_post\n"
				for _, step := range steps {
					var b1 BoundedDiagBuffer
					b1.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &b1, payloadSuffix, step)
					got1 := b1.String()
					if strings.Contains(got1, "SHORT_OMIT_A") || strings.Contains(got1, "SHORT_OMIT_B") || !strings.Contains(got1, "visible_3d_suffix") {
						t.Fatalf("suffix step=%d unexpected output: %q", step, got1)
					}

					var b2 BoundedDiagBuffer
					b2.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &b2, payloadPrefix, step)
					got2 := b2.String()
					if strings.Contains(got2, "SHORT_OMIT_A") || strings.Contains(got2, "SHORT_OMIT_B") ||
						!strings.Contains(got2, "visible_3d_pre") || !strings.Contains(got2, "visible_3d_post") {
						t.Fatalf("prefix step=%d unexpected output: %q", step, got2)
					}
				}
			})
		})

		t.Run("4_repeated_trim_at_65536", func(t *testing.T) {
			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "LINE1_SECRET_TAIL\nLINE2_COMPLETE")
			if _, err := buf.Write([]byte("Authorization: Bearer " + strings.Repeat("P", 140*1024) + " LINE1_SECRET_TAIL\n")); err != nil {
				t.Fatalf("Write1 failed: %v", err)
			}
			if _, err := buf.Write([]byte("LINE2_COMPLETE tail_4\n")); err != nil {
				t.Fatalf("Write2 failed: %v", err)
			}
			if _, err := buf.Write([]byte(strings.Repeat(bearerFillLine, 4))); err != nil {
				t.Fatalf("Write3 failed: %v", err)
			}
			got := buf.String()
			for _, bad := range []string{"LINE1_SECRET_TAIL", "LINE2_COMPLETE"} {
				if strings.Contains(got, bad) {
					t.Fatalf("leaked %q in %q", bad, got)
				}
			}
			if !strings.Contains(got, "tail_4") {
				t.Fatalf("missing tail_4 in %q", got)
			}
		})

		t.Run("5_materialize_outStr_ne_rebuiltStr_preserved", func(t *testing.T) {
			for _, tc := range []struct {
				name          string
				crossLine     string
				visibleMarker string
				forbidden     []string
			}{
				{
					name:          "same_line_count_preserved_overlap",
					crossLine:     "\"client_secret\":\n\"VAL_SPLIT_5A\"\n",
					visibleMarker: "visible_5a",
					forbidden:     []string{"VAL_SPLIT_5A", "SEC5_A1", "SEC5_A2", "SEC5_B1", "SEC5_B2"},
				},
				{
					name:          "collapsed_newline_meta_mismatch_fallback",
					crossLine:     "\"client_secret\":\n\"VAL_NL_1\nVAL_NL_2\"\n",
					visibleMarker: "visible_5b",
					forbidden:     []string{"VAL_NL_1", "VAL_NL_2", "SEC5_A1", "SEC5_A2", "SEC5_B1", "SEC5_B2"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					sec5B1 := "SEC5_B1_" + strings.Repeat("Z", 350)
					sec5B2 := strings.Repeat("B", 1000)
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "SEC5_A1\nSEC5_A2", sec5B1+"\n"+sec5B2)
					filler := strings.Repeat(bearerFillLine, 37)
					if _, err := buf.Write([]byte(filler + tc.crossLine + "SEC5_A1\nSEC5_A2 vis_b1_5 " + sec5B1 + "\n")); err != nil {
						t.Fatalf("Write1 failed: %v", err)
					}
					if _, err := buf.Write([]byte(sec5B2 + "\n" + tc.visibleMarker + "\n")); err != nil {
						t.Fatalf("Write2 failed: %v", err)
					}
					got := buf.String()
					for _, bad := range append(slices.Clone(tc.forbidden), sec5B1, sec5B2) {
						if strings.Contains(got, bad) {
							t.Fatalf("leaked %q in %q", bad, got)
						}
					}
					if !strings.Contains(got, "vis_b1_5") || !strings.Contains(got, tc.visibleMarker) {
						t.Fatalf("missing expected visible markers in tail %q", got[max(0, len(got)-200):])
					}
				})
			}
		})

		t.Run("6_disallowed_ext_delimiters_and_caller", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				payload   string
				wantExact string
				forbidden []string
			}{
				{
					name:      "caller_creds_json_slash_go_rejected",
					payload:   `caller=creds.json/collector.go:42 msg="credentials: open /secret/k.json: permission denied" component=exporter` + "\n",
					wantExact: `caller=[REDACTED] msg="credentials: open [REDACTED]: permission denied" component=exporter`,
					forbidden: []string{"/secret/k.json", "creds.json/collector.go:42"},
				},
				{
					name:      "caller_creds_json_slash_go_after_msg_redacted",
					payload:   `msg="credentials: open /secret/k.json: permission denied" caller=creds.json/collector.go:42 component=exporter` + "\n",
					wantExact: `msg="credentials: open [REDACTED]: permission denied" caller=[REDACTED] component=exporter`,
					forbidden: []string{"/secret/k.json", "creds.json/collector.go:42"},
				},
				{
					name:      "caller_private_sa_pem_slash_go_rejected",
					payload:   `caller=private_sa.pem/collector.go:99 msg="credentials: open /secret/k.json: permission denied" component=exporter` + "\n",
					wantExact: `caller=[REDACTED] msg="credentials: open [REDACTED]: permission denied" component=exporter`,
					forbidden: []string{"/secret/k.json", "private_sa.pem/collector.go:99"},
				},
				{
					name:      "caller_private_sa_pem_slash_go_after_msg_redacted",
					payload:   `msg="credentials: open /secret/k.json: permission denied" caller=private_sa.pem/collector.go:99 component=exporter` + "\n",
					wantExact: `msg="credentials: open [REDACTED]: permission denied" caller=[REDACTED] component=exporter`,
					forbidden: []string{"/secret/k.json", "private_sa.pem/collector.go:99"},
				},
				{
					name:      "caller_top_secret_slash_go_rejected",
					payload:   `caller=top.secret/collector.go:7 msg="credentials: open /secret/k.json: permission denied" component=exporter` + "\n",
					wantExact: `caller=[REDACTED] msg="credentials: open [REDACTED]: permission denied" component=exporter`,
					forbidden: []string{"/secret/k.json", "top.secret/collector.go:7"},
				},
				{
					name:      "caller_top_secret_slash_go_after_msg_redacted",
					payload:   `msg="credentials: open /secret/k.json: permission denied" caller=top.secret/collector.go:7 component=exporter` + "\n",
					wantExact: `msg="credentials: open [REDACTED]: permission denied" caller=[REDACTED] component=exporter`,
					forbidden: []string{"/secret/k.json", "top.secret/collector.go:7"},
				},
				{
					name:      "extra_pem_query_rejected",
					payload:   `msg="credentials: open /secret/k.json: permission denied" extra=prod.pem?token=RAW_SECRET component=exporter` + "\n",
					wantExact: `msg="credentials: open [REDACTED]: permission denied" extra=[REDACTED] component=exporter`,
					forbidden: []string{"/secret/k.json", "prod.pem", "RAW_SECRET"},
				},
				{
					name:      "extra_json_fragment_rejected",
					payload:   `msg="credentials: open /secret/k.json: permission denied" extra="prod.json#secret_anchor" component=exporter` + "\n",
					wantExact: `msg="credentials: open [REDACTED]: permission denied" extra="[REDACTED]" component=exporter`,
					forbidden: []string{"/secret/k.json", "prod.json#secret_anchor"},
				},
				{
					name:      "extra_key_amp_rejected",
					payload:   `msg="credentials: open /secret/k.json: permission denied" extra=prod.key&v=1 component=exporter` + "\n",
					wantExact: `msg="credentials: open [REDACTED]: permission denied" extra=[REDACTED] component=exporter`,
					forbidden: []string{"/secret/k.json", "prod.key&v=1"},
				},
				{
					name:      "positive_control_caller_service_collector_go_preserved",
					payload:   `caller=service/collector.go:42 msg="credentials: open /secret/k.json: permission denied" component=exporter` + "\n",
					wantExact: `caller=service/collector.go:42 msg="credentials: open [REDACTED]: permission denied" component=exporter`,
					forbidden: []string{"/secret/k.json"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil))
					if tc.wantExact != "" && direct != tc.wantExact {
						t.Fatalf("direct = %q, want %q", direct, tc.wantExact)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("direct leaked %q in %q", bad, direct)
						}
					}
					for _, step := range paritySteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						got := buf.String()
						if tc.wantExact != "" && got != tc.wantExact {
							t.Fatalf("step=%d got %q, want %q", step, got, tc.wantExact)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
					}
				})
			}
		})

		t.Run("8_json_envelope_escaped_quote_a_eq_b", func(t *testing.T) {
			payload := "{\"log\":\"{\\\"client_secret\\\":\\\"SECRET_PART_1\nMID\" a=b\nSECRET_PART_2_LEAK\\\"}\"}\nvisible_after_f8\n"
			check := func(tag, got string) {
				t.Helper()
				for _, bad := range []string{"SECRET_PART_1", "MID", "a=b", "SECRET_PART_2_LEAK"} {
					if strings.Contains(got, bad) {
						t.Fatalf("%s leaked %q in %q", tag, bad, got)
					}
				}
				if !strings.Contains(got, "visible_after_f8") {
					t.Fatalf("%s lost visible_after_f8 in %q", tag, got)
				}
			}
			check("direct", strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, nil, nil)))
			for _, step := range paritySteps {
				var buf BoundedDiagBuffer
				writeChunks(t, &buf, payload, step)
				check(fmt.Sprintf("step=%d", step), buf.String())
			}
		})

		t.Run("9_overlong_quote_tracker_pending_bare_close_newline", func(t *testing.T) {
			var trNL overlongQuotedSecretTracker
			trNL.feed([]byte(`{"msg":"{\"client_secret\":\"AAAA" x "access_token":"`))
			if !trNL.plainOpen || !trNL.escapedOpen || trNL.pendingBareCloseCheck != 2 {
				t.Fatalf("unexpected initial tracker state: plain=%v escaped=%v pendingBare=%d", trNL.plainOpen, trNL.escapedOpen, trNL.pendingBareCloseCheck)
			}
			trNL.feed([]byte("BBBB\n\"}"))
			if trNL.quote() != diagOpenQuoteNone {
				t.Fatalf("expected quote cleared after newline+close, got %v", trNL.quote())
			}

			var trSame overlongQuotedSecretTracker
			trSame.feed([]byte(`{"msg":"{\"client_secret\":\"AAAA" x "access_token":"`))
			trSame.feed([]byte(`BBBB"}`))
			if trSame.quote() != diagOpenQuoteEscaped {
				t.Fatalf("same-line bare quote should keep escaped open, got %v", trSame.quote())
			}
		})

	})

	t.Run("i177_s3_review_followups", func(t *testing.T) {
		t.Parallel()
		bearerFillLine := "Authorization: Bearer " + strings.Repeat("a", 1850) + "\n"

		t.Run("1_preserved_tail_ambiguous_lastindex_and_trimmed_unaligned", func(t *testing.T) {
			t.Run("1a_ambiguous_literal_in_raw", func(t *testing.T) {
				ent := diagRawLineEntry{
					rawLine:          "S1 VISIBLE_KEY S2 VISIBLE_KEY S2 end",
					cleanLine:        "[REDACTED] VISIBLE_KEY [REDACTED] end",
					overlapPreserved: true,
				}
				gotUnit := applyExtraSpansToPreservedTail(ent, []diagSpan{{
					start: 0,
					end:   len("S1 VISIBLE_KEY"),
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				}})
				for _, bad := range []string{"VISIBLE_KEY", "S1", "S2"} {
					if strings.Contains(gotUnit, bad) {
						t.Fatalf("unit ambiguous tail leaked %q in %q", bad, gotUnit)
					}
				}

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(
					bigqueryexporter.CredentialsConfig{},
					"LINE1\nS1",
					"S2 VISIBLE_KEY S2",
					"S1 VISIBLE_KEY S2 VISIBLE_KEY S2\nLINE_B",
				)
				filler := strings.Repeat(bearerFillLine, 37)
				for _, chunk := range []string{filler, "LINE1\n", "S1 VISIBLE_KEY S2 VISIBLE_KEY S2\n", "LINE_B\nvisible_1a_end\n"} {
					if _, err := buf.Write([]byte(chunk)); err != nil {
						t.Fatalf("Write failed: %v", err)
					}
				}
				got := buf.String()
				for _, bad := range []string{"LINE1", "S1", "VISIBLE_KEY", "S2", "LINE_B"} {
					if strings.Contains(got, bad) {
						t.Fatalf("stream leaked %q in %q", bad, got)
					}
				}
				if !strings.Contains(got, "visible_1a_end") {
					t.Fatalf("missing visible_1a_end in %q", got)
				}
			})

			t.Run("1b_trimmed_tail_cutting_into_600x_step_7", func(t *testing.T) {
				ent := diagRawLineEntry{
					rawLine:     strings.Repeat("x", 400) + " TOKEN",
					cleanLine:   strings.Repeat("x", 600) + " [REDACTED]",
					trimmedTail: true,
				}
				gotUnit := applyExtraSpansToPreservedTail(ent, []diagSpan{{
					start: 0,
					end:   400 + len(" TOKEN"),
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				}})
				if strings.Contains(gotUnit, "x") || strings.Contains(gotUnit, "TOKEN") {
					t.Fatalf("trimmed unaligned unit leaked in %q", gotUnit)
				}

				x500 := strings.Repeat("x", 500)
				x600 := strings.Repeat("x", 600)
				bTok := strings.Repeat("b", 65000)
				sec := x500 + " Bearer " + bTok + "\nNEXT_600X"
				payload := "Bearer " + strings.Repeat("a", 4600) + " " + x600 + " Bearer " + bTok + "\nNEXT_600X\nvisible_1b_600x\n"
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
				writeDiagBoundaryChunks(t, &buf, payload, 7)
				got := buf.String()
				for _, bad := range []string{"xxxx", "bbbb", "NEXT_600X"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=7 leaked %q in %q", bad, got)
					}
				}
				if !strings.Contains(got, "visible_1b_600x") {
					t.Fatalf("step=7 missing visible_1b_600x in %q", got)
				}
			})
		})

		t.Run("2_cross_omitted_fail_closed_short_bridged_and_unaligned", func(t *testing.T) {
			steps := []int{0, 1, 7, 4096}
			over260 := strings.Repeat("M", 260*1024)

			t.Run("2a_boundary_inline_redacted_no_leak", func(t *testing.T) {
				for _, tc := range []struct {
					name      string
					secret    string
					payload   string
					forbidden []string
					wantVis   string
				}{
					{
						name:      "kFirst_eq_1_bearer_suffix_h0",
						secret:    "TOK_H0 SUFFIX_H0\n" + over260 + "\nTAIL_H0",
						payload:   "pre_2a\nBearer TOK_H0 SUFFIX_H0\n" + over260 + "\nTAIL_H0 visible_2a_1\n",
						forbidden: []string{"TOK_H0", "SUFFIX_H0", "TAIL_H0"},
						wantVis:   "visible_2a_1",
					},
					{
						name:      "kFirst_gt_1_bearer_suffix_h0",
						secret:    "TOK_H0 SUFFIX_H0\nMID_H0\n" + over260 + "\nTAIL_H0",
						payload:   "pre_2a\nBearer TOK_H0 SUFFIX_H0\nMID_H0\n" + over260 + "\nTAIL_H0 visible_2a_2\n",
						forbidden: []string{"TOK_H0", "SUFFIX_H0", "MID_H0", "TAIL_H0"},
						wantVis:   "visible_2a_2",
					},
					{
						name:      "partial_last_prefix_t0_bearer",
						secret:    over260 + "\nPREFIX_T0 Bearer TOK_T0",
						payload:   over260 + "\nPREFIX_T0 Bearer TOK_T0\nvisible_2a_3\n",
						forbidden: []string{"PREFIX_T0", "TOK_T0"},
						wantVis:   "visible_2a_3",
					},
					{
						name:      "pending_tail_prefix_t0_bearer",
						secret:    over260 + "\nPREFIX_T0 Bearer TOK_T0",
						payload:   over260 + "\nPREFIX_T0 Bearer TOK_T0",
						forbidden: []string{"PREFIX_T0", "TOK_T0"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						for _, step := range diagParityChunkSteps(len(tc.payload), steps) {
							var buf BoundedDiagBuffer
							buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secret)
							writeDiagBoundaryChunks(t, &buf, tc.payload, step)
							got := buf.String()
							for _, bad := range tc.forbidden {
								if strings.Contains(got, bad) {
									t.Fatalf("step=%d leaked %q in %q", step, bad, got)
								}
							}
							if tc.wantVis != "" && !strings.Contains(got, tc.wantVis) {
								t.Fatalf("step=%d missing %q in %q", step, tc.wantVis, got)
							}
						}
					})
				}
			})

			t.Run("2b_short_3line_secret_bridging_two_omitted", func(t *testing.T) {
				sec := "SEC_A\nSEC_B\nSEC_C"
				payload := strings.Repeat("x", 260*1024) + " SEC_A\nSEC_B\nSEC_C " + strings.Repeat("y", 260*1024) + "\nvisible_2b_bridge\n"
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"SEC_A", "SEC_B", "SEC_C"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_2b_bridge") {
						t.Fatalf("step=%d missing visible_2b_bridge in %q", step, got)
					}
				}
			})

			t.Run("2c_front_evicted_and_trimmedTail_segRaws_nextSeg", func(t *testing.T) {
				t.Run("front_evicted_segRaws_nextSeg", func(t *testing.T) {
					sec := over260 + "\nCR_TAIL_PREFIX"
					payload := over260 + "\nCR_TAIL_PREFIX\n" + strings.Repeat(bearerFillLine, 42) + "visible_2c_evicted\n"
					for _, step := range diagParityChunkSteps(len(payload), steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
						writeDiagBoundaryChunks(t, &buf, payload, step)
						got := buf.String()
						if strings.Contains(got, "CR_TAIL_PREFIX") {
							t.Fatalf("step=%d leaked CR_TAIL_PREFIX in %q", step, got)
						}
						if !strings.Contains(got, "visible_2c_evicted") {
							t.Fatalf("step=%d missing visible_2c_evicted", step)
						}
					}
				})

				t.Run("trimmedTail_segRaws_nextSeg", func(t *testing.T) {
					sec := over260 + "\nCR_HEAD_PART"
					payload := over260 + "\nCR_HEAD_PART Bearer " + strings.Repeat("p", 75*1024) + "\nvisible_2c_trim\n"
					for _, step := range diagParityChunkSteps(len(payload), steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
						writeDiagBoundaryChunks(t, &buf, payload, step)
						got := buf.String()
						if strings.Contains(got, "CR_HEAD_PART") {
							t.Fatalf("step=%d leaked CR_HEAD_PART in %q", step, got)
						}
						if !strings.Contains(got, "visible_2c_trim") {
							t.Fatalf("step=%d missing visible_2c_trim in %q", step, got)
						}
					}
				})
			})
		})

		t.Run("3_disallowed_ext_any_non_word_boundary", func(t *testing.T) {
			extSteps := []int{0, 7}
			for _, tc := range []struct {
				name      string
				payload   string
				wantExact string
				wantSub   []string
				forbidden []string
			}{
				{
					name:      "caller_creds_json_hyphen_prod_rejected",
					payload:   `msg="credentials: open /secret/k.json: denied" caller=creds.json-prod/collector.go:42 component=exporter` + "\n",
					wantExact: `msg="credentials: open [REDACTED]" caller=[REDACTED] component=exporter`,
					wantSub:   []string{"component=exporter"},
					forbidden: []string{"/secret/k.json", "creds.json-prod/collector.go:42"},
				},
				{
					name:      "caller_creds_json_at_v2_rejected",
					payload:   `msg="credentials: open /secret/k.json: denied" caller=creds.json@v2/collector.go:42 component=exporter` + "\n",
					wantExact: `msg="credentials: open [REDACTED]" caller=[REDACTED] component=exporter`,
					wantSub:   []string{"component=exporter"},
					forbidden: []string{"/secret/k.json", "creds.json@v2/collector.go:42"},
				},
				{
					name:      "caller_creds_json_dot_slash_rejected",
					payload:   `msg="credentials: open /secret/k.json: denied" caller=creds.json./collector.go:42 component=exporter` + "\n",
					wantExact: `msg="credentials: open [REDACTED]" caller=[REDACTED] component=exporter`,
					wantSub:   []string{"component=exporter"},
					forbidden: []string{"/secret/k.json", "creds.json./collector.go:42"},
				},
				{
					name:      "extra_prod_pem_eq_raw_secret_rejected",
					payload:   `msg="credentials: open /secret/k.json: denied" extra=prod.pem=RAW_SECRET component=exporter` + "\n",
					wantExact: `msg="credentials: open [REDACTED]" extra=[REDACTED] component=exporter`,
					wantSub:   []string{"component=exporter"},
					forbidden: []string{"/secret/k.json", "prod.pem", "RAW_SECRET"},
				},
				{
					name:      "positive_control_caller_service_collector_go",
					payload:   `caller=service/collector.go:42 msg="credentials: open /secret/k.json: permission denied" component=exporter` + "\n",
					wantExact: `caller=service/collector.go:42 msg="credentials: open [REDACTED]: permission denied" component=exporter`,
					forbidden: []string{"/secret/k.json"},
				},
				{
					name:      "positive_control_logfmt_opt_config_client_id_readable",
					payload:   `msg="credentials: open /secret/k.json: permission denied" opt=Config.client_id component=exporter` + "\n",
					wantExact: `msg="credentials: open [REDACTED]: permission denied" opt=Config.client_id component=exporter`,
					wantSub:   []string{"opt=Config.client_id", "component=exporter"},
					forbidden: []string{"/secret/k.json"},
				},
				{
					name:      "positive_control_go_struct_field_credentials_config_readable",
					payload:   "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field CredentialsConfig.private_key_id of type string\n",
					wantExact: "reading credentials file: invalid JSON: cannot unmarshal string into Go struct field CredentialsConfig.private_key_id of type string",
					wantSub:   []string{"CredentialsConfig.private_key_id"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					check := func(tag, got string) {
						t.Helper()
						if tc.wantExact != "" && got != tc.wantExact {
							t.Fatalf("%s = %q, want %q", tag, got, tc.wantExact)
						}
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("%s missing %q in %q", tag, sub, got)
							}
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s leaked %q in %q", tag, bad, got)
							}
						}
					}
					check("direct", strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.payload, nil, nil)))
					for _, step := range extSteps {
						var buf BoundedDiagBuffer
						writeChunks(t, &buf, tc.payload, step)
						check(fmt.Sprintf("step=%d", step), buf.String())
					}
				})
			}
		})

		t.Run("4_overlong_quote_tracker_escaped_logfmt_transitions", func(t *testing.T) {
			steps := []int{0, 1, 7, 4096}
			t.Run("4a_logfmt_closes_then_json_opens_on_overlong_line", func(t *testing.T) {
				for _, variant := range []struct {
					name    string
					payload string
				}{
					{
						name: "with_log_envelope_key",
						payload: "level=error msg=\"{\\\"client_secret\\\":\\\"part1\n" +
							"part2\\\"}\" {\"log\":\"{\\\"client_secret\\\":\\\"" + strings.Repeat("Z", 260*1024) + "\n" +
							"MID\" a=b\n" +
							"SECRET_4A_LINE4\\\"}\n" +
							"visible_4a_end\n",
					},
					{
						name: "with_bare_escaped_secret_opener",
						payload: "level=error msg=\"{\\\"client_secret\\\":\\\"part1\n" +
							"part2\\\"}\" {\\\"client_secret\\\":\\\"" + strings.Repeat("Z", 260*1024) + "\n" +
							"MID\" a=b\n" +
							"SECRET_4A_LINE4\\\"}\n" +
							"visible_4a_end\n",
					},
				} {
					t.Run(variant.name, func(t *testing.T) {
						for _, step := range diagParityChunkSteps(len(variant.payload), steps) {
							var buf BoundedDiagBuffer
							writeDiagBoundaryChunks(t, &buf, variant.payload, step)
							got := buf.String()
							for _, bad := range []string{"part1", "part2", "MID", "a=b", "SECRET_4A_LINE4"} {
								if strings.Contains(got, bad) {
									t.Fatalf("step=%d leaked %q in %q", step, bad, got)
								}
							}
							if !strings.Contains(got, "visible_4a_end") {
								t.Fatalf("step=%d missing visible_4a_end in %q", step, got)
							}
						}
					})
				}
			})

			t.Run("4b_overlong_logfmt_line_then_close_on_next_line", func(t *testing.T) {
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"" + strings.Repeat("L", 260*1024) + "\n" +
					"SECRET_4B_TAIL\" component=exporter\n" +
					"visible_4b_end\n"
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 7, 4096}) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "SECRET_4B_TAIL") {
						t.Fatalf("step=%d leaked SECRET_4B_TAIL in %q", step, got)
					}
					if !strings.Contains(got, "\" component=exporter") || !strings.Contains(got, "visible_4b_end") {
						t.Fatalf("step=%d lost logfmt tail in %q", step, got)
					}
				}
				shortPayload := "level=error msg=\"{\\\"client_secret\\\":\\\"SHORT_L\nSECRET_4B_SHORT\" component=exporter\nvisible_4b_end\n"
				shortGot := sanitizeCollectorDiagnosticsWithExporterID(shortPayload, nil, nil)
				if strings.Contains(shortGot, "SHORT_L") || strings.Contains(shortGot, "SECRET_4B_SHORT") ||
					!strings.Contains(shortGot, "\" component=exporter") || !strings.Contains(shortGot, "visible_4b_end") {
					t.Fatalf("unexpected direct 4b parity output: %q", shortGot)
				}
			})

			t.Run("4c_logfmt_closes_then_new_logfmt_escaped_secret_on_overlong_line", func(t *testing.T) {
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"part1\n" +
					"part2\\\"}\" detail=\"{\\\"client_secret\\\":\\\"" + strings.Repeat("Q", 260*1024) + "\n" +
					"SECRET_4C_TAIL\" component=exporter\n" +
					"visible_4c_end\n"
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 7, 4096}) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"part1", "part2", "SECRET_4C_TAIL"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "\" component=exporter") || !strings.Contains(got, "visible_4c_end") {
						t.Fatalf("step=%d lost logfmt tail in %q", step, got)
					}
				}
			})
		})

		t.Run("6_evict_no_needless_partial_trim_on_safe_short_line", func(t *testing.T) {
			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "SEC6_A\nSEC6_B")
			for range 38 {
				if _, err := buf.Write([]byte(bearerFillLine)); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
			}
			if buf.rawBytes > collectorMaxDiagBytes {
				t.Fatalf("rawBytes=%d > %d", buf.rawBytes, collectorMaxDiagBytes)
			}
			if len(buf.rawLines) == 0 {
				t.Fatalf("expected non-empty rawLines after short-line eviction")
			}
			if buf.rawLines[0].trimmedTail {
				t.Fatalf("safe short line should be popped whole rather than partially trimmed")
			}
		})
	})

	t.Run("i177_s4_review_followups", func(t *testing.T) {
		t.Parallel()
		steps := []int{0, 7, 4096}

		t.Run("1_resetLogfmtForNewLine_and_fast_skip_newlines", func(t *testing.T) {
			t.Run("1a_non_logfmt_line1_does_not_promote_line2", func(t *testing.T) {
				var tr overlongQuotedSecretTracker
				tr.reset(diagOpenQuoteNone)
				tr.feed([]byte(`{"log":"{\"client_secret\":\"part1` + "\n" + `k="v\"}{\"client_secret\":\"BBB`))
				if tr.quote() != diagOpenQuoteEscaped || tr.escapedLogfmt {
					t.Fatalf("unexpected tracker quote=%v escapedLogfmt=%v, want Escaped/false", tr.quote(), tr.escapedLogfmt)
				}

				// Exercise fast-skip path (plainOpen && escapedOpen) across newline with non-quote/non-backslash filler.
				var trFast overlongQuotedSecretTracker
				trFast.reset(diagOpenQuoteNone)
				trFast.feed([]byte(`{"client_secret":"{\"access_token\":\"part1` + strings.Repeat("A", 128) + "\n" + `k="v\"}{\"client_secret\":\"BBB`))
				if trFast.logfmtPhase != logfmtOuterInvalid || trFast.escapedLogfmt || trFast.quote() != diagOpenQuoteEscaped {
					t.Fatalf("fast-skip across newline corrupted state: phase=%v escapedLogfmt=%v quote=%v", trFast.logfmtPhase, trFast.escapedLogfmt, trFast.quote())
				}

				payload := "{\"log\":\"{\\\"client_secret\\\":\\\"part1\n" +
					"k=\"v\\\"}{\\\"client_secret\\\":\\\"" + strings.Repeat("B", 260*1024) + "\n" +
					"MID\" a=b\n" +
					"SECRET_S4_1A\\\"}\n" +
					"visible_1a\n"
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 1, 7, 4096}) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"part1", "MID", "a=b", "SECRET_S4_1A"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_1a") {
						t.Fatalf("step=%d missing visible_1a in %q", step, got)
					}
				}
			})

			t.Run("1b_logfmt_line1_keeps_escapedLogfmt_across_lines", func(t *testing.T) {
				var tr overlongQuotedSecretTracker
				tr.reset(diagOpenQuoteNone)
				tr.feed([]byte("level=error msg=\"{\\\"client_secret\\\":\\\"part1\npart2\\\"}\" detail=\"{\\\"client_secret\\\":\\\"BBB"))
				if tr.quote() != diagOpenQuoteEscapedLogfmt || !tr.escapedLogfmt {
					t.Fatalf("unexpected tracker quote=%v escapedLogfmt=%v, want EscapedLogfmt/true", tr.quote(), tr.escapedLogfmt)
				}

				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"part1\n" +
					"part2\\\"}\" detail=\"{\\\"client_secret\\\":\\\"" + strings.Repeat("B", 260*1024) + "\n" +
					"SECRET_S4_1B\" component=exporter\n" +
					"visible_1b\n"
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"part1", "part2", "SECRET_S4_1B"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "\" component=exporter") || !strings.Contains(got, "visible_1b") {
						t.Fatalf("step=%d missing logfmt tail in %q", step, got)
					}
				}
			})
		})

		t.Run("2_cross_omitted_overlapping_mStart_and_prefix_collapse", func(t *testing.T) {
			over0 := strings.Repeat("A", 265*1024)
			over1 := strings.Repeat("B", 260*1024)
			sec1 := over0 + "\nL0\nL1_PART"
			sec2 := "L0\nL1_PART_MORE\n" + over1
			payload := "visible_before_2\n" + over0 + "\nL0\nL1_PART_MORE\n" + over1 + "\nvisible_after_2\n"
			for _, step := range diagParityChunkSteps(len(payload), []int{0, 1, 7, 4096}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1, sec2)
				writeDiagBoundaryChunks(t, &buf, payload, step)
				got := buf.String()
				for _, bad := range []string{"L0", "L1_PART", "_MORE"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked %q in %q", step, bad, got)
					}
				}
				if !strings.Contains(got, "visible_before_2") || !strings.Contains(got, "visible_after_2") {
					t.Fatalf("step=%d lost surrounding visible lines in %q", step, got)
				}
			}
		})

		t.Run("3_cross_omitted_evicted_segRaws_with_inline_bearer_boundary", func(t *testing.T) {
			overMid := strings.Repeat("M", 260*1024)
			bearerFillLine := "Authorization: Bearer " + strings.Repeat("a", 1850) + "\n"
			filler := strings.Repeat(bearerFillLine, 42)
			for _, tc := range []struct {
				name      string
				secret    string
				midSeg    string
				forbidden []string
			}{
				{
					name:      "direct_head_and_tail_bearer",
					secret:    "CR_H0 Bearer TOK_1\n" + overMid + "\nBearer TOK_2 SUFFIX_T0",
					midSeg:    "Bearer TOK_2 SUFFIX_T0 visible_tail_3\n",
					forbidden: []string{"CR_H0", "TOK_1", "TOK_2", "SUFFIX_T0"},
				},
				{
					name:      "multi_line_tail_with_CR_T0_and_bearer",
					secret:    "CR_H0 Bearer TOK_1\n" + overMid + "\nCR_T0\nBearer TOK_2 SUFFIX_T0",
					midSeg:    "CR_T0\nBearer TOK_2 SUFFIX_T0 visible_tail_3\n",
					forbidden: []string{"CR_H0", "TOK_1", "CR_T0", "TOK_2", "SUFFIX_T0"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					payload := filler + "visible_head_3 CR_H0 Bearer TOK_1\n" + overMid + "\n" + tc.midSeg + filler
					for _, step := range diagParityChunkSteps(len(payload), steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secret)
						writeDiagBoundaryChunks(t, &buf, payload, step)
						if len(buf.rawLines) == 0 || len(buf.omittedMarkers) == 0 || buf.rawLines[0].cleanStart <= buf.omittedMarkers[0].end {
							t.Fatalf("step=%d expected segRaws[0] and front of segRaws[1] eviction, got rawStart=%d markerEnd=%d",
								step, func() int {
									if len(buf.rawLines) == 0 {
										return -1
									}
									return buf.rawLines[0].cleanStart
								}(), func() int {
									if len(buf.omittedMarkers) == 0 {
										return -1
									}
									return buf.omittedMarkers[0].end
								}())
						}
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
						if !strings.Contains(got, "visible_head_3") || !strings.Contains(got, "visible_tail_3") {
							t.Fatalf("step=%d lost boundary visible text in %q", step, got)
						}
					}
				})
			}
		})

		t.Run("4_overlong_escaped_logfmt_bare_close_valid_tail", func(t *testing.T) {
			t.Run("overlong_line1_closes_with_logfmt_tail", func(t *testing.T) {
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"" + strings.Repeat("X", 260*1024) + "\" component=exporter\nvisible_after_l1\n"
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					if !strings.Contains(got, "[overlong diagnostic line omitted]") || !strings.Contains(got, "visible_after_l1") {
						t.Fatalf("step=%d over-redacted subsequent line in %q", step, got)
					}
				}
			})

			t.Run("overlong_line2_closes_with_logfmt_tail", func(t *testing.T) {
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"part1\n" +
					strings.Repeat("Y", 260*1024) + "\" component=exporter\nvisible_after_l2\n"
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "part1") {
						t.Fatalf("step=%d leaked part1 in %q", step, got)
					}
					if !strings.Contains(got, "[overlong diagnostic line omitted]") || !strings.Contains(got, "visible_after_l2") {
						t.Fatalf("step=%d over-redacted subsequent line in %q", step, got)
					}
				}
			})

			t.Run("overlong_line1_tail_opener_closes_with_logfmt_tail", func(t *testing.T) {
				payload := "level=error msg=\"" + strings.Repeat("P", 260*1024) + "{\\\"client_secret\\\":\\\"SECRET_L1_TAIL\" component=exporter\nvisible_after_tail\n"
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "SECRET_L1_TAIL") {
						t.Fatalf("step=%d leaked SECRET_L1_TAIL in %q", step, got)
					}
					if !strings.Contains(got, "[overlong diagnostic line omitted]") || !strings.Contains(got, "visible_after_tail") {
						t.Fatalf("step=%d over-redacted visible_after_tail in %q", step, got)
					}
				}
			})

			t.Run("negative_invalid_tail_and_json_envelope_stay_masked", func(t *testing.T) {
				invalidLogfmt := "level=error msg=\"{\\\"client_secret\\\":\\\"" + strings.Repeat("N", 260*1024) + "\" not_valid_logfmt\nMUST_STAY_HIDDEN_L1\nstill\"}\nvisible_neg_1\n"
				jsonEnv := "{\"log\":\"{\\\"client_secret\\\":\\\"" + strings.Repeat("J", 260*1024) + "\" a=b\nMUST_STAY_HIDDEN_L2\\\"}\"}\nvisible_neg_2\n"
				for _, tc := range []struct {
					name    string
					payload string
					hidden  []string
					visible string
				}{
					{name: "invalid_logfmt_tail", payload: invalidLogfmt, hidden: []string{"not_valid_logfmt", "MUST_STAY_HIDDEN_L1"}, visible: "visible_neg_1"},
					{name: "json_envelope", payload: jsonEnv, hidden: []string{"a=b", "MUST_STAY_HIDDEN_L2"}, visible: "visible_neg_2"},
				} {
					t.Run(tc.name, func(t *testing.T) {
						for _, step := range diagParityChunkSteps(len(tc.payload), steps) {
							var buf BoundedDiagBuffer
							writeDiagBoundaryChunks(t, &buf, tc.payload, step)
							got := buf.String()
							for _, bad := range tc.hidden {
								if strings.Contains(got, bad) {
									t.Fatalf("step=%d leaked %q in %q", step, bad, got)
								}
							}
							if !strings.Contains(got, tc.visible) {
								t.Fatalf("step=%d missing %q in %q", step, tc.visible, got)
							}
						}
					})
				}
			})
		})

		t.Run("5_stepLogfmtByte_empty_unquoted_and_pending_close_quote", func(t *testing.T) {
			t.Run("5a_empty_unquoted_value_before_msg", func(t *testing.T) {
				var tr overlongQuotedSecretTracker
				tr.reset(diagOpenQuoteNone)
				tr.feed([]byte(`level=error empty= msg="{\"client_secret\":\"ZZZ`))
				if !tr.escapedOpen || !tr.escapedLogfmt {
					t.Fatalf("expected escapedOpen=true escapedLogfmt=true, got open=%v logfmt=%v", tr.escapedOpen, tr.escapedLogfmt)
				}

				payload := "level=error empty= msg=\"{\\\"client_secret\\\":\\\"" + strings.Repeat("Z", 260*1024) + "\nSECRET_5A\" component=exporter\nvisible_5a\n"
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "SECRET_5A") {
						t.Fatalf("step=%d leaked SECRET_5A in %q", step, got)
					}
					if !strings.Contains(got, "\" component=exporter") || !strings.Contains(got, "visible_5a") {
						t.Fatalf("step=%d missing tail in %q", step, got)
					}
				}
			})

			t.Run("5b_second_escaped_secret_inside_multiline_logfmt_msg", func(t *testing.T) {
				var tr overlongQuotedSecretTracker
				tr.reset(diagOpenQuoteNone)
				tr.feed([]byte("level=error msg=\"{\\\"client_secret\\\":\\\"part1\npart2\\\",\\\"refresh_token\\\":\\\"WWW"))
				if !tr.escapedOpen || !tr.escapedLogfmt {
					t.Fatalf("expected escapedOpen=true escapedLogfmt=true after second secret inside pending close quote, got open=%v logfmt=%v phase=%v",
						tr.escapedOpen, tr.escapedLogfmt, tr.logfmtPhase)
				}

				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"part1\npart2\\\",\\\"refresh_token\\\":\\\"" + strings.Repeat("W", 260*1024) + "\nSECRET_5B\" component=exporter\nvisible_5b\n"
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"part1", "part2", "SECRET_5B"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "\" component=exporter") || !strings.Contains(got, "visible_5b") {
						t.Fatalf("step=%d lost logfmt tail in %q", step, got)
					}
				}
				shortPayload := "level=error msg=\"{\\\"client_secret\\\":\\\"part1\npart2\\\",\\\"refresh_token\\\":\\\"SHORT_W\nSECRET_5B\" component=exporter\nvisible_5b\n"
				shortGot := sanitizeCollectorDiagnosticsWithExporterID(shortPayload, nil, nil)
				for _, bad := range []string{"part1", "part2", "SHORT_W", "SECRET_5B"} {
					if strings.Contains(shortGot, bad) {
						t.Fatalf("direct parity leaked %q in %q", bad, shortGot)
					}
				}
				if !strings.Contains(shortGot, "\" component=exporter") || !strings.Contains(shortGot, "visible_5b") {
					t.Fatalf("direct parity lost tail in %q", shortGot)
				}
			})
		})
	})

	t.Run("i177_s5_review_followups", func(t *testing.T) {
		t.Parallel()
		steps := []int{0, 1, 7, 4096}
		bearerFillLine := "Authorization: Bearer " + strings.Repeat("a", 1850) + "\n"

		t.Run("1_unclosed_escaped_quote_after_bare_quote_stays_masked", func(t *testing.T) {
			var tr overlongQuotedSecretTracker
			tr.reset(diagOpenQuoteNone)
			tr.feed([]byte("level=error msg=\"{\\\"client_secret\\\":\\\"" + strings.Repeat("Z", 128) + "\" detail=\"hello\\\"world\nAFTER_LINE1"))
			if !tr.escapedOpen {
				t.Fatalf("expected escapedOpen=true after unclosed detail=\"hello\\\"world, got false")
			}

			unclosedPayload := "level=error msg=\"{\\\"client_secret\\\":\\\"" + strings.Repeat("Z", 260*1024) + "\" detail=\"hello\\\"world\nAFTER_LINE1\\\"}\nvisible_1c\n"
			for _, step := range diagParityChunkSteps(len(unclosedPayload), steps) {
				var buf BoundedDiagBuffer
				writeDiagBoundaryChunks(t, &buf, unclosedPayload, step)
				got := buf.String()
				for _, bad := range []string{"hello", "world", "AFTER_LINE1"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked %q in %q", step, bad, got)
					}
				}
				if !strings.Contains(got, "visible_1c") {
					t.Fatalf("step=%d missing visible_1c in %q", step, got)
				}
			}

			closedPayload := "level=error msg=\"{\\\"client_secret\\\":\\\"" + strings.Repeat("Z", 260*1024) + "\" detail=\"hello\\\"world\"\nvisible_1c_closed\n"
			for _, step := range diagParityChunkSteps(len(closedPayload), []int{0, 7, 4096}) {
				var buf BoundedDiagBuffer
				writeDiagBoundaryChunks(t, &buf, closedPayload, step)
				got := buf.String()
				if !strings.Contains(got, "[overlong diagnostic line omitted]") || !strings.Contains(got, "visible_1c_closed") {
					t.Fatalf("step=%d over-redacted closed tail in %q", step, got)
				}
			}
		})

		t.Run("2_entryInLogfmtQuoted_across_tailSlice_and_midline_quoteBarrier", func(t *testing.T) {
			t.Run("short3_stream_no_overlong", func(t *testing.T) {
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"part1\npart2\\\",\\\"refresh_token\\\":\\\"SHORT_W\nSECRET_TAIL\" tail=9\nvisible_after_short3\n"
				want := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, nil, nil))
				for _, bad := range []string{"part1", "part2", "SHORT_W", "SECRET_TAIL"} {
					if strings.Contains(want, bad) {
						t.Fatalf("direct leaked %q in %q", bad, want)
					}
				}
				if !strings.Contains(want, "\" tail=9") || !strings.Contains(want, "visible_after_short3") {
					t.Fatalf("direct lost logfmt tail in %q", want)
				}
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					if got != want {
						t.Fatalf("step=%d got %q, want %q", step, got, want)
					}
				}
			})

			t.Run("post_overlong_multiline_tailSlice", func(t *testing.T) {
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"" + strings.Repeat("O", 260*1024) + "part1\n" +
					"part2\\\",\\\"refresh_token\\\":\\\"SHORT_W\n" +
					"SECRET_TAIL\" tail=1\n" +
					"visible_after_post_overlong\n"
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 7, 4096}) {
					var buf BoundedDiagBuffer
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"part1", "part2", "SHORT_W", "SECRET_TAIL"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "\" tail=1") || !strings.Contains(got, "visible_after_post_overlong") {
						t.Fatalf("step=%d lost tail=1 in %q", step, got)
					}
				}
			})

			t.Run("short_midline_quoteBarrier_in_logfmt", func(t *testing.T) {
				sec := "ML_A\nML_B"
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"ML_A\nML_B\\\",\\\"refresh_token\\\":\\\"SHORT_TOK\nSECRET_AFTER_BARRIER\" tail=9\nvisible_after_barrier\n"
				want := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(payload, []string{sec}, nil))
				for _, bad := range []string{"ML_A", "ML_B", "SHORT_TOK", "SECRET_AFTER_BARRIER"} {
					if strings.Contains(want, bad) {
						t.Fatalf("direct leaked %q in %q", bad, want)
					}
				}
				if !strings.Contains(want, "\" tail=9") || !strings.Contains(want, "visible_after_barrier") {
					t.Fatalf("direct lost logfmt tail in %q", want)
				}
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"ML_A", "ML_B", "SHORT_TOK", "SECRET_AFTER_BARRIER"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "\" tail=9") || !strings.Contains(got, "visible_after_barrier") {
						t.Fatalf("step=%d lost tail=9 in %q", step, got)
					}
				}
			})

			t.Run("negative_json_envelope_midline_barrier_stays_masked", func(t *testing.T) {
				sec := "ML_A\nML_B"
				payload := "{\"log\":\"{\\\"client_secret\\\":\\\"ML_A\nML_B\\\",\\\"refresh_token\\\":\\\"SHORT_TOK\nMID\" tail=9\nEND_S5\\\"}\nvisible_after_env\n"
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"ML_A", "ML_B", "SHORT_TOK", "MID", "tail=9", "END_S5"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_after_env") {
						t.Fatalf("step=%d missing visible_after_env in %q", step, got)
					}
				}
			})
		})

		t.Run("3_cross_omitted_preMatched_and_inline_bearer_prefix_preserved", func(t *testing.T) {
			overMid := strings.Repeat("M", 260*1024)

			t.Run("3a_evicted_segRaws_with_prior_line_bearer_masking", func(t *testing.T) {
				filler := strings.Repeat(bearerFillLine, 42)
				sec := "SPEC_HEAD_S4\n" + overMid + "\nLEAK_AFTER_OMITTED_3A"
				payload := filler + "visible_head_3a Authorization: Bearer \nSPEC_HEAD_S4\n" + overMid + "\nLEAK_AFTER_OMITTED_3A visible_tail_3a\n" + filler
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 7, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					if len(buf.rawLines) == 0 || len(buf.omittedMarkers) == 0 || buf.rawLines[0].cleanStart <= buf.omittedMarkers[0].end {
						t.Fatalf("step=%d expected segRaws[0] eviction past marker end", step)
					}
					got := buf.String()
					for _, bad := range []string{"SPEC_HEAD_S4", "LEAK_AFTER_OMITTED_3A"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_head_3a Authorization: Bearer ") || !strings.Contains(got, "visible_tail_3a") {
						t.Fatalf("step=%d lost boundary visible prefix/suffix in %q", step, got)
					}
				}
			})

			t.Run("3c_inline_bearer_preserves_prefix_before_SPEC_0_TOKEN", func(t *testing.T) {
				sec := "SPEC_0_TOKEN\n" + overMid + "\nTAIL_3C"
				payload := "visible_prefix_3c Authorization: Bearer SPEC_0_TOKEN\n" + overMid + "\nTAIL_3C visible_tail_3c\n"
				for _, step := range diagParityChunkSteps(len(payload), steps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"SPEC_0_TOKEN", "TAIL_3C"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_prefix_3c Authorization: Bearer ") || !strings.Contains(got, "visible_tail_3c") {
						t.Fatalf("step=%d erased unrelated prefix in %q", step, got)
					}
				}
			})
		})

		t.Run("5_closedByLogfmtTail_cleared_on_subsequent_line", func(t *testing.T) {
			var tr overlongQuotedSecretTracker
			tr.reset(diagOpenQuoteNone)
			tr.feed([]byte("level=error msg=\"{\\\"client_secret\\\":\\\"AAA\" component=exporter\n"))
			if !tr.closedByLogfmtTail {
				t.Fatalf("expected closedByLogfmtTail=true right after line 1 EOL")
			}
			tr.feed([]byte("level=error\n"))
			if tr.closedByLogfmtTail {
				t.Fatalf("expected closedByLogfmtTail=false on subsequent line 2")
			}

			var trMulti overlongQuotedSecretTracker
			trMulti.reset(diagOpenQuoteNone)
			trMulti.feed([]byte("level=error msg=\"{\\\"client_secret\\\":\\\"AAA\" component=exporter\nnext_plain_line"))
			if trMulti.closedByLogfmtTail {
				t.Fatalf("expected closedByLogfmtTail=false after multi-line feed continued onto line 2")
			}
		})
	})

	t.Run("i177_s6_review_followups", func(t *testing.T) {
		t.Parallel()
		overMid := strings.Repeat("M", 260*1024)
		fastSteps := []int{0, 7, 4096}
		bearerFillLine := "Authorization: Bearer " + strings.Repeat("z", 1850) + "\n"
		filler := strings.Repeat(bearerFillLine, 42)

		t.Run("1_trailing_redacted_prefix_no_mid_secret_leak", func(t *testing.T) {
			t.Run("client_secret_prefix_does_not_leak_mid_secret", func(t *testing.T) {
				sec := "bc\" LEAK_SECRET_MID Authorization: Bearer TOK\n" + overMid + "\nTAIL_SECRET"
				payload := "\"client_secret\":\"abc\" LEAK_SECRET_MID Authorization: Bearer TOK\n" + overMid + "\nTAIL_SECRET visible_1a\n"
				for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"LEAK_SECRET_MID", "TAIL_SECRET", "TOK"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_1a") {
						t.Fatalf("step=%d lost visible_1a in %q", step, got)
					}
				}
			})

			t.Run("prior_line_pending_bearer_does_not_leak_mid_secret", func(t *testing.T) {
				sec := "TOK1 LEAK_SECRET_MID Authorization: Bearer TOK2\n" + overMid + "\nTAIL_1B"
				payload := "prefix Authorization: Bearer \nTOK1 LEAK_SECRET_MID Authorization: Bearer TOK2\n" + overMid + "\nTAIL_1B visible_1b\n"
				for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"TOK1", "LEAK_SECRET_MID", "TOK2", "TAIL_1B"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "prefix Authorization: Bearer ") || !strings.Contains(got, "visible_1b") {
						t.Fatalf("step=%d lost visible boundaries in %q", step, got)
					}
				}
			})

			t.Run("inline_bearer_with_eviction_preserves_prefix", func(t *testing.T) {
				sec := "SPEC_0_TOKEN\n" + overMid + "\nTAIL_3C_EV"
				payload := filler + "visible_prefix_3c Authorization: Bearer SPEC_0_TOKEN\n" + overMid + "\nTAIL_3C_EV visible_tail_3c\n" + filler
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"SPEC_0_TOKEN", "TAIL_3C_EV"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_prefix_3c Authorization: Bearer ") || !strings.Contains(got, "visible_tail_3c") {
						t.Fatalf("step=%d lost visible boundary in %q", step, got)
					}
				}
			})

			t.Run("PEM_marker_at_end_of_firstClean_with_prefix", func(t *testing.T) {
				sec := "SPEC_PEM_0\n" + overMid + "\nTAIL_2D"
				payload := "visible_pem_prefix -----BEGIN PRIVATE KEY-----SPEC_PEM_0\n" + overMid + "\nTAIL_2D visible_2d\n"
				directGot := sanitizeCollectorDiagnosticsWithExporterID(payload, collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, sec), nil)
				for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"SPEC_PEM_0", "TAIL_2D"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if strings.Contains(directGot, "visible_pem_prefix ") && !strings.Contains(got, "visible_pem_prefix ") {
						t.Fatalf("step=%d lost visible PEM prefix in %q (direct=%q)", step, got, directGot)
					}
				}

				closedPayload := "visible_pem_prefix -----BEGIN PRIVATE KEY-----BODY-----END PRIVATE KEY-----SPEC_PEM_0\n" + overMid + "\nTAIL_2D visible_2d\n"
				for _, step := range diagParityChunkSteps(len(closedPayload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, closedPayload, step)
					got := buf.String()
					for _, bad := range []string{"BODY", "SPEC_PEM_0", "TAIL_2D"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_pem_prefix ") || !strings.Contains(got, "visible_2d") {
						t.Fatalf("step=%d lost closed PEM prefix/tail in %q", step, got)
					}
				}
			})
		})

		t.Run("2_seg0_over_64KB_evicts_spec0_before_omitted", func(t *testing.T) {
			line0 := strings.Repeat("H", 40*1024)
			line1 := strings.Repeat("J", 30*1024)

			t.Run("bearer_redacts_spec1_after_spec0_trimmed", func(t *testing.T) {
				sec := line0 + "\nAuthorization: Bearer \n" + line1 + "\n" + overMid + "\nLEAK_2C"
				payload := "visible_2c\n" + line0 + "\nAuthorization: Bearer \n" + line1 + "\n" + overMid + "\nLEAK_2C visible_tail_2c\n" + filler
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "LEAK_2C") {
						t.Fatalf("step=%d leaked LEAK_2C", step)
					}
					if !strings.Contains(got, "visible_2c\n") || !strings.Contains(got, "visible_tail_2c") {
						t.Fatalf("step=%d lost visible boundary text", step)
					}
				}
			})

			t.Run("bearer_redacts_evicted_spec0_line_completely", func(t *testing.T) {
				sec := line0 + "\n" + line1 + "\n" + overMid + "\nLEAK_2C2"
				payload := "visible_2c2 Authorization: Bearer \n" + line0 + "\n" + line1 + "\n" + overMid + "\nLEAK_2C2 visible_tail_2c2\n" + filler
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "LEAK_2C2") {
						t.Fatalf("step=%d leaked LEAK_2C2", step)
					}
					if !strings.Contains(got, "visible_2c2 Authorization: Bearer ") || !strings.Contains(got, "visible_tail_2c2") {
						t.Fatalf("step=%d lost visible boundary text", step)
					}
				}
			})

			t.Run("SetCredentialRedactions_after_writes_no_panic", func(t *testing.T) {
				var buf BoundedDiagBuffer
				sec1 := "S1_A\n" + overMid + "\nS1_B"
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1)
				if _, err := buf.Write([]byte("S1_A\n" + overMid + "\nS1_B\n")); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "NEW_ONLY")
				if got := buf.String(); got == "" {
					t.Fatalf("expected non-empty output after spec replacement")
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				if got := buf.String(); got == "" {
					t.Fatalf("expected non-empty output after clearing specs")
				}
			})
		})

		t.Run("3_logfmt_entry_multiline_propagation_and_negative_controls", func(t *testing.T) {
			cases := []struct {
				name      string
				sec       string
				payload   string
				forbidden []string
				wantVis   []string
			}{
				{
					name: "1a_two_continuation_lines_after_overlong",
					payload: "level=error empty= msg=\"{\\\"client_secret\\\":\\\"" + overMid + "\n" +
						"P2_MID\n" +
						"P3\\\"}\" detail=\"{\\\"refresh_token\\\":\\\"SEC2_BARE\" tail=1\n" +
						"VISIBLE_3L\n",
					forbidden: []string{"P2_MID", "P3", "SEC2_BARE"},
					wantVis:   []string{`" tail=1`, "VISIBLE_3L"},
				},
				{
					name: "1a_blank_line_between_overlong_and_close_line",
					payload: "level=error msg=\"{\\\"client_secret\\\":\\\"" + overMid + "\n" +
						"   \n" +
						"P3\\\"}\" detail=\"{\\\"refresh_token\\\":\\\"SEC2_BARE\" tail=2\n" +
						"VISIBLE_BLANK\n",
					forbidden: []string{"P3", "SEC2_BARE"},
					wantVis:   []string{`" tail=2`, "VISIBLE_BLANK"},
				},
				{
					name: "1a_alternating_overlong_and_short_lines",
					payload: "level=error msg=\"{\\\"client_secret\\\":\\\"" + overMid + "\n" +
						"P2_MID\n" +
						strings.Repeat("Q", 260*1024) + "\n" +
						"P4\\\"}\" detail=\"{\\\"refresh_token\\\":\\\"SEC2_BARE\" tail=3\n" +
						"VISIBLE_4L\n",
					forbidden: []string{"P2_MID", "P4", "SEC2_BARE"},
					wantVis:   []string{`" tail=3`, "VISIBLE_4L"},
				},
				{
					name:      "1b_short_multiline_literal_erases_opener_across_3_lines",
					sec:       `\"client_secret\":\"ML_A` + "\n" + `ML_B`,
					payload:   "level=error msg=\"{\\\"client_secret\\\":\\\"ML_A\nML_B\nCONT_3\\\"}\" detail=\"{\\\"refresh_token\\\":\\\"SEC_BARE\" tail=7\nvisible_after_1b\n",
					forbidden: []string{"ML_A", "ML_B", "CONT_3", "SEC_BARE"},
					wantVis:   []string{`" tail=7`, "visible_after_1b"},
				},
				{
					name: "1c_negative_json_envelope_stays_masked",
					payload: "level=error msg=\"{\\\"client_secret\\\":\\\"" + overMid + "\n" +
						"P2\\\"}\" {\"log\":\"{\\\"refresh_token\\\":\\\"MUST_STAY_HIDDEN\" a=1\n" +
						"MUST_STAY_HIDDEN_2\\\"}\n" +
						"visible_1c_neg\n",
					forbidden: []string{"P2", "MUST_STAY_HIDDEN", "MUST_STAY_HIDDEN_2"},
					wantVis:   []string{"visible_1c_neg"},
				},
				{
					name:      "negative_fresh_json_record_after_unclosed_logfmt_stays_masked",
					payload:   "level=error msg=\"{\\\"client_secret\\\":\\\"UNCLOSED\n{\"level\":\"error\",\"msg\":\"{\\\"refresh_token\\\":\\\"MUST_HIDE\" a=1\nMUST_HIDE_2\\\"}\nvisible_fresh_neg\n",
					forbidden: []string{"UNCLOSED", "MUST_HIDE", "MUST_HIDE_2"},
					wantVis:   []string{"visible_fresh_neg"},
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					var secs []string
					if tc.sec != "" {
						secs = []string{tc.sec}
					}
					directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, secs...), nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, vis := range tc.wantVis {
						if !strings.Contains(directGot, vis) {
							t.Fatalf("direct lost visible %q in %q", vis, directGot)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.payload), fastSteps) {
						var buf BoundedDiagBuffer
						if len(secs) > 0 {
							buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secs...)
						}
						writeDiagBoundaryChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
						for _, vis := range tc.wantVis {
							if !strings.Contains(got, vis) {
								t.Fatalf("step=%d lost visible %q in %q", step, vis, got)
							}
						}
					}
				})
			}
		})

		t.Run("4_quoteBarrier_trailingQuote_and_newline_propagation", func(t *testing.T) {
			t.Run("reproducer_payload", func(t *testing.T) {
				sec := "ML_A\nML_B"
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"line1_val\nML_A\nML_B\\\",\\\"refresh_token\\\":\\\"SHORT_TOK\nSECRET_AFTER_BARRIER\" tail=9\nvisible_after_barrier\n"
				for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"line1_val", "ML_A", "ML_B", "SHORT_TOK", "SECRET_AFTER_BARRIER"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "\" tail=9") || !strings.Contains(got, "visible_after_barrier") {
						t.Fatalf("step=%d over-redacted in %q", step, got)
					}
				}
			})

			t.Run("barrier_right_after_newline_still_in_logfmt", func(t *testing.T) {
				sec := "ML_A\nML_B\\\""
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"line1_val\nML_A\nML_B\\\"\n,\\\"refresh_token\\\":\\\"SHORT_TOK\nSECRET_AFTER_BARRIER\" tail=9\nvisible_after_nl_barrier\n"
				for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"line1_val", "ML_A", "ML_B", "SHORT_TOK", "SECRET_AFTER_BARRIER"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "\" tail=9") || !strings.Contains(got, "visible_after_nl_barrier") {
						t.Fatalf("step=%d over-redacted in %q", step, got)
					}
				}
			})

			t.Run("negative_barrier_after_closed_logfmt_stays_masked", func(t *testing.T) {
				sec := "ML_A\nML_B\\\"}\""
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"line1_val\nML_A\nML_B\\\"}\"\n{\"log\":\"{\\\"refresh_token\\\":\\\"MUST_MASK\" a=1\nMUST_MASK_2\"}\nvisible_closed_barrier\n"
				for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"line1_val", "ML_A", "ML_B", "MUST_MASK", "MUST_MASK_2"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					if !strings.Contains(got, "visible_closed_barrier") {
						t.Fatalf("step=%d lost visible_closed_barrier in %q", step, got)
					}
				}
			})

			t.Run("direct_collectSegmentSpansWithQuoteBarriers_newline_barrier", func(t *testing.T) {
				seg := "level=error msg=\"{\\\"client_secret\\\":\\\"[REDACTED]\n[REDACTED]\n,\\\"refresh_token\\\":\\\"SHORT_TOK\nSECRET_CONT\" tail=9\nvisible_tail\n"
				br := strings.Index(seg, ",\\\"refresh_token")
				if br <= 0 || seg[br-1] != '\n' {
					t.Fatalf("unexpected barrier index %d in %q", br, seg)
				}
				spans := collectSegmentSpansWithQuoteBarriers(seg, []int{br}, false, nil, nil)
				got := applyDiagRedactionSpans(seg, spans)
				if strings.Contains(got, "SHORT_TOK") || strings.Contains(got, "SECRET_CONT") {
					t.Fatalf("leaked secret across newline barrier: %q", got)
				}
				if !strings.Contains(got, "\" tail=9") || !strings.Contains(got, "visible_tail") {
					t.Fatalf("over-redacted across newline barrier: %q", got)
				}
			})
		})

		t.Run("5_cross_omitted_collapsed_mStart_kFirst_2_and_3", func(t *testing.T) {
			for _, extraLines := range []int{2, 3} {
				t.Run(fmt.Sprintf("kFirst_%d", extraLines), func(t *testing.T) {
					var secLines, logLines []string
					logLines = append(logLines, "UNRELATED_VISIBLE_LINE_1", "UNRELATED_VISIBLE_LINE_2", "{\"client_secret\":\"SPEC_L0")
					secLines = append(secLines, "SPEC_L0")
					for j := 1; j < extraLines; j++ {
						ln := fmt.Sprintf("SPEC_L%d", j)
						secLines = append(secLines, ln)
						logLines = append(logLines, ln)
					}
					secLines = append(secLines, overMid, "TAIL_2A")
					logLines = append(logLines, overMid, "TAIL_2A visible_after_2a")
					sec := strings.Join(secLines, "\n")
					payload := strings.Join(logLines, "\n") + "\n"
					for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
						writeDiagBoundaryChunks(t, &buf, payload, step)
						got := buf.String()
						for j := range extraLines {
							bad := fmt.Sprintf("SPEC_L%d", j)
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %s in %q", step, bad, got)
							}
						}
						if strings.Contains(got, "TAIL_2A") {
							t.Fatalf("step=%d leaked TAIL_2A in %q", step, got)
						}
						for _, vis := range []string{"UNRELATED_VISIBLE_LINE_1", "UNRELATED_VISIBLE_LINE_2"} {
							if !strings.Contains(got, vis) {
								t.Fatalf("step=%d erased %q in %q", step, vis, got)
							}
						}
					}

					closedPayload := strings.Replace(payload, "TAIL_2A visible_after_2a", "TAIL_2A\" visible_after_2a", 1)
					for _, step := range diagParityChunkSteps(len(closedPayload), fastSteps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
						writeDiagBoundaryChunks(t, &buf, closedPayload, step)
						got := buf.String()
						for j := range extraLines {
							bad := fmt.Sprintf("SPEC_L%d", j)
							if strings.Contains(got, bad) {
								t.Fatalf("closed step=%d leaked %s in %q", step, bad, got)
							}
						}
						if strings.Contains(got, "TAIL_2A") {
							t.Fatalf("closed step=%d leaked TAIL_2A in %q", step, got)
						}
						for _, vis := range []string{"UNRELATED_VISIBLE_LINE_1", "UNRELATED_VISIBLE_LINE_2", "visible_after_2a"} {
							if !strings.Contains(got, vis) {
								t.Fatalf("closed step=%d erased %q in %q", step, vis, got)
							}
						}
					}
				})
			}
		})
	})

	t.Run("i177_s7_review_followups", func(t *testing.T) {
		t.Parallel()
		overMid := strings.Repeat("M", 260*1024)
		fastSteps := []int{0, 7, 4096}

		t.Run("1_cross_omitted_collapsed_or_suppressed_spec0_no_leak", func(t *testing.T) {
			t.Run("suppressed_pem_spec0_does_not_leak_spec1", func(t *testing.T) {
				sec := "TAG_S7\n-----END PRIVATE KEY-----\nLEAK_AFTER_PEM TAG_S7\n" + overMid + "\nTAIL_PEM_S7"
				payload := "visible_before_s7_pem\n-----BEGIN PRIVATE KEY-----\nTAG_S7\n-----END PRIVATE KEY-----\nLEAK_AFTER_PEM TAG_S7\n" + overMid + "\nTAIL_PEM_S7 visible_after_s7_pem\n"
				for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"TAG_S7", "LEAK_AFTER_PEM", "TAIL_PEM_S7"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					for _, vis := range []string{"visible_before_s7_pem", "visible_after_s7_pem"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("step=%d lost %q in %q", step, vis, got)
						}
					}
				}
			})

			t.Run("suppressed_empty_spec0_does_not_leak_spec1", func(t *testing.T) {
				sec := "\nLEAK_EMPTY_S7\n" + overMid + "\nTAIL_EMPTY_S7"
				payload := "visible_before_empty\n-----BEGIN PRIVATE KEY-----\n\n-----END PRIVATE KEY-----\nLEAK_EMPTY_S7\n" + overMid + "\nTAIL_EMPTY_S7 visible_after_empty\n"
				for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"LEAK_EMPTY_S7", "TAIL_EMPTY_S7"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					for _, vis := range []string{"visible_before_empty", "visible_after_empty"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("step=%d lost %q in %q", step, vis, got)
						}
					}
				}
			})

			t.Run("collapsed_spec0_and_spec1_does_not_leak_spec1", func(t *testing.T) {
				secCol := "L0_COL_S7\nMID_COL_S7"
				secOver := "L0_COL_S7\nMID_COL_S7 LEAK_COL_S7 L0_COL_S7\n" + overMid + "\nTAIL_COL_S7"
				payload := "visible_before_col\nL0_COL_S7\nMID_COL_S7 LEAK_COL_S7 L0_COL_S7\n" + overMid + "\nTAIL_COL_S7 visible_after_col\n"
				for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secCol, secOver)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"L0_COL_S7", "MID_COL_S7", "LEAK_COL_S7", "TAIL_COL_S7"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					for _, vis := range []string{"visible_before_col", "visible_after_col"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("step=%d lost %q in %q", step, vis, got)
						}
					}
				}
			})
		})

		t.Run("2_prevQuoteBarrierLogfmt_parity_on_collapse", func(t *testing.T) {
			secSingle := "X\\\"Y"
			secML := "ML_A\nML_B"

			t.Run("midline_collapse", func(t *testing.T) {
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"FIRST\nX\\\"Y ML_A\nML_B detail=\\\"{\\\"refresh_token\\\":\\\"SEC_BARE\" tail=9\nvisible_s7_mid\n"
				directGot := sanitizeCollectorDiagnosticsWithExporterID(payload, collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, secSingle, secML), nil)
				for _, bad := range []string{"FIRST", "SEC_BARE", "ML_A", "ML_B"} {
					if strings.Contains(directGot, bad) {
						t.Fatalf("direct leaked %q in %q", bad, directGot)
					}
				}
				for _, vis := range []string{"\" tail=9", "visible_s7_mid"} {
					if !strings.Contains(directGot, vis) {
						t.Fatalf("direct over-redacted %q in %q", vis, directGot)
					}
				}
				for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secSingle, secML)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"FIRST", "SEC_BARE", "ML_A", "ML_B"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					for _, vis := range []string{"\" tail=9", "visible_s7_mid"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("step=%d over-redacted %q in %q", step, vis, got)
						}
					}
				}
			})

			t.Run("newline_collapse", func(t *testing.T) {
				payload := "level=error msg=\"{\\\"client_secret\\\":\\\"FIRST\nX\\\"Y ML_A\nML_B\ndetail=\\\"{\\\"refresh_token\\\":\\\"SEC_BARE\" tail=9\nvisible_s7_nl\n"
				directGot := sanitizeCollectorDiagnosticsWithExporterID(payload, collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, secSingle, secML), nil)
				for _, bad := range []string{"FIRST", "SEC_BARE", "ML_A", "ML_B"} {
					if strings.Contains(directGot, bad) {
						t.Fatalf("direct leaked %q in %q", bad, directGot)
					}
				}
				for _, vis := range []string{"\" tail=9", "visible_s7_nl"} {
					if !strings.Contains(directGot, vis) {
						t.Fatalf("direct over-redacted %q in %q", vis, directGot)
					}
				}
				for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secSingle, secML)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"FIRST", "SEC_BARE", "ML_A", "ML_B"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d leaked %q in %q", step, bad, got)
						}
					}
					for _, vis := range []string{"\" tail=9", "visible_s7_nl"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("step=%d over-redacted %q in %q", step, vis, got)
						}
					}
				}
			})

			t.Run("materialize_completed_line_entryLogfmt", func(t *testing.T) {
				fillLine := "level=info msg=\"" + strings.Repeat("k", 1800) + "\"\n"
				filler := strings.Repeat(fillLine, 35)
				matPartA := "MAT_A" + strings.Repeat("p", 1850)
				preLine := "level=error msg=\"{\\\"client_secret\\\":\\\"" + matPartA + "\n"
				if len(filler)+len(preLine) >= collectorMaxDiagBytes {
					t.Fatalf("expected pre-collapse retained %d < %d", len(filler)+len(preLine), collectorMaxDiagBytes)
				}
				if len(filler)+len(preLine)+60 <= collectorMaxDiagBytes {
					t.Fatalf("expected overflow attempt %d > %d", len(filler)+len(preLine)+60, collectorMaxDiagBytes)
				}
				secMat := matPartA + "\nMAT_B"
				payload := filler + preLine + "MAT_B detail=\\\"{\\\"refresh_token\\\":\\\"POST_MAT_TOK\" tail=9\nvisible_s7_mat\n"
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secMat)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"MAT_A", "MAT_B", "POST_MAT_TOK", "[diagnostics truncated]"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d unexpected %q in %q", step, bad, got)
						}
					}
					for _, vis := range []string{"\" tail=9", "visible_s7_mat"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("step=%d over-redacted %q in %q", step, vis, got)
						}
					}
				}
			})
		})

		t.Run("3_untyped_quoteBarrier_uses_nextSubInLogfmt", func(t *testing.T) {
			seg := "level=error msg=\"{\\\"client_secret\\\":\\\"TOK_IN_SUB\"{\"k\":1}\n{\"refresh_token\":\"JSON_SECRET\\\"STILL_IN_JSON\"}\nvisible_s7_barrier\n"
			br := strings.Index(seg, "{\"refresh_token\"")
			if br <= 0 || seg[br-1] != '\n' {
				t.Fatalf("unexpected barrier index %d in %q", br, seg)
			}
			spans := collectSegmentSpansWithQuoteBarriers(seg, []int{br}, false, nil, nil)
			got := applyDiagRedactionSpans(seg, spans)
			for _, bad := range []string{"TOK_IN_SUB", "JSON_SECRET", "STILL_IN_JSON"} {
				if strings.Contains(got, bad) {
					t.Fatalf("untyped barrier leaked %q in %q", bad, got)
				}
			}
			if !strings.Contains(got, "visible_s7_barrier") {
				t.Fatalf("untyped barrier lost visible tail in %q", got)
			}
		})

		t.Run("4_logfmtPrefixScanner_structured_record_reset_pos", func(t *testing.T) {
			t.Run("unescaped_newline_before_json_record", func(t *testing.T) {
				s := "level=info msg=\"abc\n{\"level\":\"error\"}"
				target := strings.Index(s, "\n") + 1
				sc := logfmtPrefixScanner{}
				inLogfmt := sc.advanceTo(s, target)
				if inLogfmt || sc.inQuoted || sc.inEsc || sc.expectSpace || sc.pos != target {
					t.Fatalf("unexpected state after newline reset: inLogfmt=%v sc=%+v wantPos=%d", inLogfmt, sc, target)
				}
				if sc.advanceTo(s, len(s)) || sc.inQuoted || sc.pos != len(s) {
					t.Fatalf("unexpected state after trailing JSON record: sc=%+v", sc)
				}
			})

			t.Run("escaped_newline_before_structured_and_logfmt_record", func(t *testing.T) {
				s := "level=info msg=\"abc\\\n{\"level\":\"error\"}\nlevel=error msg=\"ok\" tail=1"
				target := strings.Index(s, "\n") + 1
				sc := logfmtPrefixScanner{}
				inLogfmt := sc.advanceTo(s, target)
				if inLogfmt || sc.inQuoted || sc.inEsc || sc.expectSpace || sc.invalid || sc.pos != target {
					t.Fatalf("unexpected state after escaped-newline reset: inLogfmt=%v sc=%+v wantPos=%d", inLogfmt, sc, target)
				}
				msgEnd := strings.Index(s, "\" tail=1") + 1
				inLogfmt = sc.advanceTo(s, msgEnd)
				if inLogfmt || sc.inQuoted || !sc.expectSpace || sc.invalid || sc.pos != msgEnd {
					t.Fatalf("unexpected state after closing subsequent logfmt quote: inLogfmt=%v sc=%+v wantPos=%d", inLogfmt, sc, msgEnd)
				}
			})
		})
	})

	t.Run("i177_s8_review_followups", func(t *testing.T) {
		t.Parallel()
		overMid := strings.Repeat("M", 260*1024)
		bearerFillLine := "Authorization: Bearer " + strings.Repeat("z", 10000) + "\n"
		evictFiller70K := strings.Repeat(bearerFillLine, 7)

		t.Run("1_pos0_structured_record_clears_entry_logfmt", func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				prefix string
			}{
				{"iso8601_ts_level", "2026-11-27T10:00:00Z ERROR "},
				{"bracket_ts", "[2026-11-27T10:00:00Z] "},
				{"zap_level", "ERROR\t"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					seg := "level=error msg=\"{\\\"client_secret\\\":\\\"[REDACTED]\n[REDACTED]\n" +
						tc.prefix + "detail=\\\"{\\\"refresh_token\\\":\\\"SEC_LINE3\" k=1\n" +
						"LEAK_LINE_4\"}\nvisible_1e\n"
					br := strings.Index(seg, tc.prefix)
					if br <= 0 || seg[br-1] != '\n' {
						t.Fatalf("bad br=%d", br)
					}
					directGot := applyDiagRedactionSpans(seg, collectSegmentSpansWithQuoteBarriers(seg, nil, false, nil, nil))
					untypedGot := applyDiagRedactionSpans(seg, collectSegmentSpansWithQuoteBarriers(seg, []int{br}, false, nil, nil))
					typedGot := applyDiagRedactionSpans(seg, collectSegmentSpansWithTypedQuoteBarriers(seg, []diagQuoteBarrier{{pos: br, enterLogfmtKnown: true, enterLogfmtQuoted: true}}, false, nil, nil))
					pos0Got := sanitizeCollectorDiagnosticsWithExporterIDAndEntryState(seg[br:], nil, nil, true)
					for label, out := range map[string]string{
						"direct":  directGot,
						"untyped": untypedGot,
						"typed":   typedGot,
						"pos0":    pos0Got,
					} {
						for _, bad := range []string{"SEC_LINE3", "LEAK_LINE_4"} {
							if strings.Contains(out, bad) {
								t.Fatalf("%s leaked %q in %q", label, bad, out)
							}
						}
						if !strings.Contains(out, "visible_1e") {
							t.Fatalf("%s lost visible_1e in %q", label, out)
						}
					}
				})
			}
		})

		t.Run("2_3line_collapse_clears_stale_logfmt_after_close", func(t *testing.T) {
			secSingle := `X\"Y`
			secML := "ML_A\nML_MID\"\nML_B"
			cases := []struct {
				name    string
				payload string
				vis     string
			}{
				{
					name:    "midline_after_3line_collapse",
					payload: "level=error msg=\"{\\\"client_secret\\\":\\\"FIRST\nX\\\"Y ML_A\nML_MID\"\nML_B detail=\\\"{\\\"refresh_token\\\":\\\"JSON_SECRET\" k=1\nSTILL_IN_JSON\"}\nvisible_3l_mid\n",
					vis:     "visible_3l_mid",
				},
				{
					name:    "newline_after_3line_collapse",
					payload: "level=error msg=\"{\\\"client_secret\\\":\\\"FIRST\nX\\\"Y ML_A\nML_MID\"\nML_B\ndetail=\\\"{\\\"refresh_token\\\":\\\"JSON_SECRET\" k=1\nSTILL_IN_JSON\"}\nvisible_3l_nl\n",
					vis:     "visible_3l_nl",
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					directGot := sanitizeCollectorDiagnosticsWithExporterID(tc.payload, collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, secSingle, secML), nil)
					for _, bad := range []string{"FIRST", "ML_A", "ML_MID", "ML_B", "JSON_SECRET", "STILL_IN_JSON"} {
						if strings.Contains(directGot, bad) {
							t.Fatalf("direct leaked %q in %q", bad, directGot)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.payload), []int{0, 1, 7, 4096}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secSingle, secML)
						writeDiagBoundaryChunks(t, &buf, tc.payload, step)
						got := buf.String()
						for _, bad := range []string{"FIRST", "ML_A", "ML_MID", "ML_B", "JSON_SECRET", "STILL_IN_JSON"} {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q in %q", step, bad, got)
							}
						}
						if !strings.Contains(got, tc.vis) {
							t.Fatalf("step=%d lost %q in %q", step, tc.vis, got)
						}
					}
				})
			}
		})

		t.Run("3_materialize_and_evict_preserve_quoteBarriers", func(t *testing.T) {
			t.Run("collapsedTail_emits_quoteBarrier_then_evicts", func(t *testing.T) {
				var midLines []string
				for i := range 30 {
					midLines = append(midLines, fmt.Sprintf("ML_MID_%02d", i))
				}
				secML := strings.Join(midLines, "\n") + "\nML_B\\\"}\\\""
				fillUnit := "k=" + strings.Repeat("x", 180) + "\n"
				preFiller := strings.Repeat(fillUnit, 355) + "pad=" + strings.Repeat("z", 180) + "\n"
				lineA := "level=error msg=\"{\\\"client_secret\\\":\\\"OPEN_A\n"
				lineBBlock := strings.Join(midLines, "\n") + "\n"
				lineC := "ML_B\\\"}\\\" tail=9 vis1a_tok\n"
				evict60K := strings.Repeat(bearerFillLine, 6) + "Authorization: Bearer " + strings.Repeat("w", 8000) + "\n"
				payload := preFiller + lineA + lineBBlock + lineC + evict60K + "visible_after_1a\n"
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secML)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"OPEN_A", "ML_MID_00", "ML_B", "[diagnostics truncated]"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d unexpected %q in tail=%q", step, bad, got[max(0, len(got)-220):])
						}
					}
					for _, vis := range []string{"tail=9", "vis1a_tok", "visible_after_1a"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("step=%d lost %q in tail=%q", step, vis, got[max(0, len(got)-220):])
						}
					}
				}
			})

			t.Run("collapsedTail_with_tail_escaped_quote_preserves_detail", func(t *testing.T) {
				var midLines []string
				for i := range 30 {
					midLines = append(midLines, fmt.Sprintf("ML2_MID_%02d", i))
				}
				secML := strings.Join(midLines, "\n") + "\nML2_B\\\"}\\\""
				fillUnit := "k=" + strings.Repeat("x", 180) + "\n"
				preFiller := strings.Repeat(fillUnit, 354) + "pad=" + strings.Repeat("z", 345) + "\n"
				lineA := "level=error msg=\"{\\\"client_secret\\\":\\\"OPEN_A2\n"
				lineBBlock := strings.Join(midLines, "\n") + "\n"
				lineC := "ML2_B\\\"}\\\" detail=\\\"{\\\"refresh_token\\\":\\\"TAIL_SEC2\\\"\\\" tail=9 vis1a2\n"
				evict60K := strings.Repeat(bearerFillLine, 6) + "Authorization: Bearer " + strings.Repeat("w", 8000) + "\n"
				payload := preFiller + lineA + lineBBlock + lineC + evict60K + "visible_after_1a2\n"
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secML)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"OPEN_A2", "ML2_MID_00", "ML2_B", "TAIL_SEC2", "[diagnostics truncated]"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d unexpected %q in tail=%q", step, bad, got[max(0, len(got)-220):])
						}
					}
					for _, vis := range []string{"tail=9", "vis1a2", "visible_after_1a2"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("step=%d lost %q in tail=%q", step, vis, got[max(0, len(got)-220):])
						}
					}
				}
			})

			t.Run("tryMaterialize_preserves_quoteBarrierAfter_without_eviction", func(t *testing.T) {
				secSingle := `X\"Y`
				mlA := strings.Repeat("q", 200)
				secML := mlA + "\nML_B"
				fillUnit := "f=" + strings.Repeat("y", 180) + "\n"
				preFiller := strings.Repeat(fillUnit, 355) + strings.Repeat("a", 190) + "\n"
				lineA := "level=error msg=\"{\\\"client_secret\\\":\\\"FIRST_1B\n"
				lineB := "X\\\"Y\n"
				lineB1 := "pre_mla " + mlA + "\n"
				lineC := "ML_B " + strings.Repeat("v", 115) + " visible_1b\n"
				payload := preFiller + lineA + lineB + lineB1 + lineC + "visible_after_1b\n"
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secSingle, secML)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"FIRST_1B", mlA, "ML_B", "[diagnostics truncated]"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d unexpected %q", step, bad)
						}
					}
					for _, vis := range []string{"visible_1b", "visible_after_1b"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("step=%d lost %q in tail=%q", step, vis, got[max(0, len(got)-220):])
						}
					}
				}
			})

			t.Run("materializeSegmentBeforeEvict_preserves_quoteBarrierAfter_on_overlapPreserved", func(t *testing.T) {
				secSingle := `X\"Y`
				secML1 := "ML1_A\nML1_B"
				secML2 := "ML2_A\nML2_B"
				secPad := "PAD_H\n" + strings.Repeat("K", 62*1024) + "\nPAD_T"
				lineA := "level=error msg=\"{\\\"client_secret\\\":\\\"FIRST_1C_" + strings.Repeat("a", 6000) + "\n"
				lineB := "X\\\"Y\n"
				lineB1 := "ML1_A\n"
				lineC := "ML1_B visible_1c_mid\n"
				postBearer := strings.Repeat("Authorization: Bearer "+strings.Repeat("b", 950)+"\n", 62)
				part1 := lineA + lineB + lineB1 + lineC + postBearer
				part2 := "ML2_A\nML2_B\nvisible_after_1c\n"
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secSingle, secML1, secML2, secPad)
				_, _ = buf.Write([]byte(part1))
				_, _ = buf.Write([]byte(part2))
				got := buf.String()
				for _, bad := range []string{"FIRST_1C", "ML1_A", "ML1_B", "ML2_A", "ML2_B", "PAD_H"} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked %q in tail=%q", bad, got[max(0, len(got)-220):])
					}
				}
				for _, vis := range []string{"visible_1c_mid", "visible_after_1c"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("lost %q in tail=%q", vis, got[max(0, len(got)-220):])
					}
				}
			})
		})

		t.Run("4_spanClosedQuote_covers_closing_quote_and_reopened_secret", func(t *testing.T) {
			secML := "ML_A\nML_B\\\"}\\\""
			payload := "level=error msg=\"{\\\"client_secret\\\":\\\"FIRST_1D ML_A\n" +
				"ML_B\\\"}\\\" visible_middle_1d \"client_secret\":\"OPEN_1D\n" +
				"OPEN_1D_CONT\" tail=9\n" +
				"visible_after_1d\n"
			for _, step := range diagParityChunkSteps(len(payload), []int{0, 1, 7, 4096}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secML)
				writeDiagBoundaryChunks(t, &buf, payload, step)
				got := buf.String()
				for _, bad := range []string{"FIRST_1D", "ML_A", "ML_B", "OPEN_1D", "OPEN_1D_CONT"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked %q in %q", step, bad, got)
					}
				}
				for _, vis := range []string{"visible_middle_1d", "visible_after_1d"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("step=%d lost %q in %q", step, vis, got)
					}
				}
			}
		})

		t.Run("5_computeFirstLineSafePrefix_preserves_pendLogfmt", func(t *testing.T) {
			sec := "SPEC_0_2B_TOK\n" + overMid + "\nTAIL_2B"
			payload := "level=error msg=\"hello_2b\n" +
				"hello_cont detail=\\\"{\\\"client_secret\\\":\\\"INNER\" tail=1 auth=SPEC_0_2B_TOK\n" +
				overMid + "\nTAIL_2B vis_tail_2b\n" + evictFiller70K
			directGot := sanitizeCollectorDiagnosticsWithExporterID(payload, collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, sec, "SPEC_0_2B_TOK"), nil)
			if !strings.Contains(directGot, "tail=1") {
				t.Fatalf("direct missing tail=1: %q", directGot[:min(300, len(directGot))])
			}
			for _, step := range diagParityChunkSteps(len(payload), []int{0, 4096}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec, "SPEC_0_2B_TOK")
				writeDiagBoundaryChunks(t, &buf, payload, step)
				got := buf.String()
				for _, bad := range []string{"INNER", "SPEC_0_2B_TOK", "TAIL_2B"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked %q in %q", step, bad, got)
					}
				}
				for _, vis := range []string{"hello_cont", "tail=1", "vis_tail_2b"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("step=%d lost %q in %q", step, vis, got[:min(300, len(got))])
					}
				}
			}
		})

		t.Run("6_applyOverlongCrossOmittedRedactions_unverified_meta_fails_closed", func(t *testing.T) {
			secCol := "SPEC_0_2A\nSPEC_1_2A"
			secOver := "SPEC_0_2A\nSPEC_1_2A\n" + overMid + "\nTAIL_2A"
			payload := "UNREL_2A\nvis_prefix_2a SPEC_0_2A\nSPEC_1_2A\n" + overMid + "\nTAIL_2A vis_tail_2a\n"
			for _, step := range diagParityChunkSteps(len(payload), []int{0, 7, 4096}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secCol, secOver)
				writeDiagBoundaryChunks(t, &buf, payload, step)
				got := buf.String()
				for _, bad := range []string{"SPEC_0_2A", "SPEC_1_2A", "TAIL_2A"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked %q in %q", step, bad, got)
					}
				}
				for _, vis := range []string{"UNREL_2A", "vis_tail_2a"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("step=%d erased %q in %q", step, vis, got)
					}
				}
			}
		})
	})

	t.Run("i177_s9_review_followups", func(t *testing.T) {
		t.Parallel()
		fastSteps := []int{0, 1, 7, 4096}

		t.Run("1_midline_quote_barrier_slice_preserves_pos0_logfmt", func(t *testing.T) {
			secML := "ML_A\nML_B\\\""
			payload := "level=error msg=\"{\\\"client_secret\\\":\\\"FIRST\nML_A\nML_B\"[2026-11-27T10:00:00Z] note=\" ok=1\ndetail=\"{\\\"refresh_token\\\":\\\"SEC_LINE4\" k=1\nLEAK_LINE_5\"}\nvisible_s9_1\n"
			for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secML)
				writeDiagBoundaryChunks(t, &buf, payload, step)
				got := buf.String()
				for _, bad := range []string{"FIRST", "ML_A", "ML_B", "SEC_LINE4", "LEAK_LINE_5"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked %q in %q", step, bad, got)
					}
				}
				if !strings.Contains(got, "visible_s9_1") {
					t.Fatalf("step=%d lost visible_s9_1 in %q", step, got)
				}
			}

			segMidLine := "level=error msg=\"{\\\"client_secret\\\":\\\"[REDACTED][2026-11-27T10:00:00Z] note=1 {\\\"refresh_token\\\":\\\"SEC_1\" ok=1 visible=s9_1\n"
			brMid := strings.Index(segMidLine, "[2026-11-27T10:00:00Z]")
			if brMid <= 0 || segMidLine[brMid-1] == '\n' {
				t.Fatalf("expected mid-line barrier index, got %d", brMid)
			}
			segTwoBarriers := "level=error msg=\"{\\\"client_secret\\\":\\\"[REDACTED][2026-11-27T10:00:00Z] mid_tok [REDACTED][2026-11-27T10:00:01Z] {\\\"refresh_token\\\":\\\"SEC_2\" ok=1 visible=s9_1b\n"
			br2a := strings.Index(segTwoBarriers, "[2026-11-27T10:00:00Z]")
			br2b := strings.Index(segTwoBarriers, "[2026-11-27T10:00:01Z]")
			for _, tc := range []struct {
				name     string
				seg      string
				barriers []diagQuoteBarrier
				wantVis  string
				wantNo   []string
			}{
				{
					name:     "midline_untyped_preserves_logfmt",
					seg:      segMidLine,
					barriers: []diagQuoteBarrier{{pos: brMid, untypedInherit: true}},
					wantVis:  "ok=1 visible=s9_1",
					wantNo:   []string{"SEC_1"},
				},
				{
					name:     "midline_typed_preserves_logfmt",
					seg:      segMidLine,
					barriers: []diagQuoteBarrier{{pos: brMid, enterLogfmtKnown: true, enterLogfmtQuoted: true}},
					wantVis:  "ok=1 visible=s9_1",
					wantNo:   []string{"SEC_1"},
				},
				{
					name:     "chained_midline_nextSubInLogfmt_preserves_logfmt",
					seg:      segTwoBarriers,
					barriers: []diagQuoteBarrier{{pos: br2a, enterLogfmtKnown: true, enterLogfmtQuoted: true}, {pos: br2b, untypedInherit: true}},
					wantVis:  "ok=1 visible=s9_1b",
					wantNo:   []string{"SEC_2"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					got := applyDiagRedactionSpans(tc.seg, collectSegmentSpansWithTypedQuoteBarriers(tc.seg, tc.barriers, false, nil, nil))
					for _, bad := range tc.wantNo {
						if strings.Contains(got, bad) {
							t.Fatalf("leaked %q in %q", bad, got)
						}
					}
					if !strings.Contains(got, tc.wantVis) {
						t.Fatalf("lost %q in %q", tc.wantVis, got)
					}
				})
			}

			t.Run("line_start_barrier_resets_stale_logfmt", func(t *testing.T) {
				segNL := "level=error msg=\"UNCLOSED\n[2026-11-27T10:00:00Z] detail=\"{\\\"refresh_token\\\":\\\"SEC_NL\" ok=1\nLEAK_NL\"}\nvisible_nl\n"
				brNL := strings.Index(segNL, "[2026-11-27T10:00:00Z]")
				if brNL <= 0 || segNL[brNL-1] != '\n' {
					t.Fatalf("expected line-start barrier index, got %d", brNL)
				}
				got := applyDiagRedactionSpans(segNL, collectSegmentSpansWithTypedQuoteBarriers(segNL, []diagQuoteBarrier{{pos: brNL, enterLogfmtKnown: true, enterLogfmtQuoted: true}}, false, nil, nil))
				for _, bad := range []string{"SEC_NL", "LEAK_NL"} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked %q in %q", bad, got)
					}
				}
				if !strings.Contains(got, "visible_nl") {
					t.Fatalf("lost visible_nl in %q", got)
				}
			})
		})

		t.Run("2_tryMaterialize_non_collapsedTail_midline_barrier", func(t *testing.T) {
			var midLines, shrinkLines []string
			for i := range 25 {
				midLines = append(midLines, fmt.Sprintf("ML2N_%02d", i))
			}
			for i := range 15 {
				shrinkLines = append(shrinkLines, fmt.Sprintf("SHRINK_2N_%02d_ssssssssss", i))
			}
			mlShrink := strings.Join(shrinkLines, "\n") + "\n"
			secShrink := strings.TrimSuffix(mlShrink, "\n")
			fillUnit := "p=" + strings.Repeat("x", 180) + "\n"
			// Size preFiller (65095) + mlShrink (360) + lineA (47) + lineB0 (11) = 65513 bytes <= 64KB, so lineC enters tryMaterializeCompletedLineLocked while shrinking mlShrink keeps newSegText <= 64KB with collapsedTail=false.
			preFiller := strings.Repeat(fillUnit, 355) + "pad=" + strings.Repeat("z", 125) + "\n"
			lineA := "level=error msg=\"{\\\"client_secret\\\":\\\"OPEN_2N\n"
			lineB0 := "-----BEGIN PRIVATE KEY-----\n"
			lineMid := strings.Join(midLines, "\n") + "\n"

			t.Run("nextQuoted_none_with_tail", func(t *testing.T) {
				secML := lineMid + "-----END PRIVATE KEY-----ML2N_END\\\"}\\\""
				lineC := "-----END PRIVATE KEY-----ML2N_END\\\"}\\\" tail=9 vis_2n1\n"
				payload := preFiller + mlShrink + lineA + lineB0 + lineMid + lineC + "visible_after_2n1\n"
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secShrink, secML)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"SHRINK_2N_00", "OPEN_2N", "ML2N_00", "ML2N_END", "[diagnostics truncated]"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d unexpected %q in tail=%q", step, bad, got[max(0, len(got)-240):])
						}
					}
					for _, vis := range []string{"tail=9", "vis_2n1", "visible_after_2n1"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("step=%d lost %q in tail=%q", step, vis, got[max(0, len(got)-240):])
						}
					}
				}
			})

			t.Run("nextQuoted_open_after_close", func(t *testing.T) {
				secML := lineMid + "-----END PRIVATE KEY-----ML2N_END\\\"}\\\""
				lineC := "-----END PRIVATE KEY-----ML2N_END\\\"}\\\" vis_2n2 \"client_secret\":\"OPEN_2N2\nOPEN_2N2_CONT\"}\nvisible_after_2n2\n"
				payload := preFiller + mlShrink + lineA + lineB0 + lineMid + lineC
				for _, step := range diagParityChunkSteps(len(payload), []int{0, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secShrink, secML)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					for _, bad := range []string{"SHRINK_2N_00", "OPEN_2N", "ML2N_00", "ML2N_END", "OPEN_2N2", "OPEN_2N2_CONT", "[diagnostics truncated]"} {
						if strings.Contains(got, bad) {
							t.Fatalf("step=%d unexpected %q in tail=%q", step, bad, got[max(0, len(got)-240):])
						}
					}
					for _, vis := range []string{"vis_2n2", "visible_after_2n2"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("step=%d lost %q in tail=%q", step, vis, got[max(0, len(got)-240):])
						}
					}
				}
			})
		})

		t.Run("3_appendDiagQuoteBarrierSorted_and_collapsedIntoNext_barriers", func(t *testing.T) {
			t.Run("unit_out_of_order_insert_and_dedupe", func(t *testing.T) {
				var barriers []diagQuoteBarrier
				barriers = appendDiagQuoteBarrierSorted(barriers, diagQuoteBarrier{pos: 30, enterLogfmtKnown: true, enterLogfmtQuoted: true})
				barriers = appendDiagQuoteBarrierSorted(barriers, diagQuoteBarrier{pos: 10, enterLogfmtKnown: true, enterLogfmtQuoted: false})
				barriers = appendDiagQuoteBarrierSorted(barriers, diagQuoteBarrier{pos: 20, enterLogfmtKnown: false})
				barriers = appendDiagQuoteBarrierSorted(barriers, diagQuoteBarrier{pos: 20, enterLogfmtKnown: true, enterLogfmtQuoted: true})
				if len(barriers) != 3 || barriers[0].pos != 10 || barriers[1].pos != 20 || !barriers[1].enterLogfmtKnown || !barriers[1].enterLogfmtQuoted || barriers[2].pos != 30 {
					t.Fatalf("unexpected barrier slice: %+v", barriers)
				}
			})

			t.Run("collapsedIntoNext_preserves_quoteBarrierAfter_across_multimatch", func(t *testing.T) {
				var midLines []string
				for i := range 20 {
					midLines = append(midLines, fmt.Sprintf("ML1_M%02d", i))
				}
				secSingle := `X" k=1`
				secML1 := "m=ML1_00\n" + strings.Join(midLines, "\n") + "\nML1_B"
				secML2 := "Z_HEAD\nX\" k=1 m=ML1_00\n" + strings.Join(midLines, "\n") + "\nML1_B tail=1\nML2_TAIL"
				fillUnit := "p=" + strings.Repeat("x", 180) + "\n"
				preFiller := strings.Repeat(fillUnit, 356) + "pad=" + strings.Repeat("z", 140) + "\n"
				lineA := "level=error msg=\"{\\\"client_secret\\\":\\\"OPEN_A\n"
				lineB0 := "Z_HEAD\n"
				lineB := "X\" k=1 m=ML1_00\n"
				lineMid := strings.Join(midLines, "\n") + "\n"
				lineC := "ML1_B tail=1\n"
				lineD := "ML2_TAIL k=2 detail=\\\"{\\\"refresh_token\\\":\\\"SEC_D\" k=3\nLEAK_E_P1\"}\nvisible_after_p1\n"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secSingle, secML1, secML2)
				_, _ = buf.Write([]byte(preFiller + lineA + lineB0 + lineB + lineMid + lineC))
				_, _ = buf.Write([]byte(lineD))
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("unexpected truncation in tail=%q", got[max(0, len(got)-240):])
				}
				for _, bad := range []string{"OPEN_A", "Z_HEAD", "ML1_00", "SEC_D", "LEAK_E_P1"} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked %q in tail=%q", bad, got[max(0, len(got)-300):])
					}
				}
				if !strings.Contains(got, "visible_after_p1") {
					t.Fatalf("lost visible_after_p1 in tail=%q", got[max(0, len(got)-300):])
				}
			})

			t.Run("fromRetained_multimatch_redacted_marker_preserves_barrier", func(t *testing.T) {
				secSingle := `X" k=1`
				secMarker := "PRE_4C=1\n[REDACTED] vis_4c"
				fillUnit := "p=" + strings.Repeat("x", 180) + "\n"
				lineA := "level=error msg=\"{\\\"client_secret\\\":\\\"OPEN_A\n"
				lineB0 := "X\" k=1 PRE_4C=1\n"
				lineB1 := "m=ML1_4C_00\n"
				lineC := "ML1_B vis_4c \"client_secret\":\"OPEN_4C\n"
				longBearer := "Authorization: Bearer " + strings.Repeat("w", 2000) + "\n"
				var bigMid []string
				for i := range 6 {
					bigMid = append(bigMid, fmt.Sprintf("ML1_4C_%02d_%s", i, strings.Repeat("m", 380)))
				}
				secML1Big := "m=ML1_4C_00\n" + strings.Join(bigMid, "\n") + "\nML1_B"
				preClean := strings.Repeat(fillUnit, 344) + "pad=" + strings.Repeat("z", 120) + "\n"
				payload := preClean + lineA + lineB0 + lineB1 + strings.Join(bigMid, "\n") + "\n" + lineC +
					strings.Repeat(longBearer, 35) +
					"CLOSE_4C\" visible_after_4c\n" +
					"level=error detail=\\\"{\\\"refresh_token\\\":\\\"SEC_4C\" k=1\nLEAK_E_4C\"}\nvisible_end_4c\n"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secSingle, secML1Big, secMarker)
				_, _ = buf.Write([]byte(payload))
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("unexpected truncation in tail=%q", got[max(0, len(got)-220):])
				}
				for _, bad := range []string{"OPEN_A", "OPEN_4C", "SEC_4C", "LEAK_E_4C"} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked %q in tail=%q", bad, got[max(0, len(got)-300):])
					}
				}
				for _, vis := range []string{"visible_after_4c", "visible_end_4c"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("lost %q in tail=%q", vis, got[max(0, len(got)-300):])
					}
				}
			})
		})

		t.Run("4_pendingQuoteClosedInLine_prefers_earlier_bare_quote", func(t *testing.T) {
			for _, utc := range []struct {
				name      string
				line      string
				pendQuote diagOpenQuoteKind
				wantStart int
				wantEnd   int
				wantOK    bool
			}{
				{
					name:      "earlier_bare_quote_with_later_escaped",
					line:      `ML_B" tail=1 mid="a\"b"`,
					pendQuote: diagOpenQuoteEscapedLogfmt,
					wantStart: 4,
					wantEnd:   5,
					wantOK:    true,
				},
				{
					name:      "earlier_escaped_quote_with_later_bare",
					line:      `ML_B\" tail=1 mid" ok=1`,
					pendQuote: diagOpenQuoteEscapedLogfmt,
					wantStart: 4,
					wantEnd:   6,
					wantOK:    true,
				},
			} {
				cs, ce, ok := pendingQuoteClosedInLine(utc.line, utc.pendQuote)
				if ok != utc.wantOK || cs != utc.wantStart || ce != utc.wantEnd {
					t.Fatalf("%s: got (%d, %d, %v) want (%d, %d, %v)", utc.name, cs, ce, ok, utc.wantStart, utc.wantEnd, utc.wantOK)
				}
			}

			secML := "ML_A\nML_B\""
			payload := "level=error msg=\"{\\\"client_secret\\\":\\\"FIRST\nML_A\nML_B\" visible_mid=1 note=\"ok\\\"2\"\n{\"refresh_token\":\"OPEN_2\nOPEN_2_CONT\"}\nvisible_after_s9_4\n"
			for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secML)
				writeDiagBoundaryChunks(t, &buf, payload, step)
				got := buf.String()
				for _, bad := range []string{"FIRST", "ML_A", "ML_B", "OPEN_2", "OPEN_2_CONT"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked %q in %q", step, bad, got)
					}
				}
				for _, vis := range []string{"visible_mid=1", `note="ok\"2"`, "visible_after_s9_4"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("step=%d lost %q in %q", step, vis, got)
					}
				}
			}
		})

		t.Run("5_collapsedTail_preserves_merged_lineA_prefix_in_rawLines", func(t *testing.T) {
			var midLines []string
			for i := range 30 {
				midLines = append(midLines, fmt.Sprintf("ML2_MID_%02d", i))
			}
			secML := strings.Join(midLines, "\n") + "\nML_B\\\"}\""
			fillUnit := "k=" + strings.Repeat("x", 180) + "\n"
			preFiller := strings.Repeat(fillUnit, 355) + "pad=" + strings.Repeat("z", 169) + "\n"
			lineA := "vis_lineA_p2 level=error msg=\"{\\\"client_secret\\\":\\\"OPEN_A\n"
			lineBBlock := strings.Join(midLines, "\n") + "\n"
			lineC := "ML_B\\\"}\" visible_after_p2\n"
			lineD := "level=error detail=\\\"{\\\"refresh_token\\\":\\\"SEC_E\" k=1\nLEAK_E_P2\"}\nvisible_end_p2\n"
			payload := preFiller + lineA + lineBBlock + lineC + lineD

			for _, step := range diagParityChunkSteps(len(payload), []int{0, 4096}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secML)
				writeDiagBoundaryChunks(t, &buf, payload, step)
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("step=%d truncated in tail=%q", step, got[max(0, len(got)-220):])
				}
				for _, bad := range []string{"OPEN_A", "ML2_MID_00", "ML_B", "SEC_E", "LEAK_E_P2"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked %q in tail=%q", step, bad, got[max(0, len(got)-320):])
					}
				}
				for _, vis := range []string{"vis_lineA_p2", "visible_after_p2", "visible_end_p2"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("step=%d lost %q in tail=%q", step, vis, got[max(0, len(got)-320):])
					}
				}
			}

			t.Run("evict_lineA_before_lineC", func(t *testing.T) {
				longBearer := "Authorization: Bearer " + strings.Repeat("w", 2500) + "\n"
				var bigMid []string
				for i := range 6 {
					bigMid = append(bigMid, fmt.Sprintf("ML2_BIG_%02d_%s", i, strings.Repeat("m", 390)))
				}
				secBig := strings.Join(bigMid, "\n") + "\nML_B\\\"}\""
				pre := strings.Repeat(fillUnit, 344) + "pad=" + strings.Repeat("z", 109) + "\n"
				p := pre + lineA + strings.Join(bigMid, "\n") + "\n" + lineC + strings.Repeat(longBearer, 25) + lineD
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secBig)
				writeDiagBoundaryChunks(t, &buf, p, 0)
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("truncated: %q", got[max(0, len(got)-220):])
				}
				if !strings.Contains(got, "vis_lineA_p2 level=error msg=\"{\\\"client_secret\\\":\\\"[REDACTED] visible_after_p2") {
					t.Fatalf("lost merged lineA prefix in tail=%q", got[max(0, len(got)-360):])
				}
			})
		})

		t.Run("6_extraClosedPendQuote_with_exitQuote_none_and_second_multiline", func(t *testing.T) {
			secML1 := "ML1_A\nML1_B\\\"}\\\""
			secML2 := "ML2_A\nML2_B"
			payload := "level=error msg=\"{\\\"client_secret\\\":\\\"FIRST ML1_A\nML1_B\\\"}\\\" visible_s9_6 ML2_A\nML2_B visible_s9_6_end\n"
			for _, step := range diagParityChunkSteps(len(payload), fastSteps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secML1, secML2)
				writeDiagBoundaryChunks(t, &buf, payload, step)
				got := buf.String()
				for _, bad := range []string{"FIRST", "ML1_A", "ML1_B", "ML2_A", "ML2_B"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked %q in %q", step, bad, got)
					}
				}
				for _, vis := range []string{"visible_s9_6", "visible_s9_6_end"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("step=%d lost %q in %q", step, vis, got)
					}
				}
			}
		})

		t.Run("7_failClosedPreserved_snaps_interior_barriers", func(t *testing.T) {
			ent := diagRawLineEntry{
				rawLine:   "pre_1234 MIDDLE_SPAN tail_vis",
				cleanLine: "pre_1234 [REDACTED] mid_unalign tail_vis",
				quoteBarriersRel: []diagQuoteBarrier{
					{pos: 22, enterLogfmtKnown: true, enterLogfmtQuoted: true},
				},
			}
			extra := []diagSpan{{
				start: 9,
				end:   len("pre_1234 MIDDLE_SPAN"),
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			}}
			got, barriers := applyExtraSpansToPreservedTailWithBarriers(ent, extra)
			wantOut := "pre_1234 [REDACTED] tail_vis"
			wantPos := len("pre_1234 [REDACTED]")
			if got != wantOut {
				t.Fatalf("got=%q want=%q", got, wantOut)
			}
			if len(barriers) != 1 || barriers[0].pos != wantPos || barriers[0].enterLogfmtKnown {
				t.Fatalf("expected snapped unknown barrier at pos=%d, got=%+v", wantPos, barriers)
			}
		})
	})

	t.Run("i177_s10_review_followups", func(t *testing.T) {
		t.Parallel()
		bearerFillLine := "Authorization: Bearer " + strings.Repeat("z", 10000) + "\n"
		evictFiller70K := strings.Repeat(bearerFillLine, 7)

		t.Run("1_collapsedPrefix_taint_and_stale_offset_guards", func(t *testing.T) {
			t.Run("1a_single_config_nested_multiline_does_not_leak_cPref", func(t *testing.T) {
				mlA := "MLA9A_" + strings.Repeat("r", 394)
				mlB := "MLB9A_" + strings.Repeat("b", 12)
				mlC := "MLC9A_" + strings.Repeat("c", 12)
				lineB := "PRE_SECRET_9A " + mlA + "\n"
				lineC := mlB + " " + strings.Repeat("v", 150) + "\n"
				lineD := mlC + "\n"
				sec1 := mlA + "\n" + mlB
				sec2 := strings.TrimSuffix(lineB, "\n") + "\n" + strings.TrimSuffix(lineC, "\n") + "\n" + mlC
				fillUnit := "k=" + strings.Repeat("x", 180) + "\n"
				preFiller := strings.Repeat(fillUnit, 355)
				payload := preFiller + lineB + lineC + lineD + evictFiller70K + "visible_end_9a\n"

				for _, step := range diagParityChunkSteps(len(payload), []int{0, 65380, 4096}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1, sec2)
					writeDiagBoundaryChunks(t, &buf, payload, step)
					got := buf.String()
					if strings.Contains(got, "[diagnostics truncated]") {
						t.Fatalf("step=%d unexpected truncation in 1a", step)
					}
					if strings.Contains(got, "PRE_SECRET_9A") {
						t.Fatalf("step=%d leaked PRE_SECRET_9A via collapsedPrefixLen in tail=%q", step, got[max(0, len(got)-260):])
					}
					if !strings.Contains(got, "visible_end_9a") {
						t.Fatalf("step=%d lost visible_end_9a", step)
					}
				}
			})

			t.Run("1b_midstream_SetCredentialRedactions_cPref_only_extraByLine_nil", func(t *testing.T) {
				mlA := "MLA9B_" + strings.Repeat("r", 394)
				sec1 := mlA + "\nML9B_B"
				fillUnit := "k=" + strings.Repeat("x", 180) + "\n"
				preFiller := strings.Repeat(fillUnit, 355)
				oldHdr := "OLD_HDR_9B\n"
				lineB := "PRE_SECRET_9B " + mlA + "\n"
				lineC := "ML9B_B " + strings.Repeat("v", 160) + "\n"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1)
				_, _ = buf.Write([]byte(preFiller + oldHdr + lineB + lineC))
				sec2 := "OLD_HDR_9B\nPRE_SECRET_9B"
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1, sec2)
				_, _ = buf.Write([]byte(evictFiller70K + "visible_end_9b\n"))
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("unexpected truncation in 1b")
				}
				if strings.Contains(got, "PRE_SECRET_9B") {
					t.Fatalf("leaked PRE_SECRET_9B in 1b tail=%q", got[max(0, len(got)-260):])
				}
				if !strings.Contains(got, "visible_end_9b") {
					t.Fatalf("lost visible_end_9b")
				}
			})

			t.Run("1c_midstream_SetCredentialRedactions_exact_prefix_match", func(t *testing.T) {
				mlA := "MLA1G_" + strings.Repeat("r", 394)
				sec1 := mlA + "\nML1G_B"
				fillUnit := "k=" + strings.Repeat("x", 180) + "\n"
				preFiller := strings.Repeat(fillUnit, 355)
				oldHdr := "OLD_HDR_1G\n"
				lineB := "PRE_SECRET_1G " + mlA + "\n"
				lineC := "ML1G_B " + strings.Repeat("v", 160) + "\n"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1)
				_, _ = buf.Write([]byte(preFiller + oldHdr + lineB + lineC))
				sec2 := "OLD_HDR_1G\nPRE_SECRET_1G " + mlA
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1, sec2)
				_, _ = buf.Write([]byte(evictFiller70K + "visible_end_1g\n"))
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("unexpected truncation in 1c")
				}
				if strings.Contains(got, "PRE_SECRET_1G") {
					t.Fatalf("leaked PRE_SECRET_1G in 1c tail=%q", got[max(0, len(got)-260):])
				}
				if !strings.Contains(got, "visible_end_1g") {
					t.Fatalf("lost visible_end_1g")
				}
			})

			t.Run("1d_stale_collapsedPrefixLen_after_shorter_redaction", func(t *testing.T) {
				mlA := "MLA9C_" + strings.Repeat("r", 394)
				sec1 := mlA + "\nML9C_B"
				pref1 := "VIS_PREFIX_9C_LONG_KEY "
				fillUnit := "k=" + strings.Repeat("x", 180) + "\n"
				preFiller := strings.Repeat(fillUnit, 355)
				oldHdr := "OLD_HDR_9C\n"
				lineB := pref1 + mlA + "\n"
				visTail := "vis_safe_marker_9c_ok "
				secTail := "TAIL_TOK_9C_SECRET "
				lineC := "ML9C_B " + visTail + secTail + strings.Repeat("v", 150) + "\n"
				lineD := "ML9C_D\n"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1)
				_, _ = buf.Write([]byte(preFiller + oldHdr + lineB + lineC))
				sec2 := "OLD_HDR_9C\n" + strings.TrimSuffix(lineB, "\n") + "\nML9C_B"
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1, sec2)
				afterStage2 := "after_stage2_9c_" + strings.Repeat("a", 120) + "\n"
				_, _ = buf.Write([]byte(afterStage2))
				sec3 := "safe_marker_9c_ok " + secTail + strings.Repeat("v", 150) + "\n" + afterStage2 + "ML9C_D"
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1, sec2, sec3)
				_, _ = buf.Write([]byte(lineD + "visible_9c_end\n"))
				got := buf.String()
				for _, bad := range []string{"VIS_PREFIX_9C_LONG_KEY", "safe_marker_9c_ok", "TAIL_TOK_9C_SECRET", "after_stage2_9c_", "ML9C_D"} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked %q in 1d tail=%q", bad, got[max(0, len(got)-260):])
					}
				}
				for _, vis := range []string{"vis_", "visible_9c_end"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("lost %q in 1d tail=%q", vis, got[max(0, len(got)-260):])
					}
				}
			})

			t.Run("1e_applyDiagRedactionSpansWithTypedMeta_collapsedPrefix_inGroup", func(t *testing.T) {
				seg := "vis0 sec0\nvis1 [REDACTED] tail1\nend2\n"
				meta := []diagRetainedLineMeta{
					{cleanStart: 100, cleanEnd: 110, minID: 1, maxID: 1},
					{cleanStart: 110, cleanEnd: 132, minID: 2, maxID: 3, collapsedPrefixLen: 5},
					{cleanStart: 132, cleanEnd: 137, minID: 4, maxID: 4},
				}
				lineMetaIdx := []int{0, 1, 2}
				spans := []diagSpan{{start: 5, end: 25, kind: diagSpanCred, repl: "[REDACTED]"}}
				out, _, outMeta, outIdx := applyDiagRedactionSpansWithTypedMeta(seg, spans, nil, 100, meta, lineMetaIdx)
				if out != "vis0 [REDACTED] tail1\nend2\n" {
					t.Fatalf("unexpected out=%q", out)
				}
				if len(outMeta) != 2 || len(outIdx) != 3 || outIdx[0] != 0 || outIdx[1] != 0 || outMeta[0].collapsedPrefixLen != 5 {
					t.Fatalf("unexpected outMeta=%+v outIdx=%v", outMeta, outIdx)
				}
			})
		})

		t.Run("2_failClosedPreserved_empty_suffix_and_logfmt_false_snapping", func(t *testing.T) {
			t.Run("empty_suffix_preserves_eol_barrier", func(t *testing.T) {
				ent := diagRawLineEntry{
					rawLine:          "PRE_DUP A_SECRET B_SECRET",
					cleanLine:        "PRE_DUP [REDACTED] PRE_DUP [REDACTED] END_PART",
					quoteBarriersRel: []diagQuoteBarrier{{pos: len("PRE_DUP [REDACTED] PRE_DUP [REDACTED] END_PART"), enterLogfmtKnown: true, enterLogfmtQuoted: false}},
				}
				extra := []diagSpan{{start: len("PRE_DUP A_SECRET "), end: len(ent.rawLine), kind: diagSpanCred, repl: "[REDACTED]"}}
				out, mapped := applyExtraSpansToPreservedTailWithBarriers(ent, extra)
				if len(mapped) == 0 || mapped[len(mapped)-1].pos != len(out) || !mapped[len(mapped)-1].enterLogfmtKnown || mapped[len(mapped)-1].enterLogfmtQuoted {
					t.Fatalf("lost or downgraded EOL barrier when suffix==\"\": out=%q mapped=%+v", out, mapped)
				}
			})

			t.Run("snapped_interior_barrier_preserves_enterLogfmtQuoted_false", func(t *testing.T) {
				ent2 := diagRawLineEntry{
					rawLine:   `level=info msg="DUP MID_A" x=1 {"nested":"DUP MID_B {\"client_secret\":\"VAL" k=v`,
					cleanLine: `level=info msg="[REDACTED] DUP [REDACTED] DUP {\"client_secret\":\"VAL" k=v`,
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len(`level=info msg="[REDACTED] DUP `), enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
				}
				extra := []diagSpan{{
					start: len(`level=info msg="`),
					end:   len(`level=info msg="DUP MID_A" x=1 {"nested":"DUP MID_B `),
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				}}
				out, mapped := applyExtraSpansToPreservedTailWithBarriers(ent2, extra)
				seg := out + "\nLEAK_LINE2_SECRET\n"
				redacted := applyDiagRedactionSpans(seg, collectSegmentSpansWithTypedQuoteBarriers(seg, mapped, false, nil, nil))
				if strings.Contains(redacted, "LEAK_LINE2_SECRET") {
					t.Fatalf("leaked LEAK_LINE2_SECRET after snapping interior barrier: out=%q mapped=%+v redacted=%q", out, mapped, redacted)
				}
			})
		})

		t.Run("3_tryMaterialize_preserves_barriers_inside_collapsedLinePrefix", func(t *testing.T) {
			var ml1Lines, ml2Lines []string
			for i := range 31 {
				ml1Lines = append(ml1Lines, fmt.Sprintf("MLF3A_%02d", i))
			}
			for i := range 30 {
				ml2Lines = append(ml2Lines, fmt.Sprintf("MLF3B_%02d", i))
			}
			sec1 := strings.Join(ml1Lines, "\n") + "\nMLF3A_END\""
			sec2 := "OPEN_F3B\n" + strings.Join(ml2Lines, "\n") + "\nMLF3B_END\""
			fillUnit := "k=" + strings.Repeat("x", 180) + "\n"
			// Stage 1: preFiller (65140) + line1 (29) + ml1Lines (31*11=341) = 65510 <= 65536, then line2 (45 -> 65555) collapses onto line1+ml1Lines as "{\"client_secret\":\"[REDACTED] ok=1 {\"refresh_token\":\"[REDACTED]" (total 65200) with a logfmt=false barrier inside prefix.
			// Stage 2: ml2Lines (30*11=330 -> 65530 <= 65536) + lineC (24 -> 65554 > 65536) collapses onto line2 via tryMaterializeCompletedLineLocked while keeping the earlier prefix barrier in entry.quoteBarriersRel.
			preFiller := strings.Repeat(fillUnit, 355) + "pad=" + strings.Repeat("z", 170) + "\n"
			line1 := "{\"client_secret\":\"OPEN_F3A\n"
			line2 := "MLF3A_END\" ok=1 {\"refresh_token\":\"OPEN_F3B\n"
			lineC := "MLF3B_END\" vis_f3_tail\n"

			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1, sec2)
			payload := preFiller + line1 + strings.Join(ml1Lines, "\n") + "\n" + line2 + strings.Join(ml2Lines, "\n") + "\n" + lineC
			_, _ = buf.Write([]byte(payload))
			buf.mu.Lock()
			var foundCollapsedWithPrefixBarrier bool
			for _, ent := range buf.rawLines {
				if ent.collapsedPrefixLen > 0 && len(ent.quoteBarriersRel) >= 2 {
					for _, br := range ent.quoteBarriersRel {
						if br.pos <= ent.collapsedPrefixLen && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
							foundCollapsedWithPrefixBarrier = true
							break
						}
					}
				}
			}
			buf.mu.Unlock()
			if !foundCollapsedWithPrefixBarrier {
				t.Fatalf("expected collapsedPrefixLen entry to preserve earlier barrier inside collapsedLinePrefix")
			}
			got := buf.String()
			for _, bad := range []string{"OPEN_F3A", "MLF3A_00", "OPEN_F3B", "MLF3B_00", "MLF3B_END", "[diagnostics truncated]"} {
				if strings.Contains(got, bad) {
					t.Fatalf("unexpected %q in tail=%q", bad, got[max(0, len(got)-240):])
				}
			}
			for _, vis := range []string{"ok=1", "vis_f3_tail"} {
				if !strings.Contains(got, vis) {
					t.Fatalf("lost %q in tail=%q", vis, got[max(0, len(got)-240):])
				}
			}
		})

		t.Run("4_tryMaterialize_needEOLBarrier_nextQuoted_non_empty_and_PEM_exit", func(t *testing.T) {
			var shrinkLines []string
			for i := range 15 {
				shrinkLines = append(shrinkLines, fmt.Sprintf("SHRINK_F4_%02d_ssssssssss", i))
			}
			mlShrink := strings.Join(shrinkLines, "\n") + "\n"
			secShrink := strings.TrimSuffix(mlShrink, "\n")
			secClose := `ML_CLOSE_4\"}"`
			secPEM := "PEM_BODY_F4_2\n-----END PRIVATE KEY-----"
			fillUnit := "p=" + strings.Repeat("x", 180) + "\n"
			// Size preFiller (65060) + mlShrink (360) + lineA (41) + lineB (11) + pemLines (23) = 65495 <= 65536, so lineC (67 B -> 65562 > 65536) enters tryMaterializeCompletedLineLocked while mlShrink shrinks cleanly.
			preFiller := strings.Repeat(fillUnit, 355) + "pad=" + strings.Repeat("z", 90) + "\n"
			lineA := "level=error msg=\"{\\\"client_secret\\\":\\\"OPEN_F4A\n"
			lineB := "ML_CLOSE_4\\\"}\"\n"
			pemLines := "-----BEGIN PRIVATE KEY-----\nPEM_BODY_F4_0\nPEM_BODY_F4_1\nPEM_BODY_F4_2\n"
			lineC := "-----END PRIVATE KEY----- vis_f4_mid \"client_secret\":\"OPEN_F4_2\n"
			tailLines := "OPEN_F4_2_CONT\"}\nvisible_f4_end\n"

			for _, splitAfterLineC := range []bool{false, true} {
				name := "single_write"
				if splitAfterLineC {
					name = "split_before_cont"
				}
				t.Run(name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secShrink, secClose, secPEM)
					if splitAfterLineC {
						_, _ = buf.Write([]byte(preFiller + mlShrink + lineA + lineB + pemLines + lineC))
						_, _ = buf.Write([]byte(tailLines))
					} else {
						_, _ = buf.Write([]byte(preFiller + mlShrink + lineA + lineB + pemLines + lineC + tailLines))
					}
					got := buf.String()
					for _, bad := range []string{"SHRINK_F4_00", "OPEN_F4A", "ML_CLOSE_4", "PEM_BODY_F4_0", "OPEN_F4_2", "OPEN_F4_2_CONT", "[diagnostics truncated]"} {
						if strings.Contains(got, bad) {
							t.Fatalf("leaked/unexpected %q in tail=%q", bad, got[max(0, len(got)-260):])
						}
					}
					for _, vis := range []string{"vis_f4_mid", "visible_f4_end"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("lost %q in tail=%q", vis, got[max(0, len(got)-260):])
						}
					}
				})
			}
			t.Run("pem_exit_closes_quote_preserves_following_visible", func(t *testing.T) {
				secP := "PEM_BODY_F4_2\n-----END PRIVATE KEY----- CLOSE_PEM_F4\""
				preP := strings.Repeat(fillUnit, 355) + "pad=" + strings.Repeat("z", 140) + "\n"
				openP := "{\"client_secret\":\"OPEN_F4P\n"
				closeP := "-----END PRIVATE KEY----- CLOSE_PEM_F4\" vis_p_mid\n"
				afterP := "vis_after_pem_end\n"
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secShrink, secP)
				_, _ = buf.Write([]byte(preP + mlShrink + openP + pemLines + closeP + afterP))
				got := buf.String()
				for _, bad := range []string{"SHRINK_F4_00", "OPEN_F4P", "PEM_BODY_F4_0", "CLOSE_PEM_F4", "[diagnostics truncated]"} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked/unexpected %q in tail=%q", bad, got[max(0, len(got)-260):])
					}
				}
				for _, vis := range []string{"vis_p_mid", "vis_after_pem_end"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("lost %q in tail=%q", vis, got[max(0, len(got)-260):])
					}
				}
			})
		})

		t.Run("5_applyDiagRedactionSpansWithTypedMeta_boundary_spEnd_eq_oldRel", func(t *testing.T) {
			seg := "vis0 sec0\n[REDACTED] tail1\n"
			meta := []diagRetainedLineMeta{
				{cleanStart: 0, cleanEnd: 10, minID: 1, maxID: 1},
				{cleanStart: 10, cleanEnd: 27, minID: 2, maxID: 2},
			}
			spans := []diagSpan{{start: 5, end: 10, kind: diagSpanCred, repl: "[REDACTED]"}}
			out, _, outMeta, outIdx := applyDiagRedactionSpansWithTypedMeta(seg, spans, nil, 0, meta, []int{0, 1})
			if out != "vis0 [REDACTED][REDACTED] tail1\n" {
				t.Fatalf("unexpected out=%q", out)
			}
			wantCPref := int32(len("vis0 [REDACTED]"))
			if len(outMeta) != 1 || len(outIdx) != 2 || outIdx[0] != 0 || outIdx[1] != 0 || outMeta[0].collapsedPrefixLen != wantCPref {
				t.Fatalf("expected merged outMeta[0].collapsedPrefixLen=%d when sp.end==oldRel, got outMeta=%+v outIdx=%v", wantCPref, outMeta, outIdx)
			}
		})
	})

	t.Run("i177_s11_review_followups", func(t *testing.T) {
		t.Parallel()
		bearerFillLine := "Authorization: Bearer " + strings.Repeat("z", 10000) + "\n"
		evictFiller70K := strings.Repeat(bearerFillLine, 7)
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}

		t.Run("1_cPrefTainted_walks_past_suppressed_lines", func(t *testing.T) {
			retained := "prefix_line_before_collapsed\nPRE_SEC [REDACTED] vis_tail\n"
			segStart := 0
			entStart := len("prefix_line_before_collapsed\n")
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_SEC ML_0",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					collapsedAppliedSpans:  []diagSpan{{start: 8, end: 12, kind: diagSpanCred, repl: "[REDACTED]"}},
					collapsedAppliedCross:  true,
					cleanStart:             entStart,
					cleanEnd:               entStart,
				},
				{
					rawLine:    "PEM_BODY_MID",
					inPEM:      true,
					suppress:   true,
					cleanStart: segStart,
					cleanEnd:   segStart,
				},
				{
					rawLine:            "-----END PRIVATE KEY----- vis_tail",
					cleanLine:          "PRE_SEC [REDACTED] vis_tail",
					inPEM:              true,
					overlapPreserved:   true,
					collapsedPrefixLen: len("PRE_SEC "),
					cleanStart:         entStart,
					cleanEnd:           len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_SEC ML_0\nPEM_BODY_MID")
			outStr, _, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, segStart, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			if strings.Contains(outStr, "PRE_SEC") {
				t.Fatalf("leaked PRE_SEC across suppressed intermediate line: out=%q", outStr)
			}
			for _, vis := range []string{"prefix_line_before_collapsed", "vis_tail"} {
				if !strings.Contains(outStr, vis) {
					t.Fatalf("lost %q in out=%q", vis, outStr)
				}
			}
		})

		t.Run("2_metaCPrefLen_normal_rebuild_and_tainted_extra_barrier", func(t *testing.T) {
			t.Run("a_trimmedTail_untouched_retains_metaCPrefLen", func(t *testing.T) {
				l0 := "vis0 [REDACTED] tail1\n"
				l1 := "MATCH_END\n"
				retained := l0 + l1 + "MATCH_NEXT\n"
				segLines := []diagRawLineEntry{
					{
						rawLine:            "MATCH_0 tail1",
						cleanLine:          "vis0 [REDACTED] tail1",
						trimmedTail:        true,
						collapsedPrefixLen: 5,
						cleanStart:         0,
						cleanEnd:           len(l0),
					},
					{
						rawLine:    "MATCH_END",
						cleanLine:  "MATCH_END",
						cleanStart: len(l0),
						cleanEnd:   len(l0) + len(l1),
					},
					{
						rawLine:    "MATCH_NEXT",
						cleanLine:  "MATCH_NEXT",
						cleanStart: len(l0) + len(l1),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("MATCH_END\nMATCH_NEXT")
				outStr, _, _, _, _, outMeta, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				_ = outStr
				if len(outMeta) == 0 || outMeta[0].collapsedPrefixLen != 5 {
					t.Fatalf("expected trimmedTail line to retain metaCPrefLen=5, got outMeta=%+v", outMeta)
				}
			})

			t.Run("b_normal_rebuild_untouched_cPref_and_barriers_preserved", func(t *testing.T) {
				l0 := "PREV_MATCH\n"
				l1 := "vis_pref=1 [REDACTED] ML_TAIL_SEC ok=1\n"
				retained := l0 + l1
				segLines := []diagRawLineEntry{
					{
						rawLine:    "PREV_MATCH",
						cleanLine:  "PREV_MATCH",
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:            "ML_TAIL_SEC ok=1",
						cleanLine:          "vis_pref=1 [REDACTED] ML_TAIL_SEC ok=1",
						collapsedPrefixLen: len("vis_pref=1 "),
						quoteBarriersRel:   []diagQuoteBarrier{{pos: 9, enterLogfmtKnown: true, enterLogfmtQuoted: false}},
						cleanStart:         len(l0),
						cleanEnd:           len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PREV_MATCH\nML_TAIL_SEC")
				outStr, _, _, _, rebuiltBarriers, outMeta, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				wantOut := "[REDACTED]\nvis_pref=1 [REDACTED] ok=1\n"
				if outStr != wantOut {
					t.Fatalf("unexpected normal rebuild outStr=%q, want %q", outStr, wantOut)
				}
				if len(outMeta) < 2 || outMeta[1].collapsedPrefixLen != int32(len("vis_pref=1 ")) {
					t.Fatalf("expected normal rebuild to retain collapsedPrefixLen=%d, got outMeta=%+v", len("vis_pref=1 "), outMeta)
				}
				wantPos := len("[REDACTED]\n") + 9
				var foundPrefBarrier bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
						foundPrefBarrier = true
					}
				}
				if !foundPrefBarrier {
					t.Fatalf("expected prefix barrier at pos=%d on normal rebuild path, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("c_cPrefTainted_normal_rebuild_with_extra_prepends_redacted_and_keeps_hasPrefSnap", func(t *testing.T) {
				l0 := "PRE_SEC vis_mid SEC_2\n"
				retained := l0 + "NEXT_2\n"
				segLines := []diagRawLineEntry{
					{
						rawLine:                "PRE_SEC ML_A",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						collapsedAppliedSpans:  []diagSpan{{start: 8, end: 12, kind: diagSpanCred, repl: "[REDACTED]"}},
						collapsedAppliedCross:  true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:           "PRE_MID",
						collapsedIntoNext: true,
						cleanStart:        0,
						cleanEnd:          0,
					},
					{
						rawLine:            "vis_mid SEC_2",
						cleanLine:          "PRE_SEC vis_mid SEC_2",
						collapsedPrefixLen: len("PRE_SEC "),
						quoteBarriersRel:   []diagQuoteBarrier{{pos: 5, enterLogfmtKnown: true, enterLogfmtQuoted: false}},
						cleanStart:         0,
						cleanEnd:           len(l0),
					},
					{
						rawLine:    "NEXT_2",
						cleanLine:  "NEXT_2",
						cleanStart: len(l0),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_SEC ML_A\nPRE_MID", "SEC_2\nNEXT_2")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "PRE_SEC") || strings.Contains(outStr, "SEC_2") || !strings.Contains(outStr, "vis_mid") {
					t.Fatalf("unexpected tainted normal rebuild outStr=%q", outStr)
				}
				if !strings.HasPrefix(outStr, "[REDACTED]vis_mid ") {
					t.Fatalf("expected tainted prefix replaced by [REDACTED], got outStr=%q", outStr)
				}
				var foundSnap bool
				for _, br := range rebuiltBarriers {
					if br.pos == len("[REDACTED]") && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
						foundSnap = true
					}
				}
				if !foundSnap {
					t.Fatalf("expected hasPrefSnap barrier at len([REDACTED]), got rebuiltBarriers=%+v", rebuiltBarriers)
				}
			})
		})

		t.Run("3_emittedStart_deferred_barrier_and_pos0_preservation", func(t *testing.T) {
			t.Run("a_smallBuf_and_streamBuf_pem_cross_barrier", func(t *testing.T) {
				mlShrinkLines := make([]string, 0, 40)
				for i := range 40 {
					mlShrinkLines = append(mlShrinkLines, fmt.Sprintf("SHRINK_S11A_%02d_ssssssss", i))
				}
				mlShrink := strings.Join(mlShrinkLines, "\n") + "\n"
				secShrink := strings.TrimSuffix(mlShrink, "\n")
				secClose := `CLOSE_11A"`
				secPEM := "PRE_PEM_CROSS\n-----BEGIN PRIVATE KEY-----\nPEM_BODY_11A_0\nPEM_BODY_11A_1\n-----END PRIVATE KEY-----"
				secTail2 := "TAIL_TRIG_A\nTAIL_TRIG_B"

				fillUnit := "p=" + strings.Repeat("x", 180) + "\n"
				lineA := "level=error msg=\"{\\\"client_secret\\\":\\\"OPEN_11A\n"
				lineB := "CLOSE_11A\" pem=PRE_PEM_CROSS\n"
				pemLines := "-----BEGIN PRIVATE KEY-----\nPEM_BODY_11A_0\nPEM_BODY_11A_1\n"
				lineC := "-----END PRIVATE KEY----- vis_safe_11a\n"
				lineD := "vis_after_lineC_11a\n"
				lineE := "TAIL_TRIG_A\n"
				lineF := "TAIL_TRIG_B vis_end_11a\n"

				probeRest := mlShrink + lineA + lineB + pemLines
				var bTest BoundedDiagBuffer
				bTest.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secShrink, secClose, secPEM, secTail2)
				_, _ = bTest.Write([]byte(probeRest))
				restLen := bTest.retained.Len()
				needFill := 65530 - restLen
				fullLines := needFill / len(fillUnit)
				remBytes := needFill % len(fillUnit)
				tunedPre := strings.Repeat(fillUnit, fullLines)
				if remBytes >= 4 {
					tunedPre += "p=" + strings.Repeat("q", remBytes-3) + "\n"
				} else if remBytes > 0 {
					tunedPre = strings.Repeat(fillUnit, fullLines-1) + "p=" + strings.Repeat("q", len(fillUnit)+remBytes-3) + "\n"
				}

				checkOutput := func(label, got string) {
					t.Helper()
					if strings.Contains(got, "[diagnostics truncated]") {
						t.Fatalf("%s truncated: tail=%q", label, got[max(0, len(got)-300):])
					}
					for _, bad := range []string{"OPEN_11A", "CLOSE_11A", "PRE_PEM_CROSS", "PEM_BODY_11A"} {
						if strings.Contains(got, bad) {
							t.Fatalf("%s leaked %q: tail=%q", label, bad, got[max(0, len(got)-300):])
						}
					}
					for _, vis := range []string{"vis_safe_11a", "vis_after_lineC_11a", "vis_end_11a", "after_evict_11a"} {
						if !strings.Contains(got, vis) {
							t.Fatalf("%s lost %q: tail=%q", label, vis, got[max(0, len(got)-300):])
						}
					}
				}

				var smallBuf BoundedDiagBuffer
				smallBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secShrink, secClose, secPEM, secTail2)
				_, _ = smallBuf.Write([]byte(probeRest + lineC + lineD + lineE + lineF + "after_evict_11a\n"))
				checkOutput("smallBuf", smallBuf.String())

				var streamBuf BoundedDiagBuffer
				streamBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secShrink, secClose, secPEM, secTail2)
				_, _ = streamBuf.Write([]byte(tunedPre + probeRest))
				if streamBuf.retained.Len() > collectorMaxDiagBytes || streamBuf.truncated {
					t.Fatalf("setup overflowed before lineC: len=%d", streamBuf.retained.Len())
				}
				_, _ = streamBuf.Write([]byte(lineC + lineD + lineE + lineF))
				_, _ = streamBuf.Write([]byte(evictFiller70K + "after_evict_11a\n"))
				checkOutput("streamBuf", streamBuf.String())
			})

			t.Run("b_redacted_prefix_nextQuoted_non_empty_emits_deferred_barrier", func(t *testing.T) {
				mlShrinkLines := make([]string, 0, 40)
				for i := range 40 {
					mlShrinkLines = append(mlShrinkLines, fmt.Sprintf("SHRINK_S11B_%02d_ssssssss", i))
				}
				mlShrink := strings.Join(mlShrinkLines, "\n") + "\n"
				secShrink := strings.TrimSuffix(mlShrink, "\n")
				secClose := `CLOSE_11B"`
				secPEM := "PRE_PEM_11B\n-----BEGIN PRIVATE KEY-----\nPEM_BODY_11B_0\n-----END PRIVATE KEY-----ML_END_11B"

				fillUnit := "p=" + strings.Repeat("x", 180) + "\n"
				lineA := "level=error msg=\"{\\\"client_secret\\\":\\\"OPEN_11B\n"
				lineB := "CLOSE_11B\" pem=PRE_PEM_11B\n"
				pemLines := "-----BEGIN PRIVATE KEY-----\nPEM_BODY_11B_0\n"
				lineC := "-----END PRIVATE KEY-----ML_END_11B vis_mid_11b \"client_secret\":\"OPEN_C_11B\n"
				lineD := "OPEN_C_CONT_11B\"}\nvis_end_11b\n"

				probeRest := mlShrink + lineA + lineB + pemLines
				var bTest BoundedDiagBuffer
				bTest.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secShrink, secClose, secPEM)
				_, _ = bTest.Write([]byte(probeRest))
				needFill := 65520 - bTest.retained.Len()
				fullLines := needFill / len(fillUnit)
				remBytes := needFill % len(fillUnit)
				tunedPre := strings.Repeat(fillUnit, fullLines)
				if remBytes >= 4 {
					tunedPre += "p=" + strings.Repeat("q", remBytes-3) + "\n"
				} else if remBytes > 0 {
					tunedPre = strings.Repeat(fillUnit, fullLines-1) + "p=" + strings.Repeat("q", len(fillUnit)+remBytes-3) + "\n"
				}

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secShrink, secClose, secPEM)
				_, _ = buf.Write([]byte(tunedPre + probeRest))
				_, _ = buf.Write([]byte(lineC))
				_, _ = buf.Write([]byte(lineD + evictFiller70K + "after_evict_11b\n"))
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("unexpected truncation in 3b: tail=%q", got[max(0, len(got)-300):])
				}
				for _, bad := range []string{"OPEN_11B", "CLOSE_11B", "PRE_PEM_11B", "PEM_BODY_11B_0", "ML_END_11B", "OPEN_C_11B", "OPEN_C_CONT_11B"} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked %q in 3b: tail=%q", bad, got[max(0, len(got)-300):])
					}
				}
				for _, vis := range []string{"vis_mid_11b", "vis_end_11b", "after_evict_11b"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("lost %q in 3b: tail=%q", vis, got[max(0, len(got)-300):])
					}
				}
			})
		})

		t.Run("4_evict_extends_lastMatchedRawIdx_past_collapsedIntoNext_and_suppress", func(t *testing.T) {
			t.Run("a_rotate_SetCredentialRedactions_stops_at_collapsedIntoNext", func(t *testing.T) {
				mlA := "MLA11B_" + strings.Repeat("r", 393)
				sec1 := mlA + "\nML11B_B"
				fillUnit := "k=" + strings.Repeat("x", 180) + "\n"
				preFiller := strings.Repeat(fillUnit, 355)
				oldHdr := "OLD_HDR_11B\n"
				lineB := "PRE_SECRET_11B " + mlA + "\n"
				lineC := "ML11B_B " + strings.Repeat("v", 160) + "\n"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1)
				_, _ = buf.Write([]byte(preFiller + oldHdr + lineB + lineC))
				sec2 := "OLD_HDR_11B\nPRE_SECRET_11B"
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec2)
				_, _ = buf.Write([]byte(evictFiller70K + "visible_end_11b\n"))
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("unexpected truncation in 4a")
				}
				if strings.Contains(got, "PRE_SECRET_11B") {
					t.Fatalf("leaked PRE_SECRET_11B after secret rotation: tail=%q", got[max(0, len(got)-260):])
				}
				if !strings.Contains(got, "visible_end_11b") {
					t.Fatalf("lost visible_end_11b")
				}
			})

			t.Run("b_lastMatched_on_suppressed_PEM_body_still_redacts_prior_line", func(t *testing.T) {
				fillUnit := "k=" + strings.Repeat("x", 180) + "\n"
				preFiller := strings.Repeat(fillUnit, 355)
				linePre := "PRE_PEM_11D\n"
				pemHead := "-----BEGIN PRIVATE KEY-----\n"
				pemBody := "PEM_BODY_11D_0\nPEM_BODY_11D_1\n"
				secPEM := "PRE_PEM_11D\n-----BEGIN PRIVATE KEY-----\nPEM_BODY_11D_0\nPEM_BODY_11D_1"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "INIT_11D_A\nINIT_11D_B")
				_, _ = buf.Write([]byte(preFiller + linePre + pemHead + pemBody))
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secPEM)
				_, _ = buf.Write([]byte("-----END PRIVATE KEY----- vis_11d\n" + evictFiller70K + "after_11d\n"))
				got := buf.String()
				if strings.Contains(got, "PRE_PEM_11D") || strings.Contains(got, "PEM_BODY_11D_0") {
					t.Fatalf("leaked PEM/prefix when lastMatchedRawIdx landed on suppressed line: tail=%q", got[max(0, len(got)-260):])
				}
				for _, vis := range []string{"vis_11d", "after_11d"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("lost %q: tail=%q", vis, got[max(0, len(got)-260):])
					}
				}
			})
		})

		t.Run("5_flushSnapped_unknown_after_known_false", func(t *testing.T) {
			ent := diagRawLineEntry{
				rawLine:   `level=info msg="DUP MID_A" msg2="DUP MID_B {\"client_secret\":\"VAL`,
				cleanLine: `level=info msg="[REDACTED] DUP [REDACTED] DUP {\"client_secret\":\"VAL`,
				quoteBarriersRel: []diagQuoteBarrier{
					{pos: len(`level=info msg="[REDACTED] `), enterLogfmtKnown: true, enterLogfmtQuoted: false},
					{pos: len(`level=info msg="[REDACTED] DUP `), enterLogfmtKnown: false},
				},
			}
			extra := []diagSpan{{
				start: len(`level=info msg="`),
				end:   len(`level=info msg="DUP MID_A" msg2="DUP MID_B `),
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			}}
			out, mapped := applyExtraSpansToPreservedTailWithBarriers(ent, extra)
			if len(mapped) != 1 || mapped[0].enterLogfmtKnown {
				t.Fatalf("expected unknown barrier after unknown snapped barrier, got out=%q mapped=%+v", out, mapped)
			}
			seg := out + "\nLEAK_LINE2_11E\n"
			redacted := applyDiagRedactionSpans(seg, collectSegmentSpansWithTypedQuoteBarriers(seg, mapped, false, nil, nil))
			if strings.Contains(redacted, "LEAK_LINE2_11E") {
				t.Fatalf("leaked LEAK_LINE2_11E under conservative unknown barrier: redacted=%q", redacted)
			}

			// When cleanLine retains an unbarriered post-cPref [REDACTED] marker that cannot be
			// reproduced from rawLine, fail closed rather than synthesizing enterLogfmtKnown=true.
			retained := "PRE_11E   [REDACTED] tail_11e\n"
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_11E ML_11E",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					collapsedAppliedSpans:  []diagSpan{{start: 8, end: 14, kind: diagSpanCred, repl: "[REDACTED]"}},
					collapsedAppliedCross:  true,
				},
				{
					rawLine:           "ML_11E_CONT",
					collapsedIntoNext: true,
				},
				{
					rawLine:            "tail_11e",
					cleanLine:          "PRE_11E   [REDACTED] tail_11e",
					overlapPreserved:   true,
					collapsedPrefixLen: len("PRE_11E   "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
						{pos: 8, enterLogfmtKnown: false},
					},
					cleanStart: 0,
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_11E ML_11E\nML_11E_CONT")
			_, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			var foundFailClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == len("[REDACTED]") && br.enterLogfmtKnown {
					t.Fatalf("expected fail-closed unknown barrier for unbarriered post-cPref [REDACTED], got %+v", rebuiltBarriers)
				}
				if br.pos == len("[REDACTED]") && !br.enterLogfmtKnown {
					foundFailClosed = true
				}
			}
			if !foundFailClosed {
				t.Fatalf("expected fail-closed barrier at len([REDACTED]), got %+v", rebuiltBarriers)
			}

			// Deleting tainted cPref with an explicit unknown prefix barrier must fail closed
			// rather than upgrading !enterLogfmtKnown to enterLogfmtKnown=true.
			retainedClean := "PRE_11E   tail_11e\n"
			segLines[2].cleanLine = "PRE_11E   tail_11e"
			segLines[2].cleanEnd = len(retainedClean)
			_, _, _, _, rebuiltBarriersUnknownPref, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retainedClean, 0, len(retainedClean), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			var keptFailClosed bool
			for _, br := range rebuiltBarriersUnknownPref {
				if br.pos == len("[REDACTED]") && br.enterLogfmtKnown {
					t.Fatalf("expected unknown prefix barrier in cPref to stay fail-closed at len([REDACTED]), got %+v", rebuiltBarriersUnknownPref)
				}
				if br.pos == len("[REDACTED]") && !br.enterLogfmtKnown {
					keptFailClosed = true
				}
			}
			if !keptFailClosed {
				t.Fatalf("expected fail-closed unknown barrier at len([REDACTED]) when prefixBarriers had unknown barrier, got %+v", rebuiltBarriersUnknownPref)
			}

			// With only a known closed prefix barrier in cPref, deleting tainted cPref without
			// an unbarriered post-cPref [REDACTED] reconciles exact closed state via computeEffEntryLogfmt.
			segLinesKnownPref := slices.Clone(segLines)
			segLinesKnownPref[2].quoteBarriersRel = []diagQuoteBarrier{
				{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
			}
			_, _, _, _, rebuiltBarriersClean, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retainedClean, 0, len(retainedClean), segLinesKnownPref, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			var foundExactClosed bool
			for _, br := range rebuiltBarriersClean {
				if br.pos == len("[REDACTED]") && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
					foundExactClosed = true
				}
			}
			if !foundExactClosed {
				t.Fatalf("expected reconciled exact closed barrier at len([REDACTED]) after deleted known-prefix cPref, got %+v", rebuiltBarriersClean)
			}
		})

		t.Run("6_nested_3level_collapse", func(t *testing.T) {
			ml1 := "ML1_11F_" + strings.Repeat("a", 200)
			ml2 := "ML2_11F_" + strings.Repeat("b", 200)
			lineA := "PRE_SEC_11F_A " + ml1 + "\n"
			lineB := "ML1_11F_END PRE_SEC_11F_B " + ml2 + "\n"
			lineC := "ML2_11F_END vis_tail_11f\n"
			lineD := "ML3_11F_END\n"
			sec1 := ml1 + "\nML1_11F_END"
			sec2 := ml2 + "\nML2_11F_END"
			sec3 := strings.TrimSuffix(lineA, "\n") + "\n" + strings.TrimSuffix(lineB, "\n") + "\n" + strings.TrimSuffix(lineC, "\n") + "\n" + strings.TrimSuffix(lineD, "\n")

			fillUnit := "k=" + strings.Repeat("x", 180) + "\n"
			preFiller := strings.Repeat(fillUnit, 355) + "z=" + strings.Repeat("q", 90) + "\n"
			for _, step := range []int{0, 4096} {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec1, sec2, sec3)
				writeDiagBoundaryChunks(t, &buf, preFiller+lineA+lineB+lineC+lineD+evictFiller70K+"visible_end_11f\n", step)
				got := buf.String()
				for _, bad := range []string{"PRE_SEC_11F_A", "PRE_SEC_11F_B", "ML1_11F_END", "ML2_11F_END"} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d 3-level nested collapse leaked %q: tail=%q", step, bad, got[max(0, len(got)-260):])
					}
				}
				if !strings.Contains(got, "visible_end_11f") {
					t.Fatalf("step=%d lost visible_end_11f", step)
				}
			}
		})
	})

	t.Run("i177_s12_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			prepared := collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, secrets...)
			var ml []string
			for _, s := range prepared {
				if strings.ContainsRune(s, '\n') && !strings.Contains(s, "\r\n") {
					ml = append(ml, s)
				}
			}
			return prepared, ml
		}

		t.Run("1_attachTaintedPrefixAndBarrier_preserves_existing_pos10_barrier", func(t *testing.T) {
			t.Run("a_extra_nil_preserves_pos10_known_false", func(t *testing.T) {
				l0 := "msg=\"open_outer\n"
				l3 := `PRE_12A [REDACTED] msg="{\"client_secret\":\"LEAK_11Y_SECRET"` + " ok=1\n"
				retained := l0 + l3
				segLines := []diagRawLineEntry{
					{
						rawLine:    `msg="open_outer`,
						cleanLine:  `msg="open_outer`,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                "PRE_12A ML_12A",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_12A_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            `[REDACTED] msg="{\"client_secret\":\"LEAK_11Y_SECRET" ok=1`,
						cleanLine:          strings.TrimSuffix(l3, "\n"),
						overlapPreserved:   true,
						collapsedPrefixLen: len("PRE_12A "),
						pendQuote:          diagOpenQuoteEscapedLogfmt,
						pendLogfmt:         true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 3, enterLogfmtKnown: true, enterLogfmtQuoted: true},
							{pos: len("PRE_12A ") + len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
						cleanStart: len(l0),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_12A ML_12A\nML_12A_CONT")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "LEAK_11Y_SECRET") {
					t.Fatalf("leaked LEAK_11Y_SECRET when existing pos==len([REDACTED]) barrier was clobbered: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundFailClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote/tailBarriers, got %+v", wantPos, rebuiltBarriers)
					}
					if br.pos == wantPos && !br.enterLogfmtKnown {
						foundFailClosed = true
					}
				}
				if !foundFailClosed {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("b_extra_non_nil_preserves_pos10_known_false", func(t *testing.T) {
				l0 := "msg=\"open_outer\n"
				l3 := `PRE_12A [REDACTED] msg="{\"client_secret\":\"LEAK_11Y_SECRET" TAIL_12A` + "\n"
				l4 := "NEXT_12A\n"
				retained := l0 + l3 + l4
				segLines := []diagRawLineEntry{
					{
						rawLine:    `msg="open_outer`,
						cleanLine:  `msg="open_outer`,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                "PRE_12A ML_12A",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_12A_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            `[REDACTED] msg="{\"client_secret\":\"LEAK_11Y_SECRET" TAIL_12A`,
						cleanLine:          strings.TrimSuffix(l3, "\n"),
						overlapPreserved:   true,
						collapsedPrefixLen: len("PRE_12A "),
						pendQuote:          diagOpenQuoteEscapedLogfmt,
						pendLogfmt:         true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 3, enterLogfmtKnown: true, enterLogfmtQuoted: true},
							{pos: len("PRE_12A ") + len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
						cleanStart: len(l0),
						cleanEnd:   len(l0) + len(l3),
					},
					{
						rawLine:    "NEXT_12A",
						cleanLine:  "NEXT_12A",
						cleanStart: len(l0) + len(l3),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_12A ML_12A\nML_12A_CONT", "TAIL_12A\nNEXT_12A")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "LEAK_11Y_SECRET") || strings.Contains(outStr, "TAIL_12A") || strings.Contains(outStr, "NEXT_12A") {
					t.Fatalf("leaked secret with extra_non_nil: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundFailClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote/tailBarriers, got %+v", wantPos, rebuiltBarriers)
					}
					if br.pos == wantPos && !br.enterLogfmtKnown {
						foundFailClosed = true
					}
				}
				if !foundFailClosed {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d across extra_non_nil, got %+v", wantPos, rebuiltBarriers)
				}
			})
		})

		t.Run("2_normal_rebuild_cPrefTainted_and_stale_normBarriers", func(t *testing.T) {
			t.Run("a_cPrefTainted_hadInitRedactedPrefix_rebuilt_not_redacted_no_double_shift", func(t *testing.T) {
				l2 := `vis=1 [REDACTED]x "client_secret":"OPEN_12B SEC_12B` + "\n"
				l3 := "NEXT_12B\nLEAK_CONT_12B\n"
				retained := l2 + l3
				segLines := []diagRawLineEntry{
					{
						rawLine:                "PRE_12B ML_12B",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:           "ML_12B_CONT",
						collapsedIntoNext: true,
						cleanStart:        0,
						cleanEnd:          0,
					},
					{
						rawLine:            `x "client_secret":"OPEN_12B SEC_12B`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						collapsedPrefixLen: len("vis=1 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
						cleanStart: 0,
						cleanEnd:   len(l2),
					},
					{
						rawLine:    "NEXT_12B",
						cleanLine:  "NEXT_12B",
						cleanStart: len(l2),
						cleanEnd:   len(l2) + len("NEXT_12B\n"),
					},
					{
						rawLine:    `LEAK_CONT_12B"`,
						cleanLine:  `LEAK_CONT_12B"`,
						cleanStart: len(l2) + len("NEXT_12B\n"),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_12B ML_12B\nML_12B_CONT", "SEC_12B\nNEXT_12B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"OPEN_12B", "SEC_12B", "NEXT_12B", "LEAK_CONT_12B"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("leaked %q from double-shifted barrier: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
				}
				var foundBoundary bool
				for _, br := range rebuiltBarriers {
					if br.pos == len("[REDACTED]") && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
						foundBoundary = true
					}
					if br.pos == 2*len("[REDACTED]") {
						t.Fatalf("unexpected double-shifted barrier at pos=20: %+v", rebuiltBarriers)
					}
				}
				if !foundBoundary {
					t.Fatalf("expected single cPrefHasSnap barrier at pos=10, got %+v", rebuiltBarriers)
				}
			})

			t.Run("b_normal_rebuild_ignores_stale_nonzero_normBarriers", func(t *testing.T) {
				l0 := "vis=1 [REDACTED] long_prefix_padding=ok SEC_12B\n"
				l1 := "NEXT_12B\n"
				retained := l0 + l1
				segLines := []diagRawLineEntry{
					{
						rawLine:            "ok=1 SEC_12B",
						cleanLine:          strings.TrimSuffix(l0, "\n"),
						collapsedPrefixLen: len("vis=1 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
							{pos: len("vis=1 ") + len("[REDACTED] long"), enterLogfmtKnown: true, enterLogfmtQuoted: true},
						},
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:    "NEXT_12B",
						cleanLine:  "NEXT_12B",
						cleanStart: len(l0),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("SEC_12B\nNEXT_12B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if outStr != "vis=1 ok=1 [REDACTED]\n" {
					t.Fatalf("unexpected normal rebuild outStr=%q", outStr)
				}
				if len(rebuiltBarriers) != 1 || rebuiltBarriers[0].pos != 4 || !rebuiltBarriers[0].enterLogfmtKnown || rebuiltBarriers[0].enterLogfmtQuoted {
					t.Fatalf("expected only prefix barrier at pos=4 without stale normBarrier, got %+v", rebuiltBarriers)
				}
			})
		})

		t.Run("3_applyDiagRedactionSpansWithTypedMappedPositions_preserves_pos0", func(t *testing.T) {
			out, mapped := applyDiagRedactionSpansWithTypedMappedPositions(
				"vis SECRET_12C tail",
				[]diagSpan{{start: 4, end: 14, kind: diagSpanCred, repl: "[REDACTED]"}},
				[]diagQuoteBarrier{{pos: 0, enterLogfmtKnown: true, enterLogfmtQuoted: false}},
			)
			if out != "vis [REDACTED] tail" {
				t.Fatalf("unexpected out=%q", out)
			}
			if len(mapped) != 1 || mapped[0].pos != 0 || !mapped[0].enterLogfmtKnown || mapped[0].enterLogfmtQuoted {
				t.Fatalf("expected pos=0 barrier preserved when len(spans)>0, got %+v", mapped)
			}

			l0 := "msg=\"open_outer\n"
			l1 := `msg="{\"client_secret\":\"LEAK_POS0_12C" SEC_12C` + "\n"
			l2 := "NEXT_12C\n"
			retained := l0 + l1 + l2
			segLines := []diagRawLineEntry{
				{
					rawLine:    `msg="open_outer`,
					cleanLine:  `msg="open_outer`,
					exitQuote:  diagOpenQuoteEscapedLogfmt,
					cleanStart: 0,
					cleanEnd:   len(l0),
				},
				{
					rawLine:          strings.TrimSuffix(l1, "\n"),
					cleanLine:        strings.TrimSuffix(l1, "\n"),
					fromRetained:     true,
					quoteBarriersRel: []diagQuoteBarrier{{pos: 0, enterLogfmtKnown: true, enterLogfmtQuoted: false}},
					cleanStart:       len(l0),
					cleanEnd:         len(l0) + len(l1),
				},
				{
					rawLine:    "NEXT_12C",
					cleanLine:  "NEXT_12C",
					cleanStart: len(l0) + len(l1),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("SEC_12C\nNEXT_12C")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			if strings.Contains(outStr, "LEAK_POS0_12C") || strings.Contains(outStr, "SEC_12C") {
				t.Fatalf("leaked secret when pos=0 barrier dropped with effExtra>0: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
			}
			var foundPos0 bool
			for _, br := range rebuiltBarriers {
				if br.pos == len(l0) && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
					foundPos0 = true
				}
			}
			if !foundPos0 {
				t.Fatalf("expected line-start barrier at pos=%d preserved when len(spans)>0, got %+v", len(l0), rebuiltBarriers)
			}
		})

		t.Run("4_emittedStartBarrier_verbatim_redacted_cPref_and_known_guards", func(t *testing.T) {
			t.Run("a_verbatim_redacted_collapsedPrefix_emits_at_lineBufStart", func(t *testing.T) {
				l0 := "prev_vis_12d\n"
				l2 := "[REDACTED] vis=1 SEC_B vis_after\n"
				retained := l0 + l2
				segLines := []diagRawLineEntry{
					{
						rawLine:    "prev_vis_12d",
						cleanLine:  "prev_vis_12d",
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:            "PEM_HEAD_12D SEC_A",
						suppress:           true,
						quoteBarrierAfter:  true,
						quoteBarrierKnown:  true,
						quoteBarrierLogfmt: false,
						cleanStart:         len(l0),
						cleanEnd:           len(l0),
					},
					{
						rawLine:            "SEC_B vis_after",
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						collapsedPrefixLen: len("[REDACTED] vis=1 "),
						cleanStart:         len(l0),
						cleanEnd:           len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("SEC_A\nSEC_B")
				_, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				var foundLineStart bool
				for _, br := range rebuiltBarriers {
					if br.pos == len(l0)+len("[REDACTED]") {
						t.Fatalf("unexpected barrier inside verbatim preservedCPref at pos=%d: %+v", len(l0)+len("[REDACTED]"), rebuiltBarriers)
					}
					if br.pos == len(l0) && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
						foundLineStart = true
					}
				}
				if !foundLineStart {
					t.Fatalf("expected deferred barrier at lineBufStart=%d for verbatim [REDACTED] cPref, got %+v", len(l0), rebuiltBarriers)
				}
			})

			t.Run("b_overlapPreserved_known_is_false", func(t *testing.T) {
				l0 := "prev_vis_12d\n"
				l2 := "SEC_B tail_ok\n"
				retained := l0 + l2
				segLines := []diagRawLineEntry{
					{
						rawLine:    "prev_vis_12d",
						cleanLine:  "prev_vis_12d",
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:            "PEM_HEAD_12D SEC_A",
						suppress:           true,
						quoteBarrierAfter:  true,
						quoteBarrierKnown:  true,
						quoteBarrierLogfmt: false,
						cleanStart:         len(l0),
						cleanEnd:           len(l0),
					},
					{
						rawLine:          "SEC_B tail_ok",
						cleanLine:        "SEC_B tail_ok",
						overlapPreserved: true,
						pendLogfmt:       true,
						cleanStart:       len(l0),
						cleanEnd:         len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("SEC_A\nSEC_B")
				_, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				wantPos := len(l0) + len("[REDACTED]")
				var foundUnknown bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos {
						if br.enterLogfmtKnown {
							t.Fatalf("expected enterLogfmtKnown=false on overlapPreserved entry, got %+v", rebuiltBarriers)
						}
						foundUnknown = true
					}
				}
				if !foundUnknown {
					t.Fatalf("expected unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("c_overlapPreserved_emittedStartBarrier_known_is_false", func(t *testing.T) {
				l0 := "prev_vis_12d\n"
				l2 := "SEC_B\n"
				l3 := "vis_after_12d\n"
				retained := l0 + l2 + l3
				segLines := []diagRawLineEntry{
					{
						rawLine:    "prev_vis_12d",
						cleanLine:  "prev_vis_12d",
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:            "PEM_HEAD_12D SEC_A",
						suppress:           true,
						quoteBarrierAfter:  true,
						quoteBarrierKnown:  true,
						quoteBarrierLogfmt: false,
						cleanStart:         len(l0),
						cleanEnd:           len(l0),
					},
					{
						rawLine:          "SEC_B",
						cleanLine:        "SEC_B",
						overlapPreserved: true,
						pendLogfmt:       true,
						cleanStart:       len(l0),
						cleanEnd:         len(l0) + len(l2),
					},
					{
						rawLine:    "vis_after_12d",
						cleanLine:  "vis_after_12d",
						cleanStart: len(l0) + len(l2),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("SEC_A\nSEC_B")
				_, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				wantPos := len(l0) + len("[REDACTED]")
				var foundUnknown bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos {
						if br.enterLogfmtKnown {
							t.Fatalf("expected enterLogfmtKnown=false on overlapPreserved emittedStartBarrier, got %+v", rebuiltBarriers)
						}
						foundUnknown = true
					}
				}
				if !foundUnknown {
					t.Fatalf("expected unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
				}
			})
		})

		t.Run("5_cPrefTainted_skips_fromRetained", func(t *testing.T) {
			l2 := "vis0 SEC_12E\n"
			l3 := "NEXT_12E\n"
			retained := l2 + l3
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_12E ML_12E",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "ML_12E_CONT",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            "vis0 SEC_12E",
					cleanLine:          "vis0 SEC_12E",
					fromRetained:       true,
					collapsedPrefixLen: len("vis0 "),
					cleanStart:         0,
					cleanEnd:           len(l2),
				},
				{
					rawLine:    "NEXT_12E",
					cleanLine:  "NEXT_12E",
					cleanStart: len(l2),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_12E ML_12E\nML_12E_CONT", "SEC_12E\nNEXT_12E")
			outStr, _, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			if outStr != "vis0 [REDACTED]\n" {
				t.Fatalf("expected fromRetained line to skip cPrefTainted slicing and preserve vis0, got %q", outStr)
			}
		})
	})

	t.Run("i177_s13_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			prepared := collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, secrets...)
			var ml []string
			for _, s := range prepared {
				if strings.ContainsRune(s, '\n') && !strings.Contains(s, "\r\n") {
					ml = append(ml, s)
				}
			}
			return prepared, ml
		}

		t.Run("1_maybeEmitMidCollapseBarrier_preserves_known_pos10_barrier", func(t *testing.T) {
			t.Run("a_collapse_branch_prevCrossed_upgrades_unknown_barrier", func(t *testing.T) {
				l0 := "SEC_13A_0\n"
				l1 := `SEC_13A_1 msg="{\"client_secret\":\"LEAK_13A_COLLAPSE" ok=1` + "\n"
				retained := l0 + l1
				segLines := []diagRawLineEntry{
					{
						rawLine:            "SEC_13A_0",
						cleanLine:          "SEC_13A_0",
						quoteBarrierAfter:  true,
						quoteBarrierKnown:  true,
						quoteBarrierLogfmt: true,
						cleanStart:         0,
						cleanEnd:           len(l0),
					},
					{
						rawLine:          strings.TrimSuffix(l1, "\n"),
						cleanLine:        strings.TrimSuffix(l1, "\n"),
						overlapPreserved: true,
						pendLogfmt:       true,
						pendQuote:        diagOpenQuoteEscapedLogfmt,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len("SEC_13A_1"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
						cleanStart: len(l0),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("SEC_13A_0\nSEC_13A_1")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "LEAK_13A_COLLAPSE") {
					t.Fatalf("leaked LEAK_13A_COLLAPSE when collapse branch dropped known relBr: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
				}
				var upgraded bool
				for _, br := range rebuiltBarriers {
					if br.pos == len("[REDACTED]") && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
						upgraded = true
					}
				}
				if !upgraded {
					t.Fatalf("expected collapse branch to upgrade mid-collapse barrier to enterLogfmtKnown=true enterLogfmtQuoted=false, got %+v", rebuiltBarriers)
				}
			})

			t.Run("b_non_collapse_branch_upgrades_unknown_barrier", func(t *testing.T) {
				l0 := "msg=\"open_outer\n"
				l2 := `SEC_13A_1 msg="{\"client_secret\":\"LEAK_13A_NONCOLLAPSE" ok=1` + "\n"
				retained := l0 + l2
				segLines := []diagRawLineEntry{
					{
						rawLine:    `msg="open_outer`,
						cleanLine:  `msg="open_outer`,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:            "PEM_HEAD_13A SEC_13A_0",
						suppress:           true,
						quoteBarrierAfter:  true,
						quoteBarrierKnown:  true,
						quoteBarrierLogfmt: true,
						cleanStart:         len(l0),
						cleanEnd:           len(l0),
					},
					{
						rawLine:          strings.TrimSuffix(l2, "\n"),
						cleanLine:        strings.TrimSuffix(l2, "\n"),
						overlapPreserved: true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len("SEC_13A_1"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
						cleanStart: len(l0),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("SEC_13A_0\nSEC_13A_1")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "LEAK_13A_NONCOLLAPSE") {
					t.Fatalf("leaked LEAK_13A_NONCOLLAPSE when non-collapse branch dropped known relBr: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
				}
				wantPos := len(l0) + len("[REDACTED]")
				var upgraded bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
						upgraded = true
					}
				}
				if !upgraded {
					t.Fatalf("expected non-collapse branch barrier at pos=%d to keep enterLogfmtKnown=true enterLogfmtQuoted=false, got %+v", wantPos, rebuiltBarriers)
				}
			})
		})

		t.Run("2_normal_rebuild_cPrefTainted_leading_redaction_snapFalse", func(t *testing.T) {
			t.Run("a_plain_leading_secret_preserves_snapFalse_and_redacts_downstream", func(t *testing.T) {
				l0 := "level=info msg=\"open_logfmt \n"
				l3 := `vis=1 SEC_13B msg="{\"client_secret\":\"LEAK_13B_A` + "\n"
				l4 := `LEAK_13B_B"` + "\n"
				retained := l0 + l3 + l4
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_logfmt `,
						cleanLine:  `level=info msg="open_logfmt `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                `close" PRE_13B ML_13B`,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_13B_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            `SEC_13B msg="{\"client_secret\":\"LEAK_13B_A`,
						cleanLine:          strings.TrimSuffix(l3, "\n"),
						collapsedPrefixLen: len("vis=1 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
						cleanStart: len(l0),
						cleanEnd:   len(l0) + len(l3),
					},
					{
						rawLine:    `LEAK_13B_B"`,
						cleanLine:  `LEAK_13B_B"`,
						cleanStart: len(l0) + len(l3),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_13B ML_13B\nML_13B_CONT", "SEC_13B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"LEAK_13B_A", "LEAK_13B_B"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("leaked %q when plain leading secret cleared snapFalse: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
				}
				wantPos := len(l0) + len("[REDACTED]")
				var preserved bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
						preserved = true
					}
				}
				if !preserved {
					t.Fatalf("expected snapFalse preserved at pos=%d for plain leading secret, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("b_leading_secret_opening_logfmt_quote_clears_snapFalse", func(t *testing.T) {
				l2 := `vis=1 msg="SEC_13B_OPEN` + "\n"
				l3 := "NEXT_13B vis_tail_13b\n"
				retained := l2 + l3
				segLines := []diagRawLineEntry{
					{
						rawLine:                "PRE_13B ML_13B",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:           "ML_13B_CONT",
						collapsedIntoNext: true,
						cleanStart:        0,
						cleanEnd:          0,
					},
					{
						rawLine:            `msg="SEC_13B_OPEN`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						collapsedPrefixLen: len("vis=1 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
						cleanStart: 0,
						cleanEnd:   len(l2),
					},
					{
						rawLine:    "NEXT_13B vis_tail_13b",
						cleanLine:  "NEXT_13B vis_tail_13b",
						cleanStart: len(l2),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_13B ML_13B\nML_13B_CONT", `msg="SEC_13B_OPEN`+"\nNEXT_13B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "SEC_13B_OPEN") || strings.Contains(outStr, "NEXT_13B") || !strings.Contains(outStr, "vis_tail_13b") {
					t.Fatalf("unexpected output for leading quote-opening secret: outStr=%q", outStr)
				}
				var foundOpenLogfmt bool
				for _, br := range rebuiltBarriers {
					if br.pos == len("[REDACTED]") {
						if !br.enterLogfmtKnown || !br.enterLogfmtQuoted {
							t.Fatalf("expected known open logfmt barrier when replaced prefix opened logfmt quote, got %+v", rebuiltBarriers)
						}
						foundOpenLogfmt = true
					}
				}
				if !foundOpenLogfmt {
					t.Fatalf("expected open logfmt barrier at pos=%d, got %+v", len("[REDACTED]"), rebuiltBarriers)
				}
			})
		})

		t.Run("3_skipLineStartCross_respects_verbatim_redacted_collapsedPrefix", func(t *testing.T) {
			for _, prefix := range []string{"[REDACTED]", "[REDACTED_PRIVATE_KEY]"} {
				t.Run(prefix, func(t *testing.T) {
					l0 := `PRE_0 msg="open_13c SEC_13C_A` + "\n"
					l1 := prefix + ` vis=1 msg="{\"client_secret\":\"LEAK_13C\"" SEC_13C_B` + "\n"
					retained := l0 + l1
					segLines := []diagRawLineEntry{
						{
							rawLine:    strings.TrimSuffix(l0, "\n"),
							cleanLine:  strings.TrimSuffix(l0, "\n"),
							exitQuote:  diagOpenQuoteEscapedLogfmt,
							cleanStart: 0,
							cleanEnd:   len(l0),
						},
						{
							rawLine:            `SEC_13C_B msg="{\"client_secret\":\"LEAK_13C\""`,
							cleanLine:          strings.TrimSuffix(l1, "\n"),
							collapsedPrefixLen: len(prefix + " vis=1 "),
							quoteBarriersRel: []diagQuoteBarrier{
								{pos: 0, enterLogfmtKnown: true, enterLogfmtQuoted: false},
							},
							cleanStart: len(l0),
							cleanEnd:   len(retained),
						},
					}
					prepSec, mlSec := buildTestSecrets("SEC_13C_A\nSEC_13C_B")
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil, prepSec, mlSec, nil,
					)
					if strings.Contains(outStr, "LEAK_13C") {
						t.Fatalf("leaked LEAK_13C when skipLineStartCross dropped pos=0 barrier for verbatim %s cPref: outStr=%q barriers=%+v", prefix, outStr, rebuiltBarriers)
					}
					wantPos := len("PRE_0 msg=\"open_13c [REDACTED]\n")
					var foundStart bool
					for _, br := range rebuiltBarriers {
						if br.pos == wantPos && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
							foundStart = true
						}
					}
					if !foundStart {
						t.Fatalf("expected pos=0 barrier at absPos=%d preserved for verbatim %s cPref, got %+v", wantPos, prefix, rebuiltBarriers)
					}
				})
			}
		})
	})

}
