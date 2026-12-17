// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func TestIssue197DiagRedactionFollowUpsPart2(t *testing.T) {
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

	t.Run("22_s14_review_regressions", func(t *testing.T) {
		assertRedactedStreamAndDirect := func(t *testing.T, name, input string, forbidden, preserved []string) {
			t.Helper()
			direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(input, nil, nil))
			for _, bad := range forbidden {
				if strings.Contains(direct, bad) {
					t.Fatalf("%s direct output leaked %q:\n%s", name, bad, direct)
				}
			}
			for _, keep := range preserved {
				if !strings.Contains(direct, keep) {
					t.Fatalf("%s direct output missing %q:\n%s", name, keep, direct)
				}
			}
			for _, step := range diagParityChunkSteps(len(input), paritySteps) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				for _, bad := range forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("%s step=%d leaked %q:\n%s", name, step, bad, got)
					}
				}
				for _, keep := range preserved {
					if !strings.Contains(got, keep) {
						t.Fatalf("%s step=%d missing %q:\n%s", name, step, keep, got)
					}
				}
			}
		}

		t.Run("nested_bearer_after_short_token_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				preserved []string
			}{
				{
					name:      "foo_bearer_bearer_abcd_folded_terminated",
					input:     "foo Bearer Bearer abcd\n  efgh\nafter prose\n",
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"foo Bearer Bearer", "after prose"},
				},
				{
					name:      "foo_bearer_bearer_abcd_folded_unterminated",
					input:     "foo Bearer Bearer abcd\n  efgh",
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"foo Bearer Bearer"},
				},
				{
					name:      "auth_bearer_bearer_abcd_folded_terminated",
					input:     "Authorization: Bearer Bearer abcd\n  efgh\nafter prose\n",
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"after prose"},
				},
				{
					name:      "auth_bearer_bearer_abcd_folded_unterminated",
					input:     "Authorization: Bearer Bearer abcd\n  efgh",
					forbidden: []string{"abcd", "efgh"},
				},
				{
					name:      "escaped_nl_short_token_then_bearer_abcd_folded_terminated",
					input:     `foo Bearer x\n  Bearer abcd` + "\n  efgh\nafter prose\n",
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"foo Bearer x", "after prose"},
				},
				{
					name:      "escaped_nl_short_token_then_bearer_abcd_folded_unterminated",
					input:     `foo Bearer x\n  Bearer abcd` + "\n  efgh",
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"foo Bearer x"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertRedactedStreamAndDirect(t, tc.name, tc.input, tc.forbidden, tc.preserved)
				})
			}

			for _, tc := range []struct {
				name      string
				input     string
				wantExact string
			}{
				{
					name:      "negative_nested_bearer_lt8_exact_parity",
					input:     "foo Bearer Bearer ab\n  cd\nafter prose\n",
					wantExact: "foo Bearer Bearer ab\n  cd\nafter prose",
				},
				{
					name:      "negative_escaped_nl_nested_bearer_lt8_exact_parity",
					input:     `foo Bearer x\n  Bearer ab` + "\n  cd\nafter prose\n",
					wantExact: `foo Bearer x\n  Bearer ab` + "\n  cd\nafter prose",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.input, nil, nil, nil, tc.wantExact)
				})
			}

			small := strings.Repeat("Bearer x ", 500) + "Bearer abcd"
			large := strings.Repeat("Bearer x ", 4000) + "Bearer abcd"
			_, _, _ = detectTrailingBearerFoldAtEOL(small, small, 0, nil, false, 0, nil, nil, true)
			startSmall := time.Now()
			foldS, minS, _ := detectTrailingBearerFoldAtEOL(small, small, 0, nil, false, 0, nil, nil, true)
			durSmall := time.Since(startSmall)
			startLarge := time.Now()
			foldL, minL, _ := detectTrailingBearerFoldAtEOL(large, large, 0, nil, false, 0, nil, nil, true)
			durLarge := time.Since(startLarge)
			if !foldS || minS != 4 || !foldL || minL != 4 {
				t.Fatalf("unexpected nested Bearer fold detect result: small=(%v,%d) large=(%v,%d)", foldS, minS, foldL, minL)
			}
			maxLinear := max(50*time.Millisecond, 24*durSmall)
			if durLarge > maxLinear || durLarge > time.Second {
				t.Fatalf("detectTrailingBearerFoldAtEOL nested Bearer exceeded linear bound: 500=%v 4000=%v (max=%v)", durSmall, durLarge, maxLinear)
			}
		})

		t.Run("overlong_midline_pem_preserves_resolved_short_fold", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				input     string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "open_pem_after_short_fold_terminated",
					input:     "foo Bearer abcd\n  efgh\" -----BEGIN PRIVATE KEY-----" + strings.Repeat("A", 300000) + "\n",
					steps:     []int{0, 7, 13, 4096},
					forbidden: []string{"abcd", "efgh"},
				},
				{
					name:      "open_pem_after_short_fold_unterminated",
					input:     "foo Bearer abcd\n  efgh\" -----BEGIN PRIVATE KEY-----" + strings.Repeat("A", 300000),
					steps:     []int{0, 7, 4096},
					forbidden: []string{"abcd", "efgh"},
				},
				{
					name:      "closed_pem_after_short_fold_terminated",
					input:     "foo Bearer abcd\n  efgh\" -----BEGIN PRIVATE KEY-----SECRET_PEM_14-----END PRIVATE KEY----- " + strings.Repeat("A", 300000) + "\n",
					steps:     []int{0, 7, 4096},
					forbidden: []string{"abcd", "efgh", "SECRET_PEM_14"},
				},
				{
					name:      "chunk_split_between_quote_and_open_pem",
					input:     "foo Bearer abcd\n  efgh\" -----BEGIN PRIVATE KEY-----" + strings.Repeat("B", 300000) + "\n",
					steps:     []int{8, 17, 23},
					forbidden: []string{"abcd", "efgh"},
				},
				{
					name:      "negative_space_before_open_pem_keeps_abcd",
					input:     "foo Bearer abcd\n  efgh -----BEGIN PRIVATE KEY-----" + strings.Repeat("A", 300000) + "\n",
					steps:     []int{0, 4096},
					preserved: []string{"foo Bearer abcd"},
				},
				{
					name:      "negative_short_before_open_pem_keeps_abcd",
					input:     "foo Bearer abcd\n  xy\" -----BEGIN PRIVATE KEY-----" + strings.Repeat("A", 300000) + "\n",
					steps:     []int{0, 4096},
					preserved: []string{"foo Bearer abcd"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if buf.retained.Len() > collectorMaxDiagBytes {
							t.Fatalf("%s step=%d retained.Len()=%d > cap=%d", tc.name, step, buf.retained.Len(), collectorMaxDiagBytes)
						}
						if !strings.Contains(got, "[overlong diagnostic line omitted]") {
							t.Fatalf("%s step=%d missing overlong marker:\n%s", tc.name, step, got)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
					}
				})
			}

			t.Run("open_pem_resolves_short_fold_near_collectorMaxDiagBytes_cap", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				head := "foo Bearer ab\n"
				padLine := "p14_" + strings.Repeat("x", 1020) + "\n"
				for buf.retained.Len()+len(padLine) <= collectorMaxDiagBytes-len(head)-6 {
					if _, err := buf.Write([]byte(padLine)); err != nil {
						t.Fatalf("pad write failed: %v", err)
					}
				}
				rem := (collectorMaxDiagBytes - len(head) - 6) - buf.retained.Len()
				if rem > 1 {
					if _, err := buf.Write([]byte(strings.Repeat("q", rem-1) + "\n")); err != nil {
						t.Fatalf("exact pad write failed: %v", err)
					}
				}
				payload := head + "  cdefgh\" -----BEGIN PRIVATE KEY-----" + strings.Repeat("A", 300000) + "\n"
				writeDiagBoundaryChunks(t, &buf, payload, 17)
				got := buf.String()
				if buf.retained.Len() > collectorMaxDiagBytes {
					t.Fatalf("retained.Len()=%d > cap=%d", buf.retained.Len(), collectorMaxDiagBytes)
				}
				if len(got) > collectorMaxDiagBytes+len("\n[diagnostics truncated]") {
					t.Fatalf("output len=%d exceeded max=%d", len(got), collectorMaxDiagBytes+len("\n[diagnostics truncated]"))
				}
				if strings.Contains(got, "Bearer ab") {
					t.Fatalf("leaked short fold near cap with open PEM:\n%s", got[max(0, len(got)-200):])
				}
			})
		})

		t.Run("overlong_tryConsumeBearerIntro_start_fold_preservation", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				preserved []string
			}{
				{
					name:      "sep_4byte_then_overlong_Bearer_formfeed_x",
					input:     "Bearer abcd\n  Bearer\fx " + strings.Repeat("z", 262272) + "\n",
					forbidden: []string{"abcd"},
				},
				{
					name:      "sep_4byte_then_overlong_Bearer_vtab_x",
					input:     "Bearer abcd\n  Bearer\vx " + strings.Repeat("z", 262272) + "\n",
					forbidden: []string{"abcd"},
				},
				{
					name:      "tok_7byte_min1_then_overlong_eq_Bearer_formfeed_x",
					input:     "Bearer sec1234\n  =Bearer\fx " + strings.Repeat("z", 262272) + "\n",
					forbidden: []string{"sec1234"},
				},
				{
					name:      "tok_6byte_then_overlong_ab_eq_Bearer_escR_x",
					input:     "Bearer 123456\n" + `  ab=Bearer\rx ` + strings.Repeat("z", 262272) + "\n",
					forbidden: []string{"123456"},
				},
				{
					name:      "tok_6byte_then_overlong_ab_eq_Bearer_rawCR_x",
					input:     "Bearer 123456\n  ab=Bearer\rx " + strings.Repeat("z", 262272) + "\n",
					forbidden: []string{"123456"},
				},
				{
					name:      "tok_7byte_min1_then_overlong_eq_Bearer_u000b_x",
					input:     "Bearer sec1234\n" + `  =Bearer\u000bx ` + strings.Repeat("z", 262272) + "\n",
					forbidden: []string{"sec1234"},
				},
				{
					name:      "foldgap_4byte_then_overlong_ab_escNL_Bearer_formfeed_x",
					input:     "Bearer 1234\n" + `  ab\n  Bearer` + "\fx " + strings.Repeat("z", 262272) + "\n",
					forbidden: []string{"1234"},
				},
				{
					name:      "tok_6byte_then_overlong_eq_Bearer_exact_EOL_terminated",
					input:     "Bearer 123456\n  " + strings.Repeat("=", 262272) + "Bearer\n",
					forbidden: []string{"123456"},
				},
				{
					name:      "control_space_after_Bearer_preserves_abcd",
					input:     "Bearer abcd\n  Bearer" + strings.Repeat(" ", 262272) + "\n",
					preserved: []string{"Bearer abcd"},
				},
				{
					name:      "control_1byte_plus_6byte_Bearer_lt8_preserves_a",
					input:     "Bearer a\n  Bearer\fx " + strings.Repeat("z", 262272) + "\n",
					preserved: []string{"Bearer a"},
				},
				{
					name:      "control_eq_Bearer_followed_by_spaces_preserves_1234567",
					input:     "Bearer 1234567\n  " + strings.Repeat("=", 262272) + "Bearer   \n",
					preserved: []string{"Bearer 1234567"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct output leaked %q", tc.name, bad)
						}
					}
					for _, keep := range tc.preserved {
						if !strings.Contains(direct, keep) {
							t.Fatalf("%s direct output missing %q", tc.name, keep)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 4096}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if !strings.Contains(got, "[overlong diagnostic line omitted]") {
							t.Fatalf("%s step=%d missing overlong marker:\n%s", tc.name, step, got)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
					}
				})
			}
		})

		t.Run("unterminated_overlong_dropping_string_resolution", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				preserved []string
			}{
				{
					name:      "overlong_pure_token_atEOF_completes_min4",
					input:     "Bearer abcd\n  " + strings.Repeat("x", 262272),
					forbidden: []string{"abcd"},
				},
				{
					name:      "overlong_completed_boundary_unterminated_atEOF_min1",
					input:     "Bearer sec1234\n  x\" " + strings.Repeat("z", 262272),
					forbidden: []string{"sec1234"},
				},
				{
					name:      "overlong_eq_Bearer_unterminated_atEOF_min2",
					input:     "Bearer 123456\n  " + strings.Repeat("=", 262272) + "Bearer",
					forbidden: []string{"123456"},
				},
				{
					name:      "overlong_open_pem_unterminated_atEOF_after_quote_boundary",
					input:     "Bearer abcd\n  efgh\" -----BEGIN PRIVATE KEY-----" + strings.Repeat("P", 262272),
					forbidden: []string{"abcd", "efgh"},
				},
				{
					name:      "negative_overlong_space_broken_unterminated_atEOF_preserves_abcd",
					input:     "Bearer abcd\n  xx" + strings.Repeat(" ", 262272),
					preserved: []string{"Bearer abcd"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 17, 4096}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if !strings.Contains(got, "[overlong diagnostic line omitted]") {
							t.Fatalf("%s step=%d missing overlong marker:\n%s", tc.name, step, got)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
					}
				})
			}

			t.Run("unterminated_overlong_near_collectorMaxDiagBytes_cap", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				head := "Bearer ab\n"
				padLine := "uov_" + strings.Repeat("p", 1020) + "\n"
				for buf.retained.Len()+len(padLine) <= collectorMaxDiagBytes-len(head)-6 {
					if _, err := buf.Write([]byte(padLine)); err != nil {
						t.Fatalf("pad write failed: %v", err)
					}
				}
				rem := (collectorMaxDiagBytes - len(head) - 6) - buf.retained.Len()
				if rem > 1 {
					if _, err := buf.Write([]byte(strings.Repeat("q", rem-1) + "\n")); err != nil {
						t.Fatalf("exact pad write failed: %v", err)
					}
				}
				payload := head + "  " + strings.Repeat("x", 262272)
				writeDiagBoundaryChunks(t, &buf, payload, 4096)
				got := buf.String()
				if len(got) > collectorMaxDiagBytes+len("\n[diagnostics truncated]") {
					t.Fatalf("output len=%d exceeded max=%d", len(got), collectorMaxDiagBytes+len("\n[diagnostics truncated]"))
				}
				if strings.Contains(got, "Bearer ab") {
					t.Fatalf("leaked short fold near cap on unterminated overlong:\n%s", got[max(0, len(got)-200):])
				}
			})
		})
	})

	t.Run("23_s15_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("trailing_bearer_coexists_with_deferred_short_fold", func(t *testing.T) {
			for _, tc := range []struct {
				name        string
				input       string
				steps       []int
				exactDirect bool
				forbidden   []string
				preserved   []string
				bearerCount int
			}{
				{
					name:        "foo_bearer_bearer_cont_xy_terminated",
					input:       "foo Bearer Bearer\n  xy\n",
					steps:       []int{0, 1, 7, 17, 64},
					forbidden:   []string{"Bearer Bearer", "xy"},
					preserved:   []string{"foo Bearer", "[REDACTED]"},
					bearerCount: 1,
				},
				{
					name:        "foo_bearer_bearer_cont_xy_unterminated",
					input:       "foo Bearer Bearer\n  xy",
					steps:       []int{0, 1, 7, 17, 64},
					forbidden:   []string{"Bearer Bearer", "xy"},
					preserved:   []string{"foo Bearer", "[REDACTED]"},
					bearerCount: 1,
				},
				{
					name:        "foo_bearer_bearer_unindented_tok123456_terminated",
					input:       "foo Bearer Bearer\ntok123456\n",
					steps:       []int{0, 1, 7, 17, 64},
					exactDirect: true,
					forbidden:   []string{"tok123456"},
					preserved:   []string{"foo Bearer Bearer", "[REDACTED]"},
					bearerCount: 2,
				},
				{
					name:        "foo_bearer_bearer_unindented_tok123456_unterminated",
					input:       "foo Bearer Bearer\ntok123456",
					steps:       []int{0, 1, 7, 17, 64},
					exactDirect: true,
					forbidden:   []string{"tok123456"},
					preserved:   []string{"foo Bearer Bearer", "[REDACTED]"},
					bearerCount: 2,
				},
				{
					name:        "foo_bearer_folded_bearer_cont_xy",
					input:       "foo Bearer\n  Bearer\n  xy\n",
					steps:       []int{0, 1, 7, 17, 64},
					forbidden:   []string{"xy"},
					preserved:   []string{"foo Bearer", "[REDACTED]"},
					bearerCount: 1,
				},
				{
					name:        "foo_bearer_a_folded_bearer_cont_bc",
					input:       "foo Bearer a\n  Bearer\n  bc\n",
					steps:       []int{0, 1, 7, 17, 64},
					forbidden:   []string{"Bearer a", "bc"},
					preserved:   []string{"foo Bearer", "[REDACTED]"},
					bearerCount: 1,
				},
				{
					name:        "explicit_auth_bearer_a_folded_bearer_cont_bc",
					input:       "Authorization: Bearer a\n  Bearer\n  bc\n",
					steps:       []int{0, 1, 7, 17, 64},
					forbidden:   []string{"Bearer a", "bc"},
					preserved:   []string{"Authorization: Bearer", "[REDACTED]"},
					bearerCount: 1,
				},
				{
					name:        "negative_foo_bearer_bearer_unindented_keyval_lt8",
					input:       "foo Bearer Bearer\nok=1\n",
					steps:       []int{0, 1, 7, 17, 64},
					exactDirect: true,
					preserved:   []string{"foo Bearer Bearer\nok=1"},
					bearerCount: 2,
				},
				{
					name:        "negative_foo_bearer_a_folded_bearer_unindented_lt8",
					input:       "foo Bearer a\n  Bearer\nsafe=1\n",
					steps:       []int{0, 1, 7, 17, 64},
					exactDirect: true,
					preserved:   []string{"foo Bearer a\n  Bearer\nsafe=1"},
					bearerCount: 2,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct output leaked %q:\n%s", tc.name, bad, direct)
						}
					}
					for _, keep := range tc.preserved {
						if !strings.Contains(direct, keep) {
							t.Fatalf("%s direct output missing %q:\n%s", tc.name, keep, direct)
						}
					}
					if tc.bearerCount > 0 && strings.Count(direct, "Bearer") != tc.bearerCount {
						t.Fatalf("%s direct Bearer count=%d want=%d:\n%s", tc.name, strings.Count(direct, "Bearer"), tc.bearerCount, direct)
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if tc.exactDirect && got != direct {
							t.Fatalf("%s step=%d parity mismatch:\ngot:\n%s\ndirect:\n%s", tc.name, step, got, direct)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
						if tc.bearerCount > 0 && strings.Count(got, "Bearer") != tc.bearerCount {
							t.Fatalf("%s step=%d Bearer count=%d want=%d:\n%s", tc.name, step, strings.Count(got, "Bearer"), tc.bearerCount, got)
						}
					}
				})
			}

			for _, tc := range []struct {
				name      string
				input     string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "overlong_spaces_trailing_bearer_cont_xy_terminated",
					input:     "foo Bearer abcd\n" + strings.Repeat(" ", 262272) + "Bearer\n  xy\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"abcd", "xy"},
					preserved: []string{"foo Bearer [REDACTED]", "[overlong diagnostic line omitted]"},
				},
				{
					name:      "overlong_spaces_trailing_bearer_cont_xy_unterminated",
					input:     "foo Bearer abcd\n" + strings.Repeat(" ", 262272) + "Bearer\n  xy",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"abcd", "xy"},
					preserved: []string{"foo Bearer [REDACTED]", "[overlong diagnostic line omitted]"},
				},
				{
					name:      "overlong_eq_trailing_bearer_cont_xy",
					input:     "foo Bearer 123456\n  " + strings.Repeat("=", 262272) + "Bearer\n  xy\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"123456", "xy"},
					preserved: []string{"foo Bearer [REDACTED]", "[overlong diagnostic line omitted]"},
				},
				{
					name:      "overlong_1byte_plus_trailing_bearer_cont_bc",
					input:     "foo Bearer a\n" + strings.Repeat(" ", 262272) + "Bearer\n  bc\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"Bearer a", "bc"},
					preserved: []string{"foo Bearer [REDACTED]", "[overlong diagnostic line omitted]"},
				},
				{
					name:      "overlong_1byte_plus_trailing_bearer_unindented_tok123456",
					input:     "foo Bearer a\n" + strings.Repeat(" ", 262272) + "Bearer\ntok123456\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"tok123456"},
					preserved: []string{"foo Bearer a", "[overlong diagnostic line omitted]", "[REDACTED]"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct output leaked %q", tc.name, bad)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
					}
				})
			}
		})

		t.Run("crlf_overflow_materialization_and_segment_rebuild", func(t *testing.T) {
			mlSecret := "ML_HEAD\nML_TAIL"
			t.Run("crlf_near_cap_eviction_and_unterminated_overflow", func(t *testing.T) {
				for _, tc := range []struct {
					name       string
					tail       string
					padRoom    int
					extraSec   string
					steps      []int
					forbidden  []string
					preserved  []string
					tailParity bool
				}{
					{
						name:      "terminated_crlf_short_fold",
						tail:      "ML_HEAD\r\nML_TAIL foo Bearer ab\r\n  cdefgh\r\nnext=safe\r\n",
						padRoom:   24,
						steps:     []int{0, 1, 7, 17, 64},
						forbidden: []string{"cdefgh"},
						preserved: []string{"ML_HEAD\nML_TAIL foo Bearer [REDACTED]\n  [REDACTED]\nnext=safe"},
					},
					{
						name:      "unterminated_crlf_short_fold",
						tail:      "ML_HEAD\r\nML_TAIL foo Bearer ab\r\n  cdefgh\r",
						padRoom:   24,
						steps:     []int{0, 1, 7, 17, 64},
						forbidden: []string{"cdefgh"},
						preserved: []string{"ML_HEAD\nML_TAIL foo Bearer [REDACTED]\n  [REDACTED]"},
					},
					{
						name:      "multiline_secret_segment_rebuild_with_crlf",
						tail:      "ML_HEAD\r\nML_TAIL foo Bearer ab\r\n  cdefgh\r\nok=1\r\n",
						padRoom:   256,
						extraSec:  mlSecret,
						steps:     []int{0, 1, 7, 17, 64},
						forbidden: []string{"ML_HEAD", "ML_TAIL", "Bearer ab", "cdefgh"},
						preserved: []string{"[REDACTED]", "ok=1"},
					},
					{
						name:      "multiline_secret_segment_rebuild_unterminated_crlf",
						tail:      "ML_HEAD\r\nML_TAIL foo Bearer ab\r\n  cdefgh",
						padRoom:   256,
						extraSec:  mlSecret,
						steps:     []int{0, 1, 7, 17, 64},
						forbidden: []string{"ML_HEAD", "ML_TAIL", "Bearer ab", "cdefgh"},
						preserved: []string{"[REDACTED]"},
					},
					{
						name:       "negative_crlf_lt8_preserved",
						tail:       "ML_HEAD\r\nML_TAIL foo Bearer ab\r\n  cde\r\n",
						padRoom:    128,
						steps:      []int{0, 1, 7, 17, 64},
						preserved:  []string{"ML_HEAD\nML_TAIL foo Bearer ab\n  cde"},
						tailParity: true,
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						var secrets []string
						var directSecrets []string
						if tc.extraSec != "" {
							secrets = []string{tc.extraSec}
							directSecrets = []string{strings.ReplaceAll(tc.extraSec, "\n", "\r\n")}
						}
						directTail := strings.ReplaceAll(strings.TrimRight(sanitizeCollectorDiagnosticsWithExporterID(tc.tail, directSecrets, nil), "\r\n"), "\r\n", "\n")
						for _, bad := range tc.forbidden {
							if strings.Contains(directTail, bad) {
								t.Fatalf("%s direct leaked %q:\n%s", tc.name, bad, directTail)
							}
						}
						for _, step := range diagParityChunkSteps(len(tc.tail), tc.steps) {
							var buf BoundedDiagBuffer
							buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
							padLine := "c16_" + strings.Repeat("p", 1018) + "\r\n"
							for buf.retained.Len()+len(padLine) <= collectorMaxDiagBytes-tc.padRoom {
								if _, err := buf.Write([]byte(padLine)); err != nil {
									t.Fatalf("pad write failed: %v", err)
								}
							}
							writeDiagBoundaryChunks(t, &buf, tc.tail, step)
							got := buf.String()
							for _, bad := range tc.forbidden {
								if strings.Contains(got, bad) {
									t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got[max(0, len(got)-300):])
								}
							}
							for _, keep := range tc.preserved {
								if !strings.Contains(got, keep) {
									t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got[max(0, len(got)-300):])
								}
							}
							if tc.tailParity && !strings.HasSuffix(got, directTail) {
								t.Fatalf("%s step=%d tail parity mismatch:\ngot tail:\n%s\nwant suffix:\n%s", tc.name, step, got[max(0, len(got)-len(directTail)-40):], directTail)
							}
						}
					})
				}
			})

			t.Run("crlf_overflow_materialization_without_panic_or_leak", func(t *testing.T) {
				for _, terminated := range []bool{true, false} {
					name := "unterminated"
					suffix := ""
					if terminated {
						name = "terminated"
						suffix = "\r\n"
					}
					t.Run(name, func(t *testing.T) {
						for _, step := range []int{0, 1, 17, 4096} {
							var buf BoundedDiagBuffer
							buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
							padLine := "ov16_" + strings.Repeat("x", 1017) + "\r\n"
							for buf.retained.Len()+len(padLine) <= collectorMaxDiagBytes-12 {
								if _, err := buf.Write([]byte(padLine)); err != nil {
									t.Fatalf("pad write failed: %v", err)
								}
							}
							payload := "ML_HEAD\r\nML_TAIL foo Bearer ab\r\n  cdefgh" + suffix
							writeDiagBoundaryChunks(t, &buf, payload, step)
							got := buf.String()
							if strings.Contains(got, "cdefgh") || strings.Contains(got, "Bearer ab") || strings.Contains(got, "ML_HEAD") || strings.Contains(got, "ML_TAIL") {
								t.Fatalf("step=%d leaked secret:\n%s", step, got[max(0, len(got)-300):])
							}
							if !strings.Contains(got, "[REDACTED]") {
								t.Fatalf("step=%d missing redaction marker:\n%s", step, got[max(0, len(got)-300):])
							}
						}
					})
				}
			})
		})

		t.Run("overlong_trailing_short_bearer_fold", func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				input      string
				steps      []int
				forbidden  []string
				preserved  []string
				tailParity bool
			}{
				{
					name:      "terminated_foo_bearer_4_plus_cont",
					input:     strings.Repeat("x", 300000) + " foo Bearer abc1\n  def2secret_xyz999\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"abc1", "def2secret_xyz999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "unterminated_at_eof_foo_bearer_4_plus_cont",
					input:     strings.Repeat("x", 300000) + " foo Bearer abc1\n  def2secret_xyz999",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"abc1", "def2secret_xyz999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "two_hop_continuation_reaches_8",
					input:     strings.Repeat("x", 300000) + " foo Bearer abcd\n  ef\n  ghij\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"abcd", "ef", "ghij"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]\n  [REDACTED]"},
				},
				{
					name:      "explicit_auth_bearer_4_plus_16_cont",
					input:     strings.Repeat("x", 300000) + " Authorization: Bearer abcd\n  efgh_cont_secret\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"abcd", "efgh_cont_secret"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "closed_pem_plus_trailing_short_bearer",
					input:     "-----BEGIN PRIVATE KEY-----sec-----END PRIVATE KEY----- " + strings.Repeat("x", 300000) + " foo Bearer ijkl\n  mnop\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"sec", "ijkl", "mnop"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:       "negative_overlong_trailing_short_bearer_lt8_preserves_short_cont",
					input:      strings.Repeat("x", 300000) + " foo Bearer abc1\n  xy\nnext=safe\n",
					steps:      []int{0, 17, 4096},
					preserved:  []string{"[overlong diagnostic line omitted]\n  xy\nnext=safe"},
					tailParity: true,
				},
				{
					name:       "parity_explicit_auth_bearer_4_plus_2_overlong_preserves_short_cont",
					input:      strings.Repeat("x", 300000) + " Authorization: Bearer abcd\n  xy\n",
					steps:      []int{0, 17, 4096},
					forbidden:  []string{"abcd"},
					preserved:  []string{"[overlong diagnostic line omitted]\n  xy"},
					tailParity: true,
				},
				{
					name:       "parity_explicit_auth_header_only_overlong_redacts_short_cont",
					input:      strings.Repeat("x", 300000) + " Authorization: Bearer\n  xy\n",
					steps:      []int{0, 17, 4096},
					forbidden:  []string{"xy"},
					preserved:  []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
					tailParity: true,
				},
				{
					name:       "parity_s3_non_explicit_crlf_lt8",
					input:      strings.Repeat("x", 300000) + " note: Bearer abcd\r\n  xy\nsafe_short_non_secret\n",
					steps:      []int{0, 17, 4096},
					preserved:  []string{"[overlong diagnostic line omitted]\n  xy\nsafe_short_non_secret"},
					tailParity: true,
				},
				{
					name:       "parity_s4_non_explicit_u0009_lt8",
					input:      strings.Repeat("x", 300000) + " note: Bearer\\u0009abc\n  xy\nsafe_short_non_secret\n",
					steps:      []int{0, 17, 4096},
					preserved:  []string{"[overlong diagnostic line omitted]\n  xy\nsafe_short_non_secret"},
					tailParity: true,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					var directTail string
					if idx := strings.IndexByte(direct, '\n'); idx >= 0 {
						directTail = direct[idx+1:]
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
						if tc.tailParity {
							gotIdx := strings.IndexByte(got, '\n')
							if gotIdx < 0 || got[gotIdx+1:] != directTail {
								t.Fatalf("%s step=%d overlong tail parity mismatch:\ngot tail:\n%q\nwant tail:\n%q", tc.name, step, got, directTail)
							}
						}
					}
				})
			}

			t.Run("parity_normal_explicit_auth_bearer_4_plus_2", func(t *testing.T) {
				input := "tag=1 Authorization: Bearer abcd\n  xy\n"
				direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(input, nil, nil))
				for _, step := range diagParityChunkSteps(len(input), []int{0, 1, 7, 17, 64}) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeDiagBoundaryChunks(t, &buf, input, step)
					if got := buf.String(); got != direct {
						t.Fatalf("step=%d parity mismatch:\ngot:\n%s\ndirect:\n%s", step, got, direct)
					}
				}
			})
		})

		t.Run("json_auth_array_raw_tail_pem_guard", func(t *testing.T) {
			for _, tc := range []struct {
				name        string
				input       string
				wantExact   string
				matchDirect bool
				forbidden   []string
				preserved   []string
			}{
				{
					name:      "negative_closed_pem_before_array_element_preserves_bearer",
					input:     "\"Authorization\": [\n  -----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY----- \"other\",\n  \"Bearer qk_arr\"\n",
					wantExact: "\"Authorization\": [\n  [REDACTED_PRIVATE_KEY] \"other\",\n  \"Bearer qk_arr\"",
					forbidden: []string{"abc"},
					preserved: []string{"Bearer qk_arr"},
				},
				{
					name:      "positive_json_string_wrapped_pem_element_redacts_bearer",
					input:     "\"Authorization\": [\n  \"-----BEGIN PRIVATE KEY-----x-----END PRIVATE KEY-----\",\n  \"Bearer qk_str\"\n",
					wantExact: "\"Authorization\": [\n  \"[REDACTED_PRIVATE_KEY]\",\n  \"Bearer [REDACTED]\"",
					forbidden: []string{"-----BEGIN PRIVATE KEY-----", "qk_str"},
					preserved: []string{"[REDACTED_PRIVATE_KEY]", "[REDACTED]"},
				},
				{
					name:        "parity_valid_quoted_array_element_without_pem",
					input:       "\"Authorization\": [\n  \"other\",\n  \"Bearer qk_yes\"\n",
					matchDirect: true,
					forbidden:   []string{"qk_yes"},
					preserved:   []string{"\"other\"", "\"Bearer [REDACTED]\""},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil))
					for _, step := range diagParityChunkSteps(len(tc.input), []int{0, 1, 7, 17, 64}) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if tc.wantExact != "" && got != tc.wantExact {
							t.Fatalf("%s step=%d got:\n%s\nwant:\n%s", tc.name, step, got, tc.wantExact)
						}
						if tc.matchDirect && got != direct {
							t.Fatalf("%s step=%d parity mismatch:\ngot:\n%s\ndirect:\n%s", tc.name, step, got, direct)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
					}
				})
			}
		})
	})

	t.Run("24_s16_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("feedwithlimit_coexisting_pending_and_short_fold", func(t *testing.T) {
			for _, tc := range []struct {
				name        string
				input       string
				steps       []int
				forbidden   []string
				preserved   []string
				bearerCount int
			}{
				{
					name:        "indented_overlong_after_folded_bearer_resolves_short_prefixes",
					input:       "foo Bearer a\n  Bearer\n  " + strings.Repeat("x", 300000) + "\n",
					steps:       []int{0, 17, 4096},
					forbidden:   []string{"Bearer a", "\n  Bearer"},
					preserved:   []string{"foo Bearer [REDACTED]", "[overlong diagnostic line omitted]"},
					bearerCount: 1,
				},
				{
					name:        "indented_overlong_with_quote_after_foo_bearer_bearer_resolves_bearer",
					input:       "foo Bearer Bearer\n  xy\" " + strings.Repeat("z", 300000) + "\n",
					steps:       []int{0, 17, 4096},
					forbidden:   []string{"Bearer Bearer", "xy"},
					preserved:   []string{"foo Bearer [REDACTED]", "[overlong diagnostic line omitted]"},
					bearerCount: 1,
				},
				{
					name:        "indented_escaped_tab_overlong_after_foo_bearer_bearer_resolves_bearer",
					input:       "foo Bearer Bearer\n\\t" + strings.Repeat("x", 300000) + "\n",
					steps:       []int{0, 17, 4096},
					forbidden:   []string{"Bearer Bearer"},
					preserved:   []string{"foo Bearer [REDACTED]", "[overlong diagnostic line omitted]"},
					bearerCount: 1,
				},
				{
					name:        "unindented_overlong_after_foo_bearer_bearer_preserves_bearer2_and_redacts_cont",
					input:       "foo Bearer Bearer\n" + strings.Repeat("x", 300000) + "\n  cont_secret\n",
					steps:       []int{0, 17, 4096},
					forbidden:   []string{"cont_secret"},
					preserved:   []string{"foo Bearer Bearer", "[overlong diagnostic line omitted]", "  [REDACTED]"},
					bearerCount: 2,
				},
				{
					name:        "unindented_overlong_after_foo_bearer_bearer_preserves_non_folded_tail",
					input:       "foo Bearer Bearer\n" + strings.Repeat("x", 300000) + "\nok=1\n",
					steps:       []int{0, 17, 4096},
					preserved:   []string{"foo Bearer Bearer\n[overlong diagnostic line omitted]\nok=1"},
					bearerCount: 2,
				},
				{
					name:        "escaped_newline_prefix_overlong_after_foo_bearer_bearer_falls_through_to_pending_bearer",
					input:       "foo Bearer Bearer\n\\n" + strings.Repeat("x", 300000) + "\n  xy\n",
					steps:       []int{0, 17, 4096},
					forbidden:   []string{"xy"},
					preserved:   []string{"foo Bearer Bearer", "[overlong diagnostic line omitted]", "  [REDACTED]"},
					bearerCount: 2,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
						if tc.bearerCount > 0 && strings.Count(got, "Bearer") != tc.bearerCount {
							t.Fatalf("%s step=%d Bearer count=%d want=%d:\n%s", tc.name, step, strings.Count(got, "Bearer"), tc.bearerCount, got)
						}
					}
				})
			}
		})

		t.Run("active_trailing_short_bearer_and_distant_bearer", func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				input      string
				steps      []int
				forbidden  []string
				preserved  []string
				tailParity bool
			}{
				{
					name:      "overlong_trailing_short_token_containing_bearer_substring",
					input:     strings.Repeat("x", 300000) + " foo Bearer" + strings.Repeat(" ", 600) + "bearer1\n  SECRET_CONTINUATION_999\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"bearer1", "SECRET_CONTINUATION_999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "overlong_distant_foo_bearer_spaces_Bearer_xy_terminated",
					input:     "foo Bearer " + strings.Repeat(" ", 262272) + "Bearer\n  xy\n",
					steps:     []int{0, 1, 7, 17, 64, 4096},
					forbidden: []string{"xy"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "overlong_distant_foo_bearer_spaces_Bearer_xy_unterminated",
					input:     "foo Bearer " + strings.Repeat(" ", 262272) + "Bearer\n  xy",
					steps:     []int{0, 1, 7, 17, 64, 4096},
					forbidden: []string{"xy"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "overlong_distant_foo_bearer_spaces_Bearer_2hop_x_y",
					input:     "foo Bearer " + strings.Repeat(" ", 262272) + "Bearer\n  x\n  y\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"x", "y"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]\n  [REDACTED]"},
				},
				{
					name:      "overlong_distant_auth_bearer_spaces_Bearer_xy",
					input:     "Authorization: Bearer " + strings.Repeat(" ", 262272) + "Bearer\n  xy\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"xy"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "overlong_distant_foo_bearer_spaces_a_escNL_Bearer_x",
					input:     "foo Bearer " + strings.Repeat(" ", 262272) + "a\\n  Bearer\n  x\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"\n  x"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "overlong_distant_foo_bearer_spaces_eq_Bearer_xy",
					input:     "foo Bearer " + strings.Repeat(" ", 262272) + "=Bearer\n  xy\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"xy"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "overlong_distant_foo_bearer_spaces_x_eq_Bearer_xy",
					input:     "foo Bearer " + strings.Repeat(" ", 262272) + "x=Bearer\n  xy\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"xy"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:       "overlong_distant_foo_bearer_spaces_Bearer_unindented_tok123456",
					input:      "foo Bearer " + strings.Repeat(" ", 262272) + "Bearer\ntok123456\n",
					steps:      []int{0, 17, 4096},
					forbidden:  []string{"tok123456"},
					preserved:  []string{"[overlong diagnostic line omitted]\n[REDACTED]"},
					tailParity: true,
				},
				{
					name:       "negative_overlong_distant_foo_bearer_spaces_Bearer_z_lt8_preserved",
					input:      "foo Bearer " + strings.Repeat(" ", 262272) + "Bearer\n  z\n",
					steps:      []int{0, 17, 4096},
					preserved:  []string{"[overlong diagnostic line omitted]\n  z"},
					tailParity: true,
				},
				{
					name:       "negative_overlong_distant_foo_bearer_spaces_Bearer_unindented_ok1_preserved",
					input:      "foo Bearer " + strings.Repeat(" ", 262272) + "Bearer\nok=1\n",
					steps:      []int{0, 17, 4096},
					preserved:  []string{"[overlong diagnostic line omitted]\nok=1"},
					tailParity: true,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					var directTail string
					if idx := strings.IndexByte(direct, '\n'); idx >= 0 {
						directTail = direct[idx+1:]
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
						if tc.tailParity {
							gotIdx := strings.IndexByte(got, '\n')
							if gotIdx < 0 || got[gotIdx+1:] != directTail {
								t.Fatalf("%s step=%d tail parity mismatch:\ngot:\n%q\nwant tail:\n%q", tc.name, step, got, directTail)
							}
						}
					}
				})
			}
		})

		t.Run("string_patches_earlier_segments_before_omitted_markers", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				input     string
				steps     []int
				wantExact string
				forbidden []string
				preserved []string
			}{
				{
					name:      "empty_tail_seg_unterminated_normal_completing_line",
					input:     "foo Bearer ab\n  " + strings.Repeat(" ", 262272) + "cd\n  efgh",
					steps:     []int{0, 17, 4096},
					wantExact: "foo Bearer [REDACTED]\n[overlong diagnostic line omitted]\n  [REDACTED]",
					forbidden: []string{"Bearer ab", "efgh"},
				},
				{
					name:      "empty_tail_seg_unterminated_overlong_completing_line",
					input:     "foo Bearer ab\n  " + strings.Repeat(" ", 262272) + "cd\n  " + strings.Repeat("x", 262272),
					steps:     []int{0, 17, 4096},
					wantExact: "foo Bearer [REDACTED]\n[overlong diagnostic line omitted]\n[overlong diagnostic line omitted]",
					forbidden: []string{"Bearer ab"},
				},
				{
					name:      "nonempty_tail_seg_short_hop_then_unterminated_normal_completing_line",
					input:     "foo Bearer ab\n  " + strings.Repeat(" ", 262272) + "cd\n  ef\n  gh",
					steps:     []int{0, 17, 4096},
					wantExact: "foo Bearer [REDACTED]\n[overlong diagnostic line omitted]\n  [REDACTED]\n  [REDACTED]",
					forbidden: []string{"Bearer ab", "  ef", "  gh"},
				},
				{
					name:      "nonempty_tail_seg_short_hop_then_unterminated_overlong_completing_line",
					input:     "foo Bearer ab\n  " + strings.Repeat(" ", 262272) + "cd\n  ef\n  " + strings.Repeat("x", 262272),
					steps:     []int{0, 17, 4096},
					wantExact: "foo Bearer [REDACTED]\n[overlong diagnostic line omitted]\n  [REDACTED]\n[overlong diagnostic line omitted]",
					forbidden: []string{"Bearer ab", "  ef"},
				},
				{
					name:      "multiple_omitted_markers_before_unterminated_normal_completing_line",
					input:     "foo Bearer ab\n  " + strings.Repeat(" ", 262272) + "c\n  " + strings.Repeat(" ", 262272) + "d\n  efgh",
					steps:     []int{0, 4096},
					wantExact: "foo Bearer [REDACTED]\n[overlong diagnostic line omitted]\n[overlong diagnostic line omitted]\n  [REDACTED]",
					forbidden: []string{"Bearer ab", "efgh"},
				},
				{
					name:      "negative_unterminated_short_lt8_across_omitted_marker_preserves_ab",
					input:     "foo Bearer ab\n  " + strings.Repeat(" ", 262272) + "cd\n  x",
					steps:     []int{0, 17, 4096},
					wantExact: "foo Bearer ab\n[overlong diagnostic line omitted]\n  x",
					preserved: []string{"foo Bearer ab", "  x"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if tc.wantExact != "" && got != tc.wantExact {
							t.Fatalf("%s step=%d got:\n%s\nwant:\n%s", tc.name, step, got, tc.wantExact)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
					}
				})
			}

			t.Run("earlier_segment_patch_near_collectorMaxDiagBytes_cap_stays_bounded", func(t *testing.T) {
				for _, unterminatedOverlong := range []bool{false, true} {
					subName := "unterminated_normal"
					tail := "  efgh"
					if unterminatedOverlong {
						subName = "unterminated_overlong"
						tail = "  " + strings.Repeat("x", 262272)
					}
					t.Run(subName, func(t *testing.T) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						padLine := "c17_" + strings.Repeat("z", 1019) + "\n"
						head := "foo Bearer ab\n"
						omitted := "  " + strings.Repeat(" ", 262272) + "cd\n"
						markerLen := len("[overlong diagnostic line omitted]\n")
						for buf.retained.Len()+len(padLine) <= collectorMaxDiagBytes-len(head)-markerLen-6 {
							if _, err := buf.Write([]byte(padLine)); err != nil {
								t.Fatalf("pad write failed: %v", err)
							}
						}
						rem := (collectorMaxDiagBytes - len(head) - markerLen - 6) - buf.retained.Len()
						if rem > 1 {
							if _, err := buf.Write([]byte(strings.Repeat("q", rem-1) + "\n")); err != nil {
								t.Fatalf("exact pad write failed: %v", err)
							}
						}
						writeDiagBoundaryChunks(t, &buf, head+omitted+tail, 4096)
						got := buf.String()
						if buf.retained.Len() > collectorMaxDiagBytes {
							t.Fatalf("retained.Len()=%d > cap=%d", buf.retained.Len(), collectorMaxDiagBytes)
						}
						if len(got) > collectorMaxDiagBytes+len("\n[diagnostics truncated]") {
							t.Fatalf("output len=%d exceeded max=%d", len(got), collectorMaxDiagBytes+len("\n[diagnostics truncated]"))
						}
						if strings.Contains(got, "Bearer ab") || strings.Contains(got, "efgh") {
							t.Fatalf("leaked short fold across cap:\n%s", got[max(0, len(got)-250):])
						}
					})
				}
			})
		})

		t.Run("escaped_whitespace_folded_continuation_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				input     string
				steps     []int
				forbidden []string
				preserved []string
				exactFull bool
			}{
				{
					name:      "short_4byte_then_spaces_u0009_4byte_unterminated",
					input:     "foo Bearer abcd\n  \\u0009efgh",
					steps:     []int{0, 1, 7, 17, 64},
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n  \\u0009[REDACTED]"},
				},
				{
					name:      "short_4byte_then_spaces_esc_tab_4byte_unterminated",
					input:     "foo Bearer abcd\n  \\tefgh",
					steps:     []int{0, 1, 7, 17, 64},
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n  \\t[REDACTED]"},
				},
				{
					name:      "short_4byte_then_bare_esc_tab_4byte_unterminated",
					input:     "foo Bearer abcd\n\\tefgh",
					steps:     []int{0, 1, 7, 17, 64},
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n\\t[REDACTED]"},
				},
				{
					name:      "short_4byte_then_spaces_esc_f_4byte_unterminated",
					input:     "foo Bearer abcd\n  \\fefgh",
					steps:     []int{0, 1, 7, 17, 64},
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n  \\f[REDACTED]"},
				},
				{
					name:      "short_4byte_then_spaces_u000b_4byte_unterminated",
					input:     "foo Bearer abcd\n  \\u000befgh",
					steps:     []int{0, 1, 7, 17, 64},
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n  \\u000b[REDACTED]"},
				},
				{
					name:      "short_4byte_then_double_escaped_tab_4byte_unterminated",
					input:     "foo Bearer abcd\n\\\\tefgh",
					steps:     []int{0, 1, 7, 17, 64},
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n\\\\t[REDACTED]"},
				},
				{
					name:      "multihop_escaped_tab_and_u0009_unterminated",
					input:     "foo Bearer a\n  \\tbc\n  \\u0009defgh",
					steps:     []int{0, 1, 7, 17, 64},
					forbidden: []string{"Bearer a", "bc", "defgh"},
					preserved: []string{"foo Bearer [REDACTED]\n  \\t[REDACTED]\n  \\u0009[REDACTED]"},
				},
				{
					name:      "multihop_escaped_tab_and_u0009_terminated",
					input:     "foo Bearer a\n  \\tbc\n  \\u0009defgh\n",
					steps:     []int{0, 1, 7, 17, 64},
					forbidden: []string{"Bearer a", "bc", "defgh"},
					preserved: []string{"foo Bearer [REDACTED]"},
				},
				{
					name:      "overlong_4byte_then_spaces_esc_tab_4byte_terminated",
					input:     "foo Bearer " + strings.Repeat(" ", 262272) + "abcd\n  \\tefgh\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"[overlong diagnostic line omitted]\n  \\t[REDACTED]"},
				},
				{
					name:      "overlong_4byte_then_spaces_u0009_4byte_terminated",
					input:     "foo Bearer " + strings.Repeat(" ", 262272) + "abcd\n  \\u0009efgh\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"[overlong diagnostic line omitted]\n  \\u0009[REDACTED]"},
				},
				{
					name:      "overlong_4byte_then_bare_esc_tab_4byte_terminated",
					input:     "foo Bearer " + strings.Repeat(" ", 262272) + "abcd\n\\tefgh\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"abcd", "efgh"},
					preserved: []string{"[overlong diagnostic line omitted]\n\\t[REDACTED]"},
				},
				{
					name:      "overlong_continuation_starting_with_spaces_u0009_resolves_short_fold",
					input:     "foo Bearer abcd\n  \\u0009" + strings.Repeat("x", 262272) + "\n  xy\n",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"Bearer abcd", "xy"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "negative_escaped_ws_only_line_terminates_fold",
					input:     "foo Bearer abcd\n  \\u0009  \n  efgh\n",
					steps:     []int{0, 1, 7, 17, 64},
					preserved: []string{"foo Bearer abcd\n  \\u0009  \n  efgh"},
					exactFull: true,
				},
				{
					name:      "negative_escaped_newline_prefix_does_not_fold",
					input:     "foo Bearer abcd\n\\n  efgh\n",
					steps:     []int{0, 1, 7, 17, 64},
					preserved: []string{"foo Bearer abcd\n\\n  efgh"},
					exactFull: true,
				},
				{
					name:      "negative_escaped_tab_short_lt8_stays_preserved",
					input:     "foo Bearer abcd\n  \\tefg\n",
					steps:     []int{0, 1, 7, 17, 64},
					preserved: []string{"foo Bearer abcd\n  \\tefg"},
					exactFull: true,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil))
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q:\n%s", tc.name, bad, direct)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						if tc.exactFull && got != direct {
							t.Fatalf("%s step=%d parity mismatch:\ngot:\n%s\ndirect:\n%s", tc.name, step, got, direct)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
					}
				})
			}

			t.Run("chunk_split_inside_leading_u0009_on_overlong_continuation", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				chunks := []string{
					"foo Bearer abcd\n  \\",
					"u0009",
					strings.Repeat("x", 262272) + "\n",
					"  xy\n",
				}
				for _, ch := range chunks {
					if _, err := buf.Write([]byte(ch)); err != nil {
						t.Fatalf("Write: %v", err)
					}
				}
				got := buf.String()
				if strings.Contains(got, "Bearer abcd") || strings.Contains(got, "xy") {
					t.Fatalf("leaked across chunk-split u0009 overlong continuation:\n%s", got)
				}
				if got != "foo Bearer [REDACTED]\n[overlong diagnostic line omitted]\n  [REDACTED]" {
					t.Fatalf("unexpected output:\n%s", got)
				}
			})
		})
	})

	t.Run("25_s17_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("multiline_rebuild_resolved_short_fold_trimmed_and_crlf", func(t *testing.T) {
			ml1 := "ML_HEAD\nML_TAIL"
			ml2 := "OK1_HEAD\nOK1_TAIL"
			for _, tc := range []struct {
				name      string
				input     string
				secrets   []string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "lf_multiline_prefix_with_resolved_7byte_bearer_and_second_rebuild",
					input:     "ML_HEAD\nML_TAIL foo Bearer sec1234\n  8\nOK1_HEAD\nOK1_TAIL\n",
					secrets:   []string{ml1, ml2},
					steps:     []int{0, 1, 7, 17, 64},
					forbidden: []string{"ML_HEAD", "ML_TAIL", "Bearer sec1234", "sec1234", "OK1_HEAD", "OK1_TAIL"},
					preserved: []string{"foo Bearer [REDACTED]\n  [REDACTED]"},
				},
				{
					name:      "crlf_multiline_prefix_with_resolved_7byte_bearer_and_second_rebuild",
					input:     "ML_HEAD\r\nML_TAIL foo Bearer sec1234\r\n  8\r\nOK1_HEAD\r\nOK1_TAIL\r\n",
					secrets:   []string{ml1, ml2},
					steps:     []int{0, 1, 7, 17, 64},
					forbidden: []string{"ML_HEAD", "ML_TAIL", "Bearer sec1234", "sec1234", "OK1_HEAD", "OK1_TAIL"},
					preserved: []string{"foo Bearer [REDACTED]\n  [REDACTED]"},
				},
				{
					name:      "lf_multiline_prefix_resolved_fold_precedes_later_line_trigger",
					input:     "ML_HEAD\nfoo Bearer sec1234\n  8\nML_TAIL\n",
					secrets:   []string{"  8\nML_TAIL"},
					steps:     []int{0, 1, 7, 17, 64},
					forbidden: []string{"Bearer sec1234", "sec1234", "ML_TAIL"},
					preserved: []string{"ML_HEAD\nfoo Bearer [REDACTED]"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directSecrets := slices.Clone(tc.secrets)
					if strings.Contains(tc.input, "\r\n") {
						for _, s := range tc.secrets {
							directSecrets = append(directSecrets, strings.ReplaceAll(s, "\n", "\r\n"))
						}
					}
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, directSecrets, nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q:\n%s", tc.name, bad, direct)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secrets...)
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
					}
				})
			}

			t.Run("eviction_trimmed_prefix_with_resolved_short_fold_and_multiline_secret", func(t *testing.T) {
				trigHead := "TR18_HEAD_" + strings.Repeat("h", 40)
				trigTail := "TR18_TAIL_" + strings.Repeat("t", 20)
				targetLine := "ML_TRIM_PREF foo Bearer sec1234\n"
				for _, useCRLFTail := range []bool{false, true} {
					subName := "lf"
					eol := "\n"
					if useCRLFTail {
						subName = "crlf"
						eol = "\r\n"
					}
					t.Run(subName, func(t *testing.T) {
						for _, step := range []int{0, 1, 17, 64} {
							var buf BoundedDiagBuffer
							buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "ML_TRIM_PREF foo", trigHead+"\n"+trigTail)
							padLine := "p18_" + strings.Repeat("x", 1019) + "\n"
							for buf.retained.Len()+len(padLine) <= collectorMaxDiagBytes-20 {
								if _, err := buf.Write([]byte(padLine)); err != nil {
									t.Fatalf("pad write failed: %v", err)
								}
							}
							payload := strings.ReplaceAll(targetLine, "\n", eol) + "  8" + eol + trigHead + eol + trigTail + eol
							writeDiagBoundaryChunks(t, &buf, payload, step)
							got := buf.String()
							for _, bad := range []string{"Bearer sec1234", "sec1234", trigHead, trigTail} {
								if strings.Contains(got, bad) {
									t.Fatalf("step=%d leaked %q:\n%s", step, bad, got[max(0, len(got)-300):])
								}
							}
							if !strings.Contains(got, "[REDACTED]") {
								t.Fatalf("step=%d missing [REDACTED]:\n%s", step, got[max(0, len(got)-300):])
							}
						}
					})
				}
			})
		})

		t.Run("overlongmlspecs_with_apply_resolved_short_fold_meta_shift", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				secret    string
				input     string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "delta_pos_seg0_overlong_ml_and_unterminated_short_fold",
					secret:    "  m1\n[overlong diagnostic line omitted]\n  efgh",
					input:     "foo Bearer ab\n  m1\n  " + strings.Repeat(" ", 262272) + "c\n  efgh",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"Bearer ab", "m1", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n  [REDACTED]\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "delta_neg_seg0_overlong_ml_and_unterminated_short_fold",
					secret:    "  m1\n[overlong diagnostic line omitted]\n  ghijk",
					input:     "foo Bearer d\\u000a   ef\n  m1\n  " + strings.Repeat(" ", 262272) + "c\n  ghijk",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"d\\u000a   ef", "m1", "ghijk"},
					preserved: []string{"foo Bearer [REDACTED]\n  [REDACTED]\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "delta_neg_middle_seg_non_zero_seg_start",
					secret:    "  m1\n[overlong diagnostic line omitted]\n  ghijk",
					input:     "pre_seg0\n" + strings.Repeat("X", 262272) + "\nfoo Bearer d\\u000a   ef\n  m1\n  " + strings.Repeat(" ", 262272) + "c\n  ghijk",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"d\\u000a   ef", "m1", "ghijk"},
					preserved: []string{"pre_seg0\n[overlong diagnostic line omitted]\nfoo Bearer [REDACTED]\n  [REDACTED]\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "delta_neg_extreme_18byte_token_unterminated_overlong",
					secret:    "  m1\n[overlong diagnostic line omitted]\n[overlong diagnostic line omitted]",
					input:     "foo Bearer d\\u000d\\u000a   ef\n  m1\n  " + strings.Repeat(" ", 262272) + "c\n  " + strings.Repeat("x", 262272),
					steps:     []int{0, 4096},
					forbidden: []string{"d\\u000d\\u000a   ef", "m1"},
					preserved: []string{"foo Bearer [REDACTED]\n  [REDACTED]\n[overlong diagnostic line omitted]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "delta_pos_unredacted_prefix_same_line_and_tail_seg",
					secret:    "OML18E_HEAD\n" + strings.Repeat("B", 262272) + "\nfoo Bearer ab",
					input:     "OML18E_HEAD\n" + strings.Repeat("B", 262272) + "\nfoo Bearer ab\n  " + strings.Repeat(" ", 262272) + "c\n  ghijk",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"OML18E_HEAD", "Bearer ab", "ghijk"},
					preserved: []string{"[REDACTED]\n[overlong diagnostic line omitted]\n[REDACTED]\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "delta_neg_unredacted_prefix_same_line_with_short_fold",
					secret:    "OML18F_PREFIX foo Bearer d\\u000a   ef\n  " + strings.Repeat(" ", 262272) + "c\n  ghijk",
					input:     "OML18F_PREFIX foo Bearer d\\u000a   ef\n  " + strings.Repeat(" ", 262272) + "c\n  ghijk",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"OML18F_PREFIX", "d\\u000a   ef", "ghijk"},
					preserved: []string{"[REDACTED]"},
				},
				{
					name:      "delta_pos_unredacted_prefix_same_line_with_short_fold",
					secret:    "OML18G_PREFIX foo Bearer ab\n  " + strings.Repeat(" ", 262272) + "c\n  efgh",
					input:     "OML18G_PREFIX foo Bearer ab\n  " + strings.Repeat(" ", 262272) + "c\n  efgh",
					steps:     []int{0, 17, 4096},
					forbidden: []string{"OML18G_PREFIX", "Bearer ab", "efgh"},
					preserved: []string{"[REDACTED]"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secret)
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
					}
				})
			}
		})

		t.Run("overlong_backslash_run_chunk_splits", func(t *testing.T) {
			for _, tc := range []struct {
				name        string
				input       string
				steps       []int
				forbidden   []string
				preserved   []string
				bearerCount int
			}{
				{
					name:      "col0_262k_backslashes_then_t_efgh",
					input:     "foo Bearer abcd\n" + strings.Repeat("\\", 262272) + "tefgh\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "spaces_262k_backslashes_then_t_efgh",
					input:     "foo Bearer abcd\n  " + strings.Repeat("\\", 262272) + "tefgh\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "spaces_262k_spaces_then_140_backslashes_split_before_t",
					input:     "foo Bearer abcd\n  " + strings.Repeat(" ", 262144) + strings.Repeat("\\", 140) + "tefgh\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "col0_262k_backslashes_then_u0009_efgh",
					input:     "foo Bearer abcd\n" + strings.Repeat("\\", 262272) + "u0009efgh\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "overlong_bearer_sep_262k_backslashes_then_t_sec12345",
					input:     "foo Bearer " + strings.Repeat("\\", 262272) + "tsec12345\n  xy\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"sec12345", "xy"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "overlong_fold_gap_after_a_escNL_262k_backslashes_then_t_bcdefgh",
					input:     "foo Bearer a\\n" + strings.Repeat("\\", 262272) + "tbcdefgh\n  xy\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer a", "bcdefgh", "xy"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "negative_col0_262k_backslashes_then_x_preserves_abcd",
					input:     "foo Bearer abcd\n" + strings.Repeat("\\", 262272) + "xefgh\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_col0_262k_backslashes_then_n_preserves_abcd",
					input:     "foo Bearer abcd\n" + strings.Repeat("\\", 262272) + "nefgh\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_col0_262k_backslashes_at_eof_preserves_abcd",
					input:     "foo Bearer abcd\n" + strings.Repeat("\\", 262272),
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_140_backslashes_then_r_not_folded_indent",
					input:     "foo Bearer abcd\n  " + strings.Repeat(" ", 262144) + strings.Repeat("\\", 140) + "refgh\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:        "negative_coexisting_pending_262k_backslashes_then_n_falls_through_to_pending_bearer",
					input:       "foo Bearer Bearer\n" + strings.Repeat("\\", 262272) + "n" + strings.Repeat("x", 262272) + "\n",
					steps:       []int{0, 1, 4096},
					preserved:   []string{"foo Bearer Bearer\n[overlong diagnostic line omitted]"},
					bearerCount: 2,
				},
				{
					name:      "negative_overlong_fold_gap_after_a_escNL_262k_backslashes_then_x_preserves_xy",
					input:     "foo Bearer a\\n" + strings.Repeat("\\", 262272) + "xbcdefgh\n  xy\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  xy"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
						if tc.bearerCount > 0 && strings.Count(got, "Bearer") != tc.bearerCount {
							t.Fatalf("%s step=%d Bearer count=%d want=%d:\n%s", tc.name, step, strings.Count(got, "Bearer"), tc.bearerCount, got)
						}
					}
				})
			}

			for _, tc := range []struct {
				name   string
				chunks []string
			}{
				{
					name: "explicit_chunk_split_140_bs_before_t",
					chunks: []string{
						"foo Bearer abcd\n  " + strings.Repeat(" ", 262144) + strings.Repeat("\\", 140),
						"tefgh\n",
					},
				},
				{
					name: "explicit_chunk_split_262k_bs_mid_u0009",
					chunks: []string{
						"foo Bearer abcd\n" + strings.Repeat("\\", 262272) + "u0",
						"009efgh\n",
					},
				},
				{
					name: "explicit_chunk_split_140_bs_mid_u0009",
					chunks: []string{
						"foo Bearer abcd\n  " + strings.Repeat(" ", 262144) + strings.Repeat("\\", 140) + "u0",
						"009efgh\n",
					},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					for _, ch := range tc.chunks {
						if _, err := buf.Write([]byte(ch)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					if got != "foo Bearer [REDACTED]\n[overlong diagnostic line omitted]" {
						t.Fatalf("%s unexpected output:\n%s", tc.name, got)
					}
				})
			}
		})
	})

	t.Run("26_s18_review_regressions", func(t *testing.T) {
		t.Parallel()
		runParityCases := func(t *testing.T, cases []struct {
			name      string
			input     string
			steps     []int
			forbidden []string
			preserved []string
		}) {
			t.Helper()
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					if len(tc.forbidden) == 0 {
						for _, keep := range tc.preserved {
							prefix := strings.Split(keep, "[overlong diagnostic line omitted]")[0]
							if prefix != "" && !strings.Contains(direct, prefix) {
								t.Fatalf("%s direct missing preserved prefix %q", tc.name, prefix)
							}
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
					}
				})
			}
		}

		t.Run("start_fold_completed_escNL_and_deferred_fold_gap_parity", func(t *testing.T) {
			runParityCases(t, []struct {
				name      string
				input     string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "efgh_escNL_262k_bs_x_matches_direct_boundary_redaction",
					input:     "foo Bearer abcd\n  efgh\\n" + strings.Repeat("\\", 262272) + "x" + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "efgh_escNL_262k_bs_unterminated_matches_direct_boundary_redaction",
					input:     "foo Bearer abcd\n  efgh\\n" + strings.Repeat("\\", 262272),
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "efgh_escNL_262k_bs_t_redacts",
					input:     "foo Bearer abcd\n  efgh\\n" + strings.Repeat("\\", 262272) + "t" + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "short_ef_escNL_262k_bs_x_preserves_abcd",
					input:     "foo Bearer abcd\n  ef\\n" + strings.Repeat("\\", 262272) + "x" + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "short_ef_escNL_262k_bs_unterminated_preserves_abcd",
					input:     "foo Bearer abcd\n  ef\\n" + strings.Repeat("\\", 262272),
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "short_ef_escNL_262k_bs_t_gh_redacts_abcd",
					input:     "foo Bearer abcd\n  ef\\n" + strings.Repeat("\\", 262272) + "tgh" + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
			})
		})

		t.Run("token_boundary_overlong_backslash_run_parity", func(t *testing.T) {
			runParityCases(t, []struct {
				name      string
				input     string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "efgh_262k_bs_n_gh_redacts_abcd",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "n  gh\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "efgh_262k_bs_quote_zzz_redacts_abcd",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + `"` + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "efgh_262k_bs_r_zzz_redacts_abcd",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "r" + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "efgh_262k_bs_v_zzz_redacts_abcd",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "v" + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "efgh_262k_bs_u000A_zzz_redacts_abcd",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "u000A" + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "efgh_262k_bs_u000d_zzz_redacts_abcd",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "u000d" + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "padded_140_bs_split_after_efgh_then_quote_redacts_abcd",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 140) + `"` + strings.Repeat("z", 262272) + "\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"Bearer abcd", "efgh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "multi_hop_fold_then_262k_bs_n_redacts_abcd",
					input:     "foo Bearer abcd\n  ef\\n" + strings.Repeat("\\", 262272) + "tgh" + strings.Repeat("\\", 262272) + "n  ij\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer abcd", "ef", "gh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "multi_hop_fold_then_262k_bs_n_newline_xy",
					input:     "foo Bearer abcd\n  ef\\n" + strings.Repeat("\\", 262272) + "tgh" + strings.Repeat("\\", 262272) + "n\n  xy\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer abcd", "ef", "gh"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]\n  xy"},
				},
				{
					name:      "efgh_262k_bs_n_Bearer_next_line_redacts_both",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "nBearer 12\n  345678\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer abcd", "efgh", "Bearer 12", "345678"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "negative_ef_262k_bs_n_gh_preserves_abcd",
					input:     "foo Bearer abcd\n  ef" + strings.Repeat("\\", 262272) + "n  gh\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_a_262k_bs_n_bcdefgh_xy_preserves_xy",
					input:     "foo Bearer a" + strings.Repeat("\\", 262272) + "n  bcdefgh\n  xy\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  xy"},
				},
				{
					name:      "negative_efgh_262k_bs_x_zzz_preserves_abcd",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "x" + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_efgh_262k_bs_t_zzz_preserves_abcd",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "t" + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_efgh_262k_bs_u0009_zzz_preserves_abcd",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "u0009" + strings.Repeat("z", 100) + "\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_efgh_262k_bs_eof_preserves_abcd",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272),
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_efgh_262k_bs_xBearer_12_345678_preserves_both",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "xBearer 12\n  345678\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]\n  345678"},
				},
				{
					name:      "negative_auth_header_sep_fail_clears_explicitness",
					input:     "Authorization: Bearer \n  " + strings.Repeat("\\", 262272) + "x Bearer ab\n  cd\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"Authorization: Bearer \n[overlong diagnostic line omitted]\n  cd"},
				},
			})
		})

		t.Run("explicit_chunk_splits_and_boundary_cases", func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				chunks []string
				want   string
			}{
				{
					name: "chunk_split_262k_bs_then_quote",
					chunks: []string{
						"foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272),
						`"` + strings.Repeat("z", 100) + "\n",
					},
					want: "foo Bearer [REDACTED]\n[overlong diagnostic line omitted]",
				},
				{
					name: "chunk_split_262k_bs_mid_u000a",
					chunks: []string{
						"foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "u00",
						"0a" + strings.Repeat("z", 100) + "\n",
					},
					want: "foo Bearer [REDACTED]\n[overlong diagnostic line omitted]",
				},
				{
					name: "chunk_split_efgh_140_bs_mid_n",
					chunks: []string{
						"foo Bearer abcd\n  efgh" + strings.Repeat("\\", 140),
						"n" + strings.Repeat("z", 262272) + "\n",
					},
					want: "foo Bearer [REDACTED]\n[overlong diagnostic line omitted]",
				},
				{
					name: "chunk_split_262k_bs_eof_after_u000_negative",
					chunks: []string{
						"foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "u0",
						"00",
					},
					want: "foo Bearer abcd\n[overlong diagnostic line omitted]",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(strings.Join(tc.chunks, ""), nil, nil)
					if strings.HasPrefix(tc.want, "foo Bearer [REDACTED]") && strings.Contains(direct, "Bearer abcd") {
						t.Fatalf("%s direct unexpectedly preserved secret: %q", tc.name, direct[:min(60, len(direct))])
					}
					if strings.HasPrefix(tc.want, "foo Bearer abcd") && !strings.HasPrefix(direct, "foo Bearer abcd") {
						t.Fatalf("%s direct unexpectedly redacted: %q", tc.name, direct[:min(60, len(direct))])
					}
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					for _, ch := range tc.chunks {
						if _, err := buf.Write([]byte(ch)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					if got != tc.want {
						t.Fatalf("%s mismatch:\ngot:  %q\nwant: %q", tc.name, got, tc.want)
					}
				})
			}
		})
	})

	t.Run("27_s19_review_regressions", func(t *testing.T) {
		t.Parallel()
		runParityCases := func(t *testing.T, cases []struct {
			name      string
			input     string
			steps     []int
			forbidden []string
			preserved []string
		}) {
			t.Helper()
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					direct := sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					for _, keep := range tc.preserved {
						if keep == "SECRET_CONT_999" || strings.HasPrefix(keep, "foo Bearer ") {
							prefix := strings.TrimSuffix(strings.Split(keep, "[overlong diagnostic line omitted]")[0], "\n")
							if prefix != "" && !strings.Contains(direct, prefix) {
								t.Fatalf("%s direct missing preserved %q", tc.name, prefix)
							}
						}
					}
					for _, step := range diagParityChunkSteps(len(tc.input), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.input, step)
						got := buf.String()
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s step=%d leaked %q:\n%s", tc.name, step, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s step=%d missing %q:\n%s", tc.name, step, keep, got)
							}
						}
					}
				})
			}
		}

		t.Run("escaped_sep_reset_preserves_canStartBearer_parity", func(t *testing.T) {
			runParityCases(t, []struct {
				name      string
				input     string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "token_single_escNL_Bearer",
					input:     "foo Bearer 12345678\\nBearer " + strings.Repeat("1", 300000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "token_single_escTab_Bearer",
					input:     "foo Bearer 12345678\\tBearer " + strings.Repeat("1", 300000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "sep_single_escNL_Bearer",
					input:     "foo Bearer abcd\n  \\nBearer " + strings.Repeat("1", 300000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "defer_sep_262k_nBearer",
					input:     "foo Bearer abcd\n  " + strings.Repeat("\\", 262272) + "nBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "defer_linestart_262k_nBearer",
					input:     "foo Bearer abcd\n" + strings.Repeat("\\", 262272) + "nBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "defer_foldgap_262k_nBearer",
					input:     "foo Bearer a\\n" + strings.Repeat("\\", 262272) + "nBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "defer_token_262k_u000aBearer",
					input:     "foo Bearer abcd\n  efgh" + strings.Repeat("\\", 262272) + "u000aBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer abcd", "SECRET_CONT_999"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "defer_sep_262k_u000dBearer",
					input:     "foo Bearer abcd\n  " + strings.Repeat("\\", 262272) + "u000dBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "none_262k_nBearer",
					input:     "foo" + strings.Repeat("\\", 262272) + "nBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "none_single_escNL_Bearer",
					input:     "foo\\nBearer " + strings.Repeat("1", 300000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "none_262k_u000aBearer",
					input:     "foo" + strings.Repeat("\\", 262272) + "u000aBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "negative_defer_sep_262k_xBearer",
					input:     "foo Bearer abcd\n  " + strings.Repeat("\\", 262272) + "xBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]\n  SECRET_CONT_999", "SECRET_CONT_999"},
				},
				{
					name:      "negative_defer_linestart_262k_xBearer",
					input:     "foo Bearer abcd\n" + strings.Repeat("\\", 262272) + "xBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]\n  SECRET_CONT_999", "SECRET_CONT_999"},
				},
				{
					name:      "negative_defer_foldgap_262k_xBearer",
					input:     "foo Bearer a\\n" + strings.Repeat("\\", 262272) + "xBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_CONT_999", "SECRET_CONT_999"},
				},
				{
					name:      "negative_none_262k_xBearer",
					input:     "foo" + strings.Repeat("\\", 262272) + "xBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_CONT_999", "SECRET_CONT_999"},
				},
				{
					name:      "negative_tok_single_xBearer",
					input:     "foo Bearer 12345678\\xBearer " + strings.Repeat("1", 300000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_CONT_999", "SECRET_CONT_999"},
				},
				{
					name:      "negative_sep_single_xBearer",
					input:     "foo Bearer abcd\n  \\xBearer " + strings.Repeat("1", 300000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]\n  SECRET_CONT_999", "SECRET_CONT_999"},
				},
				{
					name:      "negative_foldgap_single_xBearer",
					input:     "foo Bearer a\\n\\xBearer " + strings.Repeat("1", 300000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_CONT_999", "SECRET_CONT_999"},
				},
			})
		})

		t.Run("bearer_intro_unresolved_backslash_after_escNL_parity", func(t *testing.T) {
			runParityCases(t, []struct {
				name      string
				input     string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "positive_Bearer_escNL_262k_tgh",
					input:     "foo Bearer a\n  Bearer\\n" + strings.Repeat("\\", 262272) + "tgh" + strings.Repeat("x", 100) + "\n",
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"Bearer a", "Bearer\\n"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "positive_Bearer_escNL_262k_u0009gh",
					input:     "foo Bearer a\n  Bearer\\n" + strings.Repeat("\\", 262272) + "u0009gh" + strings.Repeat("x", 100) + "\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer a", "Bearer\\n"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "positive_Bearer_escRN_262k_tgh",
					input:     "foo Bearer a\n  Bearer\\r\\n" + strings.Repeat("\\", 262272) + "tgh" + strings.Repeat("x", 100) + "\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer a", "Bearer\\r\\n"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_Bearer_escNL_262k_xgh",
					input:     "foo Bearer a\n  Bearer\\n" + strings.Repeat("\\", 262272) + "xgh" + strings.Repeat("x", 100) + "\n",
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"foo Bearer a\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_Bearer_escNL_262k_eof",
					input:     "foo Bearer a\n  Bearer\\n" + strings.Repeat("\\", 262272),
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer a\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "Bearer_escNL_262k_nBearer_next_line",
					input:     "foo Bearer a\n  Bearer\\n" + strings.Repeat("\\", 262272) + "nBearer " + strings.Repeat("1", 10000) + "\n  SECRET_CONT_999\n",
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"foo Bearer a\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
			})

			t.Run("explicit_chunk_split_Bearer_escNL_140_bs_then_tgh", func(t *testing.T) {
				chunks := []string{
					"foo Bearer a\n  Bearer\\n" + strings.Repeat("\\", 140),
					"tgh" + strings.Repeat("x", 262272) + "\n",
				}
				direct := sanitizeCollectorDiagnosticsWithExporterID(strings.Join(chunks, ""), nil, nil)
				if strings.Contains(direct, "Bearer a") {
					t.Fatalf("direct unexpectedly preserved secret: %q", direct[:min(60, len(direct))])
				}
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				for _, ch := range chunks {
					if _, err := buf.Write([]byte(ch)); err != nil {
						t.Fatalf("Write: %v", err)
					}
				}
				if got, want := buf.String(), "foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"; got != want {
					t.Fatalf("mismatch:\ngot:  %q\nwant: %q", got, want)
				}
			})
		})
	})

	t.Run("28_s20_review_regressions", func(t *testing.T) {
		t.Parallel()
		runChunkParity := func(t *testing.T, cases []struct {
			name      string
			chunks    []string
			steps     []int
			forbidden []string
			preserved []string
		}) {
			t.Helper()
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					full := strings.Join(tc.chunks, "")
					direct := sanitizeCollectorDiagnosticsWithExporterID(full, nil, nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					for _, keep := range tc.preserved {
						if strings.HasPrefix(keep, "SECRET_") || strings.HasPrefix(keep, "  ") || strings.HasPrefix(keep, "qk") {
							if !strings.Contains(direct, keep) {
								t.Fatalf("%s direct missing preserved %q", tc.name, keep)
							}
						} else if strings.HasPrefix(keep, "foo Bearer ") {
							prefix := strings.TrimSuffix(strings.Split(keep, "[overlong diagnostic line omitted]")[0], "\n")
							if prefix != "" && !strings.Contains(direct, prefix) {
								t.Fatalf("%s direct missing preserved %q", tc.name, prefix)
							}
						}
					}
					verifyGot := func(label, got string) {
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s %s leaked %q:\n%s", tc.name, label, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s %s missing %q:\n%s", tc.name, label, keep, got)
							}
						}
					}
					if len(tc.chunks) > 1 {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						for _, ch := range tc.chunks {
							if _, err := buf.Write([]byte(ch)); err != nil {
								t.Fatalf("Write: %v", err)
							}
						}
						verifyGot("chunks", buf.String())
					}
					for _, step := range diagParityChunkSteps(len(full), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, full, step)
						verifyGot(fmt.Sprintf("step=%d", step), buf.String())
					}
				})
			}
		}

		t.Run("p1_1_overlongBSIntro_direct_backslash_sep", func(t *testing.T) {
			runChunkParity(t, []struct {
				name      string
				chunks    []string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "auth_bearer_262k_bs_t_folded_tok_line2",
					chunks:    []string{"Authorization: Bearer" + strings.Repeat("\\", 262272), "t12345678\n  SECRET_LEAK_99\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_99"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "auth_bearer_262k_bs_t_eol_then_unindented_tok",
					chunks:    []string{"Authorization: Bearer" + strings.Repeat("\\", 262272), "t\nSECRET_LEAK_99\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_99"},
					preserved: []string{"[overlong diagnostic line omitted]\n[REDACTED]"},
				},
				{
					name:      "step1_auth_bearer_262k_bs_n_folded_tok_line2",
					chunks:    []string{"Authorization: Bearer" + strings.Repeat("\\", 262272) + "n12345678\n  SECRET_LEAK_STEP1\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_STEP1"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "step1_foo_bearer_262k_bs_t_eol_then_unindented_tok",
					chunks:    []string{"foo Bearer" + strings.Repeat("\\", 262272) + "t\nSECRET_LEAK_STEP1\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_STEP1"},
					preserved: []string{"[overlong diagnostic line omitted]\n[REDACTED]"},
				},
				{
					name:      "sep_none_Bearer_1100_bs_t_folded_tok_line2",
					chunks:    []string{"foo " + strings.Repeat(" ", 262144) + "Bearer" + strings.Repeat("\\", 1100), "t\n  SECRET_LEAK_NONE\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_NONE"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "sep_Bearer_1100_bs_t_eol_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer" + strings.Repeat("\\", 1100), "t\n  SECRET_LEAK_SEP\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_SEP"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "token_eq_Bearer_1100_bs_t_eol_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "=Bearer" + strings.Repeat("\\", 1100), "t\n  SECRET_LEAK_TOK\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_TOK"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "foldGap_Bearer_1100_bs_t_eol_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer" + strings.Repeat("\\", 1100), "t\n  SECRET_LEAK_GAP\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_GAP"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "sep_Bearer_1100_bs_u000_split_9_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer" + strings.Repeat("\\", 1100) + "u000", "9\n  SECRET_LEAK_U0009\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_U0009"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "negative_auth_bearer_262k_bs_x_line2",
					chunks:    []string{"Authorization: Bearer" + strings.Repeat("\\", 262272), "x\n  SECRET_KEEP_99\n"},
					steps:     []int{0, 1, 4096},
					preserved: []string{"  SECRET_KEEP_99", "[overlong diagnostic line omitted]\n  SECRET_KEEP_99"},
				},
				{
					name:      "negative_sep_Bearer_1100_bs_eof_line2",
					chunks:    []string{"foo Bearer abcd\n  " + strings.Repeat(" ", 262144) + "Bearer" + strings.Repeat("\\", 1100)},
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_sep_Bearer_1100_bs_x_preserves_abcd",
					chunks:    []string{"foo Bearer abcd\n  " + strings.Repeat(" ", 262144) + "Bearer" + strings.Repeat("\\", 1100), "x" + strings.Repeat("z", 100) + "\n"},
					steps:     []int{0, 1, 4096},
					preserved: []string{"foo Bearer abcd\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "positive_sep_Bearer_1100_bs_quote_redacts_abcd",
					chunks:    []string{"foo Bearer abcd\n  " + strings.Repeat(" ", 262144) + "Bearer" + strings.Repeat("\\", 1100), `"` + strings.Repeat("z", 100) + "\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"Bearer abcd"},
					preserved: []string{"foo Bearer [REDACTED]\n[overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_none_262k_bs_x_preserves_yy",
					chunks:    []string{"foo " + strings.Repeat(" ", 262144) + "Bearer" + strings.Repeat("\\", 1100), "x\n  yy\n"},
					steps:     []int{0, 1, 4096},
					preserved: []string{"  yy", "[overlong diagnostic line omitted]\n  yy"},
				},
			})
		})

		t.Run("p1_2_finish_overlong_trailing_short_bearer_tighter_min", func(t *testing.T) {
			runChunkParity(t, []struct {
				name      string
				chunks    []string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "overlong_sep_Bearer_escNL_140_bs_t_xy_then_z",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 140), "tx\n  y\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"  y"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "single_write_overlong_sep_Bearer_escNL_140_bs_t_x_then_y",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 140) + "tx\n  y\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"  y"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "negative_overlong_sep_Bearer_escNL_140_bs_t_empty_short_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 140) + "t\n  y\n"},
					steps:     []int{0, 1, 4096},
					preserved: []string{"  y", "[overlong diagnostic line omitted]\n  y"},
				},
				{
					name:      "positive_nonPEMTail_full_0_not_weakened_by_trailingShortBearerMin",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer 12345678\n  y\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"  y"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
			})
		})

		t.Run("p1_3_fold_gap_at_eol_pending_bearer_parity", func(t *testing.T) {
			runChunkParity(t, []struct {
				name      string
				chunks    []string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "sep_Bearer_escNL_1100_bs_t_eol_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 1100), "t\n  SECRET_LEAK_ESCNL1\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_ESCNL1"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "single_write_sep_Bearer_escNL_1100_bs_t_eol_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 1100) + "t\n  SECRET_LEAK_ESCNL1\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_ESCNL1"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "sep_Bearer_escNL_1100_bs_t_eol_unindented_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 1100) + "t\nSECRET_LEAK_ESCNL1\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"SECRET_LEAK_ESCNL1"},
					preserved: []string{"[overlong diagnostic line omitted]\n[REDACTED]"},
				},
				{
					name:      "sep_Auth_colon_Bearer_escNL_1100_bs_t_eol_explicit_y",
					chunks:    []string{"Authorization:\n  " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 1100), "t\n  y\n"},
					steps:     []int{0, 1, 4096},
					forbidden: []string{"  y"},
					preserved: []string{"Authorization:\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "negative_Bearer_escNL_1100_bs_t_eol_short_xy",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 1100) + "t\n  xy\n"},
					steps:     []int{0, 1, 4096},
					preserved: []string{"  xy", "[overlong diagnostic line omitted]\n  xy"},
				},
				{
					name:      "negative_abcdef_escNL_1100_bs_t_eol_short_xy",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "abcdef\\n" + strings.Repeat("\\", 1100) + "t\n  xy\n"},
					steps:     []int{0, 1, 4096},
					preserved: []string{"  xy", "[overlong diagnostic line omitted]\n  xy"},
				},
				{
					name:      "negative_ab_escNL_1100_bs_t_eol_123456",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n" + strings.Repeat("\\", 1100) + "t\n  123456\n"},
					steps:     []int{0, 1, 4096},
					preserved: []string{"  123456", "[overlong diagnostic line omitted]\n  123456"},
				},
				{
					name:      "negative_x_dash_Bearer_escNL_1100_bs_t_eol",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "x-Bearer\\n" + strings.Repeat("\\", 1100) + "t\n  SECRET_KEEP_99\n"},
					steps:     []int{0, 1, 4096},
					preserved: []string{"  SECRET_KEEP_99", "[overlong diagnostic line omitted]\n  SECRET_KEEP_99"},
				},
			})
		})

		t.Run("lane1_p2_inline_pem_before_auth_array_bracket_parity", func(t *testing.T) {
			runChunkParity(t, []struct {
				name      string
				chunks    []string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "inline_pem_before_bracket_preserves_qk",
					chunks:    []string{"\"Authorization\":\n  -----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY----- [\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"\"Authorization\":\n  [REDACTED_PRIVATE_KEY] [\n  \"Bearer qk\""},
				},
				{
					name:      "inline_pem_before_bracket_elem_preserves_qk",
					chunks:    []string{"\"Authorization\":\n  -----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY----- [\"other\",\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"\"Authorization\":\n  [REDACTED_PRIVATE_KEY] [\"other\",\n  \"Bearer qk\""},
				},
				{
					name:      "positive_json_string_quoted_pem_inside_array_redacts_qk",
					chunks:    []string{"\"Authorization\":\n  [\"-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----\",\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"\"Authorization\":\n  [\"[REDACTED_PRIVATE_KEY]\",\n  \"Bearer [REDACTED]\""},
				},
			})
		})
	})

	t.Run("29_s21_review_regressions", func(t *testing.T) {
		t.Parallel()
		runChunkParity := func(t *testing.T, cases []struct {
			name      string
			chunks    []string
			steps     []int
			forbidden []string
			preserved []string
		}) {
			t.Helper()
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					full := strings.Join(tc.chunks, "")
					direct := sanitizeCollectorDiagnosticsWithExporterID(full, nil, nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					for _, keep := range tc.preserved {
						if idx := strings.Index(keep, "[overlong diagnostic line omitted]"); idx >= 0 {
							suffix := strings.TrimPrefix(keep[idx+len("[overlong diagnostic line omitted]"):], "\n")
							if strings.Contains(keep, "[REDACTED_PRIVATE_KEY]") {
								var normalBuf BoundedDiagBuffer
								normalBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
								_, _ = normalBuf.Write([]byte(strings.ReplaceAll(full, strings.Repeat(" ", 262144), "")))
								normalOut := normalBuf.String()
								if suffix != "" && !strings.Contains(normalOut, suffix) {
									t.Fatalf("%s non-overlong baseline missing %q:\n%s", tc.name, suffix, normalOut)
								}
								continue
							}
							wantDirect := suffix
							if len(tc.forbidden) > 0 && strings.Contains(suffix, "[REDACTED]") {
								wantDirect = "[REDACTED]"
							}
							if wantDirect != "" && !strings.Contains(direct, wantDirect) {
								t.Fatalf("%s direct missing %q", tc.name, wantDirect)
							}
						} else if !strings.Contains(direct, keep) {
							t.Fatalf("%s direct missing preserved %q", tc.name, keep)
						}
					}
					verifyGot := func(label, got string) {
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s %s leaked %q:\n%s", tc.name, label, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s %s missing %q:\n%s", tc.name, label, keep, got)
							}
						}
					}
					if len(tc.chunks) > 1 {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						for _, ch := range tc.chunks {
							if _, err := buf.Write([]byte(ch)); err != nil {
								t.Fatalf("Write: %v", err)
							}
						}
						verifyGot("chunks", buf.String())
					}
					for _, step := range diagParityChunkSteps(len(full), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, full, step)
						verifyGot(fmt.Sprintf("step=%d", step), buf.String())
					}
				})
			}
		}

		t.Run("p1_1_fold_gap_pending_bearer_and_outer_fold_parity", func(t *testing.T) {
			runChunkParity(t, []struct {
				name      string
				chunks    []string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "lane1_foldGapPendingBearer_escNL_indented_cont",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n  \\n" + strings.Repeat(" ", 600) + "12345678\n  SECRET_CONT_999\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "lane1_foldGapPendingBearer_escNL_unindented_next_line_preserved",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n  \\n" + strings.Repeat(" ", 600) + "12345678\nSECRET_CONT_999\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\nSECRET_CONT_999"},
				},
				{
					name:      "lane1_foldGapPendingBearer_raw_CR_indented_cont",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n  \r" + strings.Repeat(" ", 600) + "12345678\n  SECRET_CONT_999\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "lane1_foldGapPendingBearer_chunk_split_1100_bs_n_12345678",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 1100), "n12345678\n  SECRET_CONT_999\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_999"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "lane1_auth_colon_foldGapPendingBearer_escNL_y",
					chunks:    []string{"Authorization:\n  " + strings.Repeat(" ", 262144) + "Bearer\\n  \\n\n  y\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"  y"},
					preserved: []string{"Authorization:\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "lane1_auth_colon_foldGapPendingBearer_raw_CR_y",
					chunks:    []string{"Authorization:\n  " + strings.Repeat(" ", 262144) + "Bearer\\n  \r\n  y\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"  y"},
					preserved: []string{"Authorization:\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "lane1_auth_colon_foldGapPendingBearer_chunk_split_1100_bs_n_y",
					chunks:    []string{"Authorization:\n  " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 1100), "n\n  y\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"  y"},
					preserved: []string{"Authorization:\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "lane4_sep_Bearer_escNL_1100_bs_n_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 1100), "n\n  SECRET_CONT_1100N\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_1100N"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "lane4_sep_Bearer_escNL_1100_bs_r_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 1100), "r\n  SECRET_CONT_1100R\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_1100R"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "lane4_sep_Bearer_escNL_1100_bs_u000a_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 1100), "u000a\n  SECRET_CONT_1100U\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_1100U"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "lane4_sep_Bearer_escCRLF_1100_bs_n_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\r\\n" + strings.Repeat("\\", 1100), "n\n  SECRET_CONT_CRLF\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_CRLF"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "lane4_sep_Bearer_escNL_140_bs_n_1100_spaces_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", 140), "n" + strings.Repeat(" ", 1100) + "\n  SECRET_CONT_140SP\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_140SP"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "lane4_token_eq_Bearer_escNL_1100_bs_n_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "=Bearer\\n" + strings.Repeat("\\", 1100), "n\n  SECRET_CONT_TOK_EQ\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_CONT_TOK_EQ"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "outer_tok_eq_Bearer_ge8_escNL_1100_bs_n_preserved",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "tok=Bearer\\n" + strings.Repeat("\\", 1100), "n\n  SECRET_KEEP_TOK_EQ\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_KEEP_TOK_EQ"},
				},
				{
					name:      "lane4_foldGap_ab_Bearer_escNL_1100_bs_n_preserved",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\n" + strings.Repeat("\\", 1100), "n\n  SECRET_KEEP_GAP_NL\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_KEEP_GAP_NL"},
				},
				{
					name:      "foldGap_ab_Bearer_split_after_single_bs_escNL_1100_preserved",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\", "n" + strings.Repeat("\\", 1100) + "n\n  SECRET_KEEP_GAP_NL2\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_KEEP_GAP_NL2"},
				},
				{
					name:      "foldGap_ab_Bearer_escT_starts_new_intro_redacted",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\t\n  SECRET_TAB_NEW_INTRO\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_TAB_NEW_INTRO"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "foldGap_a_Bearer_below_8_starts_new_intro_redacted",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "a\\n  Bearer\\n  \\n  12345678\n  SECRET_A_NEW_INTRO\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_A_NEW_INTRO"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "negative_ab_escNL_escNL_no_Bearer_preserved",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  \\n" + strings.Repeat(" ", 600) + "\n  SECRET_KEEP_AB_NL\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_KEEP_AB_NL"},
				},
			})
		})

		t.Run("p1_2_overlong_ws_prefixed_auth_array_continuation", func(t *testing.T) {
			runChunkParity(t, []struct {
				name      string
				chunks    []string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "auth_overlong_ws_bracket_then_Bearer_qk",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"Bearer [REDACTED]\""},
				},
				{
					name:      "auth_overlong_ws_bracket_262k_after_then_Bearer_qk",
					chunks:    []string{"\"Authorization\":\n  [" + strings.Repeat(" ", 262144) + "\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"Bearer [REDACTED]\""},
				},
				{
					name:      "auth_overlong_ws_bracket_elem_crlf_then_Bearer_qk",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[\"safe1\",\r\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"Bearer [REDACTED]\""},
				},
				{
					name:      "auth_overlong_escaped_ws_prefix_plain_qk_preserved",
					chunks:    []string{"\"Authorization\":\n  \\t" + strings.Repeat(" ", 262144) + "[\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"Bearer qk\""},
				},
				{
					name:      "auth_overlong_escaped_ws_prefix_escaped_qk_redacted",
					chunks:    []string{"\"Authorization\":\n  \\t" + strings.Repeat(" ", 262144) + "[\n  \\\"Bearer qk\\\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"[overlong diagnostic line omitted]\n  \\\"Bearer [REDACTED]\\\""},
				},
				{
					name:      "auth_eq_overlong_ws_bracket_then_Bearer_qk",
					chunks:    []string{"Authorization=\n  " + strings.Repeat(" ", 262144) + "[\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"Bearer [REDACTED]\""},
				},
				{
					name:      "auth_overlong_ws_bracket_5000_spaces_single_elem_redacted",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[" + strings.Repeat(" ", 5000) + "\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"Bearer [REDACTED]\""},
				},
				{
					name:      "auth_overlong_ws_bracket_5000_spaces_second_elem_preserved",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[" + strings.Repeat(" ", 5000) + "\n  \"safe\", \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"safe\", \"Bearer qk\""},
				},
				{
					name:      "negative_benign_before_overlong_bracket_preserves_qk",
					chunks:    []string{"\"Authorization\":\n  benign " + strings.Repeat(" ", 262144) + "[\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"Bearer qk\""},
				},
				{
					name:      "negative_nested_second_bracket_after_overflow_preserves_qk",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[\"x\", " + strings.Repeat(" ", 1500) + "[\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"Bearer qk\""},
				},
				{
					name:      "negative_double_backslash_ws_before_overlong_bracket_preserves_qk",
					chunks:    []string{"\"Authorization\":\n  \\\\n" + strings.Repeat(" ", 262144) + "[\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"Bearer qk\""},
				},
			})
		})
	})

	t.Run("30_s22_review_regressions", func(t *testing.T) {
		t.Parallel()
		runChunkParity := func(t *testing.T, cases []struct {
			name      string
			chunks    []string
			steps     []int
			forbidden []string
			preserved []string
		}) {
			t.Helper()
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					full := strings.Join(tc.chunks, "")
					direct := sanitizeCollectorDiagnosticsWithExporterID(full, nil, nil)
					for _, bad := range tc.forbidden {
						if strings.Contains(direct, bad) {
							t.Fatalf("%s direct leaked %q", tc.name, bad)
						}
					}
					for _, keep := range tc.preserved {
						if idx := strings.Index(keep, "[overlong diagnostic line omitted]"); idx >= 0 {
							suffix := strings.TrimPrefix(keep[idx+len("[overlong diagnostic line omitted]"):], "\n")
							if strings.Contains(keep, "[REDACTED_PRIVATE_KEY]") {
								var normalBuf BoundedDiagBuffer
								normalBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
								_, _ = normalBuf.Write([]byte(strings.ReplaceAll(full, strings.Repeat(" ", 262144), "")))
								normalOut := normalBuf.String()
								if suffix != "" && !strings.Contains(normalOut, suffix) {
									t.Fatalf("%s non-overlong baseline missing %q:\n%s", tc.name, suffix, normalOut)
								}
								continue
							}
							wantDirect := suffix
							if len(tc.forbidden) > 0 && strings.Contains(suffix, "[REDACTED]") {
								wantDirect = "[REDACTED]"
							}
							if wantDirect != "" && !strings.Contains(direct, wantDirect) {
								t.Fatalf("%s direct missing %q", tc.name, wantDirect)
							}
						} else if !strings.Contains(direct, keep) {
							t.Fatalf("%s direct missing preserved %q", tc.name, keep)
						}
					}
					verifyGot := func(label, got string) {
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s %s leaked %q:\n%s", tc.name, label, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s %s missing %q:\n%s", tc.name, label, keep, got)
							}
						}
					}
					if len(tc.chunks) > 1 {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						for _, ch := range tc.chunks {
							if _, err := buf.Write([]byte(ch)); err != nil {
								t.Fatalf("Write: %v", err)
							}
						}
						verifyGot("chunks", buf.String())
					}
					for _, step := range diagParityChunkSteps(len(full), tc.steps) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, full, step)
						verifyGot(fmt.Sprintf("step=%d", step), buf.String())
					}
				})
			}
		}

		t.Run("p1_1_bearer_straddle_limit_fold_gap_promotion", func(t *testing.T) {
			runChunkParity(t, []struct {
				name      string
				chunks    []string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "straddle_limit_57_bs_n_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", overlongCarryReserveBytes-7), "n\n  SECRET_STRADDLE\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_STRADDLE"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "straddle_limit_57_bs_n123456789012_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", overlongCarryReserveBytes-7), "n123456789012\n  SECRET_STRADDLE\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_STRADDLE"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "straddle_limit_57_bs_n_explicit_auth_y",
					chunks:    []string{"Authorization:\n  " + strings.Repeat(" ", 262144) + "Bearer\\n" + strings.Repeat("\\", overlongCarryReserveBytes-7), "n\n  y\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"  y"},
					preserved: []string{"Authorization:\n[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "straddle_limit_55_bs_crlf_n_line2",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "Bearer\\r\\n" + strings.Repeat("\\", overlongCarryReserveBytes-9), "n\n  SECRET_STRADDLE\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_STRADDLE"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
			})
		})

		t.Run("p1_2_overlong_bracket_inline_pem_parity", func(t *testing.T) {
			runChunkParity(t, []struct {
				name      string
				chunks    []string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "quoted_hdr_overlong_bracket_inline_pem_comma_qk",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[\"-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----\",\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]\n  \"Bearer [REDACTED]\""},
				},
				{
					name:      "quoted_hdr_overlong_bracket_safe_and_inline_pem_comma_qk",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[\"a\", \"-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----\",\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]\n  \"Bearer [REDACTED]\""},
				},
				{
					name:      "quoted_hdr_escaped_ws_overlong_bracket_escaped_pem_comma_escaped_qk_redacted",
					chunks:    []string{"\"Authorization\":\n  \\t" + strings.Repeat(" ", 262144) + "[\\\"-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----\\\",\n  \\\"Bearer qk\\\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]\n  \\\"Bearer [REDACTED]\\\""},
				},
				{
					name:      "quoted_hdr_escaped_ws_overlong_bracket_escaped_pem_comma_plain_qk_preserved",
					chunks:    []string{"\"Authorization\":\n  \\t" + strings.Repeat(" ", 262144) + "[\\\"-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----\\\",\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]\n  \"Bearer qk\""},
				},
				{
					name:      "negative_pem_before_overlong_bracket_preserves_qk",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY----- [\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]\n  \"Bearer qk\""},
				},
				{
					name:      "negative_unquoted_pem_inside_overlong_bracket_preserves_qk",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----,\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]\n  \"Bearer qk\""},
				},
				{
					name:      "negative_unclosed_quoted_pem_inside_overlong_bracket_suppresses_line3",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[\"-----BEGIN PRIVATE KEY-----abc\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]"},
				},
				{
					name:      "negative_closed_bracket_inline_pem_preserves_qk",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[\"-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----\"]\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]\n  \"Bearer qk\""},
				},
			})
		})

		t.Run("p2_1_bracket_tail_overflow_fails_closed", func(t *testing.T) {
			runChunkParity(t, []struct {
				name      string
				chunks    []string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "exact_1024_window_with_cr_valid_bracket_redacts_qk",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[" + strings.Repeat(" ", 1018) + "\"a\",\r\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"qk"},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"Bearer [REDACTED]\""},
				},
				{
					name:      "nested_bracket_after_1024_bytes_with_cr_fails_closed",
					chunks:    []string{"\"Authorization\":\n  " + strings.Repeat(" ", 262144) + "[\"x\"," + strings.Repeat(" ", 1018) + "[\r\n  \"Bearer qk\"\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  \"Bearer qk\""},
				},
			})
		})

		t.Run("p2_2_nonPEMTail_does_not_reopen_outer_consumed_bearer", func(t *testing.T) {
			runChunkParity(t, []struct {
				name      string
				chunks    []string
				steps     []int
				forbidden []string
				preserved []string
			}{
				{
					name:      "foldGap_ab_Bearer_esc_f",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\f\n  SECRET_LEAK_FF\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_LEAK_FF"},
				},
				{
					name:      "foldGap_ab_Bearer_esc_v",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\v\n  SECRET_LEAK_VT\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_LEAK_VT"},
				},
				{
					name:      "foldGap_ab_Bearer_raw_ff",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\f\n  SECRET_LEAK_RAWFF\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_LEAK_RAWFF"},
				},
				{
					name:      "foldGap_ab_Bearer_esc_u000b",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\u000b\n  SECRET_LEAK_UB\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_LEAK_UB"},
				},
				{
					name:      "token_tok_eq_Bearer_esc_f",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "tok=Bearer\\f\n  SECRET_LEAK_TOKFF\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_LEAK_TOKFF"},
				},
				{
					name:      "foldGap_ab_Bearer_u000d_u000a_t",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\u000d\\u000a\\t\n  SECRET_TAB_UD\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_TAB_UD"},
				},
				{
					name:      "foldGap_ab_Bearer_escNL_escNL_eol",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\n  \\n\n  SECRET_AB_NL2\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_AB_NL2"},
				},
				{
					name:      "foldGap_ab_Bearer_escCRLF_t_eol",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\r\\n\\t\n  SECRET_RN_T\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_RN_T"},
				},
				{
					name:      "foldGap_ab_Bearer_esc_f_123_preserves_short_cont",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\f123\n  123456\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  123456"},
				},
				{
					name:      "foldGap_ab_Bearer_esc_f_followed_by_real_Bearer_redacts",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\f Bearer \n  SECRET_REAL_INTRO\n"},
					steps:     []int{0, 1, 7, 4096},
					forbidden: []string{"SECRET_REAL_INTRO"},
					preserved: []string{"[overlong diagnostic line omitted]\n  [REDACTED]"},
				},
				{
					name:      "word_prefixed_fooBearer_1018_spaces_preserves",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "fooBearer" + strings.Repeat(" ", 1018) + "\n  SECRET_TAIL_BOUNDARY\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_TAIL_BOUNDARY"},
				},
				{
					name:      "foldGap_ab_Bearer_escNL_escT_preserves",
					chunks:    []string{"foo Bearer " + strings.Repeat(" ", 262144) + "ab\\n  Bearer\\n\\t\n  SECRET_AB_NLT\n"},
					steps:     []int{0, 1, 7, 4096},
					preserved: []string{"[overlong diagnostic line omitted]\n  SECRET_AB_NLT"},
				},
			})
		})
	})

}
