// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func TestIssue174And177DiagRedactionPart3(t *testing.T) {
	paritySteps := []int{0, 1, 7, 4096}
	writeChunks := writeDiagBoundaryChunks
	_ = paritySteps
	_ = writeChunks

	t.Run("i177_s23_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in %q", label, tok, out)
				}
			}
		}

		t.Run("1a_real_Write_crossChain_gap_inline_secret_no_leak", func(t *testing.T) {
			ml1 := "ML1_23J_START\nML1_23J_END\""
			inlineSecEnd := `ML1_23J_END"`
			inlineSec := `k_sec="OPEN_23J`
			ml2 := "ML2_23J_START\nML2_23J_END"
			input := strings.Join([]string{
				`level=info vis0=1 {"client_secret":"OPEN_0 ML1_23J_START`,
				`ML1_23J_END" k_sec="OPEN_23J vis2=1 ML2_23J_START`,
				`ML2_23J_END k_23j=1 {\"client_secret\":\"VAL_23J_SECRET_PART1" k=LEAK_23J_PART2 t=1`,
				`LEAK_23_1J`,
			}, "\n") + "\n"
			wantDirect := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(
				input,
				collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, ml1, inlineSecEnd, inlineSec, ml2),
				nil,
			), "\n")
			for _, step := range diagParityChunkSteps(len(input), []int{0, 17, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1, inlineSecEnd, inlineSec, ml2)
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				checkNoForbidden(t, "1a", got,
					"ML1_23J_START", "ML1_23J_END", "OPEN_0", "OPEN_23J",
					"ML2_23J_START", "ML2_23J_END", "VAL_23J_SECRET_PART1", "LEAK_23J_PART2", "LEAK_23_1J",
				)
				for _, vis := range []string{"vis0=1", "vis2=1", "k_23j=1"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("1a(step=%d) lost visible marker %q in %q", step, vis, got)
					}
				}
				if got != wantDirect {
					t.Fatalf("1a(step=%d) stream/direct mismatch:\n got: %q\nwant: %q", step, got, wantDirect)
				}
			}
		})

		t.Run("1b_crossChain_gap_adjacent_inline_secret_no_whitespace", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line1     string
				inlineGap string
			}{
				{
					name:      "leading_merge_adjacent_to_ml1_end",
					line1:     `ML1_23B_END"k_sec="OPEN_23B vis2=1 ML2_23B_START`,
					inlineGap: `k_sec="OPEN_23B`,
				},
				{
					name:      "trailing_merge_adjacent_to_ml2_start",
					line1:     `ML1_23B_END" vis2=1 k_sec="OPEN_23B_ML2_23B_START`,
					inlineGap: `k_sec="OPEN_23B_`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ml1 := "ML1_23B_START\nML1_23B_END\""
					inlineEnd := `ML1_23B_END"`
					ml2 := "ML2_23B_START\nML2_23B_END"
					input := strings.Join([]string{
						`level=info vis0=1 {"client_secret":"OPEN_0 ML1_23B_START`,
						tc.line1,
						`ML2_23B_END k_23b=1 {\"client_secret\":\"VAL_23B_PART1" k=LEAK_23B_PART2 t=1`,
						`LEAK_23B_1`,
					}, "\n") + "\n"
					wantDirect := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(
						input,
						collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, ml1, inlineEnd, tc.inlineGap, ml2),
						nil,
					), "\n")
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1, inlineEnd, tc.inlineGap, ml2)
					if _, err := buf.Write([]byte(input)); err != nil {
						t.Fatalf("Write failed: %v", err)
					}
					got := buf.String()
					checkNoForbidden(t, tc.name, got,
						"ML1_23B_START", "ML1_23B_END", "OPEN_0", "OPEN_23B",
						"ML2_23B_START", "ML2_23B_END", "VAL_23B_PART1", "LEAK_23B_PART2", "LEAK_23B_1",
					)
					if got != wantDirect {
						t.Fatalf("%s stream/direct mismatch:\n got: %q\nwant: %q", tc.name, got, wantDirect)
					}
				})
			}
		})

		t.Run("1c_crossChain_gap_three_extra_spans_fails_closed", func(t *testing.T) {
			ml1 := "ML1_23C_START\nML1_23C_END\""
			mlMid := "MID_23C_TOK"
			ml2 := "ML2_23C_START\nML2_23C_END\""
			retained := strings.Join([]string{
				`level=info vis0=1 msg="OPEN_0 ML1_23C_START`,
				`ML1_23C_END" vis1=ok MID_23C_TOK "MID_OPEN ML2_23C_START`,
				`ML2_23C_END" k_23c=1 {\"client_secret\":\"VAL_23C_PART1" k=LEAK_23C_PART2 t=1`,
				`LEAK_23C_NEXT`,
			}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{rawLine: `level=info vis0=1 msg="OPEN_0 ML1_23C_START`, pendQuote: diagOpenQuoteNone, exitQuote: diagOpenQuotePlain},
				{rawLine: `ML1_23C_END" vis1=ok MID_23C_TOK "MID_OPEN ML2_23C_START`, pendQuote: diagOpenQuotePlain, exitQuote: diagOpenQuotePlain},
				{rawLine: `ML2_23C_END" k_23c=1 {\"client_secret\":\"VAL_23C_PART1" k=LEAK_23C_PART2 t=1`, pendQuote: diagOpenQuotePlain, exitQuote: diagOpenQuoteNone},
				{rawLine: `LEAK_23C_NEXT`, pendQuote: diagOpenQuoteNone},
			}
			for i := range segLines {
				segLines[i].cleanLine = segLines[i].rawLine
			}
			prepSec, mlSec := buildTestSecrets(ml1, ml2)
			mlThree := append(slices.Clone(mlSec), mlMid)
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlThree, nil,
			)
			checkNoForbidden(t, "1c", outStr, "ML1_23C_START", "ML1_23C_END", "MID_23C_TOK", "ML2_23C_START", "ML2_23C_END", "VAL_23C_PART1", "LEAK_23C_PART2", "LEAK_23C_NEXT")
			for _, vis := range []string{"vis0=1", "vis1=ok", "k_23c=1"} {
				if !strings.Contains(outStr, vis) {
					t.Fatalf("1c swallowed visible token %q in %q", vis, outStr)
				}
			}
			collapsePos := strings.Index(outStr, " k_23c=1")
			if collapsePos <= 0 {
				t.Fatalf("1c missing collapse anchor before k_23c=1 in %q", outStr)
			}
			if hasKnownBarrier(rebuiltBarriers, collapsePos, false) || hasKnownBarrier(rebuiltBarriers, collapsePos, true) {
				t.Fatalf("1c expected no known barrier at %d when len(chainExtra)==3 > 2, got %+v (out=%q)", collapsePos, rebuiltBarriers, outStr)
			}
			if !hasUnknownBarrier(rebuiltBarriers, collapsePos) {
				t.Fatalf("1c expected fail-closed unknown barrier at %d when len(chainExtra)==3 > 2, got %+v (out=%q)", collapsePos, rebuiltBarriers, outStr)
			}
		})

		t.Run("2a_overlapPreserved_partial_round1_probe_fails_closed", func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				lineRaw string
				prep    []string
			}{
				{
					name:    "bearer_plus_unredacted_close_quote",
					lineRaw: `Bearer tok_1234567890 PREV_ML1" tail_1`,
				},
				{
					name:    "literal_secret_plus_unredacted_close_quote",
					lineRaw: `SECRET_23_2A close" tail_1`,
					prep:    []string{"SECRET_23_2A"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					cPref := `vis0=1 msg="`
					l2 := cPref + `[REDACTED] tail_1` + "\n"
					l3 := `{"client_secret":"LEAK_23_2A"}` + "\n"
					retained := l2 + l3
					segLines := []diagRawLineEntry{
						{rawLine: "ML_PRE_23_2A", collapsedIntoNext: true, collapsedPrefixContrib: true},
						{rawLine: `vis0=1 msg="ML_A_23_2A`, collapsedIntoNext: true, collapsedPrefixContrib: true},
						{
							rawLine:            tc.lineRaw,
							cleanLine:          strings.TrimSuffix(l2, "\n"),
							collapsedPrefixLen: len(cPref),
							overlapPreserved:   true,
							trimmedTail:        false,
							pendQuote:          diagOpenQuoteNone,
							pendLogfmt:         true,
							quoteBarriersRel: []diagQuoteBarrier{
								{pos: len(cPref) + len("[REDACTED]"), enterLogfmtKnown: false},
							},
							cleanStart: 0,
							cleanEnd:   len(l2),
						},
						{rawLine: strings.TrimSuffix(l3, "\n"), cleanLine: strings.TrimSuffix(l3, "\n"), cleanStart: len(l2), cleanEnd: len(retained)},
					}
					secrets := append([]string{"ML_PRE_23_2A\n" + `vis0=1 msg="ML_A_23_2A`}, tc.prep...)
					prepSec, mlSec := buildTestSecrets(secrets...)
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil, prepSec, mlSec, nil,
					)
					checkNoForbidden(t, tc.name, outStr, "ML_PRE_23_2A", "ML_A_23_2A", "tok_1234567890", "SECRET_23_2A", "LEAK_23_2A")
					markerPos := len("[REDACTED]")
					if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
						t.Fatalf("%s expected fail-closed unknown barrier at %d, got %+v", tc.name, markerPos, rebuiltBarriers)
					}
				})
			}
		})

		t.Run("2b_literal_redacted_prefix_hidden_quote_and_explicit_unknown_barrier_fails_closed", func(t *testing.T) {
			for _, tc := range []struct {
				name            string
				cPref           string
				l1Raw           string
				rawLine         string
				pendLogfmt      bool
				barriers        []diagQuoteBarrier
				wantKnown       bool
				wantKnownQuoted bool
			}{
				{
					name:       "hidden_quote_after_literal_redacted",
					cPref:      `vis0=1 msg="`,
					l1Raw:      `vis0=1 msg="ML_A_23_2B`,
					rawLine:    `[REDACTED] close" tail_1`,
					pendLogfmt: true,
					barriers:   nil,
					wantKnown:  false,
				},
				{
					name:       "explicit_unknown_barrier_blocks_literal_prefix_upgrade",
					cPref:      `vis0=1 msg="`,
					l1Raw:      `vis0=1 msg="ML_A_23_2B`,
					rawLine:    `[REDACTED] tail_1`,
					pendLogfmt: true,
					barriers: []diagQuoteBarrier{
						{pos: len(`vis0=1 msg="[REDACTED]`), enterLogfmtKnown: false},
					},
					wantKnown: false,
				},
				{
					name:            "verbatim_aligned_without_unknown_barrier_resolves",
					cPref:           `vis0=1 `,
					l1Raw:           `vis0=1 ML_A_23_2B`,
					rawLine:         `[REDACTED] tail_1`,
					pendLogfmt:      false,
					barriers:        nil,
					wantKnown:       true,
					wantKnownQuoted: false,
				},
				{
					name:       "tainted_pendLogfmt_without_unknown_barrier_fails_closed",
					cPref:      `vis0=1 msg="`,
					l1Raw:      `vis0=1 msg="ML_A_23_2B`,
					rawLine:    `[REDACTED] tail_1`,
					pendLogfmt: true,
					barriers:   nil,
					wantKnown:  false,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					cPref := tc.cPref
					l2 := cPref + `[REDACTED] tail_1` + "\n"
					l3 := `{"client_secret":"LEAK_23_2B"}` + "\n"
					retained := l2 + l3
					segLines := []diagRawLineEntry{
						{rawLine: "ML_PRE_23_2B", collapsedIntoNext: true, collapsedPrefixContrib: true},
						{rawLine: tc.l1Raw, collapsedIntoNext: true, collapsedPrefixContrib: true},
						{
							rawLine:            tc.rawLine,
							cleanLine:          strings.TrimSuffix(l2, "\n"),
							collapsedPrefixLen: len(cPref),
							overlapPreserved:   true,
							trimmedTail:        false,
							pendQuote:          diagOpenQuoteNone,
							pendLogfmt:         tc.pendLogfmt,
							quoteBarriersRel:   tc.barriers,
							cleanStart:         0,
							cleanEnd:           len(l2),
						},
						{rawLine: strings.TrimSuffix(l3, "\n"), cleanLine: strings.TrimSuffix(l3, "\n"), cleanStart: len(l2), cleanEnd: len(retained)},
					}
					prepSec, mlSec := buildTestSecrets("ML_PRE_23_2B\n" + tc.l1Raw)
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil, prepSec, mlSec, nil,
					)
					checkNoForbidden(t, tc.name, outStr, "ML_PRE_23_2B", "ML_A_23_2B", "LEAK_23_2B")
					markerPos := len("[REDACTED]")
					if tc.wantKnown {
						if !hasKnownBarrier(rebuiltBarriers, markerPos, tc.wantKnownQuoted) {
							t.Fatalf("%s expected known barrier (quoted=%v) at %d, got %+v", tc.name, tc.wantKnownQuoted, markerPos, rebuiltBarriers)
						}
					} else if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
						t.Fatalf("%s expected fail-closed unknown barrier at %d, got %+v", tc.name, markerPos, rebuiltBarriers)
					}
				})
			}
		})

		t.Run("3_preserved_cPref_swallowed_trailStart_fails_closed", func(t *testing.T) {
			cPref := `[REDACTED] vis0=1 `
			l1 := cPref + `[REDACTED] tail_mismatch` + "\n"
			l2 := `ML_23_3_CONT k_23_3=1 {"client_secret":"LEAK_23_3"}` + "\n"
			retained := l1 + l2
			segLines := []diagRawLineEntry{
				{
					rawLine:            `close_23" ML_23_3_END`,
					cleanLine:          strings.TrimSuffix(l1, "\n"),
					collapsedPrefixLen: len(cPref),
					overlapPreserved:   true,
					pendQuote:          diagOpenQuoteNone,
					pendLogfmt:         true,
					exitQuote:          diagOpenQuoteNone,
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: true},
					},
					cleanStart: 0,
					cleanEnd:   len(l1),
				},
				{
					rawLine:    strings.TrimSuffix(l2, "\n"),
					cleanLine:  strings.TrimSuffix(l2, "\n"),
					cleanStart: len(l1),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("ML_23_3_END\nML_23_3_CONT")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "3", outStr, "ML_23_3_END", "ML_23_3_CONT", "LEAK_23_3")
			collapsePos := len(cPref) + len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, collapsePos, true) || hasKnownBarrier(rebuiltBarriers, collapsePos, false) {
				t.Fatalf("3 expected fail-closed barrier (not synthesized known quote) at %d, got %+v (out=%q)", collapsePos, rebuiltBarriers, outStr)
			}
		})

		t.Run("4_fromRetained_entry_in_crossChain_fails_closed", func(t *testing.T) {
			l0 := `msg="OPEN` + "\n"
			l1 := `vis_cont ML_NEXT_0` + "\n"
			l2 := `ML_NEXT_1" tail=1` + "\n"
			l3 := `{"client_secret":"LEAK_23_4"}` + "\n"
			prefixRaw := l0 + l1
			prefixBarriers := []diagQuoteBarrier{
				{pos: len(l0), enterLogfmtKnown: true, enterLogfmtQuoted: true},
			}
			prefixMeta := []diagRetainedLineMeta{
				{cleanStart: 0, cleanEnd: int32(len(l0)), pendQuote: diagOpenQuoteNone, exitQuote: diagOpenQuotePlain},
				{cleanStart: int32(len(l0)), cleanEnd: int32(len(prefixRaw)), pendQuote: diagOpenQuotePlain, exitQuote: diagOpenQuotePlain},
			}
			retained := prefixRaw + l2 + l3
			segLines := []diagRawLineEntry{
				{
					rawLine:    strings.TrimSuffix(l2, "\n"),
					cleanLine:  strings.TrimSuffix(l2, "\n"),
					pendQuote:  diagOpenQuotePlain,
					pendLogfmt: true,
					exitQuote:  diagOpenQuoteNone,
					cleanStart: len(prefixRaw),
					cleanEnd:   len(prefixRaw) + len(l2),
				},
				{
					rawLine:    strings.TrimSuffix(l3, "\n"),
					cleanLine:  strings.TrimSuffix(l3, "\n"),
					cleanStart: len(prefixRaw) + len(l2),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("ML_NEXT_0\nML_NEXT_1\"")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				prefixBarriers, prefixMeta, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "4", outStr, "ML_NEXT_0", "ML_NEXT_1", "LEAK_23_4")
			collapsePos := len(l0) + len("vis_cont [REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, collapsePos, true) {
				t.Fatalf("4 expected no inverted open barrier at %d from fromRetained entry, got %+v (out=%q)", collapsePos, rebuiltBarriers, outStr)
			}
			if !hasUnknownBarrier(rebuiltBarriers, collapsePos) {
				t.Fatalf("4 expected fail-closed unknown barrier at %d from fromRetained entry, got %+v (out=%q)", collapsePos, rebuiltBarriers, outStr)
			}
		})
	})

	t.Run("i177_s24_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in %q", label, tok, out)
				}
			}
		}

		t.Run("1a_real_Write_computeChainLogfmt_no_PEM_redacted_quote_monotonicity", func(t *testing.T) {
			ml := "ML2_24_1A_START\nML2_24_1A_END"
			input := strings.Join([]string{
				`level=info vis0=1 {"client_secret":"OPEN_0`,
				`k_0="CLOSE_0 vis2=1 ML2_24_1A_START`,
				`ML2_24_1A_END k_24_1a=1 {\"client_secret\":\"VAL_24_1A_PART1" k=LEAK_24_1A_PART2 t=1`,
				`LEAK_24_1A_NEXT`,
			}, "\n") + "\n"
			var noMLBuf BoundedDiagBuffer
			noMLBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
			if _, err := noMLBuf.Write([]byte(input)); err != nil {
				t.Fatalf("noML Write failed: %v", err)
			}
			noMLGot := noMLBuf.String()
			checkNoForbidden(t, "1a/noML", noMLGot, "OPEN_0", "VAL_24_1A_PART1", "LEAK_24_1A_PART2", "LEAK_24_1A_NEXT")
			for _, step := range diagParityChunkSteps(len(input), []int{0, 17, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml)
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				checkNoForbidden(t, fmt.Sprintf("1a(step=%d)", step), got,
					"OPEN_0", "ML2_24_1A_START", "ML2_24_1A_END",
					"VAL_24_1A_PART1", "LEAK_24_1A_PART2", "LEAK_24_1A_NEXT",
				)
				for _, vis := range []string{"vis0=1", "vis2=1", "k_24_1a=1"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("1a(step=%d) swallowed visible marker %q in %q", step, vis, got)
					}
				}
			}
			var lineBuf BoundedDiagBuffer
			lineBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml)
			for _, line := range strings.Split(strings.TrimSuffix(input, "\n"), "\n") {
				if _, err := lineBuf.Write([]byte(line + "\n")); err != nil {
					t.Fatalf("line Write failed: %v", err)
				}
			}
			checkNoForbidden(t, "1a/lineByLine", lineBuf.String(),
				"OPEN_0", "ML2_24_1A_START", "ML2_24_1A_END",
				"VAL_24_1A_PART1", "LEAK_24_1A_PART2", "LEAK_24_1A_NEXT",
			)
		})

		t.Run("1b_real_Write_computeChainLogfmt_inPEM_redacted_quote_monotonicity", func(t *testing.T) {
			ml := "ML2_24_1B_START\nML2_24_1B_END"
			input := strings.Join([]string{
				`level=info vis0=1 {"client_secret":"OPEN_0 -----BEGIN PRIVATE KEY-----`,
				`PEM_BODY_24_1B`,
				`-----END PRIVATE KEY----- k_0="CLOSE_0 vis2=1 ML2_24_1B_START`,
				`ML2_24_1B_END k_24_1b=1 {\"client_secret\":\"VAL_24_1B_PART1" k=LEAK_24_1B_PART2 t=1`,
				`LEAK_24_1B_NEXT`,
			}, "\n") + "\n"
			wantDirect := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(
				input,
				collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, ml),
				nil,
			), "\n")
			checkNoForbidden(t, "1b/direct", wantDirect,
				"OPEN_0", "PEM_BODY_24_1B", "PRIVATE KEY", "ML2_24_1B_START", "ML2_24_1B_END",
				"VAL_24_1B_PART1", "LEAK_24_1B_PART2", "LEAK_24_1B_NEXT",
			)
			for _, step := range diagParityChunkSteps(len(input), []int{0, 17, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml)
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				checkNoForbidden(t, fmt.Sprintf("1b(step=%d)", step), got,
					"OPEN_0", "PEM_BODY_24_1B", "PRIVATE KEY", "ML2_24_1B_START", "ML2_24_1B_END",
					"VAL_24_1B_PART1", "LEAK_24_1B_PART2", "LEAK_24_1B_NEXT",
				)
				for _, vis := range []string{"vis0=1", "vis2=1", "k_24_1b=1"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("1b(step=%d) swallowed visible marker %q in %q", step, vis, got)
					}
				}
			}
			var lineBuf BoundedDiagBuffer
			lineBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml)
			for _, line := range strings.Split(strings.TrimSuffix(input, "\n"), "\n") {
				if _, err := lineBuf.Write([]byte(line + "\n")); err != nil {
					t.Fatalf("line Write failed: %v", err)
				}
			}
			checkNoForbidden(t, "1b/lineByLine", lineBuf.String(),
				"OPEN_0", "PEM_BODY_24_1B", "PRIVATE KEY", "ML2_24_1B_START", "ML2_24_1B_END",
				"VAL_24_1B_PART1", "LEAK_24_1B_PART2", "LEAK_24_1B_NEXT",
			)
		})

		t.Run("1c_explicit_unknown_barrier_in_computeChainLogfmt_and_overlapPreserved_fails_closed", func(t *testing.T) {
			for _, tc := range []struct {
				name             string
				rawLine          string
				cleanLine        string
				overlapPreserved bool
				prep             []string
				forbidden        []string
			}{
				{
					name:             "overlapPreserved_literal_REDACTED_hidden_close_quote",
					rawLine:          `[REDACTED] close" vis1=1 ML2_24_1C_START`,
					cleanLine:        `[REDACTED] close" vis1=1 ML2_24_1C_START`,
					overlapPreserved: true,
					forbidden:        []string{"ML2_24_1C_START", "ML2_24_1C_END", "VAL_24_1C_PART1", "LEAK_24_1C_PART2", "LEAK_24_1C_NEXT"},
				},
				{
					name:             "overlapPreserved_bearer_hidden_close_quote",
					rawLine:          `Bearer tok_1234567890 PREV" vis1=1 ML2_24_1C_START`,
					cleanLine:        `[REDACTED] vis1=1 ML2_24_1C_START`,
					overlapPreserved: true,
					forbidden:        []string{"tok_1234567890", "ML2_24_1C_START", "ML2_24_1C_END", "VAL_24_1C_PART1", "LEAK_24_1C_PART2", "LEAK_24_1C_NEXT"},
				},
				{
					name:             "non_overlapPreserved_explicit_unknown_barrier",
					rawLine:          `PRE_3" vis1=1 ML2_24_1C_START`,
					cleanLine:        `PRE_3" vis1=1 ML2_24_1C_START`,
					overlapPreserved: false,
					forbidden:        []string{"ML2_24_1C_START", "ML2_24_1C_END", "VAL_24_1C_PART1", "LEAK_24_1C_PART2", "LEAK_24_1C_NEXT"},
				},
				{
					name:             "non_overlapPreserved_bearer_hidden_close_quote",
					rawLine:          `HID_SEC_24" vis1=1 ML2_24_1C_START`,
					cleanLine:        `[REDACTED] vis1=1 ML2_24_1C_START`,
					overlapPreserved: false,
					prep:             []string{`HID_SEC_24"`},
					forbidden:        []string{"HID_SEC_24", "ML2_24_1C_START", "ML2_24_1C_END", "VAL_24_1C_PART1", "LEAK_24_1C_PART2", "LEAK_24_1C_NEXT"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					l0 := `vis0=1 msg="OPEN_24_1C`
					l1 := tc.rawLine
					l2 := `ML2_24_1C_END vis2=1`
					l3 := `vis3=1`
					l4 := `k_24_1c=1 {\"client_secret\":\"VAL_24_1C_PART1" k=LEAK_24_1C_PART2 t=1`
					l5 := `LEAK_24_1C_NEXT`
					retained := strings.Join([]string{l0, l1, l2, l3, l4, l5}, "\n") + "\n"
					segLines := []diagRawLineEntry{
						{rawLine: l0, cleanLine: l0, pendQuote: diagOpenQuoteNone},
						{
							rawLine:            l1,
							cleanLine:          tc.cleanLine,
							pendQuote:          diagOpenQuoteNone,
							overlapPreserved:   tc.overlapPreserved,
							quoteBarriersRel:   []diagQuoteBarrier{{pos: len("[REDACTED]"), enterLogfmtKnown: false}},
							quoteBarrierAfter:  true,
							quoteBarrierKnown:  true,
							quoteBarrierLogfmt: false,
						},
						{rawLine: l2, cleanLine: l2, pendQuote: diagOpenQuoteNone},
						{rawLine: l3, cleanLine: l3, pendQuote: diagOpenQuoteNone},
						{rawLine: l4, cleanLine: l4, pendQuote: diagOpenQuoteNone},
						{rawLine: l5, cleanLine: l5, pendQuote: diagOpenQuoteNone},
					}
					prepSec, mlSec := buildTestSecrets(append(slices.Clone(tc.prep), "ML2_24_1C_START\nML2_24_1C_END")...)
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil, prepSec, mlSec, nil,
					)
					checkNoForbidden(t, tc.name, outStr, tc.forbidden...)
					for _, vis := range []string{"vis0=1", "vis1=1", "vis2=1"} {
						if !strings.Contains(outStr, vis) {
							t.Fatalf("%s swallowed visible marker %q in %q", tc.name, vis, outStr)
						}
					}
					collapsePos := strings.Index(outStr, " vis2=1")
					if collapsePos <= 0 {
						t.Fatalf("%s missing collapse anchor before vis2=1 in %q", tc.name, outStr)
					}
					if hasKnownBarrier(rebuiltBarriers, collapsePos, false) || hasKnownBarrier(rebuiltBarriers, collapsePos, true) {
						t.Fatalf("%s promoted explicit unknown barrier at %d, got %+v (out=%q)", tc.name, collapsePos, rebuiltBarriers, outStr)
					}
					if !hasUnknownBarrier(rebuiltBarriers, collapsePos) {
						t.Fatalf("%s expected unknown barrier at %d, got %+v (out=%q)", tc.name, collapsePos, rebuiltBarriers, outStr)
					}
				})
			}
		})

		t.Run("2_real_Write_mid_chain_gap_uses_rebuiltLeadExitLogfmt", func(t *testing.T) {
			ml1 := "ML1_24_2_START\nML1_24_2_END\""
			ml2 := "ML2_24_2_START\nML2_24_2_END"
			input := strings.Join([]string{
				`level=info msg="OPEN_0 ML1_24_2_START`,
				`ML1_24_2_END" vis2=1 ML2_24_2_START`,
				`ML2_24_2_END k_24_2=1 {\"client_secret\":\"VAL_24_2_PART1" k=LEAK_24_2_PART2 t=1`,
				`LEAK_24_2_NEXT`,
			}, "\n") + "\n"
			wantDirect := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(
				input,
				collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, ml1, ml2),
				nil,
			), "\n")
			for _, step := range diagParityChunkSteps(len(input), []int{0, 17, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1, ml2)
				writeDiagBoundaryChunks(t, &buf, input, step)
				got := buf.String()
				checkNoForbidden(t, fmt.Sprintf("2(step=%d)", step), got,
					"ML1_24_2_START", "ML1_24_2_END",
					"ML2_24_2_START", "ML2_24_2_END", "VAL_24_2_PART1", "LEAK_24_2_PART2", "LEAK_24_2_NEXT",
				)
				for _, vis := range []string{"vis2=1", "k_24_2=1"} {
					if !strings.Contains(got, vis) {
						t.Fatalf("2(step=%d) swallowed visible marker %q in %q", step, vis, got)
					}
				}
				if got != wantDirect {
					t.Fatalf("2(step=%d) stream/direct mismatch:\n got: %q\nwant: %q", step, got, wantDirect)
				}
			}
			var lineBuf BoundedDiagBuffer
			lineBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1, ml2)
			for _, line := range strings.Split(strings.TrimSuffix(input, "\n"), "\n") {
				if _, err := lineBuf.Write([]byte(line + "\n")); err != nil {
					t.Fatalf("line Write failed: %v", err)
				}
			}
			if got := lineBuf.String(); got != wantDirect {
				t.Fatalf("2(lineByLine) stream/direct mismatch:\n got: %q\nwant: %q", got, wantDirect)
			}
		})

		t.Run("3a_literal_redacted_prefix_adjacent_span_with_unknown_barrier_fails_closed", func(t *testing.T) {
			cPref := `vis0=1 msg="`
			l2 := cPref + `[REDACTED]ML2_24_3A_START tail_1` + "\n"
			l3 := `{"client_secret":"LEAK_24_3A"}` + "\n"
			retained := l2 + l3
			segLines := []diagRawLineEntry{
				{rawLine: "ML_PRE_24_3A", collapsedIntoNext: true, collapsedPrefixContrib: true},
				{rawLine: `vis0=1 msg="ML_A_24_3A`, collapsedIntoNext: true, collapsedPrefixContrib: true},
				{
					rawLine:            `[REDACTED]ML2_24_3A_START tail_1`,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					collapsedPrefixLen: len(cPref),
					overlapPreserved:   true,
					trimmedTail:        false,
					pendQuote:          diagOpenQuoteNone,
					pendLogfmt:         true,
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len(cPref) + len("[REDACTED]"), enterLogfmtKnown: false},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
				{rawLine: strings.TrimSuffix(l3, "\n"), cleanLine: strings.TrimSuffix(l3, "\n"), cleanStart: len(l2), cleanEnd: len(retained)},
			}
			prepSec, mlSec := buildTestSecrets("ML_PRE_24_3A\n" + `vis0=1 msg="ML_A_24_3A`)
			mlWithAdj := append(slices.Clone(mlSec), "ML2_24_3A_START")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlWithAdj, nil,
			)
			checkNoForbidden(t, "3a", outStr, "ML_PRE_24_3A", "ML_A_24_3A", "ML2_24_3A_START", "LEAK_24_3A")
			markerPos := len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, markerPos, false) || hasKnownBarrier(rebuiltBarriers, markerPos, true) {
				t.Fatalf("3a promoted explicit unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}
			if !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("3a expected unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}
		})

		t.Run("3b_literal_redacted_prefix_consumedEnd_lt_startPos_with_unknown_barrier_fails_closed", func(t *testing.T) {
			cPref := `vis0=1 msg="`
			l2 := cPref + `[REDACTED] vis1 ML2_24_3B_START` + "\n"
			l3 := `ML2_24_3B_END tail_3b` + "\n"
			l4 := `{"client_secret":"LEAK_24_3B"}` + "\n"
			retained := l2 + l3 + l4
			segLines := []diagRawLineEntry{
				{rawLine: "ML_PRE_24_3B", collapsedIntoNext: true, collapsedPrefixContrib: true},
				{rawLine: `vis0=1 msg="ML_A_24_3B`, collapsedIntoNext: true, collapsedPrefixContrib: true},
				{
					rawLine:            `[REDACTED] vis1 ML2_24_3B_START`,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					collapsedPrefixLen: len(cPref),
					overlapPreserved:   true,
					trimmedTail:        false,
					pendQuote:          diagOpenQuoteNone,
					pendLogfmt:         true,
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len(cPref) + len("[REDACTED]"), enterLogfmtKnown: false},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
				{rawLine: strings.TrimSuffix(l3, "\n"), cleanLine: strings.TrimSuffix(l3, "\n"), cleanStart: len(l2), cleanEnd: len(l2) + len(l3)},
				{rawLine: strings.TrimSuffix(l4, "\n"), cleanLine: strings.TrimSuffix(l4, "\n"), cleanStart: len(l2) + len(l3), cleanEnd: len(retained)},
			}
			prepSec, mlSec := buildTestSecrets("ML_PRE_24_3B\n"+`vis0=1 msg="ML_A_24_3B`, "ML2_24_3B_START\nML2_24_3B_END")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "3b", outStr, "ML_PRE_24_3B", "ML_A_24_3B", "ML2_24_3B_START", "ML2_24_3B_END", "LEAK_24_3B")
			if !strings.Contains(outStr, "vis1") {
				t.Fatalf("3b swallowed visible token vis1 in %q", outStr)
			}
			markerPos := len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, markerPos, false) || hasKnownBarrier(rebuiltBarriers, markerPos, true) {
				t.Fatalf("3b promoted explicit unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}
			if !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("3b expected unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}
		})
	})

	t.Run("i177_s25_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, bad := range forbidden {
				if strings.Contains(out, bad) {
					t.Fatalf("%s leaked %q in %q", label, bad, out)
				}
			}
		}

		t.Run("1_unknown_barrier_fails_closed_no_subInLogfmt_bleed", func(t *testing.T) {
			segDirect := `[REDACTED] vis1=1 {\"client_secret\":\"VAL_25_1_PART1" k=LEAK_25_1_PART2 t=1` + "\nLEAK_25_1_NEXT\n"
			barriersDirect := []diagQuoteBarrier{
				{pos: 0, enterLogfmtKnown: true, enterLogfmtQuoted: true},
				{pos: len("[REDACTED]"), enterLogfmtKnown: false},
			}
			outDirect := applyDiagRedactionSpans(segDirect, collectSegmentSpansWithTypedQuoteBarriers(segDirect, barriersDirect, true, nil, nil))
			checkNoForbidden(t, "1/direct", outDirect, "VAL_25_1_PART1", "LEAK_25_1_PART2", "LEAK_25_1_NEXT")
			if !strings.Contains(outDirect, "vis1=1") {
				t.Fatalf("1/direct expected vis1=1 preserved, got %q", outDirect)
			}

			segBleed := `[REDACTED] close" k="OPEN_25_1` + "\n" +
				`{\"client_secret\":\"VAL_25_1_PART1" k=LEAK_25_1_PART2 t=1` + "\n" +
				"LEAK_25_1_NEXT\n"
			barriersBleed := []diagQuoteBarrier{
				{pos: 0, enterLogfmtKnown: true, enterLogfmtQuoted: true},
				{pos: len("[REDACTED]"), enterLogfmtKnown: false},
			}
			outBleed := applyDiagRedactionSpans(segBleed, collectSegmentSpansWithTypedQuoteBarriers(segBleed, barriersBleed, true, nil, nil))
			checkNoForbidden(t, "1/bleed", outBleed, "VAL_25_1_PART1", "LEAK_25_1_PART2", "LEAK_25_1_NEXT")

			l0 := `vis0=1 msg="OPEN_25_1`
			l1 := `Bearer tok_25_1_secret PREV" vis1=1 ML2_25_1_START`
			l2 := `ML2_25_1_END vis2=1`
			l3 := `vis3=1`
			l4 := `k_25_1=1 {\"client_secret\":\"VAL_25_1_PART1" k=LEAK_25_1_PART2 t=1`
			l5 := `LEAK_25_1_NEXT`
			retained := strings.Join([]string{l0, l1, l2, l3, l4, l5}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{rawLine: l0, cleanLine: l0},
				{
					rawLine:            l1,
					cleanLine:          `[REDACTED] vis1=1 ML2_25_1_START`,
					overlapPreserved:   true,
					quoteBarriersRel:   []diagQuoteBarrier{{pos: len("[REDACTED]"), enterLogfmtKnown: false}},
					quoteBarrierAfter:  true,
					quoteBarrierKnown:  true,
					quoteBarrierLogfmt: true,
				},
				{rawLine: l2, cleanLine: l2},
				{rawLine: l3, cleanLine: l3},
				{rawLine: l4, cleanLine: l4},
				{rawLine: l5, cleanLine: l5},
			}
			prepSec, mlSec := buildTestSecrets("ML2_25_1_START\nML2_25_1_END")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "1/segment", outStr, "tok_25_1_secret", "ML2_25_1_START", "ML2_25_1_END", "VAL_25_1_PART1", "LEAK_25_1_PART2", "LEAK_25_1_NEXT")
			if !strings.Contains(outStr, "vis1=1") || !strings.Contains(outStr, "vis3=1") {
				t.Fatalf("1/segment expected visible tokens preserved, got %q", outStr)
			}
			markerPos := len(l0+"\n") + len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) {
				t.Fatalf("1/segment promoted unknown barrier at %d: %+v", markerPos, rebuiltBarriers)
			}
			if !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("1/segment expected unknown barrier at %d, got %+v", markerPos, rebuiltBarriers)
			}
		})

		t.Run("2_real_Write_pendingQuote_leadTail_expectSpace_parity", func(t *testing.T) {
			_, _, _, _, _, _, leadNoSpace, hasLeadNoSpace := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
				`END_0"k="OPEN_1 vis1=1`,
				false, false, false, diagOpenQuotePlain, true,
				nil, nil,
				[]diagSpan{{start: 0, end: len(`END_0"k="OPEN_1`), kind: diagSpanCred, repl: "[REDACTED]"}},
			)
			if !hasLeadNoSpace || leadNoSpace {
				t.Fatalf("2/unit no-space expected leadExit=false due to expectSpace after closing quote, got leadExit=%v hasLead=%v", leadNoSpace, hasLeadNoSpace)
			}
			_, _, _, _, _, _, leadWithSpace, hasLeadWithSpace := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
				`END_0" k="OPEN_1 vis1=1`,
				false, false, false, diagOpenQuotePlain, true,
				nil, nil,
				[]diagSpan{{start: 0, end: len(`END_0" k="OPEN_1`), kind: diagSpanCred, repl: "[REDACTED]"}},
			)
			if !hasLeadWithSpace || !leadWithSpace {
				t.Fatalf("2/unit with-space expected leadExit=true after space before k=\", got leadExit=%v hasLead=%v", leadWithSpace, hasLeadWithSpace)
			}
			_, _, _, _, _, _, leadEscOuterClose, hasEscOuterClose := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
				`END_0"}vis1=1`,
				false, false, false, diagOpenQuoteEscapedLogfmt, true,
				nil, nil,
				[]diagSpan{{start: 0, end: len(`END_0"}`), kind: diagSpanCred, repl: "[REDACTED]"}},
			)
			if !hasEscOuterClose || leadEscOuterClose {
				t.Fatalf("2/unit esc-outer-close before '}' expected leadExit=false, got leadExit=%v hasLead=%v", leadEscOuterClose, hasEscOuterClose)
			}
			_, _, _, _, _, _, leadEscInnerClose, hasEscInnerClose := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
				`END_0\"still_open`,
				false, false, false, diagOpenQuoteEscapedLogfmt, true,
				nil, nil,
				[]diagSpan{{start: 0, end: len(`END_0\"`), kind: diagSpanCred, repl: "[REDACTED]"}},
			)
			if !hasEscInnerClose || !leadEscInnerClose {
				t.Fatalf("2/unit esc-inner-close expected outer logfmt open leadExit=true, got leadExit=%v hasLead=%v", leadEscInnerClose, hasEscInnerClose)
			}

			for _, tc := range []struct {
				name      string
				l1        string
				l2        string
				midSecret string
				ml2Secret string
			}{
				{
					name:      "no_space_after_closing_quote",
					l1:        `END_25_2"k="OPEN_25_2 vis1=1 ML2_25_2_START`,
					l2:        `ML2_25_2_END vis2=1`,
					midSecret: `k="OPEN_25_2`,
					ml2Secret: "ML2_25_2_START\nML2_25_2_END",
				},
				{
					name:      "space_after_closing_quote_closes_after_ml2",
					l1:        `END_25_2" k="OPEN_25_2 vis1=1 ML2_25_2_START`,
					l2:        `ML2_25_2_END" vis2=1`,
					midSecret: ` k="OPEN_25_2`,
					ml2Secret: "ML2_25_2_START\nML2_25_2_END\"",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					input := strings.Join([]string{
						`vis0=1 msg="OPEN_25_2`,
						tc.l1,
						tc.l2,
						`vis3=1 {\"client_secret\":\"VAL_25_2_PART1" k=LEAK_25_2_PART2 t=1`,
						`LEAK_25_2_NEXT`,
					}, "\n") + "\n"
					secrets := []string{
						"OPEN_25_2\nEND_25_2",
						tc.midSecret,
						tc.ml2Secret,
					}
					want := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(input, secrets, nil), "\n")
					checkNoForbidden(t, tc.name+"/direct", want,
						"OPEN_25_2", "END_25_2", "ML2_25_2_START", "ML2_25_2_END",
						"VAL_25_2_PART1", "LEAK_25_2_PART2", "LEAK_25_2_NEXT",
					)

					var lb BoundedDiagBuffer
					lb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
					writeDiagBoundaryChunks(t, &lb, input, len(input))
					if got := lb.String(); got != want {
						t.Fatalf("%s whole-write parity mismatch:\n got: %q\nwant: %q", tc.name, got, want)
					}

					var cb BoundedDiagBuffer
					cb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
					for _, line := range strings.SplitAfter(input, "\n") {
						if line != "" {
							_, _ = cb.Write([]byte(line))
						}
					}
					if got := cb.String(); got != want {
						t.Fatalf("%s line-write parity mismatch:\n got: %q\nwant: %q", tc.name, got, want)
					}

					var sb BoundedDiagBuffer
					sb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
					writeDiagBoundaryChunks(t, &sb, input, 3)
					if got := sb.String(); got != want {
						t.Fatalf("%s chunk-write parity mismatch:\n got: %q\nwant: %q", tc.name, got, want)
					}
				})
			}
		})

		t.Run("3_explicit_unknown_barrier_blocks_non_literal_and_pendQuote_probes", func(t *testing.T) {
			l2 := `ML2_25_3_END vis2=1`
			l3 := `vis3=1 {\"client_secret\":\"VAL_25_3_PART1" k=LEAK_25_3_PART2 t=1`
			l4 := `LEAK_25_3_NEXT`

			t.Run("3a_non_literal_raw_prefix_with_explicit_unknown_barrier", func(t *testing.T) {
				l0 := `vis0=1 msg="OPEN_25_3A`
				l1 := `Bearer tok_sec_25_3a" vis1=1 ML2_25_3_START`
				retained := strings.Join([]string{l0, l1, l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0},
					{
						rawLine:          l1,
						cleanLine:        `[REDACTED] vis1=1 ML2_25_3_START`,
						overlapPreserved: true,
						pendQuote:        diagOpenQuoteNone,
						quoteBarriersRel: []diagQuoteBarrier{{pos: len("[REDACTED]"), enterLogfmtKnown: false}},
					},
					{rawLine: l2, cleanLine: l2},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets("ML2_25_3_START\nML2_25_3_END")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "3a", outStr, "tok_sec_25_3a", "ML2_25_3_START", "ML2_25_3_END", "VAL_25_3_PART1", "LEAK_25_3_PART2", "LEAK_25_3_NEXT")
				markerPos := len(l0+"\n") + len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, false) || hasKnownBarrier(rebuiltBarriers, markerPos, true) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("3a expected fail-closed unknown barrier at %d, got %+v", markerPos, rebuiltBarriers)
				}
			})

			t.Run("3b_pendQuote_plain_with_explicit_unknown_barrier", func(t *testing.T) {
				l0 := `vis0=1 msg="OPEN_25_3B`
				l1 := `SEC_25_3B" vis1=1 ML2_25_3_START`
				retained := strings.Join([]string{l0, l1, l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
					{
						rawLine:          l1,
						cleanLine:        `[REDACTED] vis1=1 ML2_25_3_START`,
						overlapPreserved: true,
						pendQuote:        diagOpenQuotePlain,
						quoteBarriersRel: []diagQuoteBarrier{{pos: len("[REDACTED]"), enterLogfmtKnown: false}},
					},
					{rawLine: l2, cleanLine: l2},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets(`SEC_25_3B"`, "ML2_25_3_START\nML2_25_3_END")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "3b", outStr, "SEC_25_3B", "ML2_25_3_START", "ML2_25_3_END", "VAL_25_3_PART1", "LEAK_25_3_PART2", "LEAK_25_3_NEXT")
				markerPos := len(l0+"\n") + len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, false) || hasKnownBarrier(rebuiltBarriers, markerPos, true) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("3b expected fail-closed unknown barrier at %d, got %+v", markerPos, rebuiltBarriers)
				}
			})

			t.Run("3c_known_barrier_then_later_unknown_barrier_before_tail", func(t *testing.T) {
				l0 := `vis0=1 msg="OPEN_25_3C`
				l1 := `SEC_A_3C SEC_B_3C vis1=1 ML2_25_3_START`
				cPref := `vis0=1 `
				retained := strings.Join([]string{l0, cPref + `[REDACTED] [REDACTED] vis1=1 ML2_25_3_START`, l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0},
					{
						rawLine:                "ML_PRE_3C",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0 + "\n"),
						cleanEnd:               len(l0 + "\n"),
					},
					{
						rawLine:            l1,
						cleanLine:          cPref + `[REDACTED] [REDACTED] vis1=1 ML2_25_3_START`,
						collapsedPrefixLen: len(cPref),
						overlapPreserved:   true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len(cPref) + len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
							{pos: len(cPref) + len("[REDACTED] [REDACTED]"), enterLogfmtKnown: false},
						},
					},
					{rawLine: l2, cleanLine: l2},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets("ML_PRE_3C\nSEC_A_3C SEC_B_3C", "ML2_25_3_START\nML2_25_3_END")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "3c", outStr, "ML_PRE_3C", "SEC_A_3C", "SEC_B_3C", "ML2_25_3_START", "ML2_25_3_END", "VAL_25_3_PART1", "LEAK_25_3_PART2", "LEAK_25_3_NEXT")
				markerPos := len(l0+"\n") + len(cPref) + len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, false) || hasKnownBarrier(rebuiltBarriers, markerPos, true) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("3c expected fail-closed unknown barrier at %d, got %+v", markerPos, rebuiltBarriers)
				}
			})

			t.Run("3d_untrimmed_consumedEnd_lt_startPos_with_explicit_unknown_barrier", func(t *testing.T) {
				l0 := `vis0=1 msg="OPEN_25_3D`
				l1 := `SEC_3D tok_3d_tail vis1=1 ML2_25_3_START`
				cPref := `vis0=1 `
				retained := strings.Join([]string{l0, cPref + `[REDACTED] hidden_gap_3d vis1=1 ML2_25_3_START`, l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0},
					{
						rawLine:                "ML_PRE_3D",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0 + "\n"),
						cleanEnd:               len(l0 + "\n"),
					},
					{
						rawLine:            l1,
						cleanLine:          cPref + `[REDACTED] hidden_gap_3d vis1=1 ML2_25_3_START`,
						collapsedPrefixLen: len(cPref),
						overlapPreserved:   true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len(cPref) + len("[REDACTED]") + len(" hidden"), enterLogfmtKnown: false},
						},
					},
					{rawLine: l2, cleanLine: l2},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets("ML_PRE_3D\nSEC_3D tok_3d_tail", "ML2_25_3_START\nML2_25_3_END")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "3d", outStr, "ML_PRE_3D", "SEC_3D", "tok_3d_tail", "ML2_25_3_START", "ML2_25_3_END", "VAL_25_3_PART1", "LEAK_25_3_PART2", "LEAK_25_3_NEXT")
				markerPos := len(l0+"\n") + len(cPref) + len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, false) || hasKnownBarrier(rebuiltBarriers, markerPos, true) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("3d expected fail-closed unknown barrier at %d, got %+v", markerPos, rebuiltBarriers)
				}
			})
		})

		t.Run("4_coalesced_trailing_secret_before_trailStart_fails_closed", func(t *testing.T) {
			input := strings.Join([]string{
				`level=info msg="OPEN_25_4 HID_CLOSE_25_4" ML2_25_4_START`,
				`ML2_25_4_END vis1=1`,
				`vis2=1 {\"client_secret\":\"VAL_25_4_PART1" k=LEAK_25_4_PART2 t=1`,
				`LEAK_25_4_NEXT`,
			}, "\n") + "\n"
			secrets := []string{"OPEN_25_4", `HID_CLOSE_25_4"`, "ML2_25_4_START\nML2_25_4_END"}
			want := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(input, secrets, nil), "\n")
			checkNoForbidden(t, "4/direct", want,
				"OPEN_25_4", "HID_CLOSE_25_4", "ML2_25_4_START", "ML2_25_4_END",
				"VAL_25_4_PART1", "LEAK_25_4_PART2", "LEAK_25_4_NEXT",
			)
			if !strings.Contains(want, "vis1=1") {
				t.Fatalf("4/direct lost expected visible field vis1=1 in %q", want)
			}

			for _, mode := range []struct {
				name string
				step int
			}{
				{name: "whole", step: len(input)},
				{name: "chunk3", step: 3},
			} {
				t.Run(mode.name, func(t *testing.T) {
					var tb BoundedDiagBuffer
					tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
					writeDiagBoundaryChunks(t, &tb, input, mode.step)
					if got := tb.String(); got != want {
						t.Fatalf("4/%s parity mismatch:\n got: %q\nwant: %q", mode.name, got, want)
					}
				})
			}

			t.Run("midline_coalesced_no_visPrefix_match", func(t *testing.T) {
				inputTight := strings.Join([]string{
					`level=info msg="OPEN_25_4 HID_CLOSE_25_4"ML2_25_4_START`,
					`ML2_25_4_END vis1=1`,
					`vis2=1 {\"client_secret\":\"VAL_25_4_PART1" k=LEAK_25_4_PART2 t=1`,
					`LEAK_25_4_NEXT`,
				}, "\n") + "\n"
				wantTight := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(inputTight, secrets, nil), "\n")
				checkNoForbidden(t, "4/tight", wantTight,
					"OPEN_25_4", "HID_CLOSE_25_4", "ML2_25_4_START", "ML2_25_4_END",
					"VAL_25_4_PART1", "LEAK_25_4_PART2", "LEAK_25_4_NEXT",
				)
				var tb BoundedDiagBuffer
				tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
				writeDiagBoundaryChunks(t, &tb, inputTight, 4)
				if got := tb.String(); got != wantTight {
					t.Fatalf("4/tight parity mismatch:\n got: %q\nwant: %q", got, wantTight)
				}
			})
		})

		t.Run("5a_zero_gap_adjacent_multiline_and_3line_quote_close", func(t *testing.T) {
			t.Run("adjacent_zero_gap_multiline_close_and_open", func(t *testing.T) {
				input := strings.Join([]string{
					`vis0=1 msg="ML1_25_5A_START`,
					`ML1_25_5A_END"ML2_25_5A_START`,
					`ML2_25_5A_END vis1=1`,
					`vis2=1 {\"client_secret\":\"VAL_25_5A_PART1" k=LEAK_25_5A_PART2 t=1`,
					`LEAK_25_5A_NEXT`,
				}, "\n") + "\n"
				secrets := []string{
					"ML1_25_5A_START\nML1_25_5A_END\"",
					"ML2_25_5A_START\nML2_25_5A_END",
				}
				want := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(input, secrets, nil), "\n")
				checkNoForbidden(t, "5a/adj/direct", want,
					"ML1_25_5A_START", "ML1_25_5A_END", "ML2_25_5A_START", "ML2_25_5A_END",
					"VAL_25_5A_PART1", "LEAK_25_5A_PART2", "LEAK_25_5A_NEXT",
				)
				var tb BoundedDiagBuffer
				tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
				writeDiagBoundaryChunks(t, &tb, input, 5)
				if got := tb.String(); got != want {
					t.Fatalf("5a/adj parity mismatch:\n got: %q\nwant: %q", got, want)
				}
			})

			t.Run("three_line_middle_full_line_closes_quote", func(t *testing.T) {
				input := strings.Join([]string{
					`vis0=1 msg="ML_L0_25_5A`,
					`ML_L1_25_5A"`,
					`ML_L2_25_5A vis1=1`,
					`vis2=1 {\"client_secret\":\"VAL_25_5A_PART1" k=LEAK_25_5A_PART2 t=1`,
					`LEAK_25_5A_NEXT`,
				}, "\n") + "\n"
				secrets := []string{"ML_L0_25_5A\nML_L1_25_5A\"\nML_L2_25_5A"}
				want := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(input, secrets, nil), "\n")
				checkNoForbidden(t, "5a/3line/direct", want,
					"ML_L0_25_5A", "ML_L1_25_5A", "ML_L2_25_5A",
					"VAL_25_5A_PART1", "LEAK_25_5A_PART2", "LEAK_25_5A_NEXT",
				)
				var tb BoundedDiagBuffer
				tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
				writeDiagBoundaryChunks(t, &tb, input, 3)
				if got := tb.String(); got != want {
					t.Fatalf("5a/3line parity mismatch:\n got: %q\nwant: %q", got, want)
				}
			})

			t.Run("initial_full_line_chain_updates_crossChainLogfmt", func(t *testing.T) {
				l0 := `ML_START_25_5C"`
				l1 := `ML_END_25_5C vis1=1`
				l2 := `vis2=1 {\"client_secret\":\"VAL_25_5C_PART1" k=LEAK_25_5C_PART2 t=1`
				l3 := `LEAK_25_5C_NEXT`
				retained := strings.Join([]string{l0, l1, l2, l3}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{rawLine: l2, cleanLine: l2},
					{rawLine: l3, cleanLine: l3},
				}
				prepSec, mlSec := buildTestSecrets("ML_START_25_5C\"\nML_END_25_5C")
				outStr, _, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "5a/initfull", outStr,
					"ML_START_25_5C", "ML_END_25_5C",
					"VAL_25_5C_PART1", "LEAK_25_5C_PART2", "LEAK_25_5C_NEXT",
				)
			})
		})

		t.Run("5b_mid_chain_gap_pendQuote_close_after_ML1_END_not_double_counted", func(t *testing.T) {
			input := strings.Join([]string{
				`vis0=1 msg="ML1_25_5B_START`,
				`ML1_25_5B_END" vis2=1 ML2_25_5B_START`,
				`ML2_25_5B_END vis3=1`,
				`vis4=1 {\"client_secret\":\"VAL_25_5B_PART1" k=LEAK_25_5B_PART2 t=1`,
				`LEAK_25_5B_NEXT`,
			}, "\n") + "\n"
			secrets := []string{
				"ML1_25_5B_START\nML1_25_5B_END",
				"ML2_25_5B_START\nML2_25_5B_END",
			}
			want := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(input, secrets, nil), "\n")
			checkNoForbidden(t, "5b/direct", want,
				"ML1_25_5B_START", "ML1_25_5B_END", "ML2_25_5B_START", "ML2_25_5B_END",
				"VAL_25_5B_PART1", "LEAK_25_5B_PART2", "LEAK_25_5B_NEXT",
			)
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			writeDiagBoundaryChunks(t, &tb, input, 3)
			if got := tb.String(); got != want {
				t.Fatalf("5b/buffer parity mismatch:\n got: %q\nwant: %q", got, want)
			}

			l0 := `vis0=1 msg="ML1_25_5B_START`
			l1 := `ML1_25_5B_END" vis2=1 ML2_25_5B_START`
			l2 := `ML2_25_5B_END vis3=1`
			l3 := `vis4=1 {\"client_secret\":\"VAL_25_5B_PART1" k=LEAK_25_5B_PART2 t=1`
			l4 := `LEAK_25_5B_NEXT`
			retained := strings.Join([]string{l0, l1, l2, l3, l4}, "\n") + "\n"
			// Also verify Round-2 crossChainLogfmt propagation recovers cleanly even when
			// a synthetic prior entry carries stale pendQuote/pendLogfmt on l2.
			segLinesStale := []diagRawLineEntry{
				{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
				{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
				{rawLine: l2, cleanLine: l2, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
				{rawLine: l3, cleanLine: l3},
				{rawLine: l4, cleanLine: l4},
			}
			prepSec, mlSec := buildTestSecrets(secrets...)
			outStale, _, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLinesStale, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "5b/segment-stale", outStale,
				"ML1_25_5B_START", "ML1_25_5B_END", "ML2_25_5B_START", "ML2_25_5B_END",
				"VAL_25_5B_PART1", "LEAK_25_5B_PART2", "LEAK_25_5B_NEXT",
			)

			segLinesClean := []diagRawLineEntry{
				{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
				{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
				{rawLine: l2, cleanLine: l2, pendQuote: diagOpenQuoteNone, pendLogfmt: false},
				{rawLine: l3, cleanLine: l3},
				{rawLine: l4, cleanLine: l4},
			}
			outClean, _, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLinesClean, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "5b/segment", outClean,
				"ML1_25_5B_START", "ML1_25_5B_END", "ML2_25_5B_START", "ML2_25_5B_END",
				"VAL_25_5B_PART1", "LEAK_25_5B_PART2", "LEAK_25_5B_NEXT",
			)
			if !strings.Contains(outClean, "vis3=1") {
				t.Fatalf("5b/segment expected vis3=1 preserved, got %q", outClean)
			}
		})
	})

	t.Run("i177_s26_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, bad := range forbidden {
				if strings.Contains(out, bad) {
					t.Fatalf("%s leaked %q in %q", label, bad, out)
				}
			}
		}

		t.Run("1_non_logfmt_pending_quote_close_no_leak_parity", func(t *testing.T) {
			if stepLogfmtFromPendingQuoteCloseTail(` k="OPEN_1`, diagOpenQuotePlain, false, false) {
				t.Fatalf("expected non-logfmt pending quote close tail helper to return false")
			}
			_, _, _, _, _, _, leadNonLogfmt, hasLeadNonLogfmt := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
				`END_0" k="OPEN_1 vis1=1`,
				false, false, false, diagOpenQuotePlain, false,
				nil, nil,
				[]diagSpan{{start: 0, end: len(`END_0" k="OPEN_1`), kind: diagSpanCred, repl: "[REDACTED]"}},
			)
			if !hasLeadNonLogfmt || leadNonLogfmt {
				t.Fatalf("expected non-logfmt pending quote close to yield leadExit=false, got leadExit=%v hasLead=%v", leadNonLogfmt, hasLeadNonLogfmt)
			}
			_, _, _, _, _, _, leadEscNonLogfmt, hasEscNonLogfmt := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
				`END_0\" k="OPEN_1 vis1=1`,
				false, false, false, diagOpenQuoteEscaped, false,
				nil, nil,
				[]diagSpan{{start: 0, end: len(`END_0\" k="OPEN_1`), kind: diagSpanCred, repl: "[REDACTED]"}},
			)
			if !hasEscNonLogfmt || leadEscNonLogfmt {
				t.Fatalf("expected escaped non-logfmt pending quote close to yield leadExit=false, got leadExit=%v hasLead=%v", leadEscNonLogfmt, hasEscNonLogfmt)
			}

			for _, tc := range []struct {
				name        string
				lines       []string
				secrets     []string
				forbidden   []string
				exactDirect bool
			}{
				{
					name: "non_logfmt_nospace_after_close_quote",
					lines: []string{
						`level=info {"client_secret":"OPEN_26_1A`,
						`END_26_1A"k="OPEN_1 vis1=1 ML2_26_1A_START`,
						`ML2_26_1A_END k_26=1 {\"client_secret\":\"VAL_26_1A_PART1" k=LEAK_26_1A_PART2 t=1`,
						`LEAK_26_1A_NEXT`,
					},
					secrets:   []string{`END_26_1A"k="OPEN_1`, "ML2_26_1A_START\nML2_26_1A_END"},
					forbidden: []string{"OPEN_26_1A", "END_26_1A", "OPEN_1", "ML2_26_1A_START", "ML2_26_1A_END", "VAL_26_1A_PART1", "LEAK_26_1A_PART2", "LEAK_26_1A_NEXT"},
				},
				{
					name: "non_logfmt_space_after_close_quote",
					lines: []string{
						`level=info {"client_secret":"OPEN_26_1B`,
						`END_26_1B" k="OPEN_1 vis1=1 ML2_26_1B_START`,
						`ML2_26_1B_END k_26=1 {\"client_secret\":\"VAL_26_1B_PART1" k=LEAK_26_1B_PART2 t=1`,
						`LEAK_26_1B_NEXT`,
					},
					secrets:   []string{`END_26_1B" k="OPEN_1`, "ML2_26_1B_START\nML2_26_1B_END"},
					forbidden: []string{"OPEN_26_1B", "END_26_1B", "OPEN_1", "ML2_26_1B_START", "ML2_26_1B_END", "VAL_26_1B_PART1", "LEAK_26_1B_PART2", "LEAK_26_1B_NEXT"},
				},
				{
					name: "non_logfmt_json_escaped_closedViaEsc_then_k_quote",
					lines: []string{
						`level=info {"outer":"{\"client_secret\":\"OPEN_26_1C`,
						`END_26_1C\" k="OPEN_1 vis1=1 ML2_26_1C_START`,
						`ML2_26_1C_END k_26=1 {\"client_secret\":\"VAL_26_1C_PART1" k=LEAK_26_1C_PART2 t=1`,
						`LEAK_26_1C_NEXT`,
					},
					secrets:   []string{`END_26_1C\" k="OPEN_1`, "ML2_26_1C_START\nML2_26_1C_END"},
					forbidden: []string{"OPEN_26_1C", "END_26_1C", "OPEN_1", "ML2_26_1C_START", "ML2_26_1C_END", "VAL_26_1C_PART1", "LEAK_26_1C_PART2", "LEAK_26_1C_NEXT"},
				},
				{
					name: "non_logfmt_three_line_secret_before_k_quote",
					lines: []string{
						`{"client_secret":"ML1_26_1D_START`,
						`ML1_26_1D_END" k="OPEN_1`,
						`ML1_26_1D_TAIL vis2=1 {\"client_secret\":\"VAL_26_1D_PART1" k=LEAK_26_1D_PART2 t=1`,
						`LEAK_26_1D_NEXT`,
					},
					secrets:     []string{"ML1_26_1D_START\nML1_26_1D_END\" k=\"OPEN_1\nML1_26_1D_TAIL"},
					forbidden:   []string{"ML1_26_1D_START", "ML1_26_1D_END", "ML1_26_1D_TAIL", "OPEN_1", "VAL_26_1D_PART1", "LEAK_26_1D_PART2", "LEAK_26_1D_NEXT"},
					exactDirect: true,
				},
				{
					name: "non_logfmt_mid_chain_gap_before_ml2",
					lines: []string{
						`{"client_secret":"ML1_26_1E_START`,
						`ML1_26_1E_END" k="OPEN_1 ML2_26_1E_START`,
						`ML2_26_1E_END vis2=1 {\"client_secret\":\"VAL_26_1E_PART1" k=LEAK_26_1E_PART2 t=1`,
						`LEAK_26_1E_NEXT`,
					},
					secrets:     []string{"ML1_26_1E_START\nML1_26_1E_END\"", "ML2_26_1E_START\nML2_26_1E_END"},
					forbidden:   []string{"ML1_26_1E_START", "ML1_26_1E_END", "ML2_26_1E_START", "ML2_26_1E_END", "VAL_26_1E_PART1", "LEAK_26_1E_PART2", "LEAK_26_1E_NEXT"},
					exactDirect: true,
				},
				{
					name: "non_logfmt_two_line_collapsed_full_line_before_k_quote",
					lines: []string{
						`{"client_secret":"ML1_26_1F_START`,
						`ML1_26_1F_END" k="OPEN_1`,
						`vis2=1 {\"client_secret\":\"VAL_26_1F_PART1" k=LEAK_26_1F_PART2 t=1`,
						`LEAK_26_1F_NEXT`,
					},
					secrets:     []string{"ML1_26_1F_START\nML1_26_1F_END\" k=\"OPEN_1"},
					forbidden:   []string{"ML1_26_1F_START", "ML1_26_1F_END", "OPEN_1", "VAL_26_1F_PART1", "LEAK_26_1F_PART2", "LEAK_26_1F_NEXT"},
					exactDirect: true,
				},
				{
					name: "escaped_logfmt_inner_close_keeps_outer_open_contrast",
					lines: []string{
						`vis0=1 msg="{\"client_secret\":\"OPEN_26_1G`,
						`END_26_1G\" vis1=1 ML2_26_1G_START`,
						`ML2_26_1G_END" vis2=1`,
						`vis3=1 {\"client_secret\":\"VAL_26_1G_PART1" k=LEAK_26_1G_PART2 t=1`,
						`LEAK_26_1G_NEXT`,
					},
					secrets:   []string{`END_26_1G\"`, "ML2_26_1G_START\nML2_26_1G_END\""},
					forbidden: []string{"OPEN_26_1G", "END_26_1G", "ML2_26_1G_START", "ML2_26_1G_END", "VAL_26_1G_PART1", "LEAK_26_1G_PART2", "LEAK_26_1G_NEXT"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					input := strings.Join(tc.lines, "\n") + "\n"
					want := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(input, tc.secrets, nil), "\n")
					checkNoForbidden(t, tc.name+"/direct", want, tc.forbidden...)

					var noML []string
					for _, s := range tc.secrets {
						if !strings.ContainsRune(s, '\n') {
							noML = append(noML, s)
						}
					}
					var nb BoundedDiagBuffer
					nb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, noML...)
					writeDiagBoundaryChunks(t, &nb, input, len(input))
					checkNoForbidden(t, tc.name+"/noML", nb.String(), "VAL_26_", "LEAK_26_")

					var wholeOut string
					for _, step := range []int{len(input), 3} {
						var b BoundedDiagBuffer
						b.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secrets...)
						writeDiagBoundaryChunks(t, &b, input, step)
						got := b.String()
						checkNoForbidden(t, fmt.Sprintf("%s/step%d", tc.name, step), got, tc.forbidden...)
						if tc.exactDirect && got != want {
							t.Fatalf("%s step=%d parity mismatch:\n got: %q\nwant: %q", tc.name, step, got, want)
						}
						if wholeOut == "" {
							wholeOut = got
						} else if got != wholeOut {
							t.Fatalf("%s step=%d chunk parity mismatch:\n got: %q\nwant: %q", tc.name, step, got, wholeOut)
						}
					}

					var lb BoundedDiagBuffer
					lb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.secrets...)
					for _, line := range strings.SplitAfter(input, "\n") {
						if line != "" {
							_, _ = lb.Write([]byte(line))
						}
					}
					gotLine := lb.String()
					checkNoForbidden(t, tc.name+"/line", gotLine, tc.forbidden...)
					if gotLine != wholeOut {
						t.Fatalf("%s line-write parity mismatch:\n got: %q\nwant: %q", tc.name, gotLine, wholeOut)
					}
				})
			}
		})

		t.Run("2_useLeadExitBarrier_fail_closed_no_fallback_override", func(t *testing.T) {
			t.Run("2a_crossChainLeadKnown_false_collapsed_full_REDACTED", func(t *testing.T) {
				l0 := `level=info msg="{\"client_secret\":\"OPEN_26_2A`
				l1 := `HID_26_2A vis1=1 ML1_26_2A_START`
				l2 := `ML1_26_2A_END\"`
				l3 := `vis3=1`
				l4 := `k_26_2a=1 {\"client_secret\":\"VAL_26_2A" k=LEAK_26_2A t=1`
				l5 := `LEAK_26_2A_NEXT`
				retained := strings.Join([]string{l0, l1, l2, l3, l4, l5}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuoteEscapedLogfmt},
					{
						rawLine:          l1,
						cleanLine:        `[REDACTED] vis1=1 ML1_26_2A_START`,
						pendQuote:        diagOpenQuoteEscapedLogfmt,
						exitQuote:        diagOpenQuoteEscapedLogfmt,
						quoteBarriersRel: []diagQuoteBarrier{{pos: len("[REDACTED]"), enterLogfmtKnown: false}},
					},
					{
						rawLine:   l2,
						cleanLine: l2,
						pendQuote: diagOpenQuoteEscapedLogfmt,
						exitQuote: diagOpenQuoteNone,
					},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
					{rawLine: l5, cleanLine: l5},
				}
				prepSec, mlSec := buildTestSecrets("HID_26_2A", "ML1_26_2A_START\nML1_26_2A_END\\\"")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "2a", outStr, "OPEN_26_2A", "HID_26_2A", "ML1_26_2A_START", "ML1_26_2A_END", "VAL_26_2A", "LEAK_26_2A", "LEAK_26_2A_NEXT")
				vis3Idx := strings.Index(outStr, "vis3=1")
				if vis3Idx <= 0 {
					t.Fatalf("2a missing vis3=1 in %q", outStr)
				}
				if hasKnownBarrier(rebuiltBarriers, vis3Idx, true) || hasKnownBarrier(rebuiltBarriers, vis3Idx, false) || !hasUnknownBarrier(rebuiltBarriers, vis3Idx) {
					t.Fatalf("2a expected fail-closed unknown barrier at %d, got %+v (out=%q)", vis3Idx, rebuiltBarriers, outStr)
				}
			})

			t.Run("2b_collapsed_full_REDACTED_PRIVATE_KEY", func(t *testing.T) {
				l0 := `level=info msg="{\"client_secret\":\"OPEN_26_2B`
				l1 := `HID_26_2B vis1=1 ML1_26_2B_START`
				l2 := `ML1_26_2B_END"`
				l3 := `-----BEGIN PRIVATE KEY-----`
				l4 := `PEM_BODY_26_2B`
				l5 := `-----END PRIVATE KEY-----`
				l6 := `vis3=1`
				l7 := `k_26_2b=1 {\"client_secret\":\"VAL_26_2B" k=LEAK_26_2B t=1`
				l8 := `LEAK_26_2B_NEXT`
				retained := strings.Join([]string{l0, l1, l2, l3, l4, l5, l6, l7, l8}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuoteEscapedLogfmt},
					{
						rawLine:          l1,
						cleanLine:        `[REDACTED] vis1=1 ML1_26_2B_START`,
						pendQuote:        diagOpenQuoteEscapedLogfmt,
						exitQuote:        diagOpenQuoteEscapedLogfmt,
						quoteBarriersRel: []diagQuoteBarrier{{pos: len("[REDACTED]"), enterLogfmtKnown: false}},
					},
					{rawLine: l2, cleanLine: l2, pendQuote: diagOpenQuoteEscapedLogfmt, exitQuote: diagOpenQuoteNone},
					{rawLine: l3, cleanLine: `[REDACTED_PRIVATE_KEY]`, exitQuote: diagOpenQuoteNone},
					{rawLine: l4, cleanLine: ``, inPEM: true, suppress: true},
					{rawLine: l5, cleanLine: ``, inPEM: true, suppress: true},
					{rawLine: l6, cleanLine: l6},
					{rawLine: l7, cleanLine: l7},
					{rawLine: l8, cleanLine: l8},
				}
				mlPEM := "ML1_26_2B_END\"\n-----BEGIN PRIVATE KEY-----"
				prepSec, mlSec := buildTestSecrets("HID_26_2B", "ML1_26_2B_START\nML1_26_2B_END\"", mlPEM)
				outStr, _, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "2b", outStr, "OPEN_26_2B", "HID_26_2B", "ML1_26_2B_START", "ML1_26_2B_END", "PRIVATE KEY", "PEM_BODY_26_2B", "VAL_26_2B", "LEAK_26_2B", "LEAK_26_2B_NEXT")

				l0k := `vis0=1 msg="OPEN_26_2BK`
				l1k := `-----BEGIN PRIVATE KEY-----`
				l2k := `PEM_BODY_26_2BK`
				l3k := `-----END PRIVATE KEY-----"`
				l4k := `vis4=1`
				l5k := `{\"client_secret\":\"VAL_26_2BK" k=LEAK_26_2BK t=1`
				l6k := `LEAK_26_2BK_NEXT`
				retK := strings.Join([]string{l0k, l1k, l2k, l3k, l4k, l5k, l6k}, "\n") + "\n"
				segLinesK := []diagRawLineEntry{
					{rawLine: l0k, cleanLine: l0k, exitQuote: diagOpenQuotePlain},
					{rawLine: l1k, cleanLine: `[REDACTED_PRIVATE_KEY]`, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{rawLine: l2k, cleanLine: ``, inPEM: true, suppress: true},
					{rawLine: l3k, cleanLine: ``, inPEM: true, suppress: true, exitQuote: diagOpenQuoteNone, quoteBarrierAfter: true, quoteBarrierKnown: true, quoteBarrierLogfmt: false},
					{rawLine: l4k, cleanLine: l4k},
					{rawLine: l5k, cleanLine: l5k},
					{rawLine: l6k, cleanLine: l6k},
				}
				prepK, mlK := buildTestSecrets("OPEN_26_2BK\n-----BEGIN PRIVATE KEY-----")
				outK, _, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retK, 0, len(retK), segLinesK, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepK, mlK, nil,
				)
				checkNoForbidden(t, "2b/known-pem", outK, "OPEN_26_2BK", "PRIVATE KEY", "PEM_BODY_26_2BK", "VAL_26_2BK", "LEAK_26_2BK", "LEAK_26_2BK_NEXT")

				l0pk := `vis0=1 msg="OPEN_26_2PK`
				l1pk := `ML_26_2PK_A`
				l2pk := `-----BEGIN PRIVATE KEY-----`
				l3pk := `vis3=1`
				l4pk := `k_26_2pk=1 {\"client_secret\":\"VAL_26_2PK" k=LEAK_26_2PK t=1`
				l5pk := `LEAK_26_2PK_NEXT`
				retPK := strings.Join([]string{l0pk, l1pk, `[REDACTED_PRIVATE_KEY]`, l3pk, l4pk, l5pk}, "\n") + "\n"
				segLinesPK := []diagRawLineEntry{
					{rawLine: l0pk, cleanLine: l0pk, exitQuote: diagOpenQuotePlain},
					{rawLine: l1pk, cleanLine: l1pk, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{
						rawLine:          l2pk,
						cleanLine:        `[REDACTED_PRIVATE_KEY]`,
						overlapPreserved: true,
						pendQuote:        diagOpenQuotePlain,
						pendLogfmt:       true,
						exitQuote:        diagOpenQuoteNone,
						quoteBarriersRel: []diagQuoteBarrier{{pos: len("[REDACTED_PRIVATE_KEY]"), enterLogfmtKnown: false}},
					},
					{rawLine: l3pk, cleanLine: l3pk},
					{rawLine: l4pk, cleanLine: l4pk},
					{rawLine: l5pk, cleanLine: l5pk},
				}
				prepPK, mlPK := buildTestSecrets("ML_26_2PK_A\n-----BEGIN PRIVATE KEY-----")
				outPK, _, _, _, barPK, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retPK, 0, len(retPK), segLinesPK, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepPK, mlPK, nil,
				)
				checkNoForbidden(t, "2b/pk-unknown", outPK, "ML_26_2PK_A", "PRIVATE KEY", "VAL_26_2PK", "LEAK_26_2PK", "LEAK_26_2PK_NEXT")
				vis3PK := strings.Index(outPK, "vis3=1")
				if vis3PK <= 0 || hasKnownBarrier(barPK, vis3PK, true) || hasKnownBarrier(barPK, vis3PK, false) || !hasUnknownBarrier(barPK, vis3PK) {
					t.Fatalf("2b/pk-unknown expected fail-closed unknown barrier at %d, got %+v (out=%q)", vis3PK, barPK, outPK)
				}
			})

			t.Run("2c_three_span_chainExtra_then_INFO_tab_full_line", func(t *testing.T) {
				input := strings.Join([]string{
					`vis0=1 msg="ML1_26_2C_START`,
					`ML1_26_2C_END" vis1=ok MID_26_2C msg2="OPEN_1 ML2_26_2C_START`,
					"INFO\tk=1",
					`vis2=1 {\"client_secret\":\"VAL_26_2C_PART1" k=LEAK_26_2C_PART2 t=1`,
					`LEAK_26_2C_NEXT`,
				}, "\n") + "\n"
				secrets := []string{"ML1_26_2C_START\nML1_26_2C_END\"", "MID_26_2C", "ML2_26_2C_START\nINFO\tk=1"}
				want := strings.TrimSuffix(sanitizeCollectorDiagnosticsWithExporterID(input, secrets, nil), "\n")
				checkNoForbidden(t, "2c/direct", want,
					"ML1_26_2C_START", "ML1_26_2C_END", "MID_26_2C", "ML2_26_2C_START",
					"VAL_26_2C_PART1", "LEAK_26_2C_PART2", "LEAK_26_2C_NEXT",
				)
				var b BoundedDiagBuffer
				b.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
				writeDiagBoundaryChunks(t, &b, input, 5)
				if got := b.String(); got != want {
					t.Fatalf("2c/buffer parity mismatch:\n got: %q\nwant: %q", got, want)
				}

				l0 := `vis0=1 msg="ML1_26_2C_START`
				l1 := `ML1_26_2C_END" vis1=ok MID_26_2C msg2="OPEN_1 ML2_26_2C_START`
				l2 := "INFO\tk=1"
				l3 := `vis2=1`
				retained := strings.Join([]string{l0, l1, l2, l3}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
					{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true, exitQuote: diagOpenQuotePlain},
					{rawLine: l2, cleanLine: l2, pendQuote: diagOpenQuotePlain, pendLogfmt: true, exitQuote: diagOpenQuoteNone},
					{rawLine: l3, cleanLine: l3},
				}
				prepSec, mlSec := buildTestSecrets(secrets...)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "2c/segment", outStr, "ML1_26_2C_START", "ML1_26_2C_END", "MID_26_2C", "ML2_26_2C_START")
				vis2Idx := strings.Index(outStr, "vis2=1")
				if vis2Idx <= 0 {
					t.Fatalf("2c/segment missing vis2=1 in %q", outStr)
				}
				if hasKnownBarrier(rebuiltBarriers, vis2Idx, true) || hasKnownBarrier(rebuiltBarriers, vis2Idx, false) || !hasUnknownBarrier(rebuiltBarriers, vis2Idx) {
					t.Fatalf("2c/segment expected fail-closed unknown barrier at %d, got %+v (out=%q)", vis2Idx, rebuiltBarriers, outStr)
				}
			})

			t.Run("2d_overlapPreserved_unknown_barrier_collapsed_full_REDACTED", func(t *testing.T) {
				l0 := `vis0=1 msg="OPEN_26_2D`
				l1 := `ML_26_2D_A`
				l2 := `SEC_26_2D"`
				l3 := `vis3=1`
				l4 := `k_26_2d=1 {\"client_secret\":\"VAL_26_2D" k=LEAK_26_2D t=1`
				l5 := `LEAK_26_2D_NEXT`
				retained := strings.Join([]string{l0, l1, `[REDACTED]`, l3, l4, l5}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
					{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{
						rawLine:          l2,
						cleanLine:        `[REDACTED]`,
						overlapPreserved: true,
						pendQuote:        diagOpenQuotePlain,
						pendLogfmt:       true,
						exitQuote:        diagOpenQuoteNone,
						quoteBarriersRel: []diagQuoteBarrier{{pos: len("[REDACTED]"), enterLogfmtKnown: false}},
					},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
					{rawLine: l5, cleanLine: l5},
				}
				prepSec, mlSec := buildTestSecrets("ML_26_2D_A\nSEC_26_2D\"")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "2d", outStr, "ML_26_2D_A", "SEC_26_2D", "VAL_26_2D", "LEAK_26_2D", "LEAK_26_2D_NEXT")
				vis3Idx := strings.Index(outStr, "vis3=1")
				if vis3Idx <= 0 {
					t.Fatalf("2d missing vis3=1 in %q", outStr)
				}
				if hasKnownBarrier(rebuiltBarriers, vis3Idx, true) || hasKnownBarrier(rebuiltBarriers, vis3Idx, false) || !hasUnknownBarrier(rebuiltBarriers, vis3Idx) {
					t.Fatalf("2d expected fail-closed unknown barrier at %d, got %+v (out=%q)", vis3Idx, rebuiltBarriers, outStr)
				}
			})
		})

		t.Run("3_stepLogfmtAfterLeadRaw_isFreshRec_short_combined", func(t *testing.T) {
			gotQuoted, gotOK := stepLogfmtAfterLeadRaw("INFO\tkey=\"SEC", diagOpenQuoteNone, true, true, "INFO", "")
			if !gotOK || gotQuoted {
				t.Fatalf("3 expected (false, true) on fresh-record short combined slice, got (%v, %v)", gotQuoted, gotOK)
			}
			l0 := "INFO\tk=\"SEC_26_3_OPEN TRAIL_26_3"
			l1 := "TRAIL_26_3_END vis1=1"
			l2 := `vis2=1 {\"client_secret\":\"VAL_26_3_PART1" k=LEAK_26_3_PART2 t=1`
			l3 := "LEAK_26_3_NEXT"
			retained := strings.Join([]string{l0, l1, l2, l3}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{rawLine: l0, cleanLine: l0},
				{rawLine: l1, cleanLine: l1},
				{rawLine: l2, cleanLine: l2},
				{rawLine: l3, cleanLine: l3},
			}
			prepSec, mlSec := buildTestSecrets("TRAIL_26_3\nTRAIL_26_3_END")
			outStr, _, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, true,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "3/segment", outStr, "TRAIL_26_3", "TRAIL_26_3_END", "VAL_26_3_PART1", "LEAK_26_3_PART2", "LEAK_26_3_NEXT")
		})

		t.Run("4_reconcilePreservedLeadingBarrier_trimmedTail_explicit_unknown_barrier", func(t *testing.T) {
			l0 := `vis0=1 msg="OPEN_26_4`
			l1 := `Bearer tok_26_4" vis1=1`
			l2 := `vis2=1 {\"client_secret\":\"VAL_26_4_PART1" k=LEAK_26_4_PART2 t=1`
			l3 := `LEAK_26_4_NEXT`
			cPref := `vis0=1 `
			retained := strings.Join([]string{l0, cPref + `[REDACTED] vis1=1`, l2, l3}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
				{
					rawLine:                "ML_PRE_26_4",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             len(l0 + "\n"),
					cleanEnd:               len(l0 + "\n"),
				},
				{
					rawLine:           "ML_CONT_26_4",
					collapsedIntoNext: true,
					cleanStart:        len(l0 + "\n"),
					cleanEnd:          len(l0 + "\n"),
				},
				{
					rawLine:            l1,
					cleanLine:          cPref + `[REDACTED] vis1=1`,
					collapsedPrefixLen: len(cPref),
					trimmedTail:        true,
					cleanStart:         len(l0 + "\n"),
					cleanEnd:           len(l0+"\n") + len(cPref+`[REDACTED] vis1=1`+"\n"),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len(cPref) + len("[REDACTED]"), enterLogfmtKnown: false},
					},
				},
				{rawLine: l2, cleanLine: l2},
				{rawLine: l3, cleanLine: l3},
			}
			prepSec, mlSec := buildTestSecrets("ML_PRE_26_4\nML_CONT_26_4")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "4", outStr, "ML_PRE_26_4", "ML_CONT_26_4", "tok_26_4", "VAL_26_4_PART1", "LEAK_26_4_PART2", "LEAK_26_4_NEXT")
			markerPos := len(l0+"\n") + len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, markerPos, false) || hasKnownBarrier(rebuiltBarriers, markerPos, true) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("4 expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}
		})

		t.Run("5_crossChain_continuation_adjacent_and_gap_fail_closed", func(t *testing.T) {
			t.Run("gap_inline_bearer_fails_closed", func(t *testing.T) {
				l0 := `vis0=1 msg="ML1_26_5_START`
				l1 := `ML1_26_5_END"Bearer tok_26_5_adj ML2_26_5_START`
				l2 := `ML2_26_5_END vis2=1`
				l3 := `vis3=1 {\"client_secret\":\"VAL_26_5_PART1" k=LEAK_26_5_PART2 t=1`
				l4 := `LEAK_26_5_NEXT`
				retained := strings.Join([]string{l0, l1, l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
					{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{rawLine: l2, cleanLine: l2},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets("ML1_26_5_START\nML1_26_5_END\"", "ML2_26_5_START\nML2_26_5_END")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "5/gap", outStr,
					"ML1_26_5_START", "ML1_26_5_END", "tok_26_5_adj",
					"ML2_26_5_START", "ML2_26_5_END", "VAL_26_5_PART1", "LEAK_26_5_PART2", "LEAK_26_5_NEXT",
				)
				vis2Idx := strings.Index(outStr, "vis2=1")
				if vis2Idx <= 0 {
					t.Fatalf("5/gap missing vis2=1 in %q", outStr)
				}
				barrierPos := vis2Idx - 1
				if hasKnownBarrier(rebuiltBarriers, barrierPos, true) || hasKnownBarrier(rebuiltBarriers, barrierPos, false) || !hasUnknownBarrier(rebuiltBarriers, barrierPos) {
					t.Fatalf("5/gap expected fail-closed unknown barrier at %d, got %+v (out=%q)", barrierPos, rebuiltBarriers, outStr)
				}
			})

			t.Run("gap_reopened_quote_with_inline_bearer_fails_closed", func(t *testing.T) {
				l0 := `vis0=1 msg="ML1_26_5R_START`
				l1 := `ML1_26_5R_END" k1="OPEN_26_5R Bearer tok_26_5R_adj ML2_26_5R_START`
				l2 := `ML2_26_5R_END vis2=1`
				l3 := `vis3=1 {\"client_secret\":\"VAL_26_5R_PART1" k=LEAK_26_5R_PART2 t=1`
				l4 := `LEAK_26_5R_NEXT`
				retained := strings.Join([]string{l0, l1, l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
					{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true, exitQuote: diagOpenQuotePlain},
					{rawLine: l2, cleanLine: l2, pendQuote: diagOpenQuotePlain, pendLogfmt: true, exitQuote: diagOpenQuotePlain},
					{rawLine: l3, cleanLine: l3, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets("ML1_26_5R_START\nML1_26_5R_END\"", "ML2_26_5R_START\nML2_26_5R_END")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "5/gap_reopen", outStr,
					"ML1_26_5R_START", "ML1_26_5R_END", "tok_26_5R_adj",
					"ML2_26_5R_START", "ML2_26_5R_END", "VAL_26_5R_PART1", "LEAK_26_5R_PART2", "LEAK_26_5R_NEXT",
				)
				vis3Idx := strings.Index(outStr, "vis3=1")
				if vis3Idx <= 0 {
					t.Fatalf("5/gap_reopen missing vis3=1 in %q", outStr)
				}
				if hasKnownBarrier(rebuiltBarriers, vis3Idx, true) || hasKnownBarrier(rebuiltBarriers, vis3Idx, false) || !hasUnknownBarrier(rebuiltBarriers, vis3Idx) {
					t.Fatalf("5/gap_reopen expected fail-closed unknown barrier at %d, got %+v (out=%q)", vis3Idx, rebuiltBarriers, outStr)
				}
			})

			t.Run("overlapping_multiline_spans_merge_cleanly", func(t *testing.T) {
				l0 := `vis0=1 msg="ML1_26_5B_START`
				l1 := `ML1_26_5B_END"OVR_26_5B ML2_26_5B_START`
				l2 := `ML2_26_5B_END vis2=1`
				l3 := `vis3=1 {\"client_secret\":\"VAL_26_5B_PART1" k=LEAK_26_5B_PART2 t=1`
				l4 := `LEAK_26_5B_NEXT`
				retained := strings.Join([]string{l0, l1, l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
					{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{rawLine: l2, cleanLine: l2},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets(
					"ML1_26_5B_START\n"+`ML1_26_5B_END"OVR_26_5B `,
					"OVR_26_5B ML2_26_5B_START\nML2_26_5B_END",
				)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "5/overlap", outStr,
					"ML1_26_5B_START", "ML1_26_5B_END", "OVR_26_5B",
					"ML2_26_5B_START", "ML2_26_5B_END", "VAL_26_5B_PART1", "LEAK_26_5B_PART2", "LEAK_26_5B_NEXT",
				)
				vis2Idx := strings.Index(outStr, "vis2=1")
				if vis2Idx <= 0 {
					t.Fatalf("5/overlap missing vis2=1 in %q", outStr)
				}
				barrierPos := vis2Idx - 1
				if hasKnownBarrier(rebuiltBarriers, barrierPos, true) || !hasKnownBarrier(rebuiltBarriers, barrierPos, false) {
					t.Fatalf("5/overlap expected known closed barrier at %d after consumed closing quote, got %+v (out=%q)", barrierPos, rebuiltBarriers, outStr)
				}
			})
		})
	})

	t.Run("i177_s27_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in %q", label, tok, out)
				}
			}
		}

		t.Run("1i_real_Write_tryMaterialize_cPrefTainted_escapedLogfmt_stale_pendLogfmt", func(t *testing.T) {
			pre1 := "PRE_26I_1_" + strings.Repeat("b", 280)
			pre2 := "PRE_26I_2_" + strings.Repeat("c", 280)
			preML := pre1 + "\n" + pre2
			ml2 := "ML2_26I_START\nML2_26I_END"
			taintStr := `taint=ADD_TAINT_26I msg="{\"k\":\"OPEN_0 END_0\"`
			lTaint := `level=info ` + taintStr + " " + pre1 + "\n"
			lPre2 := pre2 + " vis2=1 ML2_26I_START\n"
			tail := strings.Join([]string{
				`ML2_26I_END vis3=1`,
				`k_26i=1 {\"client_secret\":\"VAL_26I_PART1" k=LEAK_26I_PART2 t=1`,
				`LEAK_26I_NEXT`,
			}, "\n") + "\n"

			// Fill just below 64 KiB so writing lPre2 crosses collectorMaxDiagBytes and triggers tryMaterializeCompletedLineLocked.
			fillerLine := "k=" + strings.Repeat("a", 97) + "\n"
			filler := strings.Repeat(fillerLine, 650) // 65,000 bytes
			wholeInput := filler + lTaint + lPre2 + tail

			var streamBuf BoundedDiagBuffer
			streamBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, preML, ml2)
			if _, err := streamBuf.Write([]byte(filler + lTaint + lPre2)); err != nil {
				t.Fatalf("1i Write(prefix) failed: %v", err)
			}
			// Verify tryMaterializeCompletedLineLocked actually collapsed lTaint into lPre2.
			foundCollapsedTaint := false
			for _, ent := range streamBuf.rawLines {
				if ent.collapsedPrefixContrib && strings.Contains(ent.rawLine, taintStr) {
					foundCollapsedTaint = true
					break
				}
			}
			if !foundCollapsedTaint {
				t.Fatalf("1i expected tryMaterializeCompletedLineLocked to produce collapsedPrefixContrib entry containing lTaint")
			}
			streamBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, preML, ml2, taintStr)
			if _, err := streamBuf.Write([]byte(tail)); err != nil {
				t.Fatalf("1i Write(tail) failed: %v", err)
			}
			if streamBuf.truncated {
				t.Fatalf("1i streamBuf unexpectedly truncated before tail")
			}
			streamOut := streamBuf.String()

			var wholeBuf BoundedDiagBuffer
			wholeBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, preML, ml2, taintStr)
			if _, err := wholeBuf.Write([]byte(wholeInput)); err != nil {
				t.Fatalf("1i wholeBuf.Write failed: %v", err)
			}
			wholeOut := wholeBuf.String()

			forbidden := []string{
				"ADD_TAINT_26I", "OPEN_0", "END_0", "PRE_26I_1_", "PRE_26I_2_",
				"ML2_26I_START", "ML2_26I_END", "VAL_26I_PART1", "LEAK_26I_PART2", "LEAK_26I_NEXT",
			}
			checkNoForbidden(t, "1i/whole", wholeOut, forbidden...)
			checkNoForbidden(t, "1i/stream", streamOut, forbidden...)
			if !strings.Contains(streamOut, "vis3=1") {
				t.Fatalf("1i/stream missing vis3=1 in tail of %q", streamOut[max(0, len(streamOut)-256):])
			}
		})

		t.Run("1j_real_Write_ZERO_rotation_pure_streaming_tryMaterialize_cPrefTainted", func(t *testing.T) {
			pre1 := "PRE_26J_1_" + strings.Repeat("b", 280)
			pre2 := "PRE_26J_2_" + strings.Repeat("c", 280)
			preML := pre1 + "\n" + pre2
			ml2 := "ML2_26J_START\nML2_26J_END"
			taintML := `taint=TAINT_26J_0 msg="{\"k\":\"OPEN_0 END_0\" ` + pre1 + "\n" + pre2 + " vis2=1 ML2_26J_START\nML2_26J_END TAINT_26J_END"
			lTaint := "level=info " + `taint=TAINT_26J_0 msg="{\"k\":\"OPEN_0 END_0\" ` + pre1 + "\n"
			lPre2 := pre2 + " vis2=1 ML2_26J_START\n"
			tail := strings.Join([]string{
				`ML2_26J_END TAINT_26J_END vis3=1`,
				`k_26j=1 {\"client_secret\":\"VAL_26J_PART1" k=LEAK_26J_PART2 t=1`,
				`LEAK_26J_NEXT`,
			}, "\n") + "\n"

			fillerLine := "k=" + strings.Repeat("a", 97) + "\n"
			filler := strings.Repeat(fillerLine, 650) // 65,000 bytes

			var streamBuf BoundedDiagBuffer
			streamBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, preML, taintML, ml2)
			// Zero SetCredentialRedactions rotation after init: stream line by line.
			if _, err := streamBuf.Write([]byte(filler + lTaint + lPre2)); err != nil {
				t.Fatalf("1j Write(prefix) failed: %v", err)
			}
			foundCollapsedTaint := false
			for _, ent := range streamBuf.rawLines {
				if ent.collapsedPrefixContrib && strings.Contains(ent.rawLine, "TAINT_26J_0") {
					foundCollapsedTaint = true
					break
				}
			}
			if !foundCollapsedTaint {
				t.Fatalf("1j expected tryMaterializeCompletedLineLocked to collapse lTaint into lPre2")
			}
			if _, err := streamBuf.Write([]byte(tail)); err != nil {
				t.Fatalf("1j Write(tail) failed: %v", err)
			}
			if streamBuf.truncated {
				t.Fatalf("1j streamBuf unexpectedly truncated")
			}
			streamOut := streamBuf.String()

			var wholeBuf BoundedDiagBuffer
			wholeBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, preML, taintML, ml2)
			if _, err := wholeBuf.Write([]byte(lTaint + lPre2 + tail)); err != nil {
				t.Fatalf("1j wholeBuf.Write failed: %v", err)
			}
			wholeOut := wholeBuf.String()

			forbidden := []string{
				"TAINT_26J_0", "TAINT_26J_END", "OPEN_0", "END_0", "PRE_26J_1_", "PRE_26J_2_",
				"ML2_26J_START", "ML2_26J_END", "VAL_26J_PART1", "LEAK_26J_PART2", "LEAK_26J_NEXT",
			}
			checkNoForbidden(t, "1j/whole", wholeOut, forbidden...)
			checkNoForbidden(t, "1j/stream", streamOut, forbidden...)
			if !strings.Contains(streamOut, "vis3=1") {
				t.Fatalf("1j/stream missing vis3=1 in tail of %q", streamOut[max(0, len(streamOut)-256):])
			}
		})

		t.Run("1c_unit_cPrefTainted_lenQuoteBarriersRel_0_default_and_verifyTrimmed", func(t *testing.T) {
			t.Run("default_normal_rebuild", func(t *testing.T) {
				cPref := `vis0=1 msg="open_1c `
				l2 := cPref + `[REDACTED] vis_1c=1`
				l3 := `{\"client_secret\":\"VAL_26_1C" k=LEAK_26_1C t=1`
				l4 := `LEAK_26_1C_NEXT`
				retained := strings.Join([]string{l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: cPref + "ML_26_1C_A", collapsedIntoNext: true, collapsedPrefixContrib: true},
					{rawLine: "ML_26_1C_B", collapsedIntoNext: true},
					{
						rawLine:            `[REDACTED] vis_1c=1`,
						cleanLine:          l2,
						collapsedPrefixLen: len(cPref),
						overlapPreserved:   false,
						trimmedTail:        false,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
						quoteBarriersRel:   nil,
						cleanStart:         0,
						cleanEnd:           len(l2 + "\n"),
					},
					{rawLine: l3, cleanLine: l3, cleanStart: len(l2 + "\n"), cleanEnd: len(l2 + "\n" + l3 + "\n")},
					{rawLine: l4, cleanLine: l4, cleanStart: len(l2 + "\n" + l3 + "\n"), cleanEnd: len(retained)},
				}
				prepSec, mlSec := buildTestSecrets(cPref + "ML_26_1C_A\nML_26_1C_B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "1c/default", outStr, "ML_26_1C_A", "ML_26_1C_B", "VAL_26_1C", "LEAK_26_1C", "LEAK_26_1C_NEXT")
				markerPos := len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("1c/default expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
				}
			})

			t.Run("crossChain_full_line_verifyTrimmed", func(t *testing.T) {
				cPref := `vis0=1 msg="open_1c2 `
				l2 := cPref + `SEC_26_1C2`
				l3 := `NEXT_26_1C2 vis1=1`
				l4 := `{\"client_secret\":\"VAL_26_1C2" k=LEAK_26_1C2 t=1`
				l5 := `LEAK_26_1C2_NEXT`
				retained := strings.Join([]string{l2, l3, l4, l5}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: cPref + "ML_26_1C2_A", collapsedIntoNext: true, collapsedPrefixContrib: true},
					{rawLine: "ML_26_1C2_B", collapsedIntoNext: true},
					{
						rawLine:            `SEC_26_1C2`,
						cleanLine:          l2,
						collapsedPrefixLen: len(cPref),
						overlapPreserved:   false,
						trimmedTail:        false,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
						quoteBarriersRel:   nil,
						cleanStart:         0,
						cleanEnd:           len(l2 + "\n"),
					},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
					{rawLine: l5, cleanLine: l5},
				}
				prepSec, mlSec := buildTestSecrets(cPref+"ML_26_1C2_A\nML_26_1C2_B", "SEC_26_1C2\nNEXT_26_1C2")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "1c/crossChain", outStr, "ML_26_1C2_A", "ML_26_1C2_B", "SEC_26_1C2", "NEXT_26_1C2", "VAL_26_1C2", "LEAK_26_1C2", "LEAK_26_1C2_NEXT")
				markerPos := len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("1c/crossChain expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
				}
			})
		})

		t.Run("2_verifyTrimmedFullLineChainState_untrimmed_allowFreshRecord_parity", func(t *testing.T) {
			cPref := `vis0=1 `
			l0 := `vis_prev=1 msg="ML_PRE_27_P2`
			l1Raw := `ML_MID_27_P2 ML_CH_27_P2`
			l2Line := "INFO\tk=\"SEC_27_P2"
			l3 := "NEXT_27_P2 vis_tail=1"
			l4 := `vis4=1 {\"client_secret\":\"VAL_27_P2" k=LEAK_27_P2 t=1`
			l5 := `LEAK_27_P2_NEXT`
			retained := strings.Join([]string{l0, cPref + l2Line, l3, l4, l5}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
				{rawLine: l1Raw, collapsedIntoNext: true, collapsedPrefixContrib: true},
				{
					rawLine:            l2Line,
					cleanLine:          cPref + l2Line,
					collapsedPrefixLen: len(cPref),
					overlapPreserved:   false,
					trimmedTail:        false,
					pendQuote:          diagOpenQuoteNone,
					pendLogfmt:         false,
					quoteBarriersRel:   nil,
				},
				{rawLine: l3, cleanLine: l3},
				{rawLine: l4, cleanLine: l4},
				{rawLine: l5, cleanLine: l5},
			}
			prepSec, mlSec := buildTestSecrets("ML_PRE_27_P2\nML_MID_27_P2", "ML_CH_27_P2\n"+l2Line+"\nNEXT_27_P2")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "2_verifyTrimmed", outStr,
				"ML_PRE_27_P2", "ML_MID_27_P2", "ML_CH_27_P2", "SEC_27_P2", "NEXT_27_P2",
				"VAL_27_P2", "LEAK_27_P2", "LEAK_27_P2_NEXT",
			)
			wantPos := len("vis_prev=1 msg=\"[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, wantPos, true) || !hasKnownBarrier(rebuiltBarriers, wantPos, false) {
				t.Fatalf("2_verifyTrimmed expected known closed barrier (quoted=false) at %d via allowFreshRecord=!trimmedTail, got %+v (out=%q)", wantPos, rebuiltBarriers, outStr)
			}
		})
	})

	t.Run("i177_s28_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in %q", label, tok, out)
				}
			}
		}

		t.Run("1_cPrefUntrusted_prefixBarriers_unknown_preserved", func(t *testing.T) {
			t.Run("a_real_Write_prefixBarrier_unknown_preserved_after_rotation", func(t *testing.T) {
				fillerLine := "k=" + strings.Repeat("a", 97) + "\n"
				filler := strings.Repeat(fillerLine, 648) // 64,800 bytes
				ml1 := "ML_28_1A_1_START\nML_28_1A_1_END"
				ml2 := "ML_28_1A_2_START\nML_28_1A_2_END"
				ml3 := "ML_28_1A_3_START\nML_28_1A_3_END"
				mlPreStart := "ML_28_1A_PRE_START_" + strings.Repeat("p", 12)
				mlPre := mlPreStart + "\nML_28_1A_PRE_END"
				mlTrig1Start := "ML_28_1A_TRIG1_START_" + strings.Repeat("t", 460)
				mlTrig1End := "ML_28_1A_TRIG1_END_" + strings.Repeat("t", 90)
				mlTrig1 := mlTrig1Start + "\n" + mlTrig1End
				mlTrig2Start := "ML_28_1A_TRIG2_START_" + strings.Repeat("u", 480)
				mlTrig2End := "ML_28_1A_TRIG2_END_" + strings.Repeat("u", 160)
				mlTrig2 := mlTrig2Start + "\n" + mlTrig2End
				secCPref := "vis1=1 SEC_28_1A"
				l0 := "ML_28_1A_1_START\n"
				l1 := "ML_28_1A_1_END ML_28_1A_2_START\n"
				l2 := "ML_28_1A_2_END ML_28_1A_3_START\n"
				l3 := "ML_28_1A_3_END " + secCPref + " " + mlPreStart + "\n"
				l4 := "ML_28_1A_PRE_END vis2=1\n"
				t1a := mlTrig1Start + "\n"
				t1b := mlTrig1End + "\n"
				t2a := mlTrig2Start + "\n"
				t2b := mlTrig2End + "\n"
				l5 := `vis4=1 {\"client_secret\":\"VAL_28_1A" k=LEAK_28_1A t=1` + "\n"
				l6 := "LEAK_28_1A_NEXT\n"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1, ml2, mlTrig1)
				if _, err := buf.Write([]byte(filler + l0 + l1 + l2 + l3 + l4 + t1a + t1b)); err != nil {
					t.Fatalf("1a Write(phase1) failed: %v", err)
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1, ml2, mlTrig1, ml3, mlPre, mlTrig2)
				if _, err := buf.Write([]byte(t2a + t2b)); err != nil {
					t.Fatalf("1a Write(phase2) failed: %v", err)
				}
				var collapsedUnknownEnt *diagRawLineEntry
				for i := range buf.rawLines {
					ent := &buf.rawLines[i]
					if ent.collapsedPrefixLen > 0 && strings.Contains(ent.cleanLine[:ent.collapsedPrefixLen], secCPref) && len(ent.quoteBarriersRel) > 0 {
						collapsedUnknownEnt = ent
						break
					}
				}
				if collapsedUnknownEnt == nil {
					t.Fatalf("1a expected materialized collapsedPrefixLen with unknown prefixBarrier, rawLines=%d retained=%d truncated=%v", len(buf.rawLines), buf.retained.Len(), buf.truncated)
				}
				hasUnknownPrefBefore := false
				for _, br := range collapsedUnknownEnt.quoteBarriersRel {
					if br.pos <= collapsedUnknownEnt.collapsedPrefixLen && !br.enterLogfmtKnown {
						hasUnknownPrefBefore = true
						break
					}
				}
				if !hasUnknownPrefBefore {
					t.Fatalf("1a expected unknown barrier strictly inside cPref before rotation, got barriers=%+v cPrefLen=%d", collapsedUnknownEnt.quoteBarriersRel, collapsedUnknownEnt.collapsedPrefixLen)
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1, ml2, mlTrig1, ml3, mlPre, mlTrig2, secCPref)
				if _, err := buf.Write([]byte(l5 + l6)); err != nil {
					t.Fatalf("1a Write(tail) failed: %v", err)
				}
				if buf.truncated {
					t.Fatalf("1a buf unexpectedly truncated")
				}
				out := buf.String()
				checkNoForbidden(t, "1a/real_Write", out,
					"ML_28_1A_1_START", "ML_28_1A_1_END",
					"ML_28_1A_2_START", "ML_28_1A_2_END", "SEC_28_1A",
					"ML_28_1A_PRE_START", "ML_28_1A_PRE_END",
					"ML_28_1A_3_START", "ML_28_1A_3_END",
					"ML_28_1A_TRIG1_START", "ML_28_1A_TRIG1_END",
					"ML_28_1A_TRIG2_START", "ML_28_1A_TRIG2_END",
					"VAL_28_1A", "LEAK_28_1A", "LEAK_28_1A_NEXT",
				)
				buf.mu.Lock()
				_, _, _, _, rebuiltBarriers, _, _, _ := sanitizeSegmentWithMultilineRecoveryDetailed(
					buf.retained.String(), 0, buf.retained.Len(), slices.Clone(buf.rawLines), false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					slices.Clone(buf.quoteBarriers), slices.Clone(buf.retainedMeta),
					buf.preparedSecrets, buf.multilineSecrets, buf.redactedExporterForms,
				)
				buf.mu.Unlock()
				if !slices.ContainsFunc(rebuiltBarriers, func(br diagQuoteBarrier) bool { return !br.enterLogfmtKnown }) {
					t.Fatalf("1a/real_Write expected explicit unknown barrier preserved after cPrefTainted rotation, got %+v", rebuiltBarriers)
				}
				if !strings.Contains(out, "vis2=1") {
					t.Fatalf("1a/real_Write missing %q in tail of %q", "vis2=1", out[max(0, len(out)-256):])
				}
			})

			t.Run("b_unit_prefixBarrier_unknown_not_upgraded_to_known_closed", func(t *testing.T) {
				cPref := "[REDACTED] vis1=1 "
				lPrev := cPref + "PRE_28_1B_A"
				lCur := "PRE_28_1B_B vis2=1"
				lTail := `vis3=1 {\"client_secret\":\"VAL_28_1B" k=LEAK_28_1B t=1`
				lNext := "LEAK_28_1B_NEXT"
				retained := strings.Join([]string{cPref + lCur, lTail, lNext}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: lPrev, collapsedIntoNext: true, collapsedPrefixContrib: true},
					{
						rawLine:            lCur,
						cleanLine:          cPref + lCur,
						collapsedPrefixLen: len(cPref),
						pendQuote:          diagOpenQuoteNone,
						pendLogfmt:         false,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len("[REDACTED]"), enterLogfmtKnown: false},
						},
						cleanStart: 0,
						cleanEnd:   len(cPref+lCur) + 1,
					},
					{rawLine: lTail, cleanLine: lTail},
					{rawLine: lNext, cleanLine: lNext},
				}
				prepSec, mlSec := buildTestSecrets("vis1=1", "PRE_28_1B_A\nPRE_28_1B_B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "1b/unit", outStr, "vis1=1", "PRE_28_1B_A", "PRE_28_1B_B", "VAL_28_1B", "LEAK_28_1B", "LEAK_28_1B_NEXT")
				markerPos := len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("1b/unit expected explicit unknown prefixBarrier to keep fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
				}
			})
		})

		t.Run("2_crossChainLeadKnown_all_continuations_and_stale_relBr_guard", func(t *testing.T) {
			t.Run("a_real_Write_overlapPreserved_after_unknown_crossChain_fails_closed", func(t *testing.T) {
				fillerLine := "k=" + strings.Repeat("a", 97) + "\n"
				filler := strings.Repeat(fillerLine, 650) // 65,000 bytes
				ml1 := "ML_28_2A_1_START\n" + `ML_28_2A_1_END"`
				ml2 := "ML_28_2A_2_START\nML_28_2A_2_END"
				mlTrigStart := "ML_28_2A_TRIG_START_" + strings.Repeat("p", 370)
				mlTrig := mlTrigStart + "\nML_28_2A_TRIG_END"
				ml3 := "ML_28_2A_3_START\nML_28_2A_3_END"
				l0 := `vis0=1 msg="ML_28_2A_1_START` + "\n"
				l1 := `ML_28_2A_1_END"Bearer tok_28_2a ML_28_2A_2_START` + "\n"
				l2 := "ML_28_2A_2_END ML_28_2A_3_START\n"
				l3 := "ML_28_2A_3_END tail_28_2a=1\n"
				l4 := mlTrigStart + "\n"
				l5 := "ML_28_2A_TRIG_END\n"
				l6 := `vis4=1 {\"client_secret\":\"VAL_28_2A" k=LEAK_28_2A t=1` + "\n"
				l7 := "LEAK_28_2A_NEXT\n"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1, ml2, mlTrig)
				if _, err := buf.Write([]byte(filler + l0 + l1 + l2 + l3 + l4 + l5)); err != nil {
					t.Fatalf("2a Write(prefix) failed: %v", err)
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1, ml2, mlTrig, ml3)
				if _, err := buf.Write([]byte(l6 + l7)); err != nil {
					t.Fatalf("2a Write(tail) failed: %v", err)
				}
				if buf.truncated {
					t.Fatalf("2a buf unexpectedly truncated")
				}
				var foundOverlap bool
				buf.mu.Lock()
				for _, ent := range buf.rawLines {
					if ent.overlapPreserved && strings.Contains(ent.rawLine, "ML_28_2A_3_END") {
						foundOverlap = true
						break
					}
				}
				retainedStr := buf.retained.String()
				rawLinesCopy := slices.Clone(buf.rawLines)
				quoteBarriersCopy := slices.Clone(buf.quoteBarriers)
				retainedMetaCopy := slices.Clone(buf.retainedMeta)
				prepCopy := buf.preparedSecrets
				mlCopy := buf.multilineSecrets
				expCopy := buf.redactedExporterForms
				buf.mu.Unlock()
				if !foundOverlap {
					t.Fatalf("2a expected tryMaterializeCompletedLineLocked to set overlapPreserved=true on ML_28_2A_3_END")
				}
				outStr, _, _, _, rebuiltBarriers, _, _, _ := sanitizeSegmentWithMultilineRecoveryDetailed(
					retainedStr, 0, len(retainedStr), rawLinesCopy, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					quoteBarriersCopy, retainedMetaCopy, prepCopy, mlCopy, expCopy,
				)
				checkNoForbidden(t, "2a/overlapPreserved", outStr,
					"ML_28_2A_1_START", "ML_28_2A_1_END", "tok_28_2a",
					"ML_28_2A_2_START", "ML_28_2A_2_END", "ML_28_2A_3_START", "ML_28_2A_3_END",
					"VAL_28_2A", "LEAK_28_2A", "LEAK_28_2A_NEXT",
				)
				tailIdx := strings.Index(outStr, "tail_28_2a=1")
				if tailIdx <= 0 {
					t.Fatalf("2a missing tail_28_2a=1 in %q", outStr[max(0, len(outStr)-256):])
				}
				barrierPos := tailIdx - 1
				if hasKnownBarrier(rebuiltBarriers, barrierPos, true) || hasKnownBarrier(rebuiltBarriers, barrierPos, false) || !hasUnknownBarrier(rebuiltBarriers, barrierPos) {
					t.Fatalf("2a/overlapPreserved expected fail-closed unknown barrier at %d, got %+v", barrierPos, rebuiltBarriers)
				}
			})

			t.Run("b_trimmedTail_and_overlapPreserved_stale_relBr_does_not_overwrite_unknown", func(t *testing.T) {
				for _, isOverlap := range []bool{false, true} {
					name := "trimmedTail"
					if isOverlap {
						name = "overlapPreserved"
					}
					t.Run(name, func(t *testing.T) {
						l0 := `vis0=1 msg="ML1_28_2B_START`
						l1 := `ML1_28_2B_END" k1="OPEN_28_2B Bearer tok_28_2b ML2_28_2B_START`
						l2Raw := `ML2_28_2B_END vis2=1`
						l2Clean := `[REDACTED] vis2=1`
						l3 := `vis3=1 {\"client_secret\":\"VAL_28_2B" k=LEAK_28_2B t=1`
						l4 := `LEAK_28_2B_NEXT`
						retained := strings.Join([]string{l0, l1, l2Clean, l3, l4}, "\n") + "\n"
						segLines := []diagRawLineEntry{
							{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
							{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true, exitQuote: diagOpenQuotePlain},
							{
								rawLine:          l2Raw,
								cleanLine:        l2Clean,
								trimmedTail:      !isOverlap,
								overlapPreserved: isOverlap,
								pendQuote:        diagOpenQuoteNone,
								pendLogfmt:       false,
								quoteBarriersRel: []diagQuoteBarrier{
									{pos: len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
								},
							},
							{rawLine: l3, cleanLine: l3},
							{rawLine: l4, cleanLine: l4},
						}
						prepSec, mlSec := buildTestSecrets("ML1_28_2B_START\n"+`ML1_28_2B_END"`, "ML2_28_2B_START\nML2_28_2B_END")
						outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
							retained, 0, len(retained), segLines, false,
							false, "", "", false, false, false, diagOpenQuoteNone, false, false,
							nil, nil, prepSec, mlSec, nil,
						)
						checkNoForbidden(t, "2b/"+name, outStr,
							"ML1_28_2B_START", "ML1_28_2B_END", "tok_28_2b",
							"ML2_28_2B_START", "ML2_28_2B_END", "VAL_28_2B", "LEAK_28_2B", "LEAK_28_2B_NEXT",
						)
						vis2Idx := strings.Index(outStr, "vis2=1")
						if vis2Idx <= 0 {
							t.Fatalf("2b/%s missing vis2=1 in %q", name, outStr)
						}
						barrierPos := vis2Idx - 1
						if hasKnownBarrier(rebuiltBarriers, barrierPos, true) || hasKnownBarrier(rebuiltBarriers, barrierPos, false) || !hasUnknownBarrier(rebuiltBarriers, barrierPos) {
							t.Fatalf("2b/%s expected stale relBr NOT to overwrite unknown barrier at %d, got %+v (out=%q)", name, barrierPos, rebuiltBarriers, outStr)
						}
					})
				}
			})

			t.Run("c_suppressed_predecessor_crossing_without_visible_crossChain", func(t *testing.T) {
				l0 := "level=info msg=\"OPEN_28_2C"
				l1 := "PEM_BODY_28_2C"
				l2 := "ML_28_2C_END vis2=1"
				l3 := `vis3=1 {\"client_secret\":\"VAL_28_2C" k=LEAK_28_2C t=1`
				l4 := "LEAK_28_2C_NEXT"
				retained := strings.Join([]string{l0, l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
					{rawLine: l1, suppress: true, inPEM: true, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{rawLine: l2, cleanLine: l2, pendQuote: diagOpenQuoteNone, pendLogfmt: false},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets("PEM_BODY_28_2C\nML_28_2C_END")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "2c/suppressed", outStr, "PEM_BODY_28_2C", "ML_28_2C_END", "VAL_28_2C", "LEAK_28_2C", "LEAK_28_2C_NEXT")
				vis2Idx := strings.Index(outStr, "vis2=1")
				if vis2Idx <= 0 {
					t.Fatalf("2c/suppressed missing vis2=1 in %q", outStr)
				}
				barrierPos := vis2Idx - 1
				if hasKnownBarrier(rebuiltBarriers, barrierPos, true) || hasKnownBarrier(rebuiltBarriers, barrierPos, false) || !hasUnknownBarrier(rebuiltBarriers, barrierPos) {
					t.Fatalf("2c/suppressed expected fail-closed unknown barrier at %d after suppressed crossing line, got %+v (out=%q)", barrierPos, rebuiltBarriers, outStr)
				}
			})
		})

		t.Run("3_unknownCollapsedLead_computeLeadingRedactionBarrierState_and_segEntryInLogfmt", func(t *testing.T) {
			t.Run("a_full_line_ML2_END_fails_closed_via_computeLeadingRedactionBarrierState", func(t *testing.T) {
				l0 := `vis0=1 msg="ML1_28_3A_START`
				l1 := `ML1_28_3A_END"Bearer tok_28_3a ML2_28_3A_START`
				l2 := `ML2_28_3A_END`
				l3 := `vis3=1 {\"client_secret\":\"VAL_28_3A" k=LEAK_28_3A t=1`
				l4 := `LEAK_28_3A_NEXT`
				retained := strings.Join([]string{l0, l1, l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
					{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{rawLine: l2, cleanLine: l2},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets("ML1_28_3A_START\n"+`ML1_28_3A_END"`, "ML2_28_3A_START\nML2_28_3A_END")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "3a/full_line", outStr,
					"ML1_28_3A_START", "ML1_28_3A_END", "tok_28_3a",
					"ML2_28_3A_START", "ML2_28_3A_END", "VAL_28_3A", "LEAK_28_3A", "LEAK_28_3A_NEXT",
				)
				vis3Idx := strings.Index(outStr, "vis3=1")
				if vis3Idx <= 0 {
					t.Fatalf("3a/full_line missing vis3=1 in %q", outStr)
				}
				if hasKnownBarrier(rebuiltBarriers, vis3Idx, true) || hasKnownBarrier(rebuiltBarriers, vis3Idx, false) || !hasUnknownBarrier(rebuiltBarriers, vis3Idx) {
					t.Fatalf("3a/full_line expected fail-closed unknown barrier at %d (before vis3=1), got %+v (out=%q)", vis3Idx, rebuiltBarriers, outStr)
				}
			})

			t.Run("b_full_line_REDACTED_PRIVATE_KEY_unknownCollapsedLead_fails_closed", func(t *testing.T) {
				l0 := `vis0=1 msg="ML1_28_3PK_START`
				l1 := `ML1_28_3PK_END"Bearer tok_28_3pk ML2_28_3PK_START`
				l2 := "-----BEGIN PRIVATE KEY-----"
				l3 := `vis3=1 {\"client_secret\":\"VAL_28_3PK" k=LEAK_28_3PK t=1`
				l4 := "LEAK_28_3PK_NEXT"
				retained := strings.Join([]string{l0, l1, l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
					{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{rawLine: l2, cleanLine: "[REDACTED_PRIVATE_KEY]", inPEM: false},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets(
					"ML1_28_3PK_START\n"+`ML1_28_3PK_END"`,
					"ML2_28_3PK_START\n-----BEGIN PRIVATE KEY-----",
				)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "3b/pem_pk", outStr,
					"ML1_28_3PK_START", "ML1_28_3PK_END", "tok_28_3pk",
					"ML2_28_3PK_START", "VAL_28_3PK", "LEAK_28_3PK", "LEAK_28_3PK_NEXT",
				)
				vis3Idx := strings.Index(outStr, "vis3=1")
				if vis3Idx <= 0 {
					t.Fatalf("3b/pem_pk missing vis3=1 in %q", outStr)
				}
				if hasKnownBarrier(rebuiltBarriers, vis3Idx, true) || hasKnownBarrier(rebuiltBarriers, vis3Idx, false) || !hasUnknownBarrier(rebuiltBarriers, vis3Idx) {
					t.Fatalf("3b/pem_pk expected fail-closed unknown barrier at %d after full-line PEM marker, got %+v (out=%q)", vis3Idx, rebuiltBarriers, outStr)
				}
			})

			t.Run("c_segEntryInLogfmt_true_and_pendLogfmt_true_pendQuote_none_fails_closed", func(t *testing.T) {
				for _, tc := range []struct {
					name           string
					segEntryLogfmt bool
					l1PendLogfmt   bool
				}{
					{name: "segEntryInLogfmt", segEntryLogfmt: true, l1PendLogfmt: false},
					{name: "pendLogfmt", segEntryLogfmt: false, l1PendLogfmt: true},
				} {
					t.Run(tc.name, func(t *testing.T) {
						l0 := "vis_0=1 ML_28_3C_A"
						l1 := "ML_28_3C_B"
						l2 := `k_28_3c=1 {\"client_secret\":\"VAL_28_3C" k=LEAK_28_3C t=1`
						l3 := "LEAK_28_3C_NEXT"
						retained := strings.Join([]string{l0, l1, l2, l3}, "\n") + "\n"
						segLines := []diagRawLineEntry{
							{rawLine: l0, cleanLine: l0, fromRetained: true},
							{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuoteNone, pendLogfmt: tc.l1PendLogfmt},
							{rawLine: l2, cleanLine: l2},
							{rawLine: l3, cleanLine: l3},
						}
						prepSec, mlSec := buildTestSecrets("ML_28_3C_A\nML_28_3C_B")
						outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
							retained, 0, len(retained), segLines, tc.segEntryLogfmt,
							false, "", "", false, false, false, diagOpenQuoteNone, false, false,
							nil, nil, prepSec, mlSec, nil,
						)
						checkNoForbidden(t, "3c/"+tc.name, outStr, "ML_28_3C_A", "ML_28_3C_B", "VAL_28_3C", "LEAK_28_3C", "LEAK_28_3C_NEXT")
						kIdx := strings.Index(outStr, "k_28_3c=1")
						if kIdx <= 0 {
							t.Fatalf("3c/%s missing k_28_3c=1 in %q", tc.name, outStr)
						}
						if hasKnownBarrier(rebuiltBarriers, kIdx, true) || hasKnownBarrier(rebuiltBarriers, kIdx, false) || !hasUnknownBarrier(rebuiltBarriers, kIdx) {
							t.Fatalf("3c/%s expected fail-closed unknown barrier at %d, got %+v (out=%q)", tc.name, kIdx, rebuiltBarriers, outStr)
						}
					})
				}
			})
		})

		t.Run("4_post_eviction_hasCPrefSecret_without_contributor_j", func(t *testing.T) {
			t.Run("unit_rawLines0_collapsedPrefixLen_no_contributor", func(t *testing.T) {
				secCPref := `taint=TAINT_28_4 msg="OPEN_28_4`
				cPref := "vis=1 " + secCPref + " "
				lRaw := "vis2=1"
				lTail := `vis3=1 {\"client_secret\":\"VAL_28_4" k=LEAK_28_4 t=1`
				lNext := "LEAK_28_4_NEXT"
				retained := strings.Join([]string{cPref + lRaw, lTail, lNext}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{
						rawLine:            lRaw,
						cleanLine:          cPref + lRaw,
						collapsedPrefixLen: len(cPref),
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
						cleanStart:         0,
						cleanEnd:           len(cPref+lRaw) + 1,
					},
					{rawLine: lTail, cleanLine: lTail, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{rawLine: lNext, cleanLine: lNext, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
				}
				prepSec, mlSec := buildTestSecrets(secCPref)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "4/unit", outStr, "TAINT_28_4", "OPEN_28_4", "VAL_28_4", "LEAK_28_4", "LEAK_28_4_NEXT")
				markerPos := len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("4/unit expected fail-closed unknown barrier at %d without contributor j, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
				}
			})

			t.Run("real_Write_evicted_contributor_retains_cPrefTainted", func(t *testing.T) {
				secCPref := `taint=TAINT_28_4R msg="OPEN_28_4R`
				ml1 := "ML_PRE_28_4R_1_" + strings.Repeat("b", 1345)
				ml2 := "ML_PRE_28_4R_2_" + strings.Repeat("c", 1375)
				mlPre := ml1 + "\n" + ml2
				mlAft1 := "ML_AFT_28_4R_1_" + strings.Repeat("z", 2184) // 2,200 with \n
				mlAft2 := "ML_AFT_28_4R_2_" + strings.Repeat("w", 684)  // 700 with \n -> 2,900/pair
				mlAfter := mlAft1 + "\n" + mlAft2
				lContrib := "vis=1 " + secCPref + " " + ml1 + "\n" // ~1,400 bytes
				lCur := ml2 + " vis2=1\n"                          // ~1,400 bytes
				padLine := "k=" + strings.Repeat("d", 97) + "\n"   // 100 bytes
				afterChunk := strings.Repeat(mlAft1+"\n"+mlAft2+"\n", 22)

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlPre, mlAfter)
				if _, err := buf.Write([]byte(strings.Repeat(padLine, 628) + lContrib + lCur + afterChunk)); err != nil {
					t.Fatalf("4/real Write(collapse+evict) failed: %v", err)
				}
				if buf.truncated {
					t.Fatalf("4/real unexpected truncation: retained=%d rawBytes=%d", buf.retained.Len(), buf.rawBytes)
				}
				var hasCurCPref bool
				var foundContrib bool
				buf.mu.Lock()
				for _, ent := range buf.rawLines {
					if ent.collapsedIntoNext && strings.Contains(ent.rawLine, "TAINT_28_4R") {
						foundContrib = true
					}
				}
				if len(buf.rawLines) > 0 && buf.rawLines[0].collapsedPrefixLen > 0 && !buf.rawLines[0].fromRetained && strings.Contains(buf.rawLines[0].cleanLine[:buf.rawLines[0].collapsedPrefixLen], "TAINT_28_4R") {
					hasCurCPref = true
				}
				buf.mu.Unlock()
				if foundContrib || !hasCurCPref {
					t.Fatalf("4/real expected contributor evicted leaving rawLines[0].collapsedPrefixLen>0 (foundContrib=%v hasCur=%v rawLines=%d)", foundContrib, hasCurCPref, len(buf.rawLines))
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlPre, mlAfter, secCPref)
				if _, err := buf.Write([]byte(`vis3=1 {\"client_secret\":\"VAL_28_4R" k=LEAK_28_4R t=1` + "\nLEAK_28_4R_NEXT\n")); err != nil {
					t.Fatalf("4/real Write(tail) failed: %v", err)
				}
				out := buf.String()
				checkNoForbidden(t, "4/real", out, "TAINT_28_4R", "OPEN_28_4R", "VAL_28_4R", "LEAK_28_4R", "LEAK_28_4R_NEXT")
			})
		})

		t.Run("5_quoteBarrierAfter_fails_closed_on_cPrefUntrusted_and_unknownCollapsedLead", func(t *testing.T) {
			t.Run("a_cPrefUntrusted", func(t *testing.T) {
				cPref := "vis=0 "
				l0 := cPref + "PRE_28_5A vis1=1"
				l1 := `vis2=1 {\"client_secret\":\"VAL_28_5A" k=LEAK_28_5A t=1`
				l2 := "LEAK_28_5A_NEXT"
				retained := strings.Join([]string{l0, l1, l2}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: "COL_28_5A_1", collapsedIntoNext: true, collapsedPrefixContrib: true},
					{rawLine: "COL_28_5A_2", collapsedIntoNext: true},
					{
						rawLine:            "PRE_28_5A vis1=1",
						cleanLine:          l0,
						collapsedPrefixLen: len(cPref),
						pendQuote:          diagOpenQuoteNone,
						pendLogfmt:         true,
						trimmedTail:        true,
						quoteBarrierAfter:  true,
						quoteBarrierKnown:  true,
						quoteBarrierLogfmt: true,
						cleanStart:         0,
						cleanEnd:           len(l0) + 1,
					},
					{rawLine: l1, cleanLine: l1},
					{rawLine: l2, cleanLine: l2},
				}
				prepSec, mlSec := buildTestSecrets("COL_28_5A_1\nCOL_28_5A_2")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "5a/quoteBarrierAfter", outStr, "VAL_28_5A", "LEAK_28_5A", "LEAK_28_5A_NEXT")
				vis2Idx := strings.Index(outStr, "vis2=1")
				if vis2Idx <= 0 {
					t.Fatalf("5a/quoteBarrierAfter missing vis2=1 in %q", outStr)
				}
				if hasKnownBarrier(rebuiltBarriers, vis2Idx, true) || hasKnownBarrier(rebuiltBarriers, vis2Idx, false) || !hasUnknownBarrier(rebuiltBarriers, vis2Idx) {
					t.Fatalf("5a/quoteBarrierAfter expected fail-closed unknown barrier at %d, got %+v (out=%q)", vis2Idx, rebuiltBarriers, outStr)
				}
			})

			t.Run("b_unknownCollapsedLead", func(t *testing.T) {
				l0 := `vis0=1 msg="ML1_28_5B_START`
				l1 := `ML1_28_5B_END"Bearer tok_28_5b ML2_28_5B_START`
				l2 := "ML2_28_5B_END"
				l3 := `vis3=1 {\"client_secret\":\"VAL_28_5B" k=LEAK_28_5B t=1`
				l4 := "LEAK_28_5B_NEXT"
				retained := strings.Join([]string{l0, l1, l2, l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
					{rawLine: l1, cleanLine: l1, pendQuote: diagOpenQuotePlain, pendLogfmt: true},
					{rawLine: l2, cleanLine: l2, quoteBarrierAfter: true, quoteBarrierKnown: true, quoteBarrierLogfmt: true},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets("ML1_28_5B_START\n"+`ML1_28_5B_END"`, "ML2_28_5B_START\nML2_28_5B_END")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "5b/quoteBarrierAfter", outStr, "ML1_28_5B_START", "ML1_28_5B_END", "tok_28_5b", "ML2_28_5B_START", "ML2_28_5B_END", "VAL_28_5B", "LEAK_28_5B", "LEAK_28_5B_NEXT")
				vis3Idx := strings.Index(outStr, "vis3=1")
				if vis3Idx <= 0 {
					t.Fatalf("5b/quoteBarrierAfter missing vis3=1 in %q", outStr)
				}
				if hasKnownBarrier(rebuiltBarriers, vis3Idx, true) || hasKnownBarrier(rebuiltBarriers, vis3Idx, false) || !hasUnknownBarrier(rebuiltBarriers, vis3Idx) {
					t.Fatalf("5b/quoteBarrierAfter expected fail-closed unknown barrier at %d, got %+v (out=%q)", vis3Idx, rebuiltBarriers, outStr)
				}
			})
		})
	})

	t.Run("i177_s29_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in %q", label, tok, out)
				}
			}
		}

		t.Run("1_untracked_retainedRaw_gaps_not_dropped_on_multiline_rotation", func(t *testing.T) {
			t.Run("a_real_Write_rotate_to_empty_multiline_preserves_trailing_lines", func(t *testing.T) {
				fillerLine := "k=" + strings.Repeat("a", 97) + "\n"
				filler := strings.Repeat(fillerLine, 648) // 64,800 bytes
				mlPre1 := "ML_PRE_29_1A_1_" + strings.Repeat("b", 360)
				mlPre2 := "ML_PRE_29_1A_2_" + strings.Repeat("c", 360)
				mlPre := mlPre1 + "\n" + mlPre2
				lContrib := "level=info tok=SEC_29_1A " + mlPre1 + "\n"
				lCur := mlPre2 + " vis_29_1a=1\n"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlPre)
				if _, err := buf.Write([]byte(filler + lContrib + lCur)); err != nil {
					t.Fatalf("1a Write(phase1) failed: %v", err)
				}
				if buf.truncated {
					t.Fatalf("1a unexpected truncation after phase1: retained=%d", buf.retained.Len())
				}
				var hasCPref bool
				buf.mu.Lock()
				for _, ent := range buf.rawLines {
					if !ent.suppress && !ent.collapsedIntoNext && ent.collapsedPrefixLen > 0 &&
						strings.Contains(ent.cleanLine[:ent.collapsedPrefixLen], "SEC_29_1A") {
						hasCPref = true
						break
					}
				}
				buf.mu.Unlock()
				if !hasCPref {
					t.Fatalf("1a expected materialized collapsedPrefixLen containing SEC_29_1A before rotation")
				}

				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "SEC_29_1A")
				if _, err := buf.Write([]byte("AFTER_SINGLE_KEEP=ok_29_1a\nAFTER_SINGLE_2=ok_29_1a_line2\n")); err != nil {
					t.Fatalf("1a Write(after) failed: %v", err)
				}
				if buf.truncated {
					t.Fatalf("1a unexpected truncation after empty-multiline write: retained=%d", buf.retained.Len())
				}
				out := buf.String()
				checkNoForbidden(t, "1a", out, "SEC_29_1A", "ML_PRE_29_1A_1_", "ML_PRE_29_1A_2_")
				for _, vis := range []string{"vis_29_1a=1", "AFTER_SINGLE_KEEP=ok_29_1a", "AFTER_SINGLE_2=ok_29_1a_line2"} {
					if !strings.Contains(out, vis) {
						t.Fatalf("1a expected non-secret diagnostic %q preserved after empty-multiline rotation (outLen=%d, tail=%q)", vis, len(out), out[max(0, len(out)-256):])
					}
				}
			})

			t.Run("b_real_Write_rotate_empty_then_readd_multiline_preserves_interior_and_trailing_gaps", func(t *testing.T) {
				fillerLine := "k=" + strings.Repeat("a", 97) + "\n"
				filler := strings.Repeat(fillerLine, 648) // 64,800 bytes
				mlPre1 := "ML_PRE_29_1B_1_" + strings.Repeat("b", 360)
				mlPre2 := "ML_PRE_29_1B_2_" + strings.Repeat("c", 360)
				mlPre := mlPre1 + "\n" + mlPre2
				lContrib := "level=info tok=SEC_29_1B " + mlPre1 + "\n"
				lCur := mlPre2 + " vis_29_1b=1\n"

				mlAft1 := "ML_29_1B_AFTER_A_" + strings.Repeat("x", 430)
				mlAft2 := "ML_29_1B_AFTER_B_" + strings.Repeat("y", 230)
				mlAfter := mlAft1 + "\n" + mlAft2

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlPre)
				if _, err := buf.Write([]byte(filler + lContrib + lCur)); err != nil {
					t.Fatalf("1b Write(phase1) failed: %v", err)
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "SEC_29_1B")
				if _, err := buf.Write([]byte("MIDDLE_DIAG_29_1B=important\nBearer tok_mid_29_1b\n")); err != nil {
					t.Fatalf("1b Write(middle) failed: %v", err)
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "SEC_29_1B", mlAfter)
				if _, err := buf.Write([]byte(mlAft1 + "\n" + mlAft2 + "\nAFTER_29_1B=done\n")); err != nil {
					t.Fatalf("1b Write(after_ml) failed: %v", err)
				}
				if buf.truncated {
					t.Fatalf("1b unexpected truncation: retained=%d", buf.retained.Len())
				}
				out := buf.String()
				checkNoForbidden(t, "1b", out, "SEC_29_1B", "ML_PRE_29_1B_1_", "ML_PRE_29_1B_2_", "tok_mid_29_1b", "ML_29_1B_AFTER_A_", "ML_29_1B_AFTER_B_")
				for _, vis := range []string{"vis_29_1b=1", "MIDDLE_DIAG_29_1B=important", "AFTER_29_1B=done"} {
					if !strings.Contains(out, vis) {
						t.Fatalf("1b expected %q preserved across interior empty-multiline gap (outLen=%d, tail=%q)", vis, len(out), out[max(0, len(out)-320):])
					}
				}
			})
		})

		t.Run("2_cPref_quote_altering_single_line_secret_parity", func(t *testing.T) {
			t.Run("a_real_Write_cPref_secret_with_closing_quote_matches_whole_and_stops_leak", func(t *testing.T) {
				for _, tc := range []struct {
					name   string
					prefix string
				}{
					{name: "structured_record_prefix", prefix: "level=info "},
					{name: "non_fresh_logfmt_prefix", prefix: "vis0=1 "},
				} {
					t.Run(tc.name, func(t *testing.T) {
						fillerLine := "k=" + strings.Repeat("a", 97) + "\n"
						filler := strings.Repeat(fillerLine, 648) // 64,800 bytes
						mlPre1 := "ML_29_2A_A_" + strings.Repeat("b", 360)
						mlPre2 := "ML_29_2A_B_" + strings.Repeat("c", 360)
						mlPre := mlPre1 + "\n" + mlPre2
						secQuote := `SEC_29_2A"_Q`
						l0 := tc.prefix + `msg="open ` + secQuote + " " + mlPre1 + "\n"
						l1 := mlPre2 + " vis1=1\n"
						tail := strings.Join([]string{
							`k_close="`,
							`k_29=1 {\"client_secret\":\"VAL_29_2A" k=LEAK_29_2A t=1`,
							`LEAK_29_2A_NEXT`,
						}, "\n") + "\n"

						var streamBuf BoundedDiagBuffer
						streamBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlPre)
						if _, err := streamBuf.Write([]byte(filler + l0 + l1)); err != nil {
							t.Fatalf("2a/%s stream Write(prefix) failed: %v", tc.name, err)
						}
						var hasCPref bool
						streamBuf.mu.Lock()
						for _, ent := range streamBuf.rawLines {
							if !ent.suppress && !ent.collapsedIntoNext && ent.collapsedPrefixLen > 0 &&
								strings.Contains(ent.cleanLine[:ent.collapsedPrefixLen], secQuote) {
								hasCPref = true
								break
							}
						}
						streamBuf.mu.Unlock()
						if !hasCPref {
							t.Fatalf("2a/%s expected materialized cPref containing %q before rotation", tc.name, secQuote)
						}
						streamBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secQuote, mlPre)
						if _, err := streamBuf.Write([]byte(tail)); err != nil {
							t.Fatalf("2a/%s stream Write(tail) failed: %v", tc.name, err)
						}
						if streamBuf.truncated {
							t.Fatalf("2a/%s streamBuf unexpectedly truncated: retained=%d", tc.name, streamBuf.retained.Len())
						}
						streamOut := streamBuf.String()

						var wholeBuf BoundedDiagBuffer
						wholeBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secQuote, mlPre)
						if _, err := wholeBuf.Write([]byte(filler + l0 + l1 + tail)); err != nil {
							t.Fatalf("2a/%s whole Write failed: %v", tc.name, err)
						}
						wholeOut := wholeBuf.String()

						forbidden := []string{"SEC_29_2A", "ML_29_2A_A_", "ML_29_2A_B_", "VAL_29_2A", "LEAK_29_2A", "LEAK_29_2A_NEXT"}
						checkNoForbidden(t, "2a/"+tc.name+"/whole", wholeOut, forbidden...)
						checkNoForbidden(t, "2a/"+tc.name+"/stream", streamOut, forbidden...)
						if !strings.Contains(streamOut, "vis1=1") {
							t.Fatalf("2a/%s/stream missing vis1=1 in tail of %q", tc.name, streamOut[max(0, len(streamOut)-256):])
						}
					})
				}
			})

			t.Run("b_unit_cPref_quote_secret_after_unknown_prefix_line_fails_closed", func(t *testing.T) {
				secQuote := `SEC_29_2B"_Q`
				cPref := `tok_pre="open ` + secQuote + " "
				lPrev := `tok_pre="open ` + secQuote + " ML_29_2B_A"
				lCur := "ML_29_2B_B vis2=1"
				lTail := `vis3=1 {\"client_secret\":\"VAL_29_2B" k=LEAK_29_2B t=1`
				lNext := "LEAK_29_2B_NEXT"
				lUnkPrefix := "prefix_unknown_29_2b=1"
				retained := strings.Join([]string{lUnkPrefix, cPref + lCur, lTail, lNext}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: lUnkPrefix, cleanLine: lUnkPrefix, fromRetained: true, cleanStart: 0, cleanEnd: len(lUnkPrefix) + 1},
					{rawLine: lPrev, collapsedIntoNext: true, collapsedPrefixContrib: true, cleanStart: len(lUnkPrefix) + 1, cleanEnd: len(lUnkPrefix) + 1},
					{
						rawLine:            lCur,
						cleanLine:          cPref + lCur,
						collapsedPrefixLen: len(cPref),
						pendQuote:          diagOpenQuoteNone,
						pendLogfmt:         false,
						cleanStart:         len(lUnkPrefix) + 1,
						cleanEnd:           len(lUnkPrefix) + 1 + len(cPref+lCur) + 1,
					},
					{rawLine: lTail, cleanLine: lTail, cleanStart: len(lUnkPrefix) + 1 + len(cPref+lCur) + 1, cleanEnd: len(lUnkPrefix) + 1 + len(cPref+lCur) + 1 + len(lTail) + 1},
					{rawLine: lNext, cleanLine: lNext, cleanStart: len(retained) - len(lNext) - 1, cleanEnd: len(retained)},
				}
				prepSec, mlSec := buildTestSecrets(secQuote, "ML_29_2B_A\nML_29_2B_B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "2b/unit", outStr, "SEC_29_2B", "ML_29_2B_A", "ML_29_2B_B", "VAL_29_2B", "LEAK_29_2B", "LEAK_29_2B_NEXT")
				markerPos := len(lUnkPrefix) + 1 + len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("2b/unit expected fail-closed unknown barrier at %d after unknown predecessor, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
				}
			})
		})

		t.Run("3_prevChainHadOpenQuote_and_full_line_unknownCollapsedLead_symmetry", func(t *testing.T) {
			t.Run("a_suppress_and_collapsedIntoNext_crossing_with_pendLogfmt_true_fails_closed", func(t *testing.T) {
				for _, useCollapse := range []bool{false, true} {
					mode := "suppress"
					if useCollapse {
						mode = "collapsedIntoNext"
					}
					t.Run(mode, func(t *testing.T) {
						l0 := `level=info msg="OPEN_29_3A`
						l1 := "ML_29_3A_A"
						l2 := "ML_29_3A_B"
						l3 := `vis2=1 {\"client_secret\":\"VAL_29_3A" k=LEAK_29_3A t=1`
						l4 := "LEAK_29_3A_NEXT"
						retained := strings.Join([]string{l0, l2, l3, l4}, "\n") + "\n"
						segLines := []diagRawLineEntry{
							{rawLine: l0, cleanLine: l0, exitQuote: diagOpenQuotePlain},
							{
								rawLine:           l1,
								suppress:          !useCollapse,
								collapsedIntoNext: useCollapse,
								pendQuote:         diagOpenQuoteNone,
								pendLogfmt:        true,
							},
							{rawLine: l2, cleanLine: l2, pendQuote: diagOpenQuoteNone, pendLogfmt: false},
							{rawLine: l3, cleanLine: l3},
							{rawLine: l4, cleanLine: l4},
						}
						prepSec, mlSec := buildTestSecrets("ML_29_3A_A\nML_29_3A_B")
						outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
							retained, 0, len(retained), segLines, false,
							false, "", "", false, false, false, diagOpenQuoteNone, false, false,
							nil, nil, prepSec, mlSec, nil,
						)
						checkNoForbidden(t, "3a/"+mode, outStr, "ML_29_3A_A", "ML_29_3A_B", "VAL_29_3A", "LEAK_29_3A", "LEAK_29_3A_NEXT")
						markerPos := len(l0 + "\n[REDACTED]")
						if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
							t.Fatalf("3a/%s expected fail-closed unknown barrier at %d, got %+v (out=%q)", mode, markerPos, rebuiltBarriers, outStr)
						}
					})
				}
			})

			t.Run("b_fromRetained_and_trimmedTail_crossing_without_exitQuote_fails_closed_at_full_line", func(t *testing.T) {
				for _, useTrimmed := range []bool{false, true} {
					mode := "fromRetained"
					if useTrimmed {
						mode = "trimmedTail"
					}
					t.Run(mode, func(t *testing.T) {
						l0 := `level=info msg="OPEN_29_3B ML_29_3B_START`
						l1 := `ML_29_3B_END"`
						l2 := `vis2=1 {\"client_secret\":\"VAL_29_3B" k=LEAK_29_3B t=1`
						l3 := "LEAK_29_3B_NEXT"
						retained := strings.Join([]string{l0, l1, l2, l3}, "\n") + "\n"
						segLines := []diagRawLineEntry{
							{
								rawLine:      l0,
								cleanLine:    l0,
								fromRetained: !useTrimmed,
								trimmedTail:  useTrimmed,
								exitQuote:    diagOpenQuoteNone,
							},
							{
								rawLine:      l1,
								cleanLine:    l1,
								fromRetained: !useTrimmed,
								trimmedTail:  useTrimmed,
								pendQuote:    diagOpenQuoteNone,
								exitQuote:    diagOpenQuoteNone,
							},
							{rawLine: l2, cleanLine: l2},
							{rawLine: l3, cleanLine: l3},
						}
						prepSec, mlSec := buildTestSecrets("ML_29_3B_START\n" + `ML_29_3B_END"`)
						outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
							retained, 0, len(retained), segLines, false,
							false, "", "", false, false, false, diagOpenQuoteNone, false, false,
							nil, nil, prepSec, mlSec, nil,
						)
						checkNoForbidden(t, "3b/"+mode, outStr, "ML_29_3B_START", "ML_29_3B_END", "VAL_29_3B", "LEAK_29_3B", "LEAK_29_3B_NEXT")
						collapsedLine := `level=info msg="OPEN_29_3B [REDACTED]` + "\n"
						if !strings.Contains(outStr, collapsedLine) {
							t.Fatalf("3b/%s expected collapsed line %q, got %q", mode, collapsedLine, outStr)
						}
						markerPos := len(collapsedLine)
						if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
							t.Fatalf("3b/%s expected fail-closed unknown barrier at %d, got %+v (out=%q)", mode, markerPos, rebuiltBarriers, outStr)
						}
					})
				}
			})

			t.Run("c_overlapPreserved_non_supp_crossing_full_line_without_exitQuote_fails_closed", func(t *testing.T) {
				l0 := `level=info msg="OPEN_29_3C ML_29_3C_START`
				l1 := `ML_29_3C_END"`
				l2 := `vis2=1 {\"client_secret\":\"VAL_29_3C" k=LEAK_29_3C t=1`
				l3 := "LEAK_29_3C_NEXT"
				retained := strings.Join([]string{l0, l1, l2, l3}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, cleanLine: l0, overlapPreserved: true, exitQuote: diagOpenQuoteNone},
					{rawLine: l1, cleanLine: l1, overlapPreserved: true, pendQuote: diagOpenQuoteNone, exitQuote: diagOpenQuoteNone},
					{rawLine: l2, cleanLine: l2},
					{rawLine: l3, cleanLine: l3},
				}
				prepSec, mlSec := buildTestSecrets("ML_29_3C_START\n" + `ML_29_3C_END"`)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "3c/overlapPreserved", outStr, "ML_29_3C_START", "ML_29_3C_END", "VAL_29_3C", "LEAK_29_3C", "LEAK_29_3C_NEXT")
				collapsedLine := `level=info msg="OPEN_29_3C [REDACTED]` + "\n"
				if !strings.Contains(outStr, collapsedLine) {
					t.Fatalf("3c/overlapPreserved expected collapsed line %q, got %q", collapsedLine, outStr)
				}
				markerPos := len(collapsedLine)
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("3c/overlapPreserved expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
				}
			})
		})

		t.Run("4_hiddenCrossChainTrusted_multiline_and_overlap_unknown_barrier_guards", func(t *testing.T) {
			t.Run("a_multiline_hidden_crossing_chain_untrusted_k_minus_2", func(t *testing.T) {
				for _, tc := range []struct {
					name       string
					entry      diagRawLineEntry
					l2Prefix   string
					ml         string
					expectTrim bool
				}{
					{
						name: "k_minus_2_trimmedTail",
						entry: diagRawLineEntry{
							rawLine:           `vis0=1 msg="OPEN_29_4A ML_29_4A_0`,
							collapsedIntoNext: true,
							trimmedTail:       true,
						},
						ml: "ML_29_4A_0\nML_29_4A_1\nML_29_4A_2",
					},
					{
						name: "k_minus_2_inPEM",
						entry: diagRawLineEntry{
							rawLine:           "PEM_29_4A ML_29_4A_0",
							collapsedIntoNext: true,
							inPEM:             true,
						},
						ml: "ML_29_4A_0\nML_29_4A_1\nML_29_4A_2",
					},
					{
						name: "k_minus_2_unbarriered_suppress",
						entry: diagRawLineEntry{
							rawLine:           "SUP_29_4A ML_29_4A_0",
							suppress:          true,
							quoteBarrierAfter: false,
						},
						ml: "ML_29_4A_0\nML_29_4A_1\nML_29_4A_2",
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						cPref := "vis0=1 "
						l1 := "ML_29_4A_1"
						l2 := "ML_29_4A_2 vis2=1"
						l3 := `vis3=1 {\"client_secret\":\"VAL_29_4A" k=LEAK_29_4A t=1`
						l4 := "LEAK_29_4A_NEXT"
						retained := strings.Join([]string{cPref + l2, l3, l4}, "\n") + "\n"
						segLines := []diagRawLineEntry{
							tc.entry,
							{
								rawLine:                l1,
								collapsedIntoNext:      true,
								collapsedPrefixContrib: true,
								pendQuote:              diagOpenQuoteNone,
								pendLogfmt:             false,
							},
							{
								rawLine:            l2,
								cleanLine:          cPref + l2,
								collapsedPrefixLen: len(cPref),
								overlapPreserved:   true,
								pendQuote:          diagOpenQuoteNone,
								pendLogfmt:         false,
								quoteBarriersRel: []diagQuoteBarrier{
									{pos: len(cPref + "[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
								},
							},
							{rawLine: l3, cleanLine: l3},
							{rawLine: l4, cleanLine: l4},
						}
						prepSec, mlSec := buildTestSecrets("vis0=1", tc.ml)
						outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
							retained, 0, len(retained), segLines, false,
							false, "", "", false, false, false, diagOpenQuoteNone, false, false,
							nil, nil, prepSec, mlSec, nil,
						)
						checkNoForbidden(t, "4a/"+tc.name, outStr, "vis0=1", "ML_29_4A_1", "ML_29_4A_2", "VAL_29_4A", "LEAK_29_4A", "LEAK_29_4A_NEXT")
						markerPos := len("[REDACTED]")
						if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
							t.Fatalf("4a/%s expected fail-closed unknown barrier at %d, got %+v (out=%q)", tc.name, markerPos, rebuiltBarriers, outStr)
						}
					})
				}
			})

			t.Run("b_collapsedIntoNext_overlapPreserved_and_unknown_quoteBarriersRel_fails_closed", func(t *testing.T) {
				for _, tc := range []struct {
					name    string
					overlap bool
					relBr   []diagQuoteBarrier
				}{
					{
						name:    "overlapPreserved_with_unknown_barrier",
						overlap: true,
						relBr:   []diagQuoteBarrier{{pos: 2, enterLogfmtKnown: false}},
					},
					{
						name:    "unknown_barrier_only",
						overlap: false,
						relBr:   []diagQuoteBarrier{{pos: 2, enterLogfmtKnown: false}},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						cPref := "SEC_29_4B "
						l0 := cPref + "ML_29_4B_A"
						l1 := "ML_29_4B_B vis2=1"
						l2 := `vis3=1 {\"client_secret\":\"VAL_29_4B" k=LEAK_29_4B t=1`
						l3 := "LEAK_29_4B_NEXT"
						retained := strings.Join([]string{cPref + l1, l2, l3}, "\n") + "\n"
						segLines := []diagRawLineEntry{
							{
								rawLine:                l0,
								collapsedIntoNext:      true,
								collapsedPrefixContrib: true,
								overlapPreserved:       tc.overlap,
								quoteBarriersRel:       tc.relBr,
								pendQuote:              diagOpenQuoteNone,
								pendLogfmt:             false,
							},
							{
								rawLine:            l1,
								cleanLine:          cPref + l1,
								collapsedPrefixLen: len(cPref),
								overlapPreserved:   true,
								pendQuote:          diagOpenQuoteNone,
								pendLogfmt:         false,
								quoteBarriersRel: []diagQuoteBarrier{
									{pos: len(cPref + "[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
								},
							},
							{rawLine: l2, cleanLine: l2},
							{rawLine: l3, cleanLine: l3},
						}
						prepSec, mlSec := buildTestSecrets("SEC_29_4B", "ML_29_4B_A\nML_29_4B_B")
						outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
							retained, 0, len(retained), segLines, false,
							false, "", "", false, false, false, diagOpenQuoteNone, false, false,
							nil, nil, prepSec, mlSec, nil,
						)
						checkNoForbidden(t, "4b/"+tc.name, outStr, "SEC_29_4B", "ML_29_4B_A", "ML_29_4B_B", "VAL_29_4B", "LEAK_29_4B", "LEAK_29_4B_NEXT")
						markerPos := len("[REDACTED]")
						if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
							t.Fatalf("4b/%s expected fail-closed unknown barrier at %d, got %+v (out=%q)", tc.name, markerPos, rebuiltBarriers, outStr)
						}
					})
				}
			})
		})
	})

	t.Run("i177_s30_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in output:\n%s", label, tok, out)
				}
			}
		}

		t.Run("1_appendRetainedGapLines_advances_qbIdx_past_tracked_barriers", func(t *testing.T) {
			l0 := "level=info msg=\"OPEN_30_1 [REDACTED] tail0=1"
			lGap := "GAP_30_1_LINE=safe"
			lNext := `k_30=1 {\"client_secret\":\"VAL_30_1" k=LEAK_30_1 t=1`
			lAfter := "LEAK_30_1_NEXT"
			retained := strings.Join([]string{l0, lGap, lNext, lAfter}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{
					rawLine:            `level=info msg="OPEN_30_1 SEC_30_1 tail0=1`,
					cleanLine:          l0,
					cleanStart:         0,
					cleanEnd:           len(l0) + 1,
					collapsedPrefixLen: len(`level=info msg="OPEN_30_1 `),
					overlapPreserved:   true,
				},
				{
					rawLine:    lNext,
					cleanLine:  lNext,
					cleanStart: len(l0) + 1 + len(lGap) + 1,
					cleanEnd:   len(l0) + 1 + len(lGap) + 1 + len(lNext) + 1,
				},
				{
					rawLine:    lAfter,
					cleanLine:  lAfter,
					cleanStart: len(retained) - len(lAfter) - 1,
					cleanEnd:   len(retained),
				},
			}
			staleTrackedBarrier := diagQuoteBarrier{
				pos:               len(`level=info msg="OPEN_30_1 `),
				enterLogfmtKnown:  true,
				enterLogfmtQuoted: false,
			}
			prepSec, _ := buildTestSecrets("SEC_30_1")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				[]diagQuoteBarrier{staleTrackedBarrier}, nil, prepSec, nil, nil,
			)
			checkNoForbidden(t, "1/interior_gap", outStr, "SEC_30_1", "VAL_30_1", "LEAK_30_1", "LEAK_30_1_NEXT")
			if !strings.Contains(outStr, lGap) {
				t.Fatalf("1/interior_gap dropped interior gap line %q from %q", lGap, outStr)
			}
			gapEndPos := len(l0) + 1 + len(lGap) + 1
			for _, br := range rebuiltBarriers {
				if br.pos >= len(l0)+1 && br.pos <= gapEndPos && !br.enterLogfmtQuoted {
					t.Fatalf("1/interior_gap attached stale tracked barrier onto gap range [%d..%d]: %+v", len(l0)+1, gapEndPos, rebuiltBarriers)
				}
			}

			t.Run("trailing_gap", func(t *testing.T) {
				l0T := "level=info msg=\"OPEN_30_1T SEC_30_1T tail0=1"
				lGapT := "GAP_30_1T_END=safe"
				retainedT := strings.Join([]string{l0T, lGapT}, "\n") + "\n"
				segLinesT := []diagRawLineEntry{
					{
						rawLine:    l0T,
						cleanLine:  l0T,
						cleanStart: 0,
						cleanEnd:   len(l0T) + 1,
					},
				}
				staleTrackedBarrierT := diagQuoteBarrier{
					pos:               20,
					enterLogfmtKnown:  true,
					enterLogfmtQuoted: false,
				}
				prepSecT, _ := buildTestSecrets("SEC_30_1T")
				outT, _, _, _, barriersT, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retainedT, 0, len(retainedT), segLinesT, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					[]diagQuoteBarrier{staleTrackedBarrierT}, nil, prepSecT, nil, nil,
				)
				checkNoForbidden(t, "1/trailing_gap", outT, "SEC_30_1T")
				if !strings.Contains(outT, lGapT) {
					t.Fatalf("1/trailing_gap missing %q in %q", lGapT, outT)
				}
				for _, br := range barriersT {
					if br.pos >= len(l0T)+1 {
						t.Fatalf("1/trailing_gap received stale tracked barrier past tracked line end %d: %+v", len(l0T)+1, barriersT)
					}
				}
			})
		})

		t.Run("2_canSanitizeCPref_rejects_stale_interior_prefixBarriers_and_eol_cPrefOutBarriers", func(t *testing.T) {
			t.Run("a_real_Write_stale_interior_prefixBarrier_fails_closed", func(t *testing.T) {
				fillerLine := "k=" + strings.Repeat("a", 97) + "\n"
				filler := strings.Repeat(fillerLine, 649) // 64,900 bytes
				ml0A := "ML0_30_2A_A_" + strings.Repeat("b", 350)
				ml0B := "ML0_30_2A_B_" + strings.Repeat("c", 350) + `"`
				ml1A := "ML1_30_2A_A_" + strings.Repeat("d", 350)
				ml1B := "ML1_30_2A_B_" + strings.Repeat("e", 350)
				ml0 := ml0A + "\n" + ml0B
				ml1 := ml1A + "\n" + ml1B
				secQuote := `SEC_30_2A_Q"`
				l0 := `level=info msg="open ` + secQuote + ` "client_secret":"` + ml0A + "\n"
				l1 := ml0B + " vis0=1 k3=" + ml1A + "\n"
				l2 := ml1B + " vis1=1\n"
				tail := strings.Join([]string{
					`vis2=1 {\"client_secret\":\"VAL_30_2A" k=LEAK_30_2A t=1`,
					`LEAK_30_2A_NEXT`,
				}, "\n") + "\n"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml0, ml1)
				if _, err := buf.Write([]byte(filler + l0 + l1 + l2)); err != nil {
					t.Fatalf("2a Write(prefix) failed: %v", err)
				}
				var foundPrefixBarrier bool
				buf.mu.Lock()
				for _, ent := range buf.rawLines {
					if !ent.suppress && !ent.collapsedIntoNext && ent.collapsedPrefixLen > 0 &&
						strings.Contains(ent.cleanLine[:ent.collapsedPrefixLen], secQuote) {
						for _, br := range ent.quoteBarriersRel {
							if br.pos <= ent.collapsedPrefixLen && br.enterLogfmtKnown {
								foundPrefixBarrier = true
								break
							}
						}
					}
				}
				buf.mu.Unlock()
				if !foundPrefixBarrier {
					t.Fatalf("2a expected pre-rotation collapsed line with interior known prefixBarrier")
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secQuote, ml0, ml1)
				if _, err := buf.Write([]byte(tail)); err != nil {
					t.Fatalf("2a Write(tail) failed: %v", err)
				}
				if buf.truncated {
					t.Fatalf("2a buffer unexpectedly truncated: retained=%d", buf.retained.Len())
				}
				out := buf.String()
				checkNoForbidden(t, "2a", out, "SEC_30_2A_Q", "ML0_30_2A_A_", "ML0_30_2A_B_", "ML1_30_2A_A_", "ML1_30_2A_B_", "VAL_30_2A", "LEAK_30_2A", "LEAK_30_2A_NEXT")
				if !strings.Contains(out, "[REDACTED] vis1=1\n") {
					t.Fatalf("2a expected fail-closed redacted cPref line before tail in:\n%s", out[max(0, len(out)-256):])
				}
			})

			t.Run("b_unit_eol_barrier_in_prefixBarriers_disqualifies_canSanitizeCPref", func(t *testing.T) {
				cPref := `level=info msg="open SEC_30_2B_Q" `
				l0 := cPref + "ML_30_2B_A"
				l1 := "ML_30_2B_B vis1=1"
				l2 := `vis2=1 {\"client_secret\":\"VAL_30_2B" k=LEAK_30_2B t=1`
				l3 := "LEAK_30_2B_NEXT"
				retained := strings.Join([]string{cPref + "[REDACTED] vis1=1", l2, l3}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{
						rawLine:                l0,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						pendQuote:              diagOpenQuoteNone,
						pendLogfmt:             false,
					},
					{
						rawLine:            l1,
						cleanLine:          cPref + "[REDACTED] vis1=1",
						collapsedPrefixLen: len(cPref),
						overlapPreserved:   true,
						pendQuote:          diagOpenQuoteNone,
						pendLogfmt:         false,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len(cPref), enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
					},
					{rawLine: l2, cleanLine: l2},
					{rawLine: l3, cleanLine: l3},
				}
				prepSec, mlSec := buildTestSecrets(`SEC_30_2B_Q"`, "ML_30_2B_A\nML_30_2B_B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "2b", outStr, "SEC_30_2B_Q", "ML_30_2B_A", "ML_30_2B_B", "VAL_30_2B", "LEAK_30_2B", "LEAK_30_2B_NEXT")
				markerPos := len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("2b expected fail-closed unknown barrier at %d when prefixBarriers contains cPref EOL barrier, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
				}
			})
		})

		t.Run("3_prevSegLineExitKnown_segStart_gt_0_and_untrusted_collapsedIntoNext_contributor", func(t *testing.T) {
			t.Run("a_segStart_gt_0_unknown_entry_fails_closed", func(t *testing.T) {
				cPref := `vis0=1 SEC_30_3A" `
				l0 := cPref + "ML_30_3A_A"
				l1 := "ML_30_3A_B vis1=1"
				l2 := `vis2=1 {\"client_secret\":\"VAL_30_3A" k=LEAK_30_3A t=1`
				l3 := "LEAK_30_3A_NEXT"
				segPrefix := strings.Repeat("x", 50)
				clean0 := cPref + "[REDACTED] vis1=1"
				segBody := strings.Join([]string{clean0, l2, l3}, "\n") + "\n"
				retained := segPrefix + segBody
				segStart := len(segPrefix)
				segLines := []diagRawLineEntry{
					{
						rawLine:                l0,
						cleanStart:             segStart,
						cleanEnd:               segStart,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						pendQuote:              diagOpenQuoteNone,
						pendLogfmt:             false,
					},
					{
						rawLine:            l1,
						cleanLine:          clean0,
						cleanStart:         segStart,
						cleanEnd:           segStart + len(clean0) + 1,
						collapsedPrefixLen: len(cPref),
						overlapPreserved:   true,
						pendQuote:          diagOpenQuoteNone,
						pendLogfmt:         false,
					},
					{
						rawLine:    l2,
						cleanLine:  l2,
						cleanStart: segStart + len(clean0) + 1,
						cleanEnd:   segStart + len(clean0) + 1 + len(l2) + 1,
					},
					{
						rawLine:    l3,
						cleanLine:  l3,
						cleanStart: len(retained) - len(l3) - 1,
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets(`SEC_30_3A"`, "ML_30_3A_A\nML_30_3A_B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, segStart, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "3a", outStr, "SEC_30_3A", "ML_30_3A_A", "ML_30_3A_B", "VAL_30_3A", "LEAK_30_3A", "LEAK_30_3A_NEXT")
				markerPos := len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("3a expected fail-closed unknown barrier at %d when segStart>0, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
				}
			})

			t.Run("b_untrusted_collapsedIntoNext_contributor_invalidates_prevSegLineExit", func(t *testing.T) {
				for _, prefix := range []string{"vis0=1 ", "level=info msg=\"OPEN "} {
					label := "nonfresh"
					if strings.HasPrefix(prefix, "level=") {
						label = "structured_record"
					}
					t.Run(label, func(t *testing.T) {
						cPref := prefix + `SEC_30_3B" `
						lPrev := cPref + "ML_30_3B_A"
						lCur := "ML_30_3B_B vis1=1"
						lNext := `vis2=1 {\"client_secret\":\"VAL_30_3B" k=LEAK_30_3B t=1`
						lAfter := "LEAK_30_3B_NEXT"
						retained := strings.Join([]string{"a=1", cPref + "[REDACTED] vis1=1", lNext, lAfter}, "\n") + "\n"
						segLines := []diagRawLineEntry{
							{rawLine: "a=1", cleanLine: "a=1"},
							{
								rawLine:                lPrev,
								collapsedIntoNext:      true,
								collapsedPrefixContrib: true,
								trimmedTail:            true,
								pendQuote:              diagOpenQuoteNone,
								pendLogfmt:             false,
							},
							{
								rawLine:            lCur,
								cleanLine:          cPref + "[REDACTED] vis1=1",
								collapsedPrefixLen: len(cPref),
								overlapPreserved:   true,
								pendQuote:          diagOpenQuoteNone,
								pendLogfmt:         false,
							},
							{rawLine: lNext, cleanLine: lNext},
							{rawLine: lAfter, cleanLine: lAfter},
						}
						prepSec, mlSec := buildTestSecrets(`SEC_30_3B"`, "ML_30_3B_A\nML_30_3B_B")
						outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
							retained, 0, len(retained), segLines, false,
							false, "", "", false, false, false, diagOpenQuoteNone, false, false,
							nil, nil, prepSec, mlSec, nil,
						)
						checkNoForbidden(t, "3b/"+label, outStr, "SEC_30_3B", "ML_30_3B_A", "ML_30_3B_B", "VAL_30_3B", "LEAK_30_3B", "LEAK_30_3B_NEXT")
						markerPos := len("a=1\n[REDACTED]")
						if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
							t.Fatalf("3b/%s expected fail-closed unknown barrier at %d, got %+v (out=%q)", label, markerPos, rebuiltBarriers, outStr)
						}
					})
				}
			})
		})

		t.Run("4_write_barrier_at_pos0_and_updatePrevSegLineExit_rewritten_guard", func(t *testing.T) {
			t.Run("a_write_barrier_at_pos0_blocks_exitLogfmtKnown", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.quoteBarriers = []diagQuoteBarrier{{pos: 0, enterLogfmtKnown: false, enterLogfmtQuoted: false}}
				if _, err := buf.Write([]byte("a=1\n")); err != nil {
					t.Fatalf("4a Write failed: %v", err)
				}
				buf.mu.Lock()
				defer buf.mu.Unlock()
				if len(buf.retainedMeta) != 1 || buf.retainedMeta[0].exitLogfmtKnown {
					t.Fatalf("4a expected exitLogfmtKnown=false with pos=0 barrier, got %+v", buf.retainedMeta)
				}
			})

			t.Run("b_updatePrevSegLineExit_ignores_stale_quoteBarrierAfter_on_rewritten_line", func(t *testing.T) {
				cPref := `vis1=1 msg="open SEC_30_4B" `
				l0 := "ML0_30_4B_A"
				l1 := "ML0_30_4B_B after0=1"
				l2 := cPref + "ML1_30_4B_A"
				l3 := "ML1_30_4B_B vis2=1"
				l4 := `vis3=1 {\"client_secret\":\"VAL_30_4B" k=LEAK_30_4B t=1`
				l5 := "LEAK_30_4B_NEXT"
				retained := strings.Join([]string{"[REDACTED] after0=1", cPref + "[REDACTED] vis2=1", l4, l5}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: l0, collapsedIntoNext: true},
					{
						rawLine:            l1,
						cleanLine:          l1,
						quoteBarrierAfter:  true,
						quoteBarrierKnown:  true,
						quoteBarrierLogfmt: false,
					},
					{
						rawLine:                l2,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						pendQuote:              diagOpenQuoteNone,
						pendLogfmt:             false,
					},
					{
						rawLine:            l3,
						cleanLine:          cPref + "[REDACTED] vis2=1",
						collapsedPrefixLen: len(cPref),
						overlapPreserved:   true,
						pendQuote:          diagOpenQuoteNone,
						pendLogfmt:         false,
					},
					{rawLine: l4, cleanLine: l4},
					{rawLine: l5, cleanLine: l5},
				}
				prepSec, mlSec := buildTestSecrets(`SEC_30_4B"`, "ML0_30_4B_A\nML0_30_4B_B", "ML1_30_4B_A\nML1_30_4B_B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "4b", outStr, "ML0_30_4B_A", "ML0_30_4B_B", "SEC_30_4B", "ML1_30_4B_A", "ML1_30_4B_B", "VAL_30_4B", "LEAK_30_4B", "LEAK_30_4B_NEXT")
				markerPos := len("[REDACTED] after0=1\n[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("4b expected fail-closed unknown barrier at %d after rewritten predecessor, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
				}
			})
		})
	})

	t.Run("i177_s31_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in output:\n%s", label, tok, out)
				}
			}
		}

		t.Run("1_suppressed_PEM_overlap_cleanStart_after_eviction", func(t *testing.T) {
			t.Run("a_real_Write_suppressed_PEM_after_eviction_preserves_multiline_secret", func(t *testing.T) {
				pemTail := "PEM_TAIL_31_1D"
				endPEM := "-----END EC PRIVATE KEY-----"
				secretTok := "SECRET_LEAK_31_1D"
				ml := pemTail + "\n" + endPEM + "\n" + secretTok
				visPrefix := strings.Repeat("vis0=1 "+strings.Repeat("v", 390)+"\n", 10) // ~3,980 bytes
				pemFillerLine := "PEM_BODY_FILLER_31_1D_" + strings.Repeat("p", 3970) + "\n"
				var pemBody strings.Builder
				for range 16 {
					pemBody.WriteString(pemFillerLine)
				}
				pemBlock := "-----BEGIN EC PRIVATE KEY-----\n" + pemBody.String() + pemTail + "\n"
				tail := endPEM + "\n" + secretTok + "\n"

				var streamBuf BoundedDiagBuffer
				streamBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml)
				if _, err := streamBuf.Write([]byte(visPrefix + pemBlock)); err != nil {
					t.Fatalf("1a Write(prefix+pem) failed: %v", err)
				}
				var sawSuppressedNonZero bool
				streamBuf.mu.Lock()
				for _, ent := range streamBuf.rawLines {
					if ent.suppress && ent.cleanStart > 0 {
						sawSuppressedNonZero = true
					}
					if ent.suppress && ent.cleanStart == 0 && streamBuf.retained.Len() > len("[REDACTED_PRIVATE_KEY]\n") {
						streamBuf.mu.Unlock()
						t.Fatalf("1a suppressed line wrongly anchored at cleanStart=0 after retained prefix len=%d", streamBuf.retained.Len())
					}
				}
				streamBuf.mu.Unlock()
				if !sawSuppressedNonZero {
					t.Fatalf("1a expected surviving suppressed PEM lines with cleanStart > 0 after eviction")
				}
				if _, err := streamBuf.Write([]byte(tail)); err != nil {
					t.Fatalf("1a Write(tail) failed: %v", err)
				}
				if streamBuf.truncated {
					t.Fatalf("1a streamBuf unexpectedly truncated: retained=%d", streamBuf.retained.Len())
				}
				streamOut := streamBuf.String()
				checkNoForbidden(t, "1a/stream", streamOut, pemTail, secretTok, "PEM_BODY_FILLER_31_1D_")
				if !strings.Contains(streamOut, "vis0=1 ") {
					t.Fatalf("1a/stream missing visible prefix in %q", streamOut[:min(len(streamOut), 200)])
				}
				wholeOut := sanitizeCollectorDiagnosticsWithExporterID(visPrefix+pemBlock+tail, streamBuf.preparedSecrets, streamBuf.redactedExporterForms)
				checkNoForbidden(t, "1a/whole", wholeOut, pemTail, secretTok, "PEM_BODY_FILLER_31_1D_")
			})

			t.Run("b_real_Write_suppressed_PEM_4kb_lines_after_eviction", func(t *testing.T) {
				pemTail := "PEM_END_31_1E"
				endPEM := "-----END EC PRIVATE KEY-----"
				secretTok := "SECRET_LEAK_31_1E"
				ml := pemTail + "\n" + endPEM + "\n" + secretTok
				visPrefix := strings.Repeat("vis0=1 "+strings.Repeat("w", 990)+"\n", 4) // ~4,000 bytes
				var pemBody strings.Builder
				for i := range 15 {
					fmt.Fprintf(&pemBody, "PEM4K_%02d_%s\n", i, strings.Repeat("q", 4080))
				}
				pemBlock := "-----BEGIN EC PRIVATE KEY-----\n" + pemBody.String() + pemTail + "\n"
				tail := endPEM + "\n" + secretTok + "\n"

				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml)
				if _, err := buf.Write([]byte(visPrefix + pemBlock + tail)); err != nil {
					t.Fatalf("1b Write failed: %v", err)
				}
				if buf.truncated {
					t.Fatalf("1b buf unexpectedly truncated: retained=%d", buf.retained.Len())
				}
				out := buf.String()
				checkNoForbidden(t, "1b", out, pemTail, secretTok, "PEM4K_00_")
				if !strings.Contains(out, "vis0=1 ") {
					t.Fatalf("1b missing visible prefix in %q", out[:min(len(out), 200)])
				}
			})

			t.Run("c_tryMaterializeCompletedLineLocked_suppressed_PEM_anchor", func(t *testing.T) {
				mlPre1 := "ML_PRE_31_1C_A_" + strings.Repeat("a", 300)
				mlPre2 := "ML_PRE_31_1C_B_" + strings.Repeat("b", 300)
				mlPre := mlPre1 + "\n" + mlPre2
				filler := strings.Repeat("k="+strings.Repeat("x", 97)+"\n", 630) // 63,000 bytes
				pemFiller := "PEM_31_1C_" + strings.Repeat("y", 400) + "\n"
				pemBlock := "-----BEGIN EC PRIVATE KEY-----\n" + strings.Repeat(pemFiller, 6) + "-----END EC PRIVATE KEY-----\n"
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlPre)
				if _, err := buf.Write([]byte(filler + pemBlock + mlPre1 + "\n" + mlPre2 + "\n")); err != nil {
					t.Fatalf("1c Write failed: %v", err)
				}
				if buf.truncated {
					t.Fatalf("1c buf unexpectedly truncated")
				}
				out := buf.String()
				checkNoForbidden(t, "1c", out, "PEM_31_1C_", "ML_PRE_31_1C_A_", "ML_PRE_31_1C_B_")
			})
		})

		t.Run("2_hiddenCrossChainAllowsCPref_noncrossing_trimmed_collapsedIntoNext_structured_record", func(t *testing.T) {
			t.Run("a_single_noncrossing_trimmed_contributor_before_structured_record_cPref", func(t *testing.T) {
				cPref := `level=info msg="OPEN SEC_31_2A" `
				lPrev := cPref // trimmed: crossesNext[1] == false
				lCur := "ML_31_2A_B vis1=1"
				lNext := `vis2=1 {\"client_secret\":\"VAL_31_2A" k=LEAK_31_2A t=1`
				lAfter := "LEAK_31_2A_NEXT"
				retained := strings.Join([]string{"a=1", cPref + "[REDACTED] vis1=1", lNext, lAfter}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{rawLine: "a=1", cleanLine: "a=1"},
					{
						rawLine:                lPrev,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						trimmedTail:            true,
						pendQuote:              diagOpenQuoteNone,
						pendLogfmt:             false,
					},
					{
						rawLine:            lCur,
						cleanLine:          cPref + "[REDACTED] vis1=1",
						collapsedPrefixLen: len(cPref),
						overlapPreserved:   true,
						pendQuote:          diagOpenQuoteNone,
						pendLogfmt:         false,
					},
					{rawLine: lNext, cleanLine: lNext},
					{rawLine: lAfter, cleanLine: lAfter},
				}
				prepSec, mlSec := buildTestSecrets(`SEC_31_2A"`, "ML_31_2A_A\nML_31_2A_B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "2a", outStr, "SEC_31_2A", "ML_31_2A_A", "ML_31_2A_B", "VAL_31_2A", "LEAK_31_2A", "LEAK_31_2A_NEXT")
				markerPos := len("a=1\n[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("2a expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
				}
			})

			t.Run("b_k_minus_2_noncrossing_trimmed_taint_survives_across_k_minus_1", func(t *testing.T) {
				cPref := `level=info msg="OPEN SEC_31_2B" `
				l0 := "TRUNCATED_31_2B"
				l1 := cPref + "ML_31_2B_A"
				l2 := "ML_31_2B_B vis1=1"
				l3 := `vis2=1 {\"client_secret\":\"VAL_31_2B" k=LEAK_31_2B t=1`
				l4 := "LEAK_31_2B_NEXT"
				retained := strings.Join([]string{cPref + "[REDACTED] vis1=1", l3, l4}, "\n") + "\n"
				segLines := []diagRawLineEntry{
					{
						rawLine:           l0,
						collapsedIntoNext: true,
						trimmedTail:       true,
					},
					{
						rawLine:                l1,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
					},
					{
						rawLine:            l2,
						cleanLine:          cPref + "[REDACTED] vis1=1",
						collapsedPrefixLen: len(cPref),
						overlapPreserved:   true,
					},
					{rawLine: l3, cleanLine: l3},
					{rawLine: l4, cleanLine: l4},
				}
				prepSec, mlSec := buildTestSecrets(`SEC_31_2B"`, "ML_31_2B_A\nML_31_2B_B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "2b", outStr, "SEC_31_2B", "ML_31_2B_A", "ML_31_2B_B", "VAL_31_2B", "LEAK_31_2B", "LEAK_31_2B_NEXT")
				markerPos := len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("2b expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
				}
			})
		})

		t.Run("3_appendRetainedGapLines_preserves_eol_barrier_at_segEnd_with_hasPending", func(t *testing.T) {
			t.Run("crossing_pending_sets_pendMeta_prevBarrier", func(t *testing.T) {
				retained := `msg="OPEN_31_3 ML_31_3_START` + "\n"
				pendingRaw := `ML_31_3_END"`
				barriers := []diagQuoteBarrier{
					{pos: len(retained), enterLogfmtKnown: true, enterLogfmtQuoted: true},
				}
				_, mlSec := buildTestSecrets("ML_31_3_START\n" + `ML_31_3_END"`)
				outStr, pendOut, handled, _, _, _, _, _, pendMeta := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), nil, false,
					true, pendingRaw, pendingRaw, false, false, false, diagOpenQuoteNone, true, false,
					barriers, nil, nil, mlSec, nil,
				)
				if !handled {
					t.Fatalf("3/crossing expected handled=true")
				}
				if !pendMeta.prevBarrier || !pendMeta.prevBarrierKnown || !pendMeta.prevBarrierLogfmt || !pendMeta.prevBarrierFromAfter {
					t.Fatalf("3/crossing expected pendMeta prevBarrier preserved at segEnd with hasPending=true, got %+v (out=%q pend=%q)", pendMeta, outStr, pendOut)
				}
			})

			t.Run("non_crossing_gap_before_pending_emits_outBarrier", func(t *testing.T) {
				retained := strings.Join([]string{
					"k_ml=ML_31_3N_A",
					"ML_31_3N_B",
					`msg="OPEN_31_3N [REDACTED]`,
				}, "\n") + "\n"
				pendingRaw := "plain_pending=1"
				barriers := []diagQuoteBarrier{
					{pos: len(retained), enterLogfmtKnown: true, enterLogfmtQuoted: true},
				}
				_, mlSec := buildTestSecrets("ML_31_3N_A\nML_31_3N_B")
				outStr, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), nil, false,
					true, pendingRaw, pendingRaw, false, false, false, diagOpenQuoteNone, true, false,
					barriers, nil, nil, mlSec, nil,
				)
				wantPos := len(outStr)
				if !hasKnownBarrier(outBarriers, wantPos, true) {
					t.Fatalf("3/non_crossing expected outBarriers to preserve EOL barrier at %d, got %+v (out=%q)", wantPos, outBarriers, outStr)
				}
			})
		})

		t.Run("4_collapsedIntoNext_non_overlapPreserved_open_quote_fails_closed", func(t *testing.T) {
			cPref := "vis1=1 SEC_31_4 "
			l0 := `level=info "OPEN_UNTRACKED_31_4 ML_31_4_A`
			l1 := "ML_31_4_B vis2=1"
			l2 := `vis3=1 {\"client_secret\":\"VAL_31_4" k=LEAK_31_4 t=1`
			l3 := "LEAK_31_4_NEXT"
			retained := strings.Join([]string{cPref + l1, l2, l3}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{
					rawLine:                l0,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					overlapPreserved:       false,
					collapsedAppliedSpans:  []diagSpan{{start: len(`level=info "OPEN_UNTRACKED_31_4 `), end: len(l0), kind: diagSpanCred, repl: "[REDACTED]"}},
					pendQuote:              diagOpenQuoteNone,
					pendLogfmt:             false,
				},
				{
					rawLine:            l1,
					cleanLine:          cPref + l1,
					collapsedPrefixLen: len(cPref),
					overlapPreserved:   true,
					pendQuote:          diagOpenQuoteNone,
					pendLogfmt:         false,
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len(cPref + "[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
				},
				{rawLine: l2, cleanLine: l2},
				{rawLine: l3, cleanLine: l3},
			}
			prepSec, mlSec := buildTestSecrets("SEC_31_4", "ML_31_4_A\nML_31_4_B")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "4", outStr, "SEC_31_4", "ML_31_4_A", "ML_31_4_B", "VAL_31_4", "LEAK_31_4", "LEAK_31_4_NEXT")
			markerPos := len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("4 expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}
		})

		t.Run("5_canSanitizeCPref_rejects_leading_marker_prefixBarriers_clean_cPref_succeeds", func(t *testing.T) {
			cPref := `[REDACTED] msg="open SEC_31_5" `
			l0 := cPref + "ML_31_5_A"
			l1 := "ML_31_5_B vis1=1"
			l2 := `vis2=1 {\"client_secret\":\"VAL_31_5" k=LEAK_31_5 t=1`
			l3 := "LEAK_31_5_NEXT"
			retained := strings.Join([]string{cPref + "[REDACTED] vis1=1", l2, l3}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{
					rawLine:                l0,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					overlapPreserved:       true,
					collapsedAppliedSpans:  []diagSpan{{start: len(cPref), end: len(l0), kind: diagSpanCred, repl: "[REDACTED]"}},
					collapsedAppliedCross:  true,
				},
				{
					rawLine:            l1,
					cleanLine:          cPref + "[REDACTED] vis1=1",
					collapsedPrefixLen: len(cPref),
					overlapPreserved:   true,
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
				},
				{rawLine: l2, cleanLine: l2},
				{rawLine: l3, cleanLine: l3},
			}
			prepSec, mlSec := buildTestSecrets(`SEC_31_5"`, "ML_31_5_A\nML_31_5_B")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "5/leading_barrier", outStr, "SEC_31_5", "ML_31_5_A", "ML_31_5_B", "VAL_31_5", "LEAK_31_5", "LEAK_31_5_NEXT")
			markerPos := len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("5/leading_barrier expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}

			cleanCPref := `level=info msg="open SEC_31_5 `
			cleanL0 := cleanCPref + "ML_31_5_A"
			cleanL1 := "ML_31_5_B vis1=1"
			cleanClose := `k_close="`
			cleanRetained := strings.Join([]string{cleanCPref + "[REDACTED] vis1=1", cleanClose, l2, l3}, "\n") + "\n"
			cleanSegLines := []diagRawLineEntry{
				{
					rawLine:                cleanL0,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					overlapPreserved:       true,
					collapsedAppliedSpans:  []diagSpan{{start: len(cleanCPref), end: len(cleanL0), kind: diagSpanCred, repl: "[REDACTED]"}},
					collapsedAppliedCross:  true,
				},
				{
					rawLine:            cleanL1,
					cleanLine:          cleanCPref + "[REDACTED] vis1=1",
					collapsedPrefixLen: len(cleanCPref),
					overlapPreserved:   true,
				},
				{rawLine: cleanClose, cleanLine: cleanClose},
				{rawLine: l2, cleanLine: l2},
				{rawLine: l3, cleanLine: l3},
			}
			cleanPrepSec, cleanMLSec := buildTestSecrets("SEC_31_5", "ML_31_5_A\nML_31_5_B")
			cleanOut, _, _, _, cleanBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				cleanRetained, 0, len(cleanRetained), cleanSegLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, cleanPrepSec, cleanMLSec, nil,
			)
			checkNoForbidden(t, "5/clean", cleanOut, "SEC_31_5", "ML_31_5_A", "ML_31_5_B", "VAL_31_5", "LEAK_31_5", "LEAK_31_5_NEXT")
			wantCleanPos := len(`level=info msg="open [REDACTED] [REDACTED]`)
			if !hasKnownBarrier(cleanBarriers, wantCleanPos, true) {
				t.Fatalf("5/clean expected known open barrier at %d with nil prefixBarriers, got %+v (out=%q)", wantCleanPos, cleanBarriers, cleanOut)
			}
		})
	})

	t.Run("i177_s32_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in output:\n%s", label, tok, out)
				}
			}
		}

		t.Run("1_canSanitizeCPref_interior_prefixBarrier_fails_closed", func(t *testing.T) {
			cPref := `a=1 msg="open SEC_32 `
			l0 := cPref + "ML_32_A"
			l1 := "ML_32_B vis1=1"
			l2 := `vis2=1 {\"client_secret\":\"VAL_32" k=LEAK_32 t=1`
			l3 := "LEAK_32_NEXT"
			interiorPos := len("a=1")
			tailBarrierPos := len(cPref + "[REDACTED]")
			retained := strings.Join([]string{cPref + "[REDACTED] vis1=1", l2, l3}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{
					rawLine:                l0,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					overlapPreserved:       true,
					collapsedAppliedSpans:  []diagSpan{{start: len(cPref), end: len(l0), kind: diagSpanCred, repl: "[REDACTED]"}},
					collapsedAppliedCross:  true,
				},
				{
					rawLine:            l1,
					cleanLine:          cPref + "[REDACTED] vis1=1",
					collapsedPrefixLen: len(cPref),
					overlapPreserved:   true,
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: interiorPos, enterLogfmtKnown: true, enterLogfmtQuoted: true},
						{pos: tailBarrierPos, enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
				},
				{rawLine: l2, cleanLine: l2},
				{rawLine: l3, cleanLine: l3},
			}
			prepSec, mlSec := buildTestSecrets("SEC_32", "ML_32_A\nML_32_B")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "1/interior_barrier", outStr, "SEC_32", "ML_32_A", "ML_32_B", "VAL_32", "LEAK_32", "LEAK_32_NEXT")
			markerPos := len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("1/interior_barrier expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}
		})

		t.Run("2_suppressedAnchorOffsetInRebuilt_clamps_out_of_range_indices", func(t *testing.T) {
			meta := []diagRetainedLineMeta{
				{cleanStart: 120, cleanEnd: 150},
				{cleanStart: 200, cleanEnd: 240},
			}
			idx := []int{0, 1}
			if got := suppressedAnchorOffsetInRebuilt(100, 260, 0, nil, meta); got != 260 {
				t.Fatalf("nil idx with non-empty meta = %d, want 260", got)
			}
			if got := suppressedAnchorOffsetInRebuilt(100, 260, 0, nil, nil); got != 100 {
				t.Fatalf("nil idx and empty meta = %d, want 100", got)
			}
			if got := suppressedAnchorOffsetInRebuilt(100, 260, -5, idx, meta); got != 120 {
				t.Fatalf("allIdx=-5 = %d, want 120", got)
			}
			if got := suppressedAnchorOffsetInRebuilt(100, 260, 10, idx, meta); got != 240 {
				t.Fatalf("allIdx=10 = %d, want 240", got)
			}
		})
	})

	t.Run("i177_s33_review_followups", func(t *testing.T) {
		t.Parallel()
		buildTestSecrets := func(secrets ...string) ([]string, []string) {
			var tb BoundedDiagBuffer
			tb.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secrets...)
			return tb.preparedSecrets, tb.multilineSecrets
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in output:\n%s", label, tok, out)
				}
			}
		}

		t.Run("1a_preexisting_redacted_marker_in_cPref_fails_closed", func(t *testing.T) {
			cPref := `a=1 [REDACTED] msg="open SEC_33_1A `
			l0 := cPref + "ML_33_1A_A"
			l1 := "ML_33_1A_B vis1=1"
			l2 := `vis2=1 {\"client_secret\":\"VAL_33_1A" k=LEAK_33_1A t=1`
			l3 := "LEAK_33_1A_NEXT"
			retained := strings.Join([]string{cPref + "[REDACTED] vis1=1", l2, l3}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{
					rawLine:                l0,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					overlapPreserved:       true,
					collapsedAppliedSpans:  []diagSpan{{start: len(cPref), end: len(l0), kind: diagSpanCred, repl: "[REDACTED]"}},
					collapsedAppliedCross:  true,
				},
				{
					rawLine:            l1,
					cleanLine:          cPref + "[REDACTED] vis1=1",
					collapsedPrefixLen: len(cPref),
					overlapPreserved:   true,
				},
				{rawLine: l2, cleanLine: l2},
				{rawLine: l3, cleanLine: l3},
			}
			prepSec, mlSec := buildTestSecrets("SEC_33_1A", "ML_33_1A_A\nML_33_1A_B")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "1a", outStr, "SEC_33_1A", "ML_33_1A_A", "ML_33_1A_B", "VAL_33_1A", "LEAK_33_1A", "LEAK_33_1A_NEXT")
			markerPos := len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("1a expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}
		})

		t.Run("1b_unit_quote_altering_secret_in_cPref_fails_closed", func(t *testing.T) {
			cPref := `msg="open SEC_33_1B" `
			l0 := cPref + "ML_33_1B_A"
			l1 := "ML_33_1B_B vis1=1"
			l2 := `vis2=1 {\"client_secret\":\"VAL_33_1B_P1" k=VAL_33_1B_SECRET t=1`
			l3 := "VAL_33_1B_NEXT"
			retained := strings.Join([]string{cPref + "[REDACTED] vis1=1", l2, l3}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{
					rawLine:                l0,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					overlapPreserved:       true,
					collapsedAppliedSpans:  []diagSpan{{start: len(cPref), end: len(l0), kind: diagSpanCred, repl: "[REDACTED]"}},
					collapsedAppliedCross:  true,
				},
				{
					rawLine:            l1,
					cleanLine:          cPref + "[REDACTED] vis1=1",
					collapsedPrefixLen: len(cPref),
					overlapPreserved:   true,
				},
				{rawLine: l2, cleanLine: l2},
				{rawLine: l3, cleanLine: l3},
			}
			prepSec, mlSec := buildTestSecrets(`SEC_33_1B"`, "ML_33_1B_A\nML_33_1B_B")
			wholeRaw := strings.Join([]string{l0, l1, l2, l3}, "\n") + "\n"
			wholeOut := sanitizeCollectorDiagnosticsWithExporterID(wholeRaw, prepSec, nil)
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			forbidden := []string{"SEC_33_1B", "ML_33_1B_A", "ML_33_1B_B", "VAL_33_1B_P1", "VAL_33_1B_SECRET", "VAL_33_1B_NEXT"}
			checkNoForbidden(t, "1b/whole", wholeOut, forbidden...)
			checkNoForbidden(t, "1b/stream", outStr, forbidden...)
			markerPos := len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("1b expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}
		})

		t.Run("1c_real_Write_quote_altering_cPref_no_false_open_barrier", func(t *testing.T) {
			fillerLine := "k=" + strings.Repeat("a", 97) + "\n"
			filler := strings.Repeat(fillerLine, 648) // 64,800 bytes
			ml1A := "ML1_33_1C_A_" + strings.Repeat("b", 360)
			ml1B := "ML1_33_1C_B_" + strings.Repeat("c", 360)
			ml1 := ml1A + "\n" + ml1B
			ml2A := "ML2_33_1C_A_" + strings.Repeat("d", 550)
			ml2B := "ML2_33_1C_B_" + strings.Repeat("e", 550)
			ml2 := ml2A + "\n" + ml2B
			secQuote := `SEC_33_1C"`
			l0 := `a=1 msg="open ` + secQuote + " " + ml1A + "\n"
			l1 := ml1B + " vis1=1\n"

			var streamBuf BoundedDiagBuffer
			streamBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1)
			if _, err := streamBuf.Write([]byte(filler + l0 + l1)); err != nil {
				t.Fatalf("1c Write(prefix) failed: %v", err)
			}
			var hasCPref bool
			streamBuf.mu.Lock()
			for _, ent := range streamBuf.rawLines {
				if !ent.suppress && !ent.collapsedIntoNext && ent.collapsedPrefixLen > 0 &&
					strings.Contains(ent.cleanLine[:ent.collapsedPrefixLen], secQuote) {
					hasCPref = true
					break
				}
			}
			streamBuf.mu.Unlock()
			if !hasCPref {
				t.Fatalf("1c expected collapsed cPref containing %q before rotation", secQuote)
			}
			streamBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secQuote, ml1, ml2)
			tail := ml2A + "\n" + ml2B + "\n" + `vis2=1 {\"client_secret\":\"VAL_33_1C_P1" k=VAL_33_1C_SECRET t=1` + "\nVAL_33_1C_NEXT\n"
			if _, err := streamBuf.Write([]byte(tail)); err != nil {
				t.Fatalf("1c Write(tail) failed: %v", err)
			}
			var hasFalseOpenBarrier, hasFailClosedBarrier bool
			var recordedBarriers []diagQuoteBarrier
			streamBuf.mu.Lock()
			recordedBarriers = slices.Clone(streamBuf.quoteBarriers)
			for _, br := range recordedBarriers {
				if br.enterLogfmtKnown && br.enterLogfmtQuoted {
					hasFalseOpenBarrier = true
				}
				if !br.enterLogfmtKnown {
					hasFailClosedBarrier = true
				}
			}
			streamBuf.mu.Unlock()
			if hasFalseOpenBarrier || !hasFailClosedBarrier {
				t.Fatalf("1c expected fail-closed barrier and zero false open-quote barriers in b.quoteBarriers, got hasFalseOpen=%v hasFailClosed=%v barriers=%+v", hasFalseOpenBarrier, hasFailClosedBarrier, recordedBarriers)
			}
			streamOut := streamBuf.String()
			checkNoForbidden(t, "1c/stream", streamOut, "SEC_33_1C", "ML1_33_1C_A_", "ML1_33_1C_B_", "ML2_33_1C_A_", "ML2_33_1C_B_", "VAL_33_1C_P1", "VAL_33_1C_SECRET", "VAL_33_1C_NEXT")
		})

		t.Run("1d_key_mutating_secret_in_cPref_fails_closed", func(t *testing.T) {
			cPref := `a=1 k_SEC33_1D=1 msg="open `
			l0 := cPref + "ML_33_1D_A"
			l1 := "ML_33_1D_B vis1=1"
			l2 := `vis2=1 {\"client_secret\":\"VAL_33_1D" k=LEAK_33_1D t=1`
			l3 := "LEAK_33_1D_NEXT"
			retained := strings.Join([]string{cPref + "[REDACTED] vis1=1", l2, l3}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{
					rawLine:                l0,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					overlapPreserved:       true,
					collapsedAppliedSpans:  []diagSpan{{start: len(cPref), end: len(l0), kind: diagSpanCred, repl: "[REDACTED]"}},
					collapsedAppliedCross:  true,
				},
				{
					rawLine:            l1,
					cleanLine:          cPref + "[REDACTED] vis1=1",
					collapsedPrefixLen: len(cPref),
					overlapPreserved:   true,
				},
				{rawLine: l2, cleanLine: l2},
				{rawLine: l3, cleanLine: l3},
			}
			prepSec, mlSec := buildTestSecrets("SEC33_1D", "ML_33_1D_A\nML_33_1D_B")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "1d", outStr, "SEC33_1D", "ML_33_1D_A", "ML_33_1D_B", "VAL_33_1D", "LEAK_33_1D", "LEAK_33_1D_NEXT")
			markerPos := len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("1d expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}
		})

		t.Run("2_unknown_barrier_logfmt_tail_stays_closed_until_fresh_record", func(t *testing.T) {
			seg := strings.Join([]string{
				"[REDACTED] vis1=1",
				`k_close="`,
				`k_tail=1 {\"client_secret\":\"VAL_33_2" k=LEAK_33_2 t=1`,
				"LEAK_33_2_NEXT",
				`2026-11-28T12:00:00Z INFO msg="ok" {"client_secret":"VAL_33_2_REC"} vis_rec=1`,
			}, "\n") + "\n"
			barriers := []diagQuoteBarrier{{pos: len("[REDACTED]"), enterLogfmtKnown: false, enterLogfmtQuoted: false}}
			out, _ := sanitizeRetainedSegmentWithTypedQuoteBarriersMapped(seg, barriers, false, nil, nil)
			checkNoForbidden(t, "2", out, "VAL_33_2", "LEAK_33_2", "LEAK_33_2_NEXT", "VAL_33_2_REC")
			if !strings.Contains(out, "vis_rec=1") {
				t.Fatalf("2 expected fresh structured record tail vis_rec=1 preserved, got:\n%s", out)
			}
		})
	})

	t.Run("i177_s34_review_followups", func(t *testing.T) {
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
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in %q", label, tok, out)
				}
			}
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}

		t.Run("1a_same_line_quote_after_unknown_barrier_fails_closed", func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				seg    string
				forbid []string
			}{
				{
					name:   "json_vis_key",
					seg:    "[REDACTED] " + `vis="{\"client_secret\":\"VAL_34_1A_P1" k=LEAK_34_1A t=1` + "\n",
					forbid: []string{"VAL_34_1A_P1", "LEAK_34_1A"},
				},
				{
					name:   "space_before_escaped_json",
					seg:    "[REDACTED] " + `k_close=" {\"client_secret\":\"VAL_34_1A" k=LEAK_34_1A t=1` + "\n",
					forbid: []string{"VAL_34_1A", "LEAK_34_1A"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					barriers := []diagQuoteBarrier{{pos: len("[REDACTED]"), enterLogfmtKnown: false, enterLogfmtQuoted: false}}
					out, _ := sanitizeRetainedSegmentWithTypedQuoteBarriersMapped(tc.seg, barriers, false, nil, nil)
					checkNoForbidden(t, tc.name, out, tc.forbid...)
				})
			}
		})

		t.Run("1b_multiline_unknown_baseline_next_line_quote_fails_closed", func(t *testing.T) {
			seg := strings.Join([]string{
				"[REDACTED]",
				"cont=1",
				`k_tail="{\"client_secret\":\"VAL_34_1B_P1" k=LEAK_34_1B t=1`,
				"LEAK_34_1B_NEXT",
			}, "\n") + "\n"
			barriers := []diagQuoteBarrier{{pos: len("[REDACTED]"), enterLogfmtKnown: false, enterLogfmtQuoted: false}}
			out, _ := sanitizeRetainedSegmentWithTypedQuoteBarriersMapped(seg, barriers, false, nil, nil)
			checkNoForbidden(t, "1b", out, "VAL_34_1B_P1", "LEAK_34_1B", "LEAK_34_1B_NEXT")
			if !strings.Contains(out, "cont=1") {
				t.Fatalf("1b expected plain non-secret token cont=1 before tail quote preserved, got:\n%s", out)
			}
		})

		t.Run("1c_unknown_barrier_at_pos0_trailing_escaped_quote_is_escaped_not_logfmt", func(t *testing.T) {
			segFull := strings.Join([]string{
				`k="{\"client_secret\":\"VAL_34_1C_P1`,
				`VAL_34_1C_NEXT" k=LEAK_34_1C t=1`,
			}, "\n") + "\n"
			barriers := []diagQuoteBarrier{{pos: 0, enterLogfmtKnown: false, enterLogfmtQuoted: false}}
			out, _ := sanitizeRetainedSegmentWithTypedQuoteBarriersMapped(segFull, barriers, false, nil, nil)
			checkNoForbidden(t, "1c/mapped", out, "VAL_34_1C_P1", "VAL_34_1C_NEXT", "LEAK_34_1C")

			segOpen := `k="{\"client_secret\":\"VAL_34_1C_P1`
			spans, exitQuote := appendQuotedCredentialPrefixSpansWithEntryKnownState(nil, segOpen, 0, false, false, true)
			if exitQuote != diagOpenQuoteEscaped {
				t.Fatalf("1c expected trailing escaped quote after unknown entry state to classify as diagOpenQuoteEscaped (not diagOpenQuoteEscapedLogfmt), got %v", exitQuote)
			}
			checkNoForbidden(t, "1c/open", applyDiagRedactionSpans(segOpen, spans), "VAL_34_1C_P1")
			outMappedOpen, _ := sanitizeRetainedSegmentWithTypedQuoteBarriersMapped(segOpen, barriers, false, nil, nil)
			checkNoForbidden(t, "1c/openMapped", outMappedOpen, "VAL_34_1C_P1")
		})

		t.Run("1d_canSanitizeCPref_unknown_barrier_to_escaped_json_fails_closed", func(t *testing.T) {
			cPref := `a=1 k_SEC34_1D=1 msg="open `
			l0 := cPref + "ML_34_1D_A"
			l1 := "ML_34_1D_B vis1=1"
			l2 := `k_tail="{\"client_secret\":\"VAL_34_1D_P1" k=LEAK_34_1D t=1`
			l3 := "LEAK_34_1D_NEXT"
			retained := strings.Join([]string{cPref + "[REDACTED] vis1=1", l2, l3}, "\n") + "\n"
			segLines := []diagRawLineEntry{
				{
					rawLine:                l0,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					overlapPreserved:       true,
					collapsedAppliedSpans:  []diagSpan{{start: len(cPref), end: len(l0), kind: diagSpanCred, repl: "[REDACTED]"}},
					collapsedAppliedCross:  true,
				},
				{
					rawLine:            l1,
					cleanLine:          cPref + "[REDACTED] vis1=1",
					collapsedPrefixLen: len(cPref),
					overlapPreserved:   true,
				},
				{rawLine: l2, cleanLine: l2},
				{rawLine: l3, cleanLine: l3},
			}
			prepSec, mlSec := buildTestSecrets("SEC34_1D", "ML_34_1D_A\nML_34_1D_B")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "1d", outStr, "SEC34_1D", "ML_34_1D_A", "ML_34_1D_B", "VAL_34_1D_P1", "LEAK_34_1D", "LEAK_34_1D_NEXT")
			markerPos := len("[REDACTED]")
			if !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("1d expected fail-closed unknown barrier at %d, got %+v (out=%q)", markerPos, rebuiltBarriers, outStr)
			}
		})

		t.Run("1e_fresh_structured_record_resets_unknown_before_pure_logfmt_line", func(t *testing.T) {
			seg := strings.Join([]string{
				"[REDACTED] vis1=1",
				`k_close=" {\"client_secret\":\"VAL_34_1E_CLOSE" k=LEAK_34_1E t=1`,
				"LEAK_34_1E_NEXT",
				"2026-11-28T12:00:00Z INFO reset_34_1e=1",
				`msg="{\"client_secret\":\"VAL_34_1E_REC" ok_34_1e=1`,
			}, "\n") + "\n"
			barriers := []diagQuoteBarrier{{pos: len("[REDACTED]"), enterLogfmtKnown: false, enterLogfmtQuoted: false}}
			out, _ := sanitizeRetainedSegmentWithTypedQuoteBarriersMapped(seg, barriers, false, nil, nil)
			checkNoForbidden(t, "1e", out, "VAL_34_1E_CLOSE", "LEAK_34_1E", "LEAK_34_1E_NEXT", "VAL_34_1E_REC")
			for _, vis := range []string{"vis1=1", "reset_34_1e=1", "ok_34_1e=1"} {
				if !strings.Contains(out, vis) {
					t.Fatalf("1e expected %q preserved before barrier or after fresh structured record reset, got:\n%s", vis, out)
				}
			}
		})

		t.Run("2_empty_multiline_rotation_fallback_quote_secret_emits_unknown_barrier", func(t *testing.T) {
			t.Run("a_unit_fallback_empty_multiline_quote_secret_emits_unknown_barrier", func(t *testing.T) {
				for _, tc := range []struct {
					name       string
					secretLine string
					secret     string
					forbid     []string
				}{
					{
						name:       "mid_token_quote_sets_raw_invalid",
						secretLine: `level=info tok=SEC_34_2"_Q`,
						secret:     `SEC_34_2"_Q`,
						forbid:     []string{"SEC_34_2", "VAL_34_2", "LEAK_34_2", "LEAK_34_2_NEXT"},
					},
					{
						name:       "closing_quote_flips_clean_open",
						secretLine: `level=info msg="open SEC_34_2" foo`,
						secret:     `SEC_34_2" foo`,
						forbid:     []string{"SEC_34_2", "VAL_34_2", "LEAK_34_2", "LEAK_34_2_NEXT"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						pre := tc.secretLine + "\n"
						tail := strings.Join([]string{
							`k_close="`,
							`k_34=1 {\"client_secret\":\"VAL_34_2" k=LEAK_34_2 t=1`,
							"LEAK_34_2_NEXT",
							"2026-11-28T12:00:00Z INFO vis_rec=1",
						}, "\n") + "\n"
						seg := pre + tail
						prepSec, mlSec := buildTestSecrets(tc.secret)
						if len(mlSec) != 0 {
							t.Fatalf("expected empty multilineSecrets, got %v", mlSec)
						}
						outSeg, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
							seg, 0, len(seg), nil, false,
							false, "", "", false, false, false, diagOpenQuoteNone, false, false,
							nil, nil, prepSec, nil, nil,
						)
						wantPos := strings.IndexByte(outSeg, '\n') + 1
						if wantPos <= 0 || !hasUnknownBarrier(outBarriers, wantPos) {
							t.Fatalf("%s expected fail-closed unknown barrier at pos=%d emitted by empty-multiline fallback, got barriers=%+v", tc.name, wantPos, outBarriers)
						}
						checkNoForbidden(t, tc.name, outSeg, tc.forbid...)
						if !strings.Contains(outSeg, "vis_rec=1") {
							t.Fatalf("%s expected fresh structured record tail vis_rec=1 preserved, got:\n%s", tc.name, outSeg)
						}
					})
				}
			})

			t.Run("b_real_Write_rotate_empty_multiline_quote_secret_fails_closed", func(t *testing.T) {
				for _, inCPref := range []bool{false, true} {
					name := "plain_retained_line_fallback"
					if inCPref {
						name = "cPref_line_with_single_secret"
					}
					t.Run(name, func(t *testing.T) {
						fillerLine := "k=" + strings.Repeat("a", 97) + "\n"
						filler := strings.Repeat(fillerLine, 648) // 64,800 bytes
						mlPre1 := "ML_PRE_34_2_1_" + strings.Repeat("b", 360)
						mlPre2 := "ML_PRE_34_2_2_" + strings.Repeat("c", 360)
						mlPre := mlPre1 + "\n" + mlPre2
						secQuote := `SEC_34_2"_Q`
						var phase1 string
						if inCPref {
							lContrib := "level=info tok=" + secQuote + " " + mlPre1 + "\n"
							lCur := mlPre2 + " vis_34_2=1\n"
							phase1 = filler + lContrib + lCur
						} else {
							lPlain := "level=info tok=" + secQuote + " safe_34_2=1\n"
							lContrib := "k_ml=" + mlPre1 + "\n"
							lCur := mlPre2 + " vis_34_2=1\n"
							phase1 = filler + lPlain + lContrib + lCur
						}

						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlPre)
						if _, err := buf.Write([]byte(phase1)); err != nil {
							t.Fatalf("%s Write(phase1) failed: %v", name, err)
						}

						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secQuote)
						tail := strings.Join([]string{
							`k_close="`,
							`k_34=1 {\"client_secret\":\"VAL_34_2" k=LEAK_34_2 t=1`,
							"LEAK_34_2_NEXT",
							"2026-11-28T12:00:00Z INFO vis_rec=1",
						}, "\n") + "\n"
						if _, err := buf.Write([]byte(tail)); err != nil {
							t.Fatalf("%s Write(tail) failed: %v", name, err)
						}
						out := buf.String()
						checkNoForbidden(t, name, out, "SEC_34_2", "ML_PRE_34_2_1_", "ML_PRE_34_2_2_", "VAL_34_2", "LEAK_34_2", "LEAK_34_2_NEXT")
						if !strings.Contains(out, "vis_rec=1") {
							t.Fatalf("%s expected fresh structured record tail vis_rec=1 preserved, got:\n%s", name, out)
						}
					})
				}
			})
		})
	})

	t.Run("i177_s35_review_followups", func(t *testing.T) {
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
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in %q", label, tok, out)
				}
			}
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown && !br.untypedInherit {
					return true
				}
			}
			return false
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}

		t.Run("1a_stale_known_barrier_downgrade_real_Write_and_unit", func(t *testing.T) {
			t.Run("unit_downgrade_without_mutating_caller_slice", func(t *testing.T) {
				l0 := "level=info tok=SEC_35_1A\"_Q safe=1\n"
				tail := strings.Join([]string{
					`k_close="`,
					`k_35=1 {\"client_secret\":\"VAL_35_1A" k=LEAK_35_1A t=1`,
					"LEAK_35_1A_NEXT",
				}, "\n") + "\n"
				seg := l0 + tail
				for _, origBr := range []diagQuoteBarrier{
					{pos: len(l0), enterLogfmtKnown: true, enterLogfmtQuoted: false},
					{pos: len(l0), untypedInherit: true},
				} {
					barriers := []diagQuoteBarrier{origBr}
					snapshot := slices.Clone(barriers)
					prepSec, _ := buildTestSecrets(`SEC_35_1A"_Q`)
					outSeg, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						seg, 0, len(seg), nil, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						barriers, nil, prepSec, nil, nil,
					)
					if !slices.Equal(barriers, snapshot) {
						t.Fatalf("caller barriers slice mutated: got %+v want %+v", barriers, snapshot)
					}
					checkNoForbidden(t, "unit_downgrade", outSeg, "SEC_35_1A", "VAL_35_1A", "LEAK_35_1A", "LEAK_35_1A_NEXT")
					wantPos := strings.IndexByte(outSeg, '\n') + 1
					if !hasUnknownBarrier(outBarriers, wantPos) || hasKnownBarrier(outBarriers, wantPos) {
						t.Fatalf("expected downgraded unknown barrier at %d, got %+v", wantPos, outBarriers)
					}
				}
			})

			t.Run("real_Write_quoteBarrierAfter_downgraded_after_rotation", func(t *testing.T) {
				var buf BoundedDiagBuffer
				secT1 := `TOK_T1\"`
				secQ := `SEC_35_1A"`
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secT1)
				phase1 := `{\"client_secret\":\"PART0` + "\n" + `TOK_T1\" vis=1" k2="open SEC_35_1A" ` + "\n"
				if _, err := buf.Write([]byte(phase1)); err != nil {
					t.Fatalf("Write(phase1) failed: %v", err)
				}
				var sawKnown bool
				buf.mu.Lock()
				for _, br := range buf.quoteBarriers {
					if br.enterLogfmtKnown {
						sawKnown = true
						break
					}
				}
				buf.mu.Unlock()
				if !sawKnown {
					t.Fatalf("expected pre-rotation Write() to record enterLogfmtKnown=true barrier")
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, secT1, secQ)
				tail := strings.Join([]string{
					`k_close="`,
					`k_35=1 {\"client_secret\":\"VAL_35_1A" k=LEAK_35_1A t=1`,
					"LEAK_35_1A_NEXT",
				}, "\n") + "\n"
				if _, err := buf.Write([]byte(tail)); err != nil {
					t.Fatalf("Write(tail) failed: %v", err)
				}
				out := buf.String()
				checkNoForbidden(t, "real_Write_downgrade", out, "TOK_T1", "SEC_35_1A", "VAL_35_1A", "LEAK_35_1A", "LEAK_35_1A_NEXT")
			})
		})

		t.Run("1b_deferred_multiline_span_downgrades_closing_line_known_barrier", func(t *testing.T) {
			l0 := "k1=\"a SEC_35_1C\" msg=\"still_open {\\\"client_secret\\\":\\\"VAL_ML_A\n"
			l1 := "VAL_ML_B\\\"\n"
			tail := strings.Join([]string{
				`k_close="`,
				`k_35=1 {\"client_secret\":\"VAL_35_1C" k=LEAK_35_1C t=1`,
				"LEAK_35_1C_NEXT",
			}, "\n") + "\n"
			seg := l0 + l1 + tail
			barriers := []diagQuoteBarrier{{pos: len(l0) + len(l1), enterLogfmtKnown: true, enterLogfmtQuoted: false}}
			snapshot := slices.Clone(barriers)
			prepSec, _ := buildTestSecrets(`SEC_35_1C"`)
			outSeg, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				seg, 0, len(seg), nil, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				barriers, nil, prepSec, nil, nil,
			)
			if !slices.Equal(barriers, snapshot) {
				t.Fatalf("1b caller barriers mutated: got %+v want %+v", barriers, snapshot)
			}
			checkNoForbidden(t, "1b", outSeg, "SEC_35_1C", "VAL_ML_A", "VAL_ML_B", "VAL_35_1C", "LEAK_35_1C", "LEAK_35_1C_NEXT")
			for _, br := range outBarriers {
				if br.enterLogfmtKnown {
					t.Fatalf("1b expected stale known barrier downgraded, got %+v", outBarriers)
				}
			}
		})

		t.Run("2_final_line_single_quote_secret_across_boundaries_and_pending", func(t *testing.T) {
			t.Run("a_unit_final_line_emits_end_of_segment_barrier", func(t *testing.T) {
				for _, tc := range []struct {
					name       string
					finalLine  string
					secret     string
					forbidToks []string
				}{
					{
						name:       "tok_invalid_quote",
						finalLine:  "level=info tok=SEC_35_2A\"_Q safe_35_2a=1\n",
						secret:     `SEC_35_2A"_Q`,
						forbidToks: []string{"SEC_35_2A", "VAL_35_2A", "LEAK_35_2A", "LEAK_35_2A_NEXT"},
					},
					{
						name:       "msg_open_closing_quote",
						finalLine:  "level=info msg=\"open SEC_35_2B\" foo=1\n",
						secret:     `SEC_35_2B" foo=1`,
						forbidToks: []string{"SEC_35_2B", "VAL_35_2A", "LEAK_35_2A", "LEAK_35_2A_NEXT"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						prepSec, _ := buildTestSecrets(tc.secret)
						outSeg, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
							tc.finalLine, 0, len(tc.finalLine), nil, false,
							false, "", "", false, false, false, diagOpenQuoteNone, false, false,
							nil, nil, prepSec, nil, nil,
						)
						if !hasUnknownBarrier(outBarriers, len(outSeg)) {
							t.Fatalf("%s expected fail-closed unknown barrier at len(outSeg)=%d, got %+v (outSeg=%q)", tc.name, len(outSeg), outBarriers, outSeg)
						}
						tail := strings.Join([]string{
							`k_close="`,
							`k_35=1 {\"client_secret\":\"VAL_35_2A" k=LEAK_35_2A t=1`,
							"LEAK_35_2A_NEXT",
							"2026-11-28T12:00:00Z INFO vis_rec=1",
						}, "\n") + "\n"
						combinedOut, _ := sanitizeRetainedSegmentWithTypedQuoteBarriersMapped(outSeg+tail, outBarriers, false, nil, nil)
						checkNoForbidden(t, tc.name, combinedOut, tc.forbidToks...)
						if !strings.Contains(combinedOut, "vis_rec=1") {
							t.Fatalf("%s expected vis_rec=1 preserved, got:\n%s", tc.name, combinedOut)
						}
					})
				}
			})

			t.Run("b_real_Write_rotation_eviction_and_trailing_pending", func(t *testing.T) {
				var buf BoundedDiagBuffer
				sec := `SEC_35_2B" foo=1`
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				if _, err := buf.Write([]byte("level=info msg=\"open " + sec + "\n")); err != nil {
					t.Fatalf("Write(phase1) failed: %v", err)
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, sec)
				if _, err := buf.Write([]byte("k_close=\"\n")); err != nil {
					t.Fatalf("Write(k_close) failed: %v", err)
				}
				// Pending fragment without trailing '\n' after k_close="
				if _, err := buf.Write([]byte(`k_35=1 {\"client_secret\":\"VAL_35_2B_P" k=LEAK_35_2B_PEND t=1`)); err != nil {
					t.Fatalf("Write(pending) failed: %v", err)
				}
				out := buf.String()
				checkNoForbidden(t, "pending_after_rotation", out, "SEC_35_2B", "VAL_35_2B_P", "LEAK_35_2B_PEND")

				// Eviction materialization boundary where subEnd ends on a single-line quote secret.
				var evictBuf BoundedDiagBuffer
				ml1 := "ML_EVICT_1_" + strings.Repeat("a", 300)
				ml2 := "ML_EVICT_2_" + strings.Repeat("b", 300)
				evictBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, ml1+"\n"+ml2)
				filler := strings.Repeat("k="+strings.Repeat("z", 97)+"\n", 640)
				lQuote := "level=info tok=SEC_35_EVICT\"_Q safe_evict=1\n"
				if _, err := evictBuf.Write([]byte(ml1 + "\n" + ml2 + "\n" + filler + lQuote)); err != nil {
					t.Fatalf("evictBuf Write(phase1) failed: %v", err)
				}
				evictBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, `SEC_35_EVICT"_Q`, ml1+"\n"+ml2)
				tail := strings.Repeat("pad=1\n", 120) + strings.Join([]string{
					`k_close="`,
					`k_35=1 {\"client_secret\":\"VAL_EVICT" k=LEAK_EVICT t=1`,
					"LEAK_EVICT_NEXT",
					"2026-11-28T12:00:00Z INFO vis_rec=1",
				}, "\n") + "\n"
				if _, err := evictBuf.Write([]byte(tail)); err != nil {
					t.Fatalf("evictBuf Write(tail) failed: %v", err)
				}
				evictOut := evictBuf.String()
				checkNoForbidden(t, "evict_boundary", evictOut, "SEC_35_EVICT", "ML_EVICT_1_", "ML_EVICT_2_", "VAL_EVICT", "LEAK_EVICT", "LEAK_EVICT_NEXT")
				if !strings.Contains(evictOut, "vis_rec=1") {
					t.Fatalf("evict_boundary expected vis_rec=1 preserved, got tail:\n%s", evictOut[max(0, len(evictOut)-256):])
				}
			})
		})

		t.Run("3_two_stage_widening_defers_downstream_candidate_without_truncation", func(t *testing.T) {
			t.Run("single_step_widening", func(t *testing.T) {
				l0 := "tok=SEC_35_3A\" vis=1\n"
				l1 := `msg="{\"client_secret\":\"VAL_35_3A" k_SEC_35_3B=1` + "\n"
				l2 := "LEAK_35_3_NEXT\n"
				l3 := "2026-11-28T12:00:00Z INFO vis_rec=1\n"
				seg := l0 + l1 + l2 + l3
				prepSec, _ := buildTestSecrets(`SEC_35_3A"`, "SEC_35_3B")
				for _, withStaleOrig := range []bool{false, true} {
					var barriers []diagQuoteBarrier
					if withStaleOrig {
						barriers = []diagQuoteBarrier{{pos: len(l0) + len(l1), enterLogfmtKnown: true, enterLogfmtQuoted: false}}
					}
					outSeg, _, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						seg, 0, len(seg), nil, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						barriers, nil, prepSec, nil, nil,
					)
					checkNoForbidden(t, fmt.Sprintf("widening_%v", withStaleOrig), outSeg, "SEC_35_3A", "SEC_35_3B", "VAL_35_3A", "LEAK_35_3_NEXT")
					if !strings.Contains(outSeg, "vis_rec=1") {
						t.Fatalf("withStaleOrig=%v expected vis_rec=1 preserved, got:\n%s", withStaleOrig, outSeg)
					}
				}
			})

			t.Run("cascade_defer_downgrade_then_widening", func(t *testing.T) {
				l0 := "k_SEC_35_C0=1 ML_35_A\n"
				l1 := "ML_35_B\n"
				l2 := `msg="{\"client_secret\":\"VAL_35_C2" k_SEC_35_C2=1` + "\n"
				l3 := "LEAK_35_C_NEXT\n"
				l4 := "2026-11-28T12:00:00Z INFO vis_rec=1\n"
				seg := l0 + l1 + l2 + l3 + l4
				barriers := []diagQuoteBarrier{{pos: len(l0) + len(l1), enterLogfmtKnown: true, enterLogfmtQuoted: false}}
				prepSec, mlSec := buildTestSecrets("SEC_35_C0", "SEC_35_C2", "ML_35_A\nML_35_B")
				outSeg, _, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					seg, 0, len(seg), nil, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					barriers, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, "cascade_widening", outSeg, "SEC_35_C0", "SEC_35_C2", "ML_35_A", "ML_35_B", "VAL_35_C2", "LEAK_35_C_NEXT")
				if !strings.Contains(outSeg, "vis_rec=1") {
					t.Fatalf("cascade_widening expected vis_rec=1 preserved, got:\n%s", outSeg)
				}
			})
		})

		t.Run("4_sp_end_closing_line_protection_and_fresh_record_and_level_key_mutation", func(t *testing.T) {
			t.Run("a_sp_end_protects_trailing_tokens_on_closing_line", func(t *testing.T) {
				l0 := "k1=\"a SEC_35_4A\" msg=\"still_open {\\\"client_secret\\\":\\\"VAL_ML_4A\n"
				l1 := `VAL_ML_4B\" k_after="{\"client_secret\":\"VAL_TRAIL_4A" k=LEAK_TRAIL_4A t=1` + "\n"
				l2 := "LEAK_4A_NEXT\n"
				l3 := "2026-11-28T12:00:00Z INFO vis_rec=1\n"
				seg := l0 + l1 + l2 + l3
				prepSec, _ := buildTestSecrets("SEC_35_4A")
				outSeg, _, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					seg, 0, len(seg), nil, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, nil, nil,
				)
				checkNoForbidden(t, "4a", outSeg, "SEC_35_4A", "VAL_ML_4A", "VAL_ML_4B", "VAL_TRAIL_4A", "LEAK_TRAIL_4A", "LEAK_4A_NEXT")
				if !strings.Contains(outSeg, "vis_rec=1") {
					t.Fatalf("4a expected vis_rec=1 preserved, got:\n%s", outSeg)
				}
			})

			t.Run("b_fresh_structured_record_after_quote_secret_preserves_downstream_logfmt", func(t *testing.T) {
				l0 := "level=info tok=SEC_35_4B\"_Q\n"
				l1 := "2026-11-28T12:00:00Z INFO reset_35=1\n"
				l2 := `msg="{\"client_secret\":\"VAL_35_4B" ok_35_4b=1` + "\n"
				seg := l0 + l1 + l2
				prepSec, _ := buildTestSecrets(`SEC_35_4B"_Q`)
				outSeg, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					seg, 0, len(seg), nil, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, nil, nil,
				)
				checkNoForbidden(t, "4b", outSeg, "SEC_35_4B", "VAL_35_4B")
				for _, vis := range []string{"reset_35=1", "ok_35_4b=1"} {
					if !strings.Contains(outSeg, vis) {
						t.Fatalf("4b expected %q preserved after fresh structured record reset, got:\n%s (barriers=%+v)", vis, outSeg, outBarriers)
					}
				}
				l0OutEnd := strings.IndexByte(outSeg, '\n') + 1
				if hasUnknownBarrier(outBarriers, l0OutEnd) {
					t.Fatalf("4b unexpected unknown barrier emitted right before fresh structured record at %d: %+v", l0OutEnd, outBarriers)
				}
			})

			t.Run("c_fresh_logfmt_level_key_mutation_fallback_fails_closed", func(t *testing.T) {
				l0 := "level=info k_SEC_35_4C=1 msg=\"open \n"
				l1 := `k_close="` + "\n"
				l2 := `k_35=1 {\"client_secret\":\"VAL_35_4C" k=LEAK_35_4C t=1` + "\n"
				l3 := "LEAK_35_4C_NEXT\n"
				seg := l0 + l1 + l2 + l3
				prepSec, _ := buildTestSecrets("SEC_35_4C")
				outSeg, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					seg, 0, len(seg), nil, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, nil, nil,
				)
				checkNoForbidden(t, "4c", outSeg, "SEC_35_4C", "VAL_35_4C", "LEAK_35_4C", "LEAK_35_4C_NEXT")
				wantPos := strings.IndexByte(outSeg, '\n') + 1
				if !hasUnknownBarrier(outBarriers, wantPos) {
					t.Fatalf("4c expected unknown barrier at %d after key-mutating fresh structured record, got %+v", wantPos, outBarriers)
				}
			})
		})
	})

	t.Run("i177_s36_review_followups", func(t *testing.T) {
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
		checkNoForbidden := func(t *testing.T, label, out string, forbidden ...string) {
			t.Helper()
			for _, tok := range forbidden {
				if strings.Contains(out, tok) {
					t.Fatalf("%s leaked forbidden token %q in %q", label, tok, out)
				}
			}
		}
		hasUnknownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && !br.enterLogfmtKnown && !br.untypedInherit {
					return true
				}
			}
			return false
		}
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown {
					return true
				}
			}
			return false
		}

		t.Run("1_resolveAgainstSpans_multiple_candidates_inside_same_multiline_span", func(t *testing.T) {
			l0 := "k1=\"a SEC_36_1A\" VAL_ML_36_1\n"
			l1 := "mid k_SEC_36_1B=1 msg=\"open\n"
			l2 := "VAL_ML_36_END\"\n"
			l3 := "2026-11-28T12:00:00Z INFO ok_after=1\n"
			seg := l0 + l1 + l2 + l3
			mlSecret := "VAL_ML_36_1\nmid k_SEC_36_1B=1 msg=\"open\nVAL_ML_36_END"
			prepSec, _ := buildTestSecrets(`SEC_36_1A"`, "k_SEC_36_1B=1", mlSecret)
			outSeg, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				seg, 0, len(seg), nil, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, nil, nil,
			)
			checkNoForbidden(t, "1_multi_candidates", outSeg, "SEC_36_1A", "k_SEC_36_1B", "VAL_ML_36_1", "VAL_ML_36_END")
			if !strings.Contains(outSeg, "ok_after=1") {
				t.Fatalf("1_multi_candidates expected ok_after=1 preserved, got:\n%s", outSeg)
			}
			const wantCollapsedPrefix = `k1="a [REDACTED] [REDACTED]`
			if !strings.HasPrefix(outSeg, wantCollapsedPrefix+"\"\n") {
				t.Fatalf("1_multi_candidates unexpected outSeg layout: %q", outSeg)
			}
			for _, br := range outBarriers {
				if br.pos < len(wantCollapsedPrefix) && !br.enterLogfmtKnown && !br.untypedInherit {
					t.Fatalf("1_multi_candidates unexpected barrier split inside span (< %d): %+v", len(wantCollapsedPrefix), outBarriers)
				}
			}
		})

		t.Run("2_advanceFresh_orig_unknown_at_fresh_structured_record_line_start", func(t *testing.T) {
			l0 := "pre=1\n"
			l1 := "2026-11-28T12:00:00Z INFO reset_36_2=1\n"
			l2 := "tok=SEC_36_2\" tail=1\n"
			l3 := "[REDACTED] k=\"{\\\"client_secret\\\":\\\"VAL_ML_36_2A\n"
			l4 := "mid k_SEC_36_2B=1 msg=\"open\n"
			l5 := "VAL_ML_36_2B\\\"\n"
			seg := l0 + l1 + l2 + l3 + l4 + l5
			barriers := []diagQuoteBarrier{{pos: len(l0), enterLogfmtKnown: false, enterLogfmtQuoted: false}}
			prepSec, _ := buildTestSecrets(`SEC_36_2"`, "k_SEC_36_2B=1")
			outSeg, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				seg, 0, len(seg), nil, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				barriers, nil, prepSec, nil, nil,
			)
			checkNoForbidden(t, "2_advanceFresh", outSeg, "SEC_36_2", "k_SEC_36_2B", "VAL_ML_36_2A", "VAL_ML_36_2B")
			if !strings.Contains(outSeg, "reset_36_2=1") {
				t.Fatalf("2_advanceFresh expected reset_36_2=1 preserved, got:\n%s", outSeg)
			}
			firstNL := strings.IndexByte(outSeg, '\n')
			secondNL := firstNL + 1 + strings.IndexByte(outSeg[firstNL+1:], '\n')
			thirdNL := secondNL + 1 + strings.IndexByte(outSeg[secondNL+1:], '\n')
			if !hasUnknownBarrier(outBarriers, thirdNL+1) {
				t.Fatalf("2_advanceFresh expected transition unknown barrier after l2 at %d, got %+v", thirdNL+1, outBarriers)
			}
		})

		t.Run("3_merge_suppresses_stale_downstream_known_barriers_and_S34_1a_midline", func(t *testing.T) {
			t.Run("a_stale_downstream_known_and_untyped_suppressed_while_unknown", func(t *testing.T) {
				l0 := "level=info tok=SEC_36_3A\"_Q\n"
				l1 := "plain_no_ts=1\n"
				l2 := `k_36=1 "{\"client_secret\":\"VAL_36_3A" k=LEAK_36_3A t=1` + "\n"
				l3 := "LEAK_36_3A_NEXT\n"
				seg := l0 + l1 + l2 + l3
				prepSec, _ := buildTestSecrets(`SEC_36_3A"_Q`)
				for _, staleBr := range []diagQuoteBarrier{
					{pos: len(l0) + len(l1), enterLogfmtKnown: true, enterLogfmtQuoted: false},
					{pos: len(l0) + len(l1), untypedInherit: true},
				} {
					barriers := []diagQuoteBarrier{staleBr}
					outSeg, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						seg, 0, len(seg), nil, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						barriers, nil, prepSec, nil, nil,
					)
					checkNoForbidden(t, "3a_stale", outSeg, "SEC_36_3A", "VAL_36_3A", "LEAK_36_3A", "LEAK_36_3A_NEXT")
					if !strings.Contains(outSeg, "plain_no_ts=1") {
						t.Fatalf("3a_stale expected plain_no_ts=1 preserved, got:\n%s", outSeg)
					}
					for _, br := range outBarriers {
						if br.enterLogfmtKnown || br.untypedInherit {
							t.Fatalf("3a_stale unexpected non-unknown barrier survived: %+v", outBarriers)
						}
					}
				}
			})

			t.Run("b_fresh_record_downstream_clears_stale_quoted_flag", func(t *testing.T) {
				l0 := "level=info tok=SEC_36_3B\"_Q\n"
				l1 := "plain_no_ts=1\n"
				l2 := "2026-11-28T12:00:00Z INFO reset_36_3b=1\n"
				l3 := `msg="{\"client_secret\":\"VAL_36_3B" ok_36_3b=1` + "\n"
				seg := l0 + l1 + l2 + l3
				prepSec, _ := buildTestSecrets(`SEC_36_3B"_Q`)
				barriers := []diagQuoteBarrier{
					{pos: len(l0) + len(l1), enterLogfmtKnown: true, enterLogfmtQuoted: true},
				}
				outSeg, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					seg, 0, len(seg), nil, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					barriers, nil, prepSec, nil, nil,
				)
				checkNoForbidden(t, "3b_fresh_reset", outSeg, "SEC_36_3B", "VAL_36_3B")
				for _, vis := range []string{"reset_36_3b=1", "ok_36_3b=1"} {
					if !strings.Contains(outSeg, vis) {
						t.Fatalf("3b_fresh_reset expected %q preserved, got:\n%s", vis, outSeg)
					}
				}
				for _, br := range outBarriers {
					if br.enterLogfmtKnown && br.enterLogfmtQuoted {
						t.Fatalf("3b_fresh_reset leaked stale enterLogfmtQuoted=true barrier on fresh record: %+v", outBarriers)
					}
				}
			})

			t.Run("c_midline_known_barrier_after_redacted_prefix_catches_S34_1a_mutation", func(t *testing.T) {
				l0 := "VAL_ML_B[REDACTED] a=\"1\" k_SEC_36_3C=1 msg=\"open\n"
				l1 := `k="{\"client_secret\":\"VAL_36_3C` + "\n"
				l2 := `VAL_36_3C_NEXT" k=LEAK_36_3C t=1` + "\n"
				seg := l0 + l1 + l2
				prepSec, _ := buildTestSecrets("k_SEC_36_3C=1")
				barriers := []diagQuoteBarrier{
					{pos: len("VAL_ML_B[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
				}
				outSeg, _, _, _, outBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					seg, 0, len(seg), nil, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					barriers, nil, prepSec, nil, nil,
				)
				checkNoForbidden(t, "3c_S34_1a", outSeg, "k_SEC_36_3C", "VAL_36_3C", "VAL_36_3C_NEXT", "LEAK_36_3C")
				wantPos := strings.IndexByte(outSeg, '\n') + 1
				if !hasUnknownBarrier(outBarriers, wantPos) {
					t.Fatalf("3c_S34_1a expected unknown barrier at %d after midline barrier mutation, got %+v", wantPos, outBarriers)
				}
			})
		})

		t.Run("4_tryMaterialize_and_evict_prior_unknown_barrier_before_boundary", func(t *testing.T) {
			t.Run("a_fallback_returns_unknown_prevBarrier_metadata", func(t *testing.T) {
				l0 := "tok=SEC_36_4A\" safe=1\n"
				l1 := "plain_cont=1\n"
				pendingRaw := "[REDACTED] mid=1"
				seg := l0 + l1
				prepSec, _ := buildTestSecrets(`SEC_36_4A"`)
				_, _, _, _, outBarriers, _, _, _, pendMeta := sanitizeSegmentWithMultilineRecoveryFull(
					seg, 0, len(seg), nil, false,
					true, pendingRaw, pendingRaw, false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, nil, nil,
				)
				if len(outBarriers) == 0 {
					t.Fatalf("4a expected unknown barrier in outBarriers")
				}
				if !pendMeta.prevBarrier || pendMeta.prevBarrierKnown {
					t.Fatalf("4a expected fallback to report prevBarrier=true, prevBarrierKnown=false, got %+v", pendMeta)
				}
			})

			t.Run("b_real_Write_collapsed_and_materialized_tail_stays_unknown", func(t *testing.T) {
				var buf BoundedDiagBuffer
				mlSecret := "TOK_36_4B_PART1\nTOK_36_4B_PART2"
				secQ := `SEC_36_4B"`
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
				phase1 := strings.Join([]string{
					`tok=SEC_36_4B" safe=1`,
					`k_open=" TOK_36_4B_PART1`,
				}, "\n") + "\n"
				if _, err := buf.Write([]byte(phase1)); err != nil {
					t.Fatalf("Write(phase1) failed: %v", err)
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret, secQ)
				phase2 := strings.Join([]string{
					"TOK_36_4B_PART2 mid=1",
					`k_close="`,
					`k_36=1 {\"client_secret\":\"VAL_36_4B" k=LEAK_36_4B t=1`,
					"LEAK_36_4B_NEXT",
				}, "\n") + "\n"
				if _, err := buf.Write([]byte(phase2)); err != nil {
					t.Fatalf("Write(phase2) failed: %v", err)
				}
				out := buf.String()
				checkNoForbidden(t, "4b_real_Write", out, "SEC_36_4B", "TOK_36_4B_PART1", "TOK_36_4B_PART2", "VAL_36_4B", "LEAK_36_4B", "LEAK_36_4B_NEXT")
			})

			t.Run("c_materializeSegmentBeforeEvictLocked_suppresses_stale_suffix_barriers", func(t *testing.T) {
				var buf BoundedDiagBuffer
				mlSecret := "ML_36_4C_A\nML_36_4C_B"
				secQ := `SEC_36_4C"`
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "DUMMY_36_4C_A\nDUMMY_36_4C_B")
				seg0 := "tok=SEC_36_4C\" safe=1\nML_36_4C_A\nML_36_4C_B\n"
				seg1NoFresh := "plain_suffix=1\n"
				seg1Mid := "plain_suffix_2=1\n"
				seg1Fresh := "2026-11-28T12:00:00Z INFO fresh_suffix=1\n"
				if _, err := buf.Write([]byte(seg0 + seg1NoFresh + seg1Mid + seg1Fresh)); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret, secQ)
				buf.mu.Lock()
				sub0End := len(seg0)
				sub1End := len(seg0) + len(seg1NoFresh)
				sub2End := sub1End + len(seg1Mid)
				buf.omittedMarkers = []diagOmittedRange{
					{start: sub0End, end: sub0End},
				}
				for i := range buf.rawLines {
					if i >= 3 {
						buf.rawLines[i].segID = 1
					}
				}
				buf.quoteBarriers = []diagQuoteBarrier{
					{pos: sub0End, enterLogfmtKnown: true, enterLogfmtQuoted: false},
					{pos: sub1End, enterLogfmtKnown: true, enterLogfmtQuoted: false},
					{pos: sub1End, untypedInherit: true},
					{pos: sub2End, enterLogfmtKnown: true, enterLogfmtQuoted: true},
				}
				changed := buf.materializeSegmentBeforeEvictLocked(0)
				gotBarriers := slices.Clone(buf.quoteBarriers)
				gotRetained := buf.retained.String()
				buf.mu.Unlock()
				if !changed {
					t.Fatalf("4c expected materializeSegmentBeforeEvictLocked(0) to return true")
				}
				checkNoForbidden(t, "4c_evict", gotRetained, "ML_36_4C_A", "ML_36_4C_B", "SEC_36_4C")
				seg0CleanEnd := len("tok=[REDACTED] safe=1\n[REDACTED]\n")
				if hasKnownBarrier(gotBarriers, seg0CleanEnd) ||
					hasKnownBarrier(gotBarriers, seg0CleanEnd+len(seg1NoFresh)) {
					t.Fatalf("4c expected stale known suffix barriers before fresh record suppressed, got %+v (retained=%q)", gotBarriers, gotRetained)
				}
				for _, br := range gotBarriers {
					if br.untypedInherit {
						t.Fatalf("4c expected stale untypedInherit suffix barrier suppressed before fresh record, got %+v", gotBarriers)
					}
				}
				freshStart := seg0CleanEnd + len(seg1NoFresh) + len(seg1Mid)
				var sawResetKnown bool
				for _, br := range gotBarriers {
					if br.pos == freshStart && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
						sawResetKnown = true
					}
				}
				if !sawResetKnown {
					t.Fatalf("4c expected fresh structured record barrier at %d to reset enterLogfmtQuoted=false, got %+v", freshStart, gotBarriers)
				}
			})
		})

		t.Run("5_pendingRaw_fresh_structured_record_after_unknown_eof_not_overredacted", func(t *testing.T) {
			l0 := "tok=SEC_36_5\" foo=1\n"
			pendingFresh := "2026-11-28T12:00:00Z INFO reset=1 tok=ok_36"
			pendingNonFresh := `nonfresh k="{\"client_secret\":\"VAL_36_5" k=LEAK_36_5`
			prepSec, _ := buildTestSecrets(`SEC_36_5"`)

			// Fallback path (retainedMeta == nil)
			_, outFreshPend, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				l0, 0, len(l0), nil, false,
				true, pendingFresh, pendingFresh, false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, nil, nil,
			)
			if !strings.Contains(outFreshPend, "reset=1") || !strings.Contains(outFreshPend, "ok_36") {
				t.Fatalf("5 fallback expected fresh structured pending preserved, got %q", outFreshPend)
			}
			_, outNonFreshPend, handledNonFresh, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				l0, 0, len(l0), nil, false,
				true, pendingNonFresh, pendingNonFresh, false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, nil, nil,
			)
			if !handledNonFresh {
				t.Fatalf("5 fallback expected non-fresh pending to be handled fail-closed")
			}
			checkNoForbidden(t, "5_fallback_nonfresh", outNonFreshPend, "VAL_36_5", "LEAK_36_5")

			// Tracked clean-layout path (rawLines + retainedMeta)
			rawLines := []diagRawLineEntry{
				{
					rawLine:    strings.TrimSuffix(l0, "\n"),
					rawWithNL:  l0,
					cleanLine:  strings.TrimSuffix(l0, "\n"),
					cleanStart: 0,
					cleanEnd:   len(l0),
					metaID:     1,
					metaMinID:  1,
					metaMaxID:  1,
					segID:      0,
				},
			}
			retMeta := []diagRetainedLineMeta{
				{cleanStart: 0, cleanEnd: int32(len(l0)), minID: 1, maxID: 1},
			}
			_, trackedFreshPend, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				l0, 0, len(l0), rawLines, false,
				true, pendingFresh, pendingFresh, false, false, false, diagOpenQuoteNone, false, false,
				nil, retMeta, prepSec, nil, nil,
			)
			if !strings.Contains(trackedFreshPend, "reset=1") || !strings.Contains(trackedFreshPend, "ok_36") {
				t.Fatalf("5 tracked expected fresh structured pending preserved, got %q", trackedFreshPend)
			}
			_, trackedNonFreshPend, _, _, _, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				l0, 0, len(l0), rawLines, false,
				true, pendingNonFresh, pendingNonFresh, false, false, false, diagOpenQuoteNone, false, false,
				nil, retMeta, prepSec, nil, nil,
			)
			checkNoForbidden(t, "5_tracked_nonfresh", trackedNonFreshPend, "VAL_36_5", "LEAK_36_5")
		})
	})

}
