// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"slices"
	"strings"
	"testing"
	"time"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func TestIssue174And177DiagRedactionPart2(t *testing.T) {
	paritySteps := []int{0, 1, 7, 4096}
	writeChunks := writeDiagBoundaryChunks
	_ = paritySteps
	_ = writeChunks

	t.Run("i177_s14_review_followups", func(t *testing.T) {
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

		t.Run("1_pendingQuotedSecret_leadRedactedRaw", func(t *testing.T) {
			t.Run("a_pendQuote_closing_before_escaped_secret_preserves_snapFalse", func(t *testing.T) {
				l0 := "level=info msg=\"open_logfmt \n"
				l3 := `vis=1 OPEN_INNER\"client_secret\":\"INNER_14A\" k=v SEC_END_14A` + "\n"
				l4 := "NEXT_14A\n"
				l5 := `msg="{\"client_secret\":\"LEAK_14A_A` + "\n"
				l6 := `LEAK_14A_B"` + "\n"
				retained := l0 + l3 + l4 + l5 + l6
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_logfmt `,
						cleanLine:  `level=info msg="open_logfmt `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                `close" PRE_14A ML_14A`,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_14A_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            `OPEN_INNER\"client_secret\":\"INNER_14A\" k=v SEC_END_14A`,
						cleanLine:          strings.TrimSuffix(l3, "\n"),
						pendQuote:          diagOpenQuoteEscaped,
						collapsedPrefixLen: len("vis=1 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
						cleanStart: len(l0),
						cleanEnd:   len(l0) + len(l3),
					},
					{
						rawLine:    "NEXT_14A",
						cleanLine:  "NEXT_14A",
						cleanStart: len(l0) + len(l3),
						cleanEnd:   len(l0) + len(l3) + len(l4),
					},
					{
						rawLine:    strings.TrimSuffix(l5, "\n"),
						cleanLine:  strings.TrimSuffix(l5, "\n"),
						cleanStart: len(l0) + len(l3) + len(l4),
						cleanEnd:   len(l0) + len(l3) + len(l4) + len(l5),
					},
					{
						rawLine:    strings.TrimSuffix(l6, "\n"),
						cleanLine:  strings.TrimSuffix(l6, "\n"),
						cleanStart: len(l0) + len(l3) + len(l4) + len(l5),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_14A ML_14A\nML_14A_CONT", "SEC_END_14A\nNEXT_14A")
				// Untainted collapsed prefix verifies pendQuote leadRedactedRaw == false preserves snapFalse.
				untaintedSeg := slices.Clone(segLines)
				untaintedSeg[1].collapsedAppliedSpans = []diagSpan{{
					start: len(`close" `),
					end:   len(`close" PRE_14A ML_14A`),
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				}}
				untaintedSeg[1].collapsedAppliedCross = true
				untaintedOut, _, _, _, untaintedBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), untaintedSeg, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"OPEN_INNER", "INNER_14A", "SEC_END_14A", "NEXT_14A", "LEAK_14A_A", "LEAK_14A_B"} {
					if strings.Contains(untaintedOut, bad) {
						t.Fatalf("untainted leaked %q when pendQuote returned false hasLeadRedacted: outStr=%q barriers=%+v", bad, untaintedOut, untaintedBarriers)
					}
				}
				wantPosUntainted := len(l0) + 4
				var preserved bool
				for _, br := range untaintedBarriers {
					if br.pos == wantPosUntainted && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
						preserved = true
					}
				}
				if !preserved {
					t.Fatalf("expected untainted pendQuote path to preserve snapFalse at pos=%d, got %+v", wantPosUntainted, untaintedBarriers)
				}
				// Tainted collapsed prefix with inherited pendQuote fails closed rather than trusting stale pendQuote.
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"INNER_14A", "SEC_END_14A", "NEXT_14A", "LEAK_14A_A", "LEAK_14A_B"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("tainted leaked %q: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundFailClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote, got %+v", wantPos, rebuiltBarriers)
					}
					if br.pos == wantPos && !br.enterLogfmtKnown {
						foundFailClosed = true
					}
				}
				if !foundFailClosed {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("b_pendQuote_merged_lead_opening_logfmt_quote_clears_snapFalse", func(t *testing.T) {
				l2 := `vis=1 close" msg="SEC_OPEN_14A vis_tail_14a SEC_END_14A` + "\n"
				l3 := "NEXT_14A\n"
				retained := l2 + l3
				segLines := []diagRawLineEntry{
					{
						rawLine:                "PRE_14A ML_14A",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:           "ML_14A_CONT",
						collapsedIntoNext: true,
						cleanStart:        0,
						cleanEnd:          0,
					},
					{
						rawLine:            `close" msg="SEC_OPEN_14A vis_tail_14a SEC_END_14A`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
						collapsedPrefixLen: len("vis=1 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
						cleanStart: 0,
						cleanEnd:   len(l2),
					},
					{
						rawLine:    "NEXT_14A",
						cleanLine:  "NEXT_14A",
						cleanStart: len(l2),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_14A ML_14A\nML_14A_CONT", `" msg="SEC_OPEN_14A`, "SEC_END_14A\nNEXT_14A")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "SEC_OPEN_14A") || strings.Contains(outStr, "SEC_END_14A") || strings.Contains(outStr, "NEXT_14A") || !strings.Contains(outStr, "vis_tail_14a") {
					t.Fatalf("unexpected output for pendQuote post-close quote-opening secret: outStr=%q", outStr)
				}
				var foundFailClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == len("[REDACTED]") {
						if br.enterLogfmtKnown {
							t.Fatalf("expected fail-closed unknown barrier when cPref is tainted with inherited pendQuote/pendLogfmt, got %+v", rebuiltBarriers)
						}
						foundFailClosed = true
					}
				}
				if !foundFailClosed {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", len("[REDACTED]"), rebuiltBarriers)
				}
			})
			t.Run("c_pendQuote_direct_helper_leadRedactedRaw_all_paths", func(t *testing.T) {
				pemHeader := "-----BEGIN PRIVATE KEY-----"
				cases := []struct {
					name           string
					line           string
					pendQuote      diagOpenQuoteKind
					pendLogfmt     bool
					extraSpans     []diagSpan
					wantClean      string
					wantNextIn     bool
					wantExitLogfmt bool
					wantHasLead    bool
				}{
					{
						name:           "unclosed_pendQuote_whitespace_only",
						line:           "   ",
						pendQuote:      diagOpenQuotePlain,
						extraSpans:     []diagSpan{{start: 0, end: 3, kind: diagSpanCred, repl: "[REDACTED]"}},
						wantClean:      "[REDACTED]",
						wantExitLogfmt: false,
						wantHasLead:    true,
					},
					{
						name:           "unclosed_pendQuote_pem_header_prefix",
						line:           "prefix " + pemHeader,
						pendQuote:      diagOpenQuotePlain,
						wantClean:      "[REDACTED][REDACTED_PRIVATE_KEY]",
						wantNextIn:     true,
						wantExitLogfmt: false,
						wantHasLead:    true,
					},
					{
						name:           "closed_pendQuote_empty_tail_merged_quote",
						line:           `secret_part"`,
						pendQuote:      diagOpenQuotePlain,
						extraSpans:     []diagSpan{{start: 0, end: len(`secret_part"`), kind: diagSpanCred, repl: "[REDACTED]"}},
						wantClean:      "[REDACTED]",
						wantExitLogfmt: false,
						wantHasLead:    true,
					},
					{
						name:           "closed_pendQuote_pem_header_tail_slices_post_quote_only",
						line:           `secret_part" msg="OPEN ` + pemHeader,
						pendQuote:      diagOpenQuotePlain,
						pendLogfmt:     true,
						extraSpans:     []diagSpan{{start: 0, end: len(`secret_part" msg="OPEN `), kind: diagSpanCred, repl: "[REDACTED]"}},
						wantClean:      `[REDACTED][REDACTED_PRIVATE_KEY]`,
						wantNextIn:     true,
						wantExitLogfmt: true,
						wantHasLead:    true,
					},
					{
						name:           "closed_pendQuote_non_logfmt_pem_header_tail_stays_false",
						line:           `secret_part" msg="OPEN ` + pemHeader,
						pendQuote:      diagOpenQuotePlain,
						pendLogfmt:     false,
						extraSpans:     []diagSpan{{start: 0, end: len(`secret_part" msg="OPEN `), kind: diagSpanCred, repl: "[REDACTED]"}},
						wantClean:      `[REDACTED][REDACTED_PRIVATE_KEY]`,
						wantNextIn:     true,
						wantExitLogfmt: false,
						wantHasLead:    true,
					},
					{
						name:           "closed_pendQuote_closing_msg_quote_not_treated_as_open",
						line:           `k=1 msg="SEC_OPEN vis_tail`,
						pendQuote:      diagOpenQuotePlain,
						extraSpans:     []diagSpan{{start: 4, end: len(`k=1 msg="SEC_OPEN`), kind: diagSpanCred, repl: "[REDACTED]"}},
						wantClean:      "[REDACTED] vis_tail",
						wantExitLogfmt: false,
						wantHasLead:    true,
					},
					{
						name:           "closed_pendQuote_post_tail_msg_quote_sets_exit_logfmt",
						line:           `close" msg="SEC_OPEN vis_tail`,
						pendQuote:      diagOpenQuotePlain,
						pendLogfmt:     true,
						extraSpans:     []diagSpan{{start: 5, end: len(`close" msg="SEC_OPEN`), kind: diagSpanCred, repl: "[REDACTED]"}},
						wantClean:      "[REDACTED] vis_tail",
						wantExitLogfmt: true,
						wantHasLead:    true,
					},
					{
						name:           "closed_pendQuote_non_logfmt_post_tail_msg_quote_stays_false",
						line:           `close" msg="SEC_OPEN vis_tail`,
						pendQuote:      diagOpenQuotePlain,
						pendLogfmt:     false,
						extraSpans:     []diagSpan{{start: 5, end: len(`close" msg="SEC_OPEN`), kind: diagSpanCred, repl: "[REDACTED]"}},
						wantClean:      "[REDACTED] vis_tail",
						wantExitLogfmt: false,
						wantHasLead:    true,
					},
				}
				for _, tc := range cases {
					t.Run(tc.name, func(t *testing.T) {
						clean, nextIn, _, _, _, _, exitLogfmt, hasLead := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
							tc.line, false, false, false, tc.pendQuote, tc.pendLogfmt, nil, nil, tc.extraSpans,
						)
						if clean != tc.wantClean || nextIn != tc.wantNextIn || exitLogfmt != tc.wantExitLogfmt || hasLead != tc.wantHasLead {
							t.Fatalf("got clean=%q nextIn=%v exitLogfmt=%v hasLead=%v; want clean=%q nextIn=%v exitLogfmt=%v hasLead=%v",
								clean, nextIn, exitLogfmt, hasLead, tc.wantClean, tc.wantNextIn, tc.wantExitLogfmt, tc.wantHasLead)
						}
					})
				}
			})
		})

		t.Run("2_literal_redacted_prefix_preserves_snapFalse_and_avoids_overredaction", func(t *testing.T) {
			l0 := "level=info msg=\"open_logfmt \n"
			l3 := `vis=1 [REDACTED] msg="{\"client_secret\":\"SECRET_14B\"}" vis_safe_14b` + "\n"
			retained := l0 + l3
			segLines := []diagRawLineEntry{
				{
					rawLine:    `level=info msg="open_logfmt `,
					cleanLine:  `level=info msg="open_logfmt `,
					exitQuote:  diagOpenQuoteEscapedLogfmt,
					cleanStart: 0,
					cleanEnd:   len(l0),
				},
				{
					rawLine:                `close" PRE_14B ML_14B`,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             len(l0),
					cleanEnd:               len(l0),
				},
				{
					rawLine:           "ML_14B_CONT",
					collapsedIntoNext: true,
					cleanStart:        len(l0),
					cleanEnd:          len(l0),
				},
				{
					rawLine:            `[REDACTED] msg="{\"client_secret\":\"SECRET_14B\"}" vis_safe_14b`,
					cleanLine:          strings.TrimSuffix(l3, "\n"),
					collapsedPrefixLen: len("vis=1 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
					cleanStart: len(l0),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_14B ML_14B\nML_14B_CONT")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			if strings.Contains(outStr, "SECRET_14B") {
				t.Fatalf("leaked SECRET_14B with literal [REDACTED] prefix: outStr=%q", outStr)
			}
			if !strings.Contains(outStr, "vis_safe_14b") {
				t.Fatalf("over-redacted vis_safe_14b when literal [REDACTED] cleared snapFalse: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
			}
			wantPos := len(l0) + len("[REDACTED]")
			var preserved bool
			for _, br := range rebuiltBarriers {
				if br.pos == wantPos && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
					preserved = true
				}
			}
			if !preserved {
				t.Fatalf("expected literal [REDACTED] prefix to retain snapFalse at pos=%d, got %+v", wantPos, rebuiltBarriers)
			}
		})

		t.Run("3_applyDiagRedactionSpansWithLeadPrefix_exact_repl_check", func(t *testing.T) {
			out, lead, has := applyDiagRedactionSpansWithLeadPrefix(
				"PEM_HEAD tail",
				[]diagSpan{{start: 0, end: 8, kind: diagSpanPEM, repl: "[REDACTED_PRIVATE_KEY]"}},
			)
			if out != "[REDACTED_PRIVATE_KEY] tail" || has || lead != "" {
				t.Fatalf("expected hasLead=false for [REDACTED_PRIVATE_KEY], got out=%q lead=%q has=%v", out, lead, has)
			}
			outExtra, leadExtra, hasExtra := applyDiagRedactionSpansWithLeadPrefix(
				"SECRET tail",
				[]diagSpan{{start: 0, end: 6, kind: diagSpanCred, repl: "[REDACTED]_EXTRA"}},
			)
			if outExtra != "[REDACTED]_EXTRA tail" || hasExtra || leadExtra != "" {
				t.Fatalf("expected hasLead=false for [REDACTED]_EXTRA, got out=%q lead=%q has=%v", outExtra, leadExtra, hasExtra)
			}
			outOverlap, leadOverlap, hasOverlap := applyDiagRedactionSpansWithLeadPrefix(
				"[REDACTED] tail",
				[]diagSpan{{start: 5, end: 8, kind: diagSpanCred, repl: "[REDACTED]"}},
			)
			if outOverlap != "[REDA[REDACTED]D] tail" || hasOverlap || leadOverlap != "" {
				t.Fatalf("expected hasLead=false when span overlaps literal [REDACTED] prefix, got out=%q lead=%q has=%v", outOverlap, leadOverlap, hasOverlap)
			}
			out2, lead2, has2 := applyDiagRedactionSpansWithLeadPrefix(
				"[REDACTED] SEC_14C",
				[]diagSpan{{start: 11, end: 18, kind: diagSpanCred, repl: "[REDACTED]"}},
			)
			if out2 != "[REDACTED] [REDACTED]" || !has2 || lead2 != "[REDACTED]" {
				t.Fatalf("expected literal [REDACTED] prefix detected when span starts at >=10, got out=%q lead=%q has=%v", out2, lead2, has2)
			}
		})
	})

	t.Run("i177_s15_review_followups", func(t *testing.T) {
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

		t.Run("1_pendQuote_plain_closing_msg_eq_quote_preserves_snapFalse", func(t *testing.T) {
			l2 := `vis=1 k=1 msg="SEC_OPEN_15A vis_tail_15a SEC_END_15A` + "\n"
			l3 := "NEXT_15A\n"
			l4 := `msg="{\"client_secret\":\"LEAK_15_A` + "\n"
			l5 := `LEAK_15_B"` + "\n"
			retained := l2 + l3 + l4 + l5
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_15A ML_15A",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "ML_15A_CONT",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            `k=1 msg="SEC_OPEN_15A vis_tail_15a SEC_END_15A`,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					pendQuote:          diagOpenQuotePlain,
					collapsedPrefixLen: len("vis=1 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
				{
					rawLine:    "NEXT_15A",
					cleanLine:  "NEXT_15A",
					cleanStart: len(l2),
					cleanEnd:   len(l2) + len(l3),
				},
				{
					rawLine:    strings.TrimSuffix(l4, "\n"),
					cleanLine:  strings.TrimSuffix(l4, "\n"),
					cleanStart: len(l2) + len(l3),
					cleanEnd:   len(l2) + len(l3) + len(l4),
				},
				{
					rawLine:    strings.TrimSuffix(l5, "\n"),
					cleanLine:  strings.TrimSuffix(l5, "\n"),
					cleanStart: len(l2) + len(l3) + len(l4),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_15A ML_15A\nML_15A_CONT", `msg="SEC_OPEN_15A`, "SEC_END_15A\nNEXT_15A")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			for _, bad := range []string{"SEC_OPEN_15A", "SEC_END_15A", "NEXT_15A", "LEAK_15_A", "LEAK_15_B"} {
				if strings.Contains(outStr, bad) {
					t.Fatalf("leaked %q when pendQuote closing msg=\" cleared snapFalse: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
				}
			}
			if !strings.Contains(outStr, "vis_tail_15a") {
				t.Fatalf("expected vis_tail_15a preserved, got outStr=%q", outStr)
			}
			wantPos := len("[REDACTED]")
			var foundFailClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == wantPos && br.enterLogfmtKnown {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote, got %+v", wantPos, rebuiltBarriers)
				}
				if br.pos == wantPos && !br.enterLogfmtKnown {
					foundFailClosed = true
				}
			}
			if !foundFailClosed {
				t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
			}
		})
	})

	t.Run("i177_s16_review_followups", func(t *testing.T) {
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

		t.Run("1a_escapedLogfmt_midline_close_leadTail_closes_logfmt_redacts", func(t *testing.T) {
			l0 := "level=info msg=\"open_outer \n"
			l2 := `vis=0 SEC_16A\" foo=" vis=1 TAIL_16A` + "\n"
			l3 := "NEXT_16A\n"
			l4 := `msg="{\"client_secret\":\"LEAK_16A_SECRET" ok_16a=1` + "\n"
			l5 := "2026-01-01T00:00:00Z INFO reset_16a=1\n"
			l6 := `msg="{\"client_secret\":\"LEAK_16A_REC" ok_16a_rec=1` + "\n"
			retained := l0 + l2 + l3 + l4 + l5 + l6
			segLines := []diagRawLineEntry{
				{
					rawLine:    `level=info msg="open_outer `,
					cleanLine:  `level=info msg="open_outer `,
					exitQuote:  diagOpenQuoteEscapedLogfmt,
					cleanStart: 0,
					cleanEnd:   len(l0),
				},
				{
					rawLine:                "PRE_16A ML_16A",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             len(l0),
					cleanEnd:               len(l0),
				},
				{
					rawLine:           "ML_16A_CONT",
					collapsedIntoNext: true,
					cleanStart:        len(l0),
					cleanEnd:          len(l0),
				},
				{
					rawLine:            `SEC_16A\" foo=" vis=1 TAIL_16A`,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					pendQuote:          diagOpenQuoteEscapedLogfmt,
					pendLogfmt:         true,
					collapsedPrefixLen: len("vis=0 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: true},
					},
					cleanStart: len(l0),
					cleanEnd:   len(l0) + len(l2),
				},
				{
					rawLine:    "NEXT_16A",
					cleanLine:  "NEXT_16A",
					cleanStart: len(l0) + len(l2),
					cleanEnd:   len(l0) + len(l2) + len(l3),
				},
				{
					rawLine:    strings.TrimSuffix(l4, "\n"),
					cleanLine:  strings.TrimSuffix(l4, "\n"),
					cleanStart: len(l0) + len(l2) + len(l3),
					cleanEnd:   len(l0) + len(l2) + len(l3) + len(l4),
				},
				{
					rawLine:    strings.TrimSuffix(l5, "\n"),
					cleanLine:  strings.TrimSuffix(l5, "\n"),
					cleanStart: len(l0) + len(l2) + len(l3) + len(l4),
					cleanEnd:   len(l0) + len(l2) + len(l3) + len(l4) + len(l5),
				},
				{
					rawLine:    strings.TrimSuffix(l6, "\n"),
					cleanLine:  strings.TrimSuffix(l6, "\n"),
					cleanStart: len(l0) + len(l2) + len(l3) + len(l4) + len(l5),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_16A ML_16A\nML_16A_CONT", `SEC_16A\" foo="`, "TAIL_16A\nNEXT_16A")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			for _, bad := range []string{"SEC_16A", "TAIL_16A", "NEXT_16A", "LEAK_16A_SECRET", "ok_16a=1", "LEAK_16A_REC"} {
				if strings.Contains(outStr, bad) {
					t.Fatalf("leaked or failed closed improperly for %q across tainted unknown barrier: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
				}
			}
			for _, vis := range []string{"vis=1", "reset_16a=1", "ok_16a_rec=1"} {
				if !strings.Contains(outStr, vis) {
					t.Fatalf("lost %q before barrier or after fresh structured record reset: outStr=%q barriers=%+v", vis, outStr, rebuiltBarriers)
				}
			}
			wantPos := len(l0) + len("[REDACTED]")
			var foundFailClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == wantPos && br.enterLogfmtKnown {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", wantPos, rebuiltBarriers)
				}
				if br.pos == wantPos && !br.enterLogfmtKnown {
					foundFailClosed = true
				}
			}
			if !foundFailClosed {
				t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
			}
		})

		t.Run("1b_escapedLogfmt_eol_close_preserves_open_logfmt_redacts", func(t *testing.T) {
			l2 := `vis=1 SEC_16B\"` + "\n"
			l3 := `\"client_secret\":\"LEAK_16B_SECRET" ok_16b=1` + "\n"
			retained := l2 + l3
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_16B ML_16B",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "ML_16B_CONT",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            `SEC_16B\"`,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					pendQuote:          diagOpenQuoteEscapedLogfmt,
					pendLogfmt:         true,
					collapsedPrefixLen: len("vis=1 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
				{
					rawLine:    strings.TrimSuffix(l3, "\n"),
					cleanLine:  strings.TrimSuffix(l3, "\n"),
					cleanStart: len(l2),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_16B ML_16B\nML_16B_CONT", "ML_16B_CONT\nSEC_16B")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			for _, bad := range []string{"SEC_16B", "LEAK_16B_SECRET"} {
				if strings.Contains(outStr, bad) {
					t.Fatalf("leaked %q on escapedLogfmt EOL inner close: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
				}
			}
			wantPos := len("[REDACTED]")
			var foundFailClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == wantPos && br.enterLogfmtKnown {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref, got %+v", wantPos, rebuiltBarriers)
				}
				if br.pos == wantPos && !br.enterLogfmtKnown {
					foundFailClosed = true
				}
			}
			if !foundFailClosed {
				t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
			}
		})

		t.Run("1c_pendLogfmt_plain_close_and_reopen_preserves_open_logfmt_redacts", func(t *testing.T) {
			l2 := `vis=1 SEC_16C" msg="open_3` + "\n"
			l3 := `\"client_secret\":\"LEAK_16C_SECRET" ok_16c=1` + "\n"
			retained := l2 + l3
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_16C ML_16C",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "ML_16C_CONT",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            `SEC_16C" msg="open_3`,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					pendQuote:          diagOpenQuoteNone,
					pendLogfmt:         true,
					collapsedPrefixLen: len("vis=1 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
				{
					rawLine:    strings.TrimSuffix(l3, "\n"),
					cleanLine:  strings.TrimSuffix(l3, "\n"),
					cleanStart: len(l2),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_16C ML_16C\nML_16C_CONT", "ML_16C_CONT\n"+`SEC_16C" msg="open_3`)
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			for _, bad := range []string{"SEC_16C", "open_3", "LEAK_16C_SECRET"} {
				if strings.Contains(outStr, bad) {
					t.Fatalf("leaked %q when pendLogfmt closed and reopened quote: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
				}
			}
			wantPos := len("[REDACTED]")
			var foundFailClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == wantPos && br.enterLogfmtKnown {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref, got %+v", wantPos, rebuiltBarriers)
				}
				if br.pos == wantPos && !br.enterLogfmtKnown {
					foundFailClosed = true
				}
			}
			if !foundFailClosed {
				t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
			}
		})

		t.Run("2_unclosed_pendingLogfmtQuoted_all_paths", func(t *testing.T) {
			pemHeader := "-----BEGIN PRIVATE KEY-----"
			cases := []struct {
				name           string
				line           string
				pendQuote      diagOpenQuoteKind
				pendLogfmt     bool
				extraSpans     []diagSpan
				wantClean      string
				wantNextIn     bool
				wantExitLogfmt bool
			}{
				{
					name:           "pendQuote_whitespace_only",
					line:           "   ",
					pendQuote:      diagOpenQuotePlain,
					pendLogfmt:     true,
					extraSpans:     []diagSpan{{start: 0, end: 3, kind: diagSpanCred, repl: "[REDACTED]"}},
					wantClean:      "[REDACTED]",
					wantExitLogfmt: true,
				},
				{
					name:           "pendQuote_pemNextIn",
					line:           "prefix " + pemHeader,
					pendQuote:      diagOpenQuotePlain,
					pendLogfmt:     true,
					wantClean:      "[REDACTED][REDACTED_PRIVATE_KEY]",
					wantNextIn:     true,
					wantExitLogfmt: true,
				},
				{
					name:           "pendQuote_tailStart_negative",
					line:           "still_open_secret",
					pendQuote:      diagOpenQuoteEscapedLogfmt,
					pendLogfmt:     true,
					wantClean:      "[REDACTED]",
					wantExitLogfmt: true,
				},
				{
					name:           "escapedLogfmt_eol_inner_close",
					line:           `SEC_16B\"`,
					pendQuote:      diagOpenQuoteEscapedLogfmt,
					pendLogfmt:     true,
					wantClean:      `[REDACTED]\"`,
					wantExitLogfmt: true,
				},
				{
					name:           "escapedLogfmt_eol_outer_close",
					line:           `SEC_16B"`,
					pendQuote:      diagOpenQuoteEscapedLogfmt,
					pendLogfmt:     true,
					wantClean:      `[REDACTED]"`,
					wantExitLogfmt: false,
				},
				{
					name:           "pendQuote_none_whitespace_in_logfmt",
					line:           "   ",
					pendQuote:      diagOpenQuoteNone,
					pendLogfmt:     true,
					extraSpans:     []diagSpan{{start: 0, end: 3, kind: diagSpanCred, repl: "[REDACTED]"}},
					wantClean:      "[REDACTED]",
					wantExitLogfmt: true,
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					clean, nextIn, _, _, _, _, exitLogfmt, hasLead := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
						tc.line, false, false, false, tc.pendQuote, tc.pendLogfmt, nil, nil, tc.extraSpans,
					)
					if clean != tc.wantClean || nextIn != tc.wantNextIn || !hasLead || exitLogfmt != tc.wantExitLogfmt {
						t.Fatalf("got clean=%q nextIn=%v hasLead=%v exitLogfmt=%v; want clean=%q nextIn=%v hasLead=true exitLogfmt=%v",
							clean, nextIn, hasLead, exitLogfmt, tc.wantClean, tc.wantNextIn, tc.wantExitLogfmt)
					}
				})
			}

			// End-to-end tainted rebuild check for unclosed continuation in logfmt.
			l2 := "vis=1 SEC_16D_UNCLOSED\n"
			l3 := "NEXT_16D_CONT\n"
			retained := l2 + l3
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_16D ML_16D",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "ML_16D_CONT",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            "SEC_16D_UNCLOSED",
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					pendQuote:          diagOpenQuoteEscapedLogfmt,
					pendLogfmt:         true,
					collapsedPrefixLen: len("vis=1 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
				{
					rawLine:    "NEXT_16D_CONT",
					cleanLine:  "NEXT_16D_CONT",
					cleanStart: len(l2),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_16D ML_16D\nML_16D_CONT", "SEC_16D_UNCLOSED\nNEXT_16D_CONT")
			_, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			var foundFailClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == len("[REDACTED]") {
					if br.enterLogfmtKnown {
						t.Fatalf("expected fail-closed unknown barrier for tainted cPref, got %+v", rebuiltBarriers)
					}
					foundFailClosed = true
				}
			}
			if !foundFailClosed {
				t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", len("[REDACTED]"), rebuiltBarriers)
			}
		})

		t.Run("3_escapedLogfmt_midline_close_leadTail_stays_open_logfmt", func(t *testing.T) {
			line := `SEC_16E\" still_in_logfmt vis_16e`
			clean, _, _, _, _, _, exitLogfmt, hasLead := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
				line, false, false, false, diagOpenQuoteEscapedLogfmt, true, nil, nil,
				[]diagSpan{{start: 7, end: len(`SEC_16E\" still_in_logfmt`), kind: diagSpanCred, repl: "[REDACTED]"}},
			)
			if clean != "[REDACTED] vis_16e" || !hasLead || !exitLogfmt {
				t.Fatalf("expected exitLogfmt=true for leadTail inside outer logfmt quote, got clean=%q hasLead=%v exitLogfmt=%v",
					clean, hasLead, exitLogfmt)
			}

			l2 := `vis=1 SEC_16E\" still_in_logfmt \"client_secret\":\"INNER_16E" ok_16e=1` + "\n"
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_16E ML_16E",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "ML_16E_CONT",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            `SEC_16E\" still_in_logfmt \"client_secret\":\"INNER_16E" ok_16e=1`,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					pendQuote:          diagOpenQuoteEscapedLogfmt,
					pendLogfmt:         true,
					collapsedPrefixLen: len("vis=1 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_16E ML_16E\nML_16E_CONT", "ML_16E_CONT\n"+`SEC_16E\" still_in_logfmt`)
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				l2, 0, len(l2), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			for _, bad := range []string{"SEC_16E", "still_in_logfmt", "INNER_16E"} {
				if strings.Contains(outStr, bad) {
					t.Fatalf("leaked %q: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
				}
			}
			var foundFailClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == len("[REDACTED]") && br.enterLogfmtKnown {
					t.Fatalf("expected fail-closed unknown barrier for tainted cPref, got %+v", rebuiltBarriers)
				}
				if br.pos == len("[REDACTED]") && !br.enterLogfmtKnown {
					foundFailClosed = true
				}
			}
			if !foundFailClosed {
				t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", len("[REDACTED]"), rebuiltBarriers)
			}
		})
	})

	t.Run("i177_s17_review_followups", func(t *testing.T) {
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

		t.Run("1a_fresh_structured_record_with_pendQuote_escapedLogfmt_and_plain", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				pendQuote diagOpenQuoteKind
				rawLine   string
			}{
				{
					name:      "escapedLogfmt_fresh_structured_record",
					pendQuote: diagOpenQuoteEscapedLogfmt,
					rawLine:   `2026-01-01T00:00:00Z INFO vis_17a {\"client_secret\":\"OPEN_17A TAIL_17A`,
				},
				{
					name:      "plain_pendQuote_fresh_structured_record",
					pendQuote: diagOpenQuotePlain,
					rawLine:   "INFO\tvis_17a=1 {\\\"client_secret\\\":\\\"OPEN_17A TAIL_17A",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					l2 := "vis=1 " + tc.rawLine + "\n"
					l3 := "NEXT_17A\n"
					l4 := `msg="{\"client_secret\":\"INNER_17A" ok_17a=1` + "\n"
					retained := l2 + l3 + l4
					segLines := []diagRawLineEntry{
						{
							rawLine:                "PRE_17A ML_17A",
							collapsedIntoNext:      true,
							collapsedPrefixContrib: true,
							cleanStart:             0,
							cleanEnd:               0,
						},
						{
							rawLine:           "ML_17A_CONT",
							collapsedIntoNext: true,
							cleanStart:        0,
							cleanEnd:          0,
						},
						{
							rawLine:            tc.rawLine,
							cleanLine:          strings.TrimSuffix(l2, "\n"),
							pendQuote:          tc.pendQuote,
							pendLogfmt:         true,
							collapsedPrefixLen: len("vis=1 "),
							quoteBarriersRel: []diagQuoteBarrier{
								{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: true},
							},
							cleanStart: 0,
							cleanEnd:   len(l2),
						},
						{
							rawLine:    "NEXT_17A",
							cleanLine:  "NEXT_17A",
							cleanStart: len(l2),
							cleanEnd:   len(l2) + len(l3),
						},
						{
							rawLine:    strings.TrimSuffix(l4, "\n"),
							cleanLine:  strings.TrimSuffix(l4, "\n"),
							cleanStart: len(l2) + len(l3),
							cleanEnd:   len(retained),
						},
					}
					prepSec, mlSec := buildTestSecrets("PRE_17A ML_17A\nML_17A_CONT", "TAIL_17A\nNEXT_17A")
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil, prepSec, mlSec, nil,
					)
					for _, bad := range []string{"OPEN_17A", "TAIL_17A", "NEXT_17A", "INNER_17A", "ok_17a=1"} {
						if strings.Contains(outStr, bad) {
							t.Fatalf("leaked or failed open on %q across fail-closed unknown barrier: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
						}
					}
					if !strings.Contains(outStr, "vis_17a") {
						t.Fatalf("over-redacted vis_17a when fresh structured record was masked by pendQuote: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
					}
					var foundFailClosed bool
					for _, br := range rebuiltBarriers {
						if br.pos == len("[REDACTED]") && br.enterLogfmtKnown {
							t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", len("[REDACTED]"), rebuiltBarriers)
						}
						if br.pos == len("[REDACTED]") && !br.enterLogfmtKnown {
							foundFailClosed = true
						}
					}
					if !foundFailClosed {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", len("[REDACTED]"), rebuiltBarriers)
					}
				})
			}
		})

		t.Run("1b_midline_pem_exit_into_fresh_structured_record", func(t *testing.T) {
			pemEnd := "-----END PRIVATE KEY-----"
			raw := pemEnd + `2026-01-01T00:00:00Z INFO {"client_secret":"MID_17B"} ok_17b=1 TAIL_17B`
			l2 := "vis=1 " + raw + "\n"
			l3 := "NEXT_17B\n"
			l4 := `msg="{\"client_secret\":\"INNER_17B" post_17b=1` + "\n"
			retained := l2 + l3 + l4
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_17B ML_17B",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "ML_17B_CONT",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            raw,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					inPEM:              true,
					pendQuote:          diagOpenQuoteEscapedLogfmt,
					pendLogfmt:         true,
					collapsedPrefixLen: len("vis=1 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: true},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
				{
					rawLine:    "NEXT_17B",
					cleanLine:  "NEXT_17B",
					cleanStart: len(l2),
					cleanEnd:   len(l2) + len(l3),
				},
				{
					rawLine:    strings.TrimSuffix(l4, "\n"),
					cleanLine:  strings.TrimSuffix(l4, "\n"),
					cleanStart: len(l2) + len(l3),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_17B ML_17B\nML_17B_CONT", "TAIL_17B\nNEXT_17B")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			for _, bad := range []string{"MID_17B", "TAIL_17B", "NEXT_17B", "INNER_17B", "post_17b=1"} {
				if strings.Contains(outStr, bad) {
					t.Fatalf("leaked or failed open on %q across fail-closed unknown barrier: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
				}
			}
			if !strings.Contains(outStr, "ok_17b=1") {
				t.Fatalf("lost ok_17b=1 after mid-line PEM exit into fresh record: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
			}
			var foundFailClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == len("[REDACTED]") && br.enterLogfmtKnown {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", len("[REDACTED]"), rebuiltBarriers)
				}
				if br.pos == len("[REDACTED]") && !br.enterLogfmtKnown {
					foundFailClosed = true
				}
			}
			if !foundFailClosed {
				t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", len("[REDACTED]"), rebuiltBarriers)
			}
		})

		t.Run("1c_stale_cPrefSnapQuoted_true_overridden_when_effEntryLogfmt_false", func(t *testing.T) {
			l2 := "vis=1 ok_17c=1 TAIL_17C\n"
			l3 := "NEXT_17C\n"
			retained := l2 + l3
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_17C ML_17C",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "ML_17C_CONT",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            "ok_17c=1 TAIL_17C",
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					pendQuote:          diagOpenQuoteNone,
					pendLogfmt:         false,
					collapsedPrefixLen: len("vis=1 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: true},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
				{
					rawLine:    "NEXT_17C",
					cleanLine:  "NEXT_17C",
					cleanStart: len(l2),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_17C ML_17C\nML_17C_CONT", "TAIL_17C\nNEXT_17C")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			if strings.Contains(outStr, "TAIL_17C") || !strings.Contains(outStr, "ok_17c=1") {
				t.Fatalf("unexpected outStr=%q barriers=%+v", outStr, rebuiltBarriers)
			}
			var foundClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == len("[REDACTED]") && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
					foundClosed = true
				}
			}
			if !foundClosed {
				t.Fatalf("expected stale cPrefSnapQuoted=true overridden to closed barrier at pos=%d, got %+v", len("[REDACTED]"), rebuiltBarriers)
			}
		})

		t.Run("2_cPrefHasSnap_false_pendQuote_plain_exit_outside_logfmt", func(t *testing.T) {
			t.Run("2a_normal_rebuild_with_extra_barriers", func(t *testing.T) {
				l0 := "level=info msg=\"open_17n \n"
				l3 := `vis=0 SEC_17N" vis=1 k=TAIL_17N` + "\n"
				l4 := "NEXT_17N\n"
				l5 := `msg="{\"client_secret\":\"INNER_17N" ok_17n=1` + "\n"
				retained := l0 + l3 + l4 + l5
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_17n `,
						cleanLine:  `level=info msg="open_17n `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                `{"client_secret":"PRE_17N`,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_17N_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            `SEC_17N" vis=1 k=TAIL_17N`,
						cleanLine:          strings.TrimSuffix(l3, "\n"),
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         false,
						collapsedPrefixLen: len("vis=0 "),
						cleanStart:         len(l0),
						cleanEnd:           len(l0) + len(l3),
					},
					{
						rawLine:    "NEXT_17N",
						cleanLine:  "NEXT_17N",
						cleanStart: len(l0) + len(l3),
						cleanEnd:   len(l0) + len(l3) + len(l4),
					},
					{
						rawLine:    strings.TrimSuffix(l5, "\n"),
						cleanLine:  strings.TrimSuffix(l5, "\n"),
						cleanStart: len(l0) + len(l3) + len(l4),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("{\"client_secret\":\"PRE_17N\nML_17N_CONT", "TAIL_17N\nNEXT_17N")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				// SEC_17N precedes the closing quote inside rawLine without any credential key prefix; once tainted cPref fails closed, it is treated as literal unquoted text while INNER_17N/TAIL_17N/NEXT_17N and unverified non-fresh ok_17n=1 fail closed.
				for _, bad := range []string{"INNER_17N", "TAIL_17N", "NEXT_17N", "ok_17n=1"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("leaked or failed open on %q when cPref is tainted: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
				}
				if !strings.Contains(outStr, "vis=1") {
					t.Fatalf("lost vis=1 before tainted cPref barrier: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundFailClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote, got %+v", wantPos, rebuiltBarriers)
					}
					if br.pos == wantPos && !br.enterLogfmtKnown {
						foundFailClosed = true
					}
				}
				if !foundFailClosed {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("2b_trimmedTail_extra_empty_fails_closed_until_fresh_record", func(t *testing.T) {
				l0 := "level=info msg=\"open_17n2 \n"
				l3 := `vis=0 vis_17n2=1 msg="{\"client_secret\":\"INNER_17N2" ok_17n2=1` + "\n"
				l4 := "2026-01-01T00:00:00Z INFO reset_17n2=1\n"
				l5 := `msg="{\"client_secret\":\"REC_17N2" ok_17n2_rec=1` + "\n"
				retained := l0 + l3 + l4 + l5
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_17n2 `,
						cleanLine:  `level=info msg="open_17n2 `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                "PRE_17N2 ML_17N2",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_17N2_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            `vis_17n2=1 msg="{\"client_secret\":\"INNER_17N2" ok_17n2=1`,
						cleanLine:          strings.TrimSuffix(l3, "\n"),
						trimmedTail:        true,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         false,
						collapsedPrefixLen: len("vis=0 "),
						cleanStart:         len(l0),
						cleanEnd:           len(l0) + len(l3),
					},
					{
						rawLine:    strings.TrimSuffix(l4, "\n"),
						cleanLine:  strings.TrimSuffix(l4, "\n"),
						cleanStart: len(l0) + len(l3),
						cleanEnd:   len(l0) + len(l3) + len(l4),
					},
					{
						rawLine:    strings.TrimSuffix(l5, "\n"),
						cleanLine:  strings.TrimSuffix(l5, "\n"),
						cleanStart: len(l0) + len(l3) + len(l4),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_17N2 ML_17N2\nML_17N2_CONT")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"INNER_17N2", "ok_17n2=1", "REC_17N2"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("leaked or failed closed improperly on %q: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
				}
				for _, vis := range []string{"vis_17n2=1", "reset_17n2=1", "ok_17n2_rec=1"} {
					if !strings.Contains(outStr, vis) {
						t.Fatalf("over-redacted %q across fail-closed barrier or fresh structured record reset: outStr=%q barriers=%+v", vis, outStr, rebuiltBarriers)
					}
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundFailClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote, got %+v", wantPos, rebuiltBarriers)
					}
					if br.pos == wantPos && !br.enterLogfmtKnown {
						foundFailClosed = true
					}
				}
				if !foundFailClosed {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
				}
			})
		})

		t.Run("3a_len_effExtra_zero_normal_hadInitRedactedPrefix_recomputes_leadExitLogfmt", func(t *testing.T) {
			l2 := `vis=0 [REDACTED] vis_17e=1 msg="{\"client_secret\":\"INNER_17E" ok_17e=1` + "\n"
			retained := l2
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_17E ML_17E",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "ML_17E_CONT",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            `SEC_17E\" foo=" vis_17e=1 msg="{\"client_secret\":\"INNER_17E" ok_17e=1`,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					pendQuote:          diagOpenQuoteEscapedLogfmt,
					pendLogfmt:         true,
					collapsedPrefixLen: len("vis=0 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: true},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_17E ML_17E\nML_17E_CONT", `SEC_17E\" foo="`)
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			for _, bad := range []string{"SEC_17E", "INNER_17E"} {
				if strings.Contains(outStr, bad) {
					t.Fatalf("leaked %q when len(effExtra)==0 normal hadInitRedactedPrefix skipped fast path: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
				}
			}
			if !strings.Contains(outStr, "vis_17e=1") {
				t.Fatalf("lost vis_17e=1 when cPref barrier failed closed in len(effExtra)==0: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
			}
			var foundFailClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == len("[REDACTED]") && br.enterLogfmtKnown {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", len("[REDACTED]"), rebuiltBarriers)
				}
				if br.pos == len("[REDACTED]") && !br.enterLogfmtKnown {
					foundFailClosed = true
				}
			}
			if !foundFailClosed {
				t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", len("[REDACTED]"), rebuiltBarriers)
			}
		})

		t.Run("3b_len_effExtra_zero_normal_no_leading_redacted_reconciles_effEntryLogfmt", func(t *testing.T) {
			for _, tc := range []struct {
				name           string
				prefQuoted     bool
				pendLogfmt     bool
				wantSnapQuoted bool
			}{
				{name: "stale_true_overridden_by_false", prefQuoted: true, pendLogfmt: false, wantSnapQuoted: false},
				{name: "stale_false_overridden_by_true", prefQuoted: false, pendLogfmt: true, wantSnapQuoted: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					l2 := "vis=0 vis_17f=1\n"
					segLines := []diagRawLineEntry{
						{
							rawLine:                "PRE_17F ML_17F",
							collapsedIntoNext:      true,
							collapsedPrefixContrib: true,
							cleanStart:             0,
							cleanEnd:               0,
						},
						{
							rawLine:           "ML_17F_CONT",
							collapsedIntoNext: true,
							cleanStart:        0,
							cleanEnd:          0,
						},
						{
							rawLine:            "vis_17f=1",
							cleanLine:          strings.TrimSuffix(l2, "\n"),
							pendLogfmt:         tc.pendLogfmt,
							collapsedPrefixLen: len("vis=0 "),
							quoteBarriersRel: []diagQuoteBarrier{
								{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: tc.prefQuoted},
							},
							cleanStart: 0,
							cleanEnd:   len(l2),
						},
					}
					prepSec, mlSec := buildTestSecrets("PRE_17F ML_17F\nML_17F_CONT")
					_, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						l2, 0, len(l2), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil, prepSec, mlSec, nil,
					)
					var matched bool
					for _, br := range rebuiltBarriers {
						if br.pos == len("[REDACTED]") {
							if tc.pendLogfmt {
								if !br.enterLogfmtKnown {
									matched = true
								}
							} else if br.enterLogfmtKnown && br.enterLogfmtQuoted == tc.wantSnapQuoted {
								matched = true
							}
						}
					}
					if !matched {
						t.Fatalf("unexpected barrier at pos=%d for pendLogfmt=%v: %+v", len("[REDACTED]"), tc.pendLogfmt, rebuiltBarriers)
					}
				})
			}
		})

		t.Run("4_overlapPreserved_cPrefTainted_extra_empty_and_nonempty", func(t *testing.T) {
			for _, withExtra := range []bool{false, true} {
				name := "extra_empty"
				if withExtra {
					name = "extra_nonempty"
				}
				t.Run(name, func(t *testing.T) {
					l0 := "level=info msg=\"open_ov \n"
					l2 := `vis=1 [REDACTED] \"client_secret\":\"INNER_17OV" ok_17ov=1`
					if withExtra {
						l2 += " k=TAIL_17OV"
					}
					l2 += "\n"
					l3 := ""
					if withExtra {
						l3 = "NEXT_17OV\n"
					}
					retained := l0 + l2 + l3
					segLines := []diagRawLineEntry{
						{
							rawLine:    `level=info msg="open_ov `,
							cleanLine:  `level=info msg="open_ov `,
							exitQuote:  diagOpenQuoteEscapedLogfmt,
							cleanStart: 0,
							cleanEnd:   len(l0),
						},
						{
							rawLine:                "PRE_17OV ML_17OV",
							collapsedIntoNext:      true,
							collapsedPrefixContrib: true,
							cleanStart:             len(l0),
							cleanEnd:               len(l0),
						},
						{
							rawLine:           "ML_17OV_CONT",
							collapsedIntoNext: true,
							cleanStart:        len(l0),
							cleanEnd:          len(l0),
						},
						{
							rawLine:            strings.TrimPrefix(strings.TrimSuffix(l2, "\n"), "vis=1 "),
							cleanLine:          strings.TrimSuffix(l2, "\n"),
							overlapPreserved:   true,
							pendLogfmt:         true,
							collapsedPrefixLen: len("vis=1 "),
							quoteBarriersRel: []diagQuoteBarrier{
								{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
							},
							cleanStart: len(l0),
							cleanEnd:   len(l0) + len(l2),
						},
					}
					secrets := []string{"PRE_17OV ML_17OV\nML_17OV_CONT"}
					if withExtra {
						segLines = append(segLines, diagRawLineEntry{
							rawLine:    "NEXT_17OV",
							cleanLine:  "NEXT_17OV",
							cleanStart: len(l0) + len(l2),
							cleanEnd:   len(retained),
						})
						secrets = append(secrets, "TAIL_17OV\nNEXT_17OV")
					}
					prepSec, mlSec := buildTestSecrets(secrets...)
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil, prepSec, mlSec, nil,
					)
					if strings.Contains(outStr, "INNER_17OV") || (withExtra && (strings.Contains(outStr, "TAIL_17OV") || strings.Contains(outStr, "NEXT_17OV"))) {
						t.Fatalf("leaked secret in %s: outStr=%q barriers=%+v", name, outStr, rebuiltBarriers)
					}
					wantPos := len(l0) + len("[REDACTED]")
					var foundFailClosed bool
					for _, br := range rebuiltBarriers {
						if br.pos == wantPos && br.enterLogfmtKnown {
							t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with pendLogfmt=true in %s, got %+v", wantPos, name, rebuiltBarriers)
						}
						if br.pos == wantPos && !br.enterLogfmtKnown {
							foundFailClosed = true
						}
					}
					if !foundFailClosed {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d in %s, got %+v", wantPos, name, rebuiltBarriers)
					}
				})
			}
		})

		t.Run("5_redacted_private_key_not_double_wrapped", func(t *testing.T) {
			pemHeader := "-----BEGIN PRIVATE KEY-----"
			l2 := "vis=1 " + pemHeader + "\n"
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_17P ML_17P",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "ML_17P_CONT",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            pemHeader,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					collapsedPrefixLen: len("vis=1 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_17P ML_17P\nML_17P_CONT", "ML_17P_CONT\n"+pemHeader)
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				l2, 0, len(l2), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			if outStr != "[REDACTED_PRIVATE_KEY]\n" {
				t.Fatalf("expected unwrapped [REDACTED_PRIVATE_KEY], got outStr=%q barriers=%+v", outStr, rebuiltBarriers)
			}
			var foundPEMBarrier bool
			for _, br := range rebuiltBarriers {
				if br.pos == len("[REDACTED_PRIVATE_KEY]") && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
					foundPEMBarrier = true
				}
			}
			if !foundPEMBarrier {
				t.Fatalf("expected known closed barrier at len([REDACTED_PRIVATE_KEY])=%d, got %+v", len("[REDACTED_PRIVATE_KEY]"), rebuiltBarriers)
			}
		})
	})

	t.Run("i177_s18_review_followups", func(t *testing.T) {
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

		t.Run("1a_overlapPreserved_cPrefTainted_segEntryFalse_opens_logfmt_extra_empty_and_nonempty", func(t *testing.T) {
			for _, withExtra := range []bool{false, true} {
				name := "extra_empty"
				if withExtra {
					name = "extra_nonempty"
				}
				t.Run(name, func(t *testing.T) {
					l0 := "ok_pre_18a=1\n"
					l2 := `vis=1 [REDACTED] \"client_secret\":\"OPEN_18A" vis_18a=1`
					if withExtra {
						l2 += " k=TAIL_18A"
					}
					l2 += "\n"
					l3 := ""
					if withExtra {
						l3 = "NEXT_18A\n"
					}
					retained := l0 + l2 + l3
					segLines := []diagRawLineEntry{
						{
							rawLine:    "ok_pre_18a=1",
							cleanLine:  "ok_pre_18a=1",
							cleanStart: 0,
							cleanEnd:   len(l0),
						},
						{
							rawLine:                `msg="PRE_18A ML_18A`,
							collapsedIntoNext:      true,
							collapsedPrefixContrib: true,
							cleanStart:             len(l0),
							cleanEnd:               len(l0),
						},
						{
							rawLine:           "ML_18A_CONT",
							collapsedIntoNext: true,
							cleanStart:        len(l0),
							cleanEnd:          len(l0),
						},
						{
							rawLine:            strings.TrimPrefix(strings.TrimSuffix(l2, "\n"), "vis=1 "),
							cleanLine:          strings.TrimSuffix(l2, "\n"),
							overlapPreserved:   true,
							pendLogfmt:         true,
							collapsedPrefixLen: len("vis=1 "),
							quoteBarriersRel: []diagQuoteBarrier{
								{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
							},
							cleanStart: len(l0),
							cleanEnd:   len(l0) + len(l2),
						},
					}
					secrets := []string{"msg=\"PRE_18A ML_18A\nML_18A_CONT"}
					if withExtra {
						segLines = append(segLines, diagRawLineEntry{
							rawLine:    "NEXT_18A",
							cleanLine:  "NEXT_18A",
							cleanStart: len(l0) + len(l2),
							cleanEnd:   len(retained),
						})
						secrets = append(secrets, "TAIL_18A\nNEXT_18A")
					}
					prepSec, mlSec := buildTestSecrets(secrets...)
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil, prepSec, mlSec, nil,
					)
					if strings.Contains(outStr, "OPEN_18A") || (withExtra && (strings.Contains(outStr, "TAIL_18A") || strings.Contains(outStr, "NEXT_18A"))) {
						t.Fatalf("leaked secret in %s: outStr=%q barriers=%+v", name, outStr, rebuiltBarriers)
					}
					if !strings.Contains(outStr, "ok_pre_18a=1") {
						t.Fatalf("over-redacted ok_pre_18a=1 in %s: outStr=%q barriers=%+v", name, outStr, rebuiltBarriers)
					}
					wantPos := len(l0) + len("[REDACTED]")
					var foundFailClosed bool
					for _, br := range rebuiltBarriers {
						if br.pos == wantPos && br.enterLogfmtKnown {
							t.Fatalf("expected fail-closed unknown barrier at pos=%d in %s for tainted msg=\" prefix, got %+v", wantPos, name, rebuiltBarriers)
						}
						if br.pos == wantPos && !br.enterLogfmtKnown {
							foundFailClosed = true
						}
					}
					if !foundFailClosed {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d in %s, got %+v", wantPos, name, rebuiltBarriers)
					}
				})
			}
		})

		t.Run("1b_overlapPreserved_and_trimmedTail_cPrefTainted_l0_open_cPref_closes_redacts", func(t *testing.T) {
			t.Run("overlapPreserved_hadInitRedacted_extra_empty", func(t *testing.T) {
				l0 := "level=info msg=\"open_logfmt_18b \n"
				l2 := `vis=0 [REDACTED] vis_18b=1 {\"client_secret\":\"INNER_18B" id=LEAK_17_REV` + "\n"
				retained := l0 + l2
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_logfmt_18b `,
						cleanLine:  `level=info msg="open_logfmt_18b `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                "PRE_18B ML_18B",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_18B_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            `SEC_CLOSE_18B" vis_18b=1 {\"client_secret\":\"INNER_18B" id=LEAK_17_REV`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						overlapPreserved:   true,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         false,
						collapsedPrefixLen: len("vis=0 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: true},
						},
						cleanStart: len(l0),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_18B ML_18B\nML_18B_CONT", `SEC_CLOSE_18B"`)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"SEC_CLOSE_18B", "INNER_18B", "LEAK_17_REV"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("leaked %q when enterLogfmtKnown=false bled l0 open msg= across [REDACTED]: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundFailClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote, got %+v", wantPos, rebuiltBarriers)
					}
					if br.pos == wantPos && !br.enterLogfmtKnown {
						foundFailClosed = true
					}
				}
				if !foundFailClosed {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("overlapPreserved_escapedLogfmt_bareClose_before_escaped_extra_empty", func(t *testing.T) {
				l0 := "level=info msg=\"open_logfmt_18be \n"
				l2 := `vis=0 [REDACTED] vis_18be=1 key="nested \"inner\""` + "\n"
				retained := l0 + l2
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_logfmt_18be `,
						cleanLine:  `level=info msg="open_logfmt_18be `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                "PRE_18BE ML_18BE",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_18BE_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            `SEC_CLOSE_18BE" vis_18be=1 key="nested \"inner\""`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						overlapPreserved:   true,
						pendQuote:          diagOpenQuoteEscapedLogfmt,
						pendLogfmt:         true,
						collapsedPrefixLen: len("vis=0 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: true},
						},
						cleanStart: len(l0),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_18BE ML_18BE\nML_18BE_CONT", `SEC_CLOSE_18BE"`)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "SEC_CLOSE_18BE") || !strings.Contains(outStr, "vis_18be=1") {
					t.Fatalf("unexpected outStr=%q barriers=%+v", outStr, rebuiltBarriers)
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundFailClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", wantPos, rebuiltBarriers)
					}
					if br.pos == wantPos && !br.enterLogfmtKnown {
						foundFailClosed = true
					}
				}
				if !foundFailClosed {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("trimmedTail_hadInitRedacted_extra_empty", func(t *testing.T) {
				l0 := "level=info msg=\"open_logfmt_18bt \n"
				l2 := `vis=0 [REDACTED] vis_18bt=1 {\"client_secret\":\"INNER_18BT" id=LEAK_17_REV` + "\n"
				retained := l0 + l2
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_logfmt_18bt `,
						cleanLine:  `level=info msg="open_logfmt_18bt `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                "PRE_18BT ML_18BT",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_18BT_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            `SEC_CLOSE_18BT" vis_18bt=1 {\"client_secret\":\"INNER_18BT" id=LEAK_17_REV`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						trimmedTail:        true,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         false,
						collapsedPrefixLen: len("vis=0 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: true},
						},
						cleanStart: len(l0),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_18BT ML_18BT\nML_18BT_CONT", `SEC_CLOSE_18BT"`)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"SEC_CLOSE_18BT", "INNER_18BT", "LEAK_17_REV"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("leaked %q on trimmedTail hadInitRedactedPrefix: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundFailClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendQuote, got %+v", wantPos, rebuiltBarriers)
					}
					if br.pos == wantPos && !br.enterLogfmtKnown {
						foundFailClosed = true
					}
				}
				if !foundFailClosed {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d on trimmedTail, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("trimmedTail_preserves_existing_known_barrier_past_trimmed_quote", func(t *testing.T) {
				l0 := "level=info msg=\"open_logfmt_18bk \n"
				l2 := `vis=0 [REDACTED] vis_18bk=1 {\"client_secret\":\"INNER_18BK" id=LEAK_17_REV` + "\n"
				retained := l0 + l2
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_logfmt_18bk `,
						cleanLine:  `level=info msg="open_logfmt_18bk `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                "PRE_18BK ML_18BK",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_18BK_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            ` vis_18bk=1 {\"client_secret\":\"INNER_18BK" id=LEAK_17_REV`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						trimmedTail:        true,
						pendQuote:          diagOpenQuoteEscapedLogfmt,
						pendLogfmt:         true,
						collapsedPrefixLen: len("vis=0 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: true},
							{pos: len("vis=0 [REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
						cleanStart: len(l0),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_18BK ML_18BK\nML_18BK_CONT")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"INNER_18BK", "LEAK_17_REV"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("leaked %q when existing known barrier past trimmed quote was overwritten: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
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

			t.Run("overlapPreserved_notInitRedacted_effExtra_creates_leading_redacted", func(t *testing.T) {
				l0 := "level=info msg=\"open_logfmt_18c \n"
				rawTail := `TAIL_CLOSE_18C" vis_18c=1 {\"client_secret\":\"INNER_18C" id=LEAK_17_4055`
				l2 := "vis=0 " + rawTail + "\n"
				retained := l0 + l2
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_logfmt_18c `,
						cleanLine:  `level=info msg="open_logfmt_18c `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                "PRE_18C ML_18C",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_18C_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            rawTail,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						overlapPreserved:   true,
						pendLogfmt:         true,
						collapsedPrefixLen: len("vis=0 "),
						cleanStart:         len(l0),
						cleanEnd:           len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_18C ML_18C\nML_18C_CONT", "ML_18C_CONT\n"+`TAIL_CLOSE_18C"`)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"TAIL_CLOSE_18C", "INNER_18C", "LEAK_17_4055"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("leaked %q when effExtra created leading [REDACTED] on overlapPreserved: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundFailClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendLogfmt, got %+v", wantPos, rebuiltBarriers)
					}
					if br.pos == wantPos && !br.enterLogfmtKnown {
						foundFailClosed = true
					}
				}
				if !foundFailClosed {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
				}
			})
		})

		t.Run("1c_redacted_private_key_l0_open_cPref_closes_redacts", func(t *testing.T) {
			l0 := "level=info msg=\"open_pem_18d \n"
			pemPair := "-----BEGIN PRIVATE KEY----- PEM_18D -----END PRIVATE KEY-----"
			tailVis := ` vis_18d=1 {\"client_secret\":\"INNER_18D" id=LEAK_17_PEM`
			rawTail := pemPair + tailVis
			l2 := "vis=0 [REDACTED_PRIVATE_KEY]" + tailVis + "\n"
			retained := l0 + l2
			segLines := []diagRawLineEntry{
				{
					rawLine:    `level=info msg="open_pem_18d `,
					cleanLine:  `level=info msg="open_pem_18d `,
					exitQuote:  diagOpenQuoteEscapedLogfmt,
					cleanStart: 0,
					cleanEnd:   len(l0),
				},
				{
					rawLine:                `PRE_18D" ML_18D`,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             len(l0),
					cleanEnd:               len(l0),
				},
				{
					rawLine:           "ML_18D_CONT",
					collapsedIntoNext: true,
					cleanStart:        len(l0),
					cleanEnd:          len(l0),
				},
				{
					rawLine:            rawTail,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					pendLogfmt:         false,
					collapsedPrefixLen: len("vis=0 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
					cleanStart: len(l0),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_18D\" ML_18D\nML_18D_CONT")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			for _, bad := range []string{"PEM_18D", "INNER_18D", "LEAK_17_PEM"} {
				if strings.Contains(outStr, bad) {
					t.Fatalf("leaked %q when [REDACTED_PRIVATE_KEY] barrier was unknown: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
				}
			}
			wantPos := len(l0) + len("[REDACTED_PRIVATE_KEY]")
			var foundClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == wantPos && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
					foundClosed = true
				}
			}
			if !foundClosed {
				t.Fatalf("expected known closed barrier at pos=%d for [REDACTED_PRIVATE_KEY], got %+v", wantPos, rebuiltBarriers)
			}
		})

		t.Run("1d_cPrefSnapKnown_false_l0_open_cPref_closes_redacts", func(t *testing.T) {
			l0 := "level=info msg=\"open_4a_18 \n"
			rawTail := `vis_18e=1 {\"client_secret\":\"INNER_18E" id=LEAK_17_4A`
			l2 := "vis=0 " + rawTail + "\n"
			retained := l0 + l2
			segLines := []diagRawLineEntry{
				{
					rawLine:    `level=info msg="open_4a_18 `,
					cleanLine:  `level=info msg="open_4a_18 `,
					exitQuote:  diagOpenQuoteEscapedLogfmt,
					cleanStart: 0,
					cleanEnd:   len(l0),
				},
				{
					rawLine:                `PRE_18E" ML_18E`,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             len(l0),
					cleanEnd:               len(l0),
				},
				{
					rawLine:           "ML_18E_CONT",
					collapsedIntoNext: true,
					cleanStart:        len(l0),
					cleanEnd:          len(l0),
				},
				{
					rawLine:            rawTail,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					pendQuote:          diagOpenQuoteNone,
					pendLogfmt:         false,
					collapsedPrefixLen: len("vis=0 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: 4, enterLogfmtKnown: false},
					},
					cleanStart: len(l0),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_18E\" ML_18E\nML_18E_CONT")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			for _, bad := range []string{"INNER_18E", "LEAK_17_4A"} {
				if strings.Contains(outStr, bad) {
					t.Fatalf("leaked %q when cPrefSnapKnown=false dropped exact effEntryLogfmt: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
				}
			}
			wantPos := len(l0) + len("[REDACTED]")
			var foundFailClosed bool
			for _, br := range rebuiltBarriers {
				if br.pos == wantPos && br.enterLogfmtKnown {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d when prefixBarriers had cPrefSnapKnown=false, got %+v", wantPos, rebuiltBarriers)
				}
				if br.pos == wantPos && !br.enterLogfmtKnown {
					foundFailClosed = true
				}
			}
			if !foundFailClosed {
				t.Fatalf("expected fail-closed unknown barrier at pos=%d with cPrefSnapKnown=false, got %+v", wantPos, rebuiltBarriers)
			}
			// Known-closed prefix barrier contrast preserves closed effEntryLogfmt.
			segLinesKnownPref := slices.Clone(segLines)
			segLinesKnownPref[3].quoteBarriersRel = []diagQuoteBarrier{
				{pos: 4, enterLogfmtKnown: true, enterLogfmtQuoted: false},
			}
			outKnown, _, _, _, rebuiltKnownBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLinesKnownPref, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			for _, bad := range []string{"INNER_18E", "LEAK_17_4A"} {
				if strings.Contains(outKnown, bad) {
					t.Fatalf("known-prefix contrast leaked %q: out=%q barriers=%+v", bad, outKnown, rebuiltKnownBarriers)
				}
			}
			var foundClosed bool
			for _, br := range rebuiltKnownBarriers {
				if br.pos == wantPos && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
					foundClosed = true
				}
			}
			if !foundClosed {
				t.Fatalf("expected known closed barrier at pos=%d for known prefix barrier contrast, got %+v", wantPos, rebuiltKnownBarriers)
			}
		})

		t.Run("2_stale_barrier_at_exact_cPrefLen_not_shadowing_reconciled_barrier", func(t *testing.T) {
			t.Run("cPref_ends_with_redacted_and_barrier_at_cPrefLen", func(t *testing.T) {
				l0 := "level=info msg=\"open_18p1 \n"
				rawTail := ` vis_18p1=1 {\"client_secret\":\"INNER_18P1" id=LEAK_18_CPREF`
				l2 := "vis=0 [REDACTED]" + rawTail + "\n"
				retained := l0 + l2
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_18p1 `,
						cleanLine:  `level=info msg="open_18p1 `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                `PRE_18P1" ML_18P1`,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_18P1_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            rawTail,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						overlapPreserved:   true,
						pendLogfmt:         false,
						collapsedPrefixLen: len("vis=0 [REDACTED]"),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len("vis=0 [REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: true},
						},
						cleanStart: len(l0),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_18P1\" ML_18P1\nML_18P1_CONT")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"INNER_18P1", "LEAK_18_CPREF"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("leaked %q when stale barrier at pos==cPrefLen shadowed reconciled barrier: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos {
						if !br.enterLogfmtKnown || br.enterLogfmtQuoted {
							t.Fatalf("expected reconciled closed barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
						}
						foundClosed = true
					}
				}
				if !foundClosed {
					t.Fatalf("expected closed barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("stale_unknown_barrier_at_initMarkerLen_preserved_fail_closed", func(t *testing.T) {
				l0 := "level=info msg=\"open_18p2 \n"
				l2 := `vis=0 [REDACTED] vis_18p2=1 {\"client_secret\":\"INNER_18P2" id=LEAK_18_INIT` + "\n"
				retained := l0 + l2
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_18p2 `,
						cleanLine:  `level=info msg="open_18p2 `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:                `PRE_18P2" ML_18P2`,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             len(l0),
						cleanEnd:               len(l0),
					},
					{
						rawLine:           "ML_18P2_CONT",
						collapsedIntoNext: true,
						cleanStart:        len(l0),
						cleanEnd:          len(l0),
					},
					{
						rawLine:            `SEC_18P2" vis_18p2=1 {\"client_secret\":\"INNER_18P2" id=LEAK_18_INIT`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						overlapPreserved:   true,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         false,
						collapsedPrefixLen: len("vis=0 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len("vis=0 [REDACTED]"), enterLogfmtKnown: false},
						},
						cleanStart: len(l0),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_18P2\" ML_18P2\nML_18P2_CONT", `SEC_18P2"`)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"SEC_18P2", "INNER_18P2", "LEAK_18_INIT"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("leaked %q when stale unknown barrier at initMarkerLen was kept: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundFailClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown {
						t.Fatalf("expected fail-closed unknown barrier at pos=%d not to be upgraded, got %+v", wantPos, rebuiltBarriers)
					}
					if br.pos == wantPos && !br.enterLogfmtKnown {
						foundFailClosed = true
					}
				}
				if !foundFailClosed {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d, got %+v", wantPos, rebuiltBarriers)
				}
			})
		})

		t.Run("3_effPEMOff_shifted_effExtra_start_zero_emits_barrier_on_k", func(t *testing.T) {
			t.Run("retained_line_emits_exact_barrier_on_k", func(t *testing.T) {
				pemEnd := "-----END PRIVATE KEY-----"
				l0 := "level=info msg=\"open_pem_3c \n"
				raw1 := pemEnd + `SEC_CLOSE_3C"`
				l2 := "NEXT_18_3C\n"
				l3 := `{\"client_secret\":\"INNER_18_3C" id=LEAK_18_3C` + "\n"
				retained := l0 + raw1 + "\n" + l2 + l3
				segLines := []diagRawLineEntry{
					{
						rawLine:    `level=info msg="open_pem_3c `,
						cleanLine:  `level=info msg="open_pem_3c `,
						exitQuote:  diagOpenQuoteEscapedLogfmt,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
					{
						rawLine:    raw1,
						cleanLine:  raw1,
						inPEM:      true,
						pendQuote:  diagOpenQuoteEscapedLogfmt,
						pendLogfmt: true,
						exitQuote:  diagOpenQuoteNone,
						cleanStart: len(l0),
						cleanEnd:   len(l0) + len(raw1) + 1,
					},
					{
						rawLine:          "NEXT_18_3C",
						cleanLine:        "NEXT_18_3C",
						overlapPreserved: true,
						cleanStart:       len(l0) + len(raw1) + 1,
						cleanEnd:         len(l0) + len(raw1) + 1 + len(l2),
					},
					{
						rawLine:    strings.TrimSuffix(l3, "\n"),
						cleanLine:  strings.TrimSuffix(l3, "\n"),
						cleanStart: len(l0) + len(raw1) + 1 + len(l2),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets(`SEC_CLOSE_3C"` + "\nNEXT_18_3C")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				for _, bad := range []string{"SEC_CLOSE_3C", "NEXT_18_3C", "INNER_18_3C", "LEAK_18_3C"} {
					if strings.Contains(outStr, bad) {
						t.Fatalf("leaked %q when effPEMOff prevented effExtra[0].start==0 detection: outStr=%q barriers=%+v", bad, outStr, rebuiltBarriers)
					}
				}
				wantPos := len(l0) + len("[REDACTED]")
				var foundClosed bool
				for _, br := range rebuiltBarriers {
					if br.pos == wantPos && br.enterLogfmtKnown && !br.enterLogfmtQuoted {
						foundClosed = true
					}
				}
				if !foundClosed {
					t.Fatalf("expected known closed barrier at pos=%d on retained effPEMOff line, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("pending_line_tracks_extraStartZeroEnd_past_effPEMOff", func(t *testing.T) {
				pemEnd := "-----END PRIVATE KEY-----"
				l0 := "level=info SEC_PRE_3C\n"
				rawPending := pemEnd + `SEC_PEND_3C"`
				segLines := []diagRawLineEntry{
					{
						rawLine:    "level=info SEC_PRE_3C",
						cleanLine:  "level=info SEC_PRE_3C",
						exitQuote:  diagOpenQuoteNone,
						cleanStart: 0,
						cleanEnd:   len(l0),
					},
				}
				prepSec, mlSec := buildTestSecrets("SEC_PRE_3C\n" + rawPending)
				pendingClean, _, _, _, _, _ := sanitizePEMLineWithLogfmtPendingStateAndExtraCredSpans(
					rawPending, true, false, false, diagOpenQuoteEscapedLogfmt, true, prepSec, nil, nil,
				)
				_, _, _, _, _, _, _, _, pendMeta := sanitizeSegmentWithMultilineRecoveryFull(
					l0, 0, len(l0), segLines, false,
					true, rawPending, pendingClean, true, false, false, diagOpenQuoteEscapedLogfmt, true, false,
					nil, nil, prepSec, mlSec, nil,
				)
				wantEnd := len(rawPending)
				if pendMeta.extraStartZeroEnd != wantEnd || !pendMeta.extraClosedPendQuote {
					t.Fatalf("expected pendMeta extraStartZeroEnd=%d extraClosedPendQuote=true, got %+v", wantEnd, pendMeta)
				}
			})
		})

		t.Run("4_len_effExtra_zero_empty_tail_inPEM_symmetry", func(t *testing.T) {
			runArm := func(withExtra bool) (string, []diagQuoteBarrier) {
				l2 := "vis=0 \n"
				l3 := "vis_after_18_4=1\n"
				retained := l2 + l3
				segLines := []diagRawLineEntry{
					{
						rawLine:                "PRE_18_4 ML_18_4",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:           "ML_18_4_CONT MID_SEC_18_4",
						collapsedIntoNext: true,
						cleanStart:        0,
						cleanEnd:          0,
					},
					{
						rawLine:            "PEM_BODY_18_4",
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						inPEM:              true,
						collapsedPrefixLen: len("vis=0 "),
						cleanStart:         0,
						cleanEnd:           len(l2),
					},
					{
						rawLine:    strings.TrimSuffix(l3, "\n"),
						cleanLine:  strings.TrimSuffix(l3, "\n"),
						cleanStart: len(l2),
						cleanEnd:   len(retained),
					},
				}
				secrets := []string{"PRE_18_4 ML_18_4\nML_18_4_CONT MID_SEC_18_4"}
				if withExtra {
					secrets = append(secrets, "MID_SEC_18_4\nPEM_BODY_18_4")
				}
				prepSec, mlSec := buildTestSecrets(secrets...)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				return outStr, rebuiltBarriers
			}
			outEmpty, barEmpty := runArm(false)
			outNonEmpty, barNonEmpty := runArm(true)
			if outEmpty != outNonEmpty || !slices.Equal(barEmpty, barNonEmpty) {
				t.Fatalf("expected identical output and barriers between len(effExtra)==0 and >0 empty-tail inPEM arms:\nempty:     out=%q bar=%+v\nnon-empty: out=%q bar=%+v",
					outEmpty, barEmpty, outNonEmpty, barNonEmpty)
			}
		})
	})

	t.Run("i177_s19_review_followups", func(t *testing.T) {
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
		hasBarrier := func(barriers []diagQuoteBarrier, pos int, quoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == quoted {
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

		t.Run("1_hadInitRedactedPrefix_shorter_effExtra_preserves_closed_barrier", func(t *testing.T) {
			l2 := "vis=1 [REDACTED] vis_19_1=1\n"
			l3 := "api_key=\"SECRET_19_1_TOK\" TAIL_19_1 vis_end=1\n"
			l4 := "NEXT_19_1\n"
			retained := l2 + l3 + l4
			segLines := []diagRawLineEntry{
				{
					rawLine:                `vis=1 msg="PRE_19_1`,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "MID_19_1",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            `CLOSE_19_1" vis_19_1=1`,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					overlapPreserved:   true,
					pendLogfmt:         true,
					collapsedPrefixLen: len("vis=1 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len("vis=1 [REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
				{
					rawLine:    strings.TrimSuffix(l3, "\n"),
					cleanLine:  `api_key="[REDACTED]" TAIL_19_1 vis_end=1`,
					cleanStart: len(l2),
					cleanEnd:   len(l2) + len(l3),
				},
				{
					rawLine:    strings.TrimSuffix(l4, "\n"),
					cleanLine:  strings.TrimSuffix(l4, "\n"),
					cleanStart: len(l2) + len(l3),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_19_1\nMID_19_1", "MID_19_1\nCLOSE_19_1", "TAIL_19_1\nNEXT_19_1")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			if strings.Contains(outStr, "SECRET_19_1_TOK") || strings.Contains(outStr, "CLOSE_19_1") {
				t.Fatalf("leaked secret when shorter effExtra overlapped hadInitRedactedPrefix: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
			}
			for _, vis := range []string{"vis_19_1=1", "vis_end=1"} {
				if !strings.Contains(outStr, vis) {
					t.Fatalf("expected visible token %q in outStr=%q", vis, outStr)
				}
			}
			wantPos := len("[REDACTED]")
			if hasBarrier(rebuiltBarriers, wantPos, false) || hasBarrier(rebuiltBarriers, wantPos, true) || !hasUnknownBarrier(rebuiltBarriers, wantPos) {
				t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendLogfmt/tailBarriers, got %+v", wantPos, rebuiltBarriers)
			}
		})

		t.Run("2a_trimmedTail_failClosedPreserved_preserves_snappedFalse", func(t *testing.T) {
			l2 := "vis=0 trimmed_vis_2a\n"
			l3 := "api_key=\"SECRET_2A_TOK\" TAIL_2A vis_2a=1\n"
			l4 := "NEXT_2A\n"
			retained := l2 + l3 + l4
			segLines := []diagRawLineEntry{
				{
					rawLine:                `vis=0 msg="PRE_2A`,
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "MID_2A",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            "END_2A trimmed_raw_2a",
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					trimmedTail:        true,
					pendLogfmt:         true,
					collapsedPrefixLen: len("vis=0 "),
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len("vis=0 trimmed"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
					cleanStart: 0,
					cleanEnd:   len(l2),
				},
				{
					rawLine:    strings.TrimSuffix(l3, "\n"),
					cleanLine:  `api_key="[REDACTED]" TAIL_2A vis_2a=1`,
					cleanStart: len(l2),
					cleanEnd:   len(l2) + len(l3),
				},
				{
					rawLine:    strings.TrimSuffix(l4, "\n"),
					cleanLine:  strings.TrimSuffix(l4, "\n"),
					cleanStart: len(l2) + len(l3),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_2A\nMID_2A", "MID_2A\nEND_2A", "TAIL_2A\nNEXT_2A")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			if strings.Contains(outStr, "SECRET_2A_TOK") {
				t.Fatalf("leaked downstream secret when trimmedTail snappedFalse barrier was overwritten: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
			}
			if !strings.Contains(outStr, "vis_2a=1") {
				t.Fatalf("expected visible vis_2a=1 in outStr=%q", outStr)
			}
			wantPos := len("[REDACTED]")
			if hasBarrier(rebuiltBarriers, wantPos, false) || hasBarrier(rebuiltBarriers, wantPos, true) || !hasUnknownBarrier(rebuiltBarriers, wantPos) {
				t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendLogfmt/tailBarriers, got %+v", wantPos, rebuiltBarriers)
			}
		})

		t.Run("2b_trimmedTail_effExtra_extending_past_init_redacted_advances_prevQuoted", func(t *testing.T) {
			t.Run("prevQuoted_true_closed_to_false", func(t *testing.T) {
				l2 := `vis=0 [REDACTED] mid_part" tail_2b=1` + "\n"
				l3 := "api_key=\"SECRET_2B1_TOK\" TAIL_2B vis_2b1=1\n"
				l4 := "NEXT_2B\n"
				retained := l2 + l3 + l4
				segLines := []diagRawLineEntry{
					{
						rawLine:                `vis=0 msg="PRE_2B`,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:           "MID_2B",
						collapsedIntoNext: true,
						cleanStart:        0,
						cleanEnd:          0,
					},
					{
						rawLine:            `RAW_2B_HEAD mid_part" tail_2b=1`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						trimmedTail:        true,
						pendLogfmt:         true,
						collapsedPrefixLen: len("vis=0 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len("vis=0 [REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: true},
						},
						cleanStart: 0,
						cleanEnd:   len(l2),
					},
					{
						rawLine:    strings.TrimSuffix(l3, "\n"),
						cleanLine:  `api_key="[REDACTED]" TAIL_2B vis_2b1=1`,
						cleanStart: len(l2),
						cleanEnd:   len(l2) + len(l3),
					},
					{
						rawLine:    strings.TrimSuffix(l4, "\n"),
						cleanLine:  strings.TrimSuffix(l4, "\n"),
						cleanStart: len(l2) + len(l3),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_2B\nMID_2B", "MID_2B\nRAW_2B_HEAD mid_part\"", "TAIL_2B\nNEXT_2B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "SECRET_2B1_TOK") || strings.Contains(outStr, "mid_part") {
					t.Fatalf("leaked secret in trimmedTail prevQuoted close case: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
				}
				wantPos := len("[REDACTED]")
				if hasBarrier(rebuiltBarriers, wantPos, false) || hasBarrier(rebuiltBarriers, wantPos, true) || !hasUnknownBarrier(rebuiltBarriers, wantPos) {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendLogfmt/tailBarriers, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("prevQuoted_false_opened_to_true", func(t *testing.T) {
				l2 := `vis=0 [REDACTED] msg="OPEN_2B2 tail_2b2=1` + "\n"
				retained := l2
				segLines := []diagRawLineEntry{
					{
						rawLine:                "vis=0 PRE_2B2",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:           "MID_2B2",
						collapsedIntoNext: true,
						cleanStart:        0,
						cleanEnd:          0,
					},
					{
						rawLine:            `RAW_2B2_HEAD msg="OPEN_2B2 tail_2b2=1`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						trimmedTail:        true,
						collapsedPrefixLen: len("vis=0 "),
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len("vis=0 [REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
						cleanStart: 0,
						cleanEnd:   len(l2),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_2B2\nMID_2B2", "MID_2B2\nRAW_2B2_HEAD msg=\"OPEN_2B2")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "OPEN_2B2") {
					t.Fatalf("leaked OPEN_2B2 in trimmedTail prevQuoted open case: outStr=%q", outStr)
				}
				wantPos := len("[REDACTED]")
				if hasBarrier(rebuiltBarriers, wantPos, true) || hasBarrier(rebuiltBarriers, wantPos, false) || !hasUnknownBarrier(rebuiltBarriers, wantPos) {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with tailBarriers, got %+v (outStr=%q)", wantPos, rebuiltBarriers, outStr)
				}
			})
		})

		t.Run("3a_multiSpan_failClosed_uses_lastEnd_not_merged0", func(t *testing.T) {
			l2 := `vis=0 msg="ML1_3A [REDACTED] DUP [REDACTED] ML2_3A" tail_3a=1` + "\n"
			l3 := "api_key=\"SECRET_3A_TOK\" TAIL_3A vis_3a=1\n"
			l4 := "NEXT_3A\n"
			retained := l2 + l3 + l4
			segLines := []diagRawLineEntry{
				{
					rawLine:                "vis=0 PRE_3A",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:            `msg="ML1_3A DUP SEC1_3A DUP SEC2_3A ML2_3A" tail_3a=1`,
					cleanLine:          strings.TrimSuffix(l2, "\n"),
					overlapPreserved:   true,
					collapsedPrefixLen: len("vis=0 "),
					cleanStart:         0,
					cleanEnd:           len(l2),
				},
				{
					rawLine:    strings.TrimSuffix(l3, "\n"),
					cleanLine:  `api_key="[REDACTED]" TAIL_3A vis_3a=1`,
					cleanStart: len(l2),
					cleanEnd:   len(l2) + len(l3),
				},
				{
					rawLine:    strings.TrimSuffix(l4, "\n"),
					cleanLine:  strings.TrimSuffix(l4, "\n"),
					cleanStart: len(l2) + len(l3),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("PRE_3A\nmsg=\"ML1_3A", "SEC1_3A", "SEC2_3A", "TAIL_3A\nNEXT_3A")
			mlSec = append(mlSec, `ML2_3A"`)
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			if strings.Contains(outStr, "SECRET_3A_TOK") || strings.Contains(outStr, "ML1_3A") || strings.Contains(outStr, "ML2_3A") {
				t.Fatalf("leaked secret when multi-span failClosed ignored lastEnd: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
			}
			for _, vis := range []string{"tail_3a=1", "vis_3a=1"} {
				if !strings.Contains(outStr, vis) {
					t.Fatalf("expected visible token %q in outStr=%q", vis, outStr)
				}
			}
			wantPos := len("[REDACTED]")
			if !hasBarrier(rebuiltBarriers, wantPos, false) {
				t.Fatalf("expected closed barrier at pos=%d using lastEnd, got %+v", wantPos, rebuiltBarriers)
			}
		})

		t.Run("3b_coalesced_round1_redacted_without_known_barrier_and_pendBearer_probe", func(t *testing.T) {
			t.Run("coalesced_prepSec_without_known_barrier", func(t *testing.T) {
				l2 := "vis=0 PART1_3B [REDACTED] tail_3b=1\n"
				l3 := "api_key=\"SECRET_3B_TOK\" TAIL_3B vis_3b=1\n"
				l4 := "NEXT_3B\n"
				retained := l2 + l3 + l4
				segLines := []diagRawLineEntry{
					{
						rawLine:                `vis=0 msg="PRE_3B`,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:           "MID_3B",
						collapsedIntoNext: true,
						cleanStart:        0,
						cleanEnd:          0,
					},
					{
						rawLine:            `PART1_3B PART2_3B" tail_3b=1`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						overlapPreserved:   true,
						pendLogfmt:         true,
						collapsedPrefixLen: len("vis=0 "),
						cleanStart:         0,
						cleanEnd:           len(l2),
					},
					{
						rawLine:    strings.TrimSuffix(l3, "\n"),
						cleanLine:  `api_key="[REDACTED]" TAIL_3B vis_3b=1`,
						cleanStart: len(l2),
						cleanEnd:   len(l2) + len(l3),
					},
					{
						rawLine:    strings.TrimSuffix(l4, "\n"),
						cleanLine:  strings.TrimSuffix(l4, "\n"),
						cleanStart: len(l2) + len(l3),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_3B\nMID_3B", "MID_3B\nPART1_3B ", `PART2_3B"`, "TAIL_3B\nNEXT_3B")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "SECRET_3B_TOK") || strings.Contains(outStr, "PART2_3B") {
					t.Fatalf("leaked secret across coalesced Round-1 [REDACTED]: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
				}
				wantPos := len("[REDACTED]")
				if hasBarrier(rebuiltBarriers, wantPos, false) || hasBarrier(rebuiltBarriers, wantPos, true) || !hasUnknownBarrier(rebuiltBarriers, wantPos) {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendLogfmt, got %+v", wantPos, rebuiltBarriers)
				}
			})

			t.Run("coalesced_with_pendBearer_probe", func(t *testing.T) {
				l2 := "vis=0    [REDACTED] tail_3bb=1\n"
				l3 := "api_key=\"SECRET_3BB_TOK\" TAIL_3BB vis_3bb=1\n"
				l4 := "NEXT_3BB\n"
				retained := l2 + l3 + l4
				segLines := []diagRawLineEntry{
					{
						rawLine:                `vis=0 msg="PRE_3BB`,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:           "MID_3BB",
						collapsedIntoNext: true,
						cleanStart:        0,
						cleanEnd:          0,
					},
					{
						rawLine:            `   TOK_3BB" tail_3bb=1`,
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						overlapPreserved:   true,
						pendBearer:         true,
						pendLogfmt:         true,
						collapsedPrefixLen: len("vis=0 "),
						cleanStart:         0,
						cleanEnd:           len(l2),
					},
					{
						rawLine:    strings.TrimSuffix(l3, "\n"),
						cleanLine:  `api_key="[REDACTED]" TAIL_3BB vis_3bb=1`,
						cleanStart: len(l2),
						cleanEnd:   len(l2) + len(l3),
					},
					{
						rawLine:    strings.TrimSuffix(l4, "\n"),
						cleanLine:  strings.TrimSuffix(l4, "\n"),
						cleanStart: len(l2) + len(l3),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets("PRE_3BB\nMID_3BB", "MID_3BB\n   ", "Bearer\n   TOK_3BB\"", "TAIL_3BB\nNEXT_3BB")
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				if strings.Contains(outStr, "SECRET_3BB_TOK") || strings.Contains(outStr, "TOK_3BB") {
					t.Fatalf("leaked secret when pendBearer was dropped in probe: outStr=%q barriers=%+v", outStr, rebuiltBarriers)
				}
				wantPos := len("[REDACTED]")
				if hasBarrier(rebuiltBarriers, wantPos, false) || hasBarrier(rebuiltBarriers, wantPos, true) || !hasUnknownBarrier(rebuiltBarriers, wantPos) {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with inherited pendLogfmt, got %+v", wantPos, rebuiltBarriers)
				}
			})
		})

		t.Run("4_suppressed_inPEM_body_cPrefTainted_emits_exact_effEntryLogfmt_no_bleed", func(t *testing.T) {
			runArm := func(withExtra bool) (string, []diagQuoteBarrier) {
				l2 := "vis=0 \n"
				l3 := "api_key=\"SECRET_4_TOK\" TAIL_4 vis_4=1\n"
				l4 := "NEXT_4\n"
				retained := l2 + l3 + l4
				segLines := []diagRawLineEntry{
					{
						rawLine:                `PRE_4 msg="OPEN_4" ML_4`,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:           "ML_4_CONT MID_SEC_4",
						collapsedIntoNext: true,
						cleanStart:        0,
						cleanEnd:          0,
					},
					{
						rawLine:            "PEM_BODY_4",
						cleanLine:          strings.TrimSuffix(l2, "\n"),
						inPEM:              true,
						pendLogfmt:         false,
						pendQuote:          diagOpenQuoteNone,
						collapsedPrefixLen: len("vis=0 "),
						cleanStart:         0,
						cleanEnd:           len(l2),
					},
					{
						rawLine:    strings.TrimSuffix(l3, "\n"),
						cleanLine:  `api_key="[REDACTED]" TAIL_4 vis_4=1`,
						cleanStart: len(l2),
						cleanEnd:   len(l2) + len(l3),
					},
					{
						rawLine:    strings.TrimSuffix(l4, "\n"),
						cleanLine:  strings.TrimSuffix(l4, "\n"),
						cleanStart: len(l2) + len(l3),
						cleanEnd:   len(retained),
					},
				}
				secrets := []string{"PRE_4 msg=\"OPEN_4\" ML_4\nML_4_CONT MID_SEC_4", "TAIL_4\nNEXT_4"}
				if withExtra {
					secrets = append(secrets, "MID_SEC_4\nPEM_BODY_4")
				}
				prepSec, mlSec := buildTestSecrets(secrets...)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				return outStr, rebuiltBarriers
			}
			outEmpty, barEmpty := runArm(false)
			outNonEmpty, barNonEmpty := runArm(true)
			if outEmpty != outNonEmpty || !slices.Equal(barEmpty, barNonEmpty) {
				t.Fatalf("expected identical output and barriers for suppressed cPrefTainted inPEM arms:\nempty:     out=%q bar=%+v\nnon-empty: out=%q bar=%+v",
					outEmpty, barEmpty, outNonEmpty, barNonEmpty)
			}
			if strings.Contains(outEmpty, "SECRET_4_TOK") {
				t.Fatalf("leaked downstream secret when suppressed inPEM barrier was unknown: out=%q bar=%+v", outEmpty, barEmpty)
			}
			if !strings.Contains(outEmpty, "vis_4=1") {
				t.Fatalf("expected visible vis_4=1 in out=%q", outEmpty)
			}
			wantPos := len("[REDACTED]")
			if !hasBarrier(barEmpty, wantPos, false) {
				t.Fatalf("expected exact known false barrier at pos=%d for suppressed inPEM line, got %+v", wantPos, barEmpty)
			}
		})

		t.Run("5_crafted_quote_inside_leading_pem_block_tracks_leadExitLogfmt", func(t *testing.T) {
			t.Run("direct_sanitize_open_close_and_pemNextIn", func(t *testing.T) {
				cleanUnquoted, _, _, _, _, _, leadExitUnquoted, hasLeadUnquoted := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
					`-----BEGIN PRIVATE KEY----- k="open-----END PRIVATE KEY----- vis=1`,
					false, false, false, diagOpenQuoteNone, false, nil, nil, nil,
				)
				if cleanUnquoted != "[REDACTED_PRIVATE_KEY] vis=1" || !hasLeadUnquoted || leadExitUnquoted {
					t.Fatalf("expected hasLead=true leadExit=false for unquoted PEM header line, got clean=%q hasLead=%v leadExit=%v", cleanUnquoted, hasLeadUnquoted, leadExitUnquoted)
				}
				cleanClose, _, _, _, _, _, leadExitClose, hasLeadClose := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
					`-----BEGIN PRIVATE KEY-----close"pem-----END PRIVATE KEY----- vis=1`,
					false, false, false, diagOpenQuoteNone, true, nil, nil, nil,
				)
				if cleanClose != "[REDACTED_PRIVATE_KEY] vis=1" || !hasLeadClose || leadExitClose {
					t.Fatalf("expected leadExitClose=false hasLeadClose=true when crafted PEM quote closes pendLogfmt, got clean=%q hasLead=%v leadExit=%v", cleanClose, hasLeadClose, leadExitClose)
				}
				cleanReopen, _, _, _, _, _, leadExitReopen, hasLeadReopen := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
					`-----BEGIN PRIVATE KEY-----close" re="open-----END PRIVATE KEY----- vis=1`,
					false, false, false, diagOpenQuoteNone, true, nil, nil, nil,
				)
				if cleanReopen != "[REDACTED_PRIVATE_KEY] vis=1" || !hasLeadReopen || !leadExitReopen {
					t.Fatalf("expected leadExitReopen=true hasLeadReopen=true when crafted PEM closes then reopens quote, got clean=%q hasLead=%v leadExit=%v", cleanReopen, hasLeadReopen, leadExitReopen)
				}
				cleanNextIn, nextIn, _, _, _, _, leadExitNextIn, hasLeadNextIn := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
					"-----BEGIN PRIVATE KEY-----BODY_5C",
					false, false, false, diagOpenQuotePlain, true, nil, nil, nil,
				)
				if cleanNextIn != "[REDACTED_PRIVATE_KEY]" || !nextIn || !hasLeadNextIn || !leadExitNextIn {
					t.Fatalf("expected pemNextIn=true hasLead=true leadExit=true under pendingQuotedSecret, got clean=%q nextIn=%v hasLead=%v leadExit=%v", cleanNextIn, nextIn, hasLeadNextIn, leadExitNextIn)
				}
			})

			t.Run("cPrefTainted_normal_rebuild_and_preserved_tail", func(t *testing.T) {
				l2 := "vis=0 [REDACTED_PRIVATE_KEY] vis_5b=1\n"
				l3 := "api_key=\"SECRET_5B_TOK\" TAIL_5B vis_5b_end=1\n"
				l4 := "NEXT_5B\n"
				retained := l2 + l3 + l4
				for _, preserved := range []bool{false, true} {
					mode := "normal_rebuild"
					if preserved {
						mode = "overlapPreserved"
					}
					segLines := []diagRawLineEntry{
						{
							rawLine:                `vis=0 msg="PRE_5B`,
							collapsedIntoNext:      true,
							collapsedPrefixContrib: true,
							cleanStart:             0,
							cleanEnd:               0,
						},
						{
							rawLine:           "MID_5B",
							collapsedIntoNext: true,
							cleanStart:        0,
							cleanEnd:          0,
						},
						{
							rawLine:            `-----BEGIN PRIVATE KEY-----close"pem-----END PRIVATE KEY----- vis_5b=1`,
							cleanLine:          strings.TrimSuffix(l2, "\n"),
							overlapPreserved:   preserved,
							pendLogfmt:         true,
							collapsedPrefixLen: len("vis=0 "),
							cleanStart:         0,
							cleanEnd:           len(l2),
						},
						{
							rawLine:    strings.TrimSuffix(l3, "\n"),
							cleanLine:  `api_key="[REDACTED]" TAIL_5B vis_5b_end=1`,
							cleanStart: len(l2),
							cleanEnd:   len(l2) + len(l3),
						},
						{
							rawLine:    strings.TrimSuffix(l4, "\n"),
							cleanLine:  strings.TrimSuffix(l4, "\n"),
							cleanStart: len(l2) + len(l3),
							cleanEnd:   len(retained),
						},
					}
					prepSec, mlSec := buildTestSecrets("PRE_5B\nMID_5B", "TAIL_5B\nNEXT_5B")
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil, prepSec, mlSec, nil,
					)
					if strings.Contains(outStr, "SECRET_5B_TOK") {
						t.Fatalf("%s: leaked downstream secret when crafted PEM quote closed pendLogfmt: outStr=%q barriers=%+v", mode, outStr, rebuiltBarriers)
					}
					wantPos := len("[REDACTED_PRIVATE_KEY]")
					if hasBarrier(rebuiltBarriers, wantPos, false) || hasBarrier(rebuiltBarriers, wantPos, true) || !hasUnknownBarrier(rebuiltBarriers, wantPos) {
						t.Fatalf("%s: expected fail-closed unknown barrier at pos=%d for tainted cPref with pendLogfmt, got %+v", mode, wantPos, rebuiltBarriers)
					}
				}

				// Crafted close + reopen quote inside leading PEM block with tainted cPref fails closed.
				l2Reopen := "vis=0 [REDACTED_PRIVATE_KEY] vis_5b2=1\n"
				prepSecReopen, mlSecReopen := buildTestSecrets("PRE_5B2\nMID_5B2")
				segReopen := []diagRawLineEntry{
					{
						rawLine:                `vis=0 msg="PRE_5B2`,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:           "MID_5B2",
						collapsedIntoNext: true,
						cleanStart:        0,
						cleanEnd:          0,
					},
					{
						rawLine:            `-----BEGIN PRIVATE KEY-----close" re="open-----END PRIVATE KEY----- vis_5b2=1`,
						cleanLine:          strings.TrimSuffix(l2Reopen, "\n"),
						pendLogfmt:         true,
						collapsedPrefixLen: len("vis=0 "),
						cleanStart:         0,
						cleanEnd:           len(l2Reopen),
					},
				}
				_, _, _, _, rebuiltReopenBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					l2Reopen, 0, len(l2Reopen), segReopen, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSecReopen, mlSecReopen, nil,
				)
				wantReopenPos := len("[REDACTED_PRIVATE_KEY]")
				if hasBarrier(rebuiltReopenBarriers, wantReopenPos, true) || hasBarrier(rebuiltReopenBarriers, wantReopenPos, false) || !hasUnknownBarrier(rebuiltReopenBarriers, wantReopenPos) {
					t.Fatalf("expected fail-closed unknown barrier at pos=%d for tainted cPref with pendLogfmt, got %+v", wantReopenPos, rebuiltReopenBarriers)
				}
			})
		})
	})
	t.Run("i177_s20_review_followups", func(t *testing.T) {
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
		buildEntries := func(entries ...diagRawLineEntry) (string, []diagRawLineEntry) {
			var b strings.Builder
			out := make([]diagRawLineEntry, len(entries))
			for i, e := range entries {
				e.cleanStart = b.Len()
				b.WriteString(e.cleanLine)
				b.WriteByte('\n')
				e.cleanEnd = b.Len()
				e.rawWithNL = e.rawLine + "\n"
				if e.metaID == 0 {
					e.metaID = int32(i + 1)
				}
				e.metaMinID = e.metaID
				e.metaMaxID = e.metaID
				out[i] = e
			}
			return b.String(), out
		}
		buildTaintedEntries := func(l0Raw string, l1 diagRawLineEntry, rest ...diagRawLineEntry) (string, []diagRawLineEntry) {
			var b strings.Builder
			out := make([]diagRawLineEntry, 0, len(rest)+2)
			l1.cleanStart = 0
			b.WriteString(l1.cleanLine)
			b.WriteByte('\n')
			l1.cleanEnd = b.Len()
			l1.rawWithNL = l1.rawLine + "\n"
			if l1.metaID == 0 {
				l1.metaID = 2
			}
			l1.metaMinID = 1
			l1.metaMaxID = l1.metaID
			out = append(out, diagRawLineEntry{
				rawLine:                l0Raw,
				rawWithNL:              l0Raw + "\n",
				cleanLine:              "",
				cleanStart:             0,
				cleanEnd:               l1.cleanEnd,
				metaID:                 1,
				metaMinID:              1,
				metaMaxID:              1,
				collapsedIntoNext:      true,
				collapsedPrefixContrib: true,
			}, l1)
			for i, e := range rest {
				e.cleanStart = b.Len()
				b.WriteString(e.cleanLine)
				b.WriteByte('\n')
				e.cleanEnd = b.Len()
				e.rawWithNL = e.rawLine + "\n"
				if e.metaID == 0 {
					e.metaID = int32(i + 3)
				}
				e.metaMinID = e.metaID
				e.metaMaxID = e.metaID
				out = append(out, e)
			}
			return b.String(), out
		}

		t.Run("1a_hadInit_interior_PEM_closed_barrier", func(t *testing.T) {
			t.Parallel()
			cPref := "vis0=1 "
			pemPart := "-----BEGIN PRIVATE KEY-----PEM\"-----END PRIVATE KEY-----"
			l1Raw := "SEC_1A_LEAD k=\"" + pemPart + " after_1a=1"
			l1InnerClean := "[REDACTED] k=\"[REDACTED_PRIVATE_KEY] after_1a=1"
			l2Raw := `{"client_secret":"PASS_1A"}`
			retained, segLines := buildTaintedEntries(
				`vis0=1 ML_0_1A`,
				diagRawLineEntry{
					rawLine:            l1Raw,
					cleanLine:          cPref + l1InnerClean,
					collapsedPrefixLen: len(cPref),
					trimmedTail:        true,
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len(cPref) + len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
						{pos: len(cPref) + len(`[REDACTED] k="[REDACTED_PRIVATE_KEY]`), enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
				},
				diagRawLineEntry{
					rawLine:    l2Raw,
					cleanLine:  l2Raw,
					pendQuote:  diagOpenQuotePlain,
					pendLogfmt: true,
				},
			)
			ml := "ML_0_1A\nSEC_1A_LEAD k=\"" + pemPart
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil,
				[]string{"SEC_1A_LEAD"}, []string{ml}, nil,
			)
			checkNoForbidden(t, "1a", outStr, "ML_0_1A", "SEC_1A_LEAD", "PASS_1A", "PRIVATE KEY")
			if !strings.Contains(outStr, "after_1a=1") {
				t.Fatalf("1a expected preserved after_1a=1, got %q", outStr)
			}
			if hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) || hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), true) || !hasUnknownBarrier(rebuiltBarriers, len("[REDACTED]")) {
				t.Fatalf("1a expected fail-closed unknown barrier at %d for tainted cPref with tailBarriers, got %+v", len("[REDACTED]"), rebuiltBarriers)
			}
		})

		t.Run("1b_hadInit_interior_redacted_empty_suffix", func(t *testing.T) {
			t.Parallel()
			cPref := "vis0=1 "
			l2Raw := `{"client_secret":"PASS_1B"}`
			retained, segLines := buildTaintedEntries(
				`vis0=1 msg="ML_0_1B`,
				diagRawLineEntry{
					rawLine:            `SEC_1B_LEAD close_1b"SEC_1B_END`,
					cleanLine:          cPref + `[REDACTED] [REDACTED]`,
					collapsedPrefixLen: len(cPref),
					trimmedTail:        true,
					pendQuote:          diagOpenQuotePlain,
					pendLogfmt:         true,
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len(cPref) + len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: true},
						{pos: len(cPref) + len("[REDACTED] [REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
					},
				},
				diagRawLineEntry{
					rawLine:    l2Raw,
					cleanLine:  l2Raw,
					pendQuote:  diagOpenQuotePlain,
					pendLogfmt: true,
				},
			)
			ml := "ML_0_1B\nSEC_1B_LEAD close_1b\"SEC_1B_END"
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil,
				[]string{"SEC_1B_LEAD", `close_1b"SEC_1B_END`}, []string{ml}, nil,
			)
			checkNoForbidden(t, "1b", outStr, "ML_0_1B", "SEC_1B_LEAD", "SEC_1B_END", "PASS_1B")
			if hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) || hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), true) || !hasUnknownBarrier(rebuiltBarriers, len("[REDACTED]")) {
				t.Fatalf("1b expected fail-closed unknown barrier at %d for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", len("[REDACTED]"), rebuiltBarriers)
			}
		})

		t.Run("1c_hadInit_unbarriered_interior_redacted_closing_quote", func(t *testing.T) {
			t.Parallel()
			cPref := "vis0=1 "
			l2Raw := `{"client_secret":"PASS_1C"}`
			ml := "ML_0_1C\nSEC_1C_LEAD close\"SEC_1C_END"
			t.Run("tainted_cPref", func(t *testing.T) {
				retained, segLines := buildTaintedEntries(
					`vis0=1 msg="ML_0_1C`,
					diagRawLineEntry{
						rawLine:            `SEC_1C_LEAD close"SEC_1C_END tail_1c=1`,
						cleanLine:          cPref + `[REDACTED] [REDACTED] tail_1c=1`,
						collapsedPrefixLen: len(cPref),
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
						overlapPreserved:   true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len(cPref) + len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: true},
						},
					},
					diagRawLineEntry{
						rawLine:    l2Raw,
						cleanLine:  l2Raw,
						pendQuote:  diagOpenQuotePlain,
						pendLogfmt: true,
					},
				)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					[]string{"SEC_1C_LEAD", `close"SEC_1C_END`}, []string{ml}, nil,
				)
				checkNoForbidden(t, "1c/tainted", outStr, "ML_0_1C", "SEC_1C_LEAD", "SEC_1C_END", "PASS_1C")
				if !strings.Contains(outStr, "tail_1c=1") {
					t.Fatalf("1c/tainted expected tail_1c=1, got %q", outStr)
				}
				if hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) || hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), true) || !hasUnknownBarrier(rebuiltBarriers, len("[REDACTED]")) {
					t.Fatalf("1c/tainted expected fail-closed unknown barrier at %d, got %+v", len("[REDACTED]"), rebuiltBarriers)
				}
			})

			t.Run("first_collapse_overlapPreserved", func(t *testing.T) {
				retained, segLines := buildEntries(
					diagRawLineEntry{
						rawLine:   `vis0=1 msg="ML_0_1C`,
						cleanLine: `vis0=1 msg="ML_0_1C`,
					},
					diagRawLineEntry{
						rawLine:          `SEC_1C_LEAD close"SEC_1C_END tail_1c=1`,
						cleanLine:        `[REDACTED] [REDACTED] tail_1c=1`,
						pendQuote:        diagOpenQuotePlain,
						pendLogfmt:       true,
						overlapPreserved: true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: true},
						},
					},
					diagRawLineEntry{
						rawLine:    l2Raw,
						cleanLine:  l2Raw,
						pendQuote:  diagOpenQuotePlain,
						pendLogfmt: true,
					},
				)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					[]string{"SEC_1C_LEAD", `close"SEC_1C_END`}, []string{ml}, nil,
				)
				checkNoForbidden(t, "1c/first", outStr, "ML_0_1C", "SEC_1C_LEAD", "SEC_1C_END", "PASS_1C")
				if !strings.Contains(outStr, "tail_1c=1") {
					t.Fatalf("1c/first expected tail_1c=1, got %q", outStr)
				}
				if !hasKnownBarrier(rebuiltBarriers, len(`vis0=1 msg="[REDACTED]`), false) {
					t.Fatalf("1c/first expected closed barrier at %d, got %+v", len(`vis0=1 msg="[REDACTED]`), rebuiltBarriers)
				}
			})
		})

		t.Run("1d_midline_structured_record_not_reset", func(t *testing.T) {
			t.Parallel()
			if !stepLogfmtQuotedSlice("INFO\tstill_in_quote", true, false) {
				t.Fatalf("expected midline INFO\\t slice to stay in logfmt quote")
			}
			if !stepLogfmtQuotedSlice("2026-01-02T00:00:00Z\tINFO\tstill_in_quote", true, false) {
				t.Fatalf("expected midline timestamp INFO\\t slice to stay in logfmt quote")
			}
			if stepLogfmtQuotedSlice("INFO\treset_at_line_start", true, true) {
				t.Fatalf("expected line-start INFO\\t record to reset logfmt quote")
			}

			cleanMid, _, _, _, _, _, leadExit, hasLead := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
				`open_sec_1d INFO	key="after`,
				false, false, false, diagOpenQuotePlain, true,
				nil, nil,
				[]diagSpan{{start: 0, end: len("open_sec_1d "), kind: diagSpanCred, repl: "[REDACTED]"}},
			)
			if cleanMid != `[REDACTED]"after` || !hasLead || !leadExit {
				t.Fatalf("expected lead marker before visible closing quote to preserve open state (clean=%q, leadExit=%v, hasLead=%v)", cleanMid, leadExit, hasLead)
			}
			cleanClosed, _, _, _, _, _, leadExitClosed, hasLeadClosed := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefix(
				`open_sec_1d INFO	key="after`,
				false, false, false, diagOpenQuotePlain, true,
				nil, nil,
				[]diagSpan{{start: 0, end: len(`open_sec_1d INFO	key="`), kind: diagSpanCred, repl: "[REDACTED]"}},
			)
			if cleanClosed != `[REDACTED]after` || !hasLeadClosed || leadExitClosed {
				t.Fatalf("expected lead marker consuming closing quote after midline INFO\\t to close open logfmt quote (clean=%q, leadExit=%v, hasLead=%v)", cleanClosed, leadExitClosed, hasLeadClosed)
			}

			cPref := "vis0=1 "
			for _, midTok := range []string{"INFO\t", "2026-01-02T00:00:00Z "} {
				l2Raw := `closer" {"client_secret":"PASS_1D"}`
				retained, segLines := buildTaintedEntries(
					`vis0=1 msg="ML_0_1D`,
					diagRawLineEntry{
						rawLine:            "SEC_1D_LEAD" + midTok + "mid_1d=1",
						cleanLine:          cPref + "[REDACTED]" + midTok + "mid_1d=1",
						collapsedPrefixLen: len(cPref),
						trimmedTail:        true,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len(cPref) + len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: true},
						},
					},
					diagRawLineEntry{
						rawLine:    l2Raw,
						cleanLine:  l2Raw,
						pendQuote:  diagOpenQuoteNone,
						pendLogfmt: false,
					},
				)
				ml := "ML_0_1D\nSEC_1D_LEAD" + midTok
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					[]string{"SEC_1D_LEAD"}, []string{ml}, nil,
				)
				checkNoForbidden(t, "1d/"+midTok, outStr, "ML_0_1D", "SEC_1D_LEAD", "PASS_1D")
				if hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), true) || hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) || !hasUnknownBarrier(rebuiltBarriers, len("[REDACTED]")) {
					t.Fatalf("1d/%q expected fail-closed unknown barrier at %d, got %+v", midTok, len("[REDACTED]"), rebuiltBarriers)
				}
			}
		})

		t.Run("2a_trimmedTail_nonleading_redacted_advances_to_true", func(t *testing.T) {
			t.Parallel()
			l2Raw := `closer" {"client_secret":"PASS_2A"}`
			ml := "ML_0_2A\nfoo SEC_R1_2A msg=\"OPEN_ML_2A"
			t.Run("first_collapse_trimmedTail", func(t *testing.T) {
				retained, segLines := buildEntries(
					diagRawLineEntry{
						rawLine:   `vis0=1 ML_0_2A`,
						cleanLine: `vis0=1 ML_0_2A`,
					},
					diagRawLineEntry{
						rawLine:     `foo SEC_R1_2A msg="OPEN_ML_2A tail_2a=1`,
						cleanLine:   `foo [REDACTED] msg="OPEN_ML_2A tail_2a=1`,
						trimmedTail: true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len("foo [REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
					},
					diagRawLineEntry{
						rawLine:    l2Raw,
						cleanLine:  l2Raw,
						pendQuote:  diagOpenQuoteNone,
						pendLogfmt: false,
					},
				)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					[]string{"SEC_R1_2A"}, []string{ml}, nil,
				)
				checkNoForbidden(t, "2a/first", outStr, "ML_0_2A", "SEC_R1_2A", "OPEN_ML_2A", "PASS_2A")
				if !strings.Contains(outStr, "tail_2a=1") {
					t.Fatalf("2a/first expected tail_2a=1, got %q", outStr)
				}
				if !hasKnownBarrier(rebuiltBarriers, len("vis0=1 [REDACTED]"), true) {
					t.Fatalf("2a/first expected open barrier at %d, got %+v", len("vis0=1 [REDACTED]"), rebuiltBarriers)
				}
			})

			t.Run("tainted_cPref", func(t *testing.T) {
				cPref := "vis0=1 "
				retained, segLines := buildTaintedEntries(
					`vis0=1 ML_0_2A`,
					diagRawLineEntry{
						rawLine:            `foo SEC_R1_2A msg="OPEN_ML_2A tail_2a=1`,
						cleanLine:          cPref + `foo [REDACTED] msg="OPEN_ML_2A tail_2a=1`,
						collapsedPrefixLen: len(cPref),
						trimmedTail:        true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len(cPref) + len("foo [REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: false},
						},
					},
					diagRawLineEntry{
						rawLine:    l2Raw,
						cleanLine:  l2Raw,
						pendQuote:  diagOpenQuoteNone,
						pendLogfmt: false,
					},
				)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					[]string{"SEC_R1_2A"}, []string{ml}, nil,
				)
				checkNoForbidden(t, "2a/tainted", outStr, "ML_0_2A", "SEC_R1_2A", "OPEN_ML_2A", "PASS_2A")
				if hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), true) || hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) || !hasUnknownBarrier(rebuiltBarriers, len("[REDACTED]")) {
					t.Fatalf("2a/tainted expected fail-closed unknown barrier at %d for tainted cPref with tailBarriers, got %+v", len("[REDACTED]"), rebuiltBarriers)
				}
			})
		})

		t.Run("2b_trimmedTail_empty_suffix_uses_cleanLine_closing_quote", func(t *testing.T) {
			t.Parallel()
			l2Raw := `{"client_secret":"PASS_2B"}`
			ml := "ML_0_2B\nTRIMMED_ML_1_2B"
			t.Run("first_collapse_trimmedTail_no_false_open", func(t *testing.T) {
				retained, segLines := buildEntries(
					diagRawLineEntry{
						rawLine:   `vis0=1 msg="ML_0_2B`,
						cleanLine: `vis0=1 msg="ML_0_2B`,
					},
					diagRawLineEntry{
						rawLine:     `TRIMMED_ML_1_2B`,
						cleanLine:   `closed_2b" CLEAN_1_2B`,
						trimmedTail: true,
						pendQuote:   diagOpenQuotePlain,
						pendLogfmt:  true,
					},
					diagRawLineEntry{
						rawLine:    l2Raw,
						cleanLine:  l2Raw,
						pendQuote:  diagOpenQuotePlain,
						pendLogfmt: true,
					},
				)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					nil, []string{ml}, nil,
				)
				checkNoForbidden(t, "2b/first", outStr, "ML_0_2B", "TRIMMED_ML_1_2B", "CLEAN_1_2B", "PASS_2B")
				if hasKnownBarrier(rebuiltBarriers, len(`vis0=1 msg="[REDACTED]`), true) {
					t.Fatalf("2b/first must not emit stale open barrier, got %+v", rebuiltBarriers)
				}
			})

			t.Run("tainted_cPref", func(t *testing.T) {
				cPref := "vis0=1 "
				retained, segLines := buildTaintedEntries(
					`vis0=1 msg="ML_0_2B`,
					diagRawLineEntry{
						rawLine:            `TRIMMED_ML_1_2B`,
						cleanLine:          cPref + `closed_2b" CLEAN_1_2B`,
						collapsedPrefixLen: len(cPref),
						trimmedTail:        true,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
					},
					diagRawLineEntry{
						rawLine:    l2Raw,
						cleanLine:  l2Raw,
						pendQuote:  diagOpenQuotePlain,
						pendLogfmt: true,
					},
				)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					nil, []string{ml}, nil,
				)
				checkNoForbidden(t, "2b/tainted", outStr, "ML_0_2B", "TRIMMED_ML_1_2B", "CLEAN_1_2B", "PASS_2B")
				if hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) || hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), true) || !hasUnknownBarrier(rebuiltBarriers, len("[REDACTED]")) {
					t.Fatalf("2b/tainted expected fail-closed unknown barrier at %d for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", len("[REDACTED]"), rebuiltBarriers)
				}
			})
		})

		t.Run("3a_failClosedPreserved_with_round1_in_both_halves", func(t *testing.T) {
			t.Parallel()
			l2Raw := `{"client_secret":"PASS_3A"}`
			ml := "ML0_3A\nmsg=\"ML1_3A DUP SEC1_3A DUP SEC2_3A ML2_3A\""
			t.Run("tainted_cPref_overlapPreserved", func(t *testing.T) {
				cPref := "vis0=1 "
				retained, segLines := buildTaintedEntries(
					`vis0=1 ML0_3A`,
					diagRawLineEntry{
						rawLine:            `msg="ML1_3A DUP SEC1_3A DUP SEC2_3A ML2_3A" k="SEC3_3A" tail_3a=1`,
						cleanLine:          cPref + `msg="ML1_3A DUP [REDACTED] DUP SEC2_3A ML2_3A" k="[REDACTED]" tail_3a=1`,
						collapsedPrefixLen: len(cPref),
						overlapPreserved:   true,
					},
					diagRawLineEntry{
						rawLine:    l2Raw,
						cleanLine:  l2Raw,
						pendQuote:  diagOpenQuotePlain,
						pendLogfmt: true,
					},
				)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					[]string{"SEC1_3A", "SEC3_3A"}, []string{ml}, nil,
				)
				checkNoForbidden(t, "3a/tainted", outStr, "ML0_3A", "ML1_3A", "ML2_3A", "SEC1_3A", "SEC2_3A", "SEC3_3A", "PASS_3A")
				if !strings.Contains(outStr, "tail_3a=1") {
					t.Fatalf("3a/tainted expected tail_3a=1 preserved, got %q", outStr)
				}
				if !hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) {
					t.Fatalf("3a/tainted expected closed barrier at %d, got %+v", len("[REDACTED]"), rebuiltBarriers)
				}
			})

			t.Run("first_collapse_overlapPreserved", func(t *testing.T) {
				retained, segLines := buildEntries(
					diagRawLineEntry{
						rawLine:   `vis0=1 ML0_3A`,
						cleanLine: `vis0=1 ML0_3A`,
					},
					diagRawLineEntry{
						rawLine:          `msg="ML1_3A DUP SEC1_3A DUP SEC2_3A ML2_3A" k="SEC3_3A" tail_3a=1`,
						cleanLine:        `msg="ML1_3A DUP [REDACTED] DUP SEC2_3A ML2_3A" k="[REDACTED]" tail_3a=1`,
						overlapPreserved: true,
					},
					diagRawLineEntry{
						rawLine:    l2Raw,
						cleanLine:  l2Raw,
						pendQuote:  diagOpenQuotePlain,
						pendLogfmt: true,
					},
				)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					[]string{"SEC1_3A", "SEC3_3A"}, []string{ml}, nil,
				)
				checkNoForbidden(t, "3a/first", outStr, "ML0_3A", "ML1_3A", "ML2_3A", "SEC1_3A", "SEC2_3A", "SEC3_3A", "PASS_3A")
				if !strings.Contains(outStr, "tail_3a=1") {
					t.Fatalf("3a/first expected tail_3a=1 preserved, got %q", outStr)
				}
				if hasKnownBarrier(rebuiltBarriers, len("vis0=1 [REDACTED]"), true) {
					t.Fatalf("3a/first must not emit stale open barrier, got %+v", rebuiltBarriers)
				}
			})
		})

		t.Run("3b_single_span_overlapping_into_round1_secret", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name    string
				l0      string
				l1Raw   string
				l1Clean string
				l1Pend  bool
				ml      string
				wantPos int
			}{
				{
					name:    "pending_open_closed_after_overlap",
					l0:      `vis0=1 msg="ML_0_3B1`,
					l1Raw:   `vis1 SEC1_3B1" tail_3b=1`,
					l1Clean: `vis1 [REDACTED] tail_3b=1`,
					l1Pend:  true,
					ml:      "ML_0_3B1\nvis1 SEC1",
					wantPos: len(`vis0=1 msg="[REDACTED]`),
				},
				{
					name:    "same_line_open_closed_after_overlap",
					l0:      `vis0=1 ML_0_3B2`,
					l1Raw:   `k="SEC1_3B2" tail_3b=1`,
					l1Clean: `k="[REDACTED] tail_3b=1`,
					l1Pend:  false,
					ml:      "ML_0_3B2\nk=\"SEC1",
					wantPos: len(`vis0=1 [REDACTED]`),
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					l2Raw := `{"client_secret":"PASS_3B"}`
					var pq diagOpenQuoteKind
					if tc.l1Pend {
						pq = diagOpenQuotePlain
					}
					t.Run("tainted_cPref", func(t *testing.T) {
						cPref := "vis0=1 "
						retained, segLines := buildTaintedEntries(
							tc.l0,
							diagRawLineEntry{
								rawLine:            tc.l1Raw,
								cleanLine:          cPref + tc.l1Clean,
								collapsedPrefixLen: len(cPref),
								overlapPreserved:   true,
								pendQuote:          pq,
								pendLogfmt:         tc.l1Pend,
							},
							diagRawLineEntry{
								rawLine:    l2Raw,
								cleanLine:  l2Raw,
								pendQuote:  diagOpenQuotePlain,
								pendLogfmt: true,
							},
						)
						outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
							retained, 0, len(retained), segLines, false,
							false, "", "", false, false, false, diagOpenQuoteNone, false, false,
							nil, nil,
							[]string{`SEC1_3B1"`, `SEC1_3B2"`}, []string{tc.ml}, nil,
						)
						checkNoForbidden(t, "3b/tainted/"+tc.name, outStr, "ML_0_3B", "SEC1_3B", "PASS_3B")
						if !strings.Contains(outStr, "tail_3b=1") {
							t.Fatalf("3b/tainted/%s expected tail_3b=1, got %q", tc.name, outStr)
						}
						if tc.l1Pend {
							if hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) || hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), true) || !hasUnknownBarrier(rebuiltBarriers, len("[REDACTED]")) {
								t.Fatalf("3b/tainted/%s expected fail-closed unknown barrier at %d for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", tc.name, len("[REDACTED]"), rebuiltBarriers)
							}
						} else if !hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) {
							t.Fatalf("3b/tainted/%s expected closed barrier at %d, got %+v", tc.name, len("[REDACTED]"), rebuiltBarriers)
						}
					})

					t.Run("default_first_collapse", func(t *testing.T) {
						retained, segLines := buildEntries(
							diagRawLineEntry{rawLine: tc.l0, cleanLine: tc.l0},
							diagRawLineEntry{
								rawLine:    tc.l1Raw,
								cleanLine:  tc.l1Clean,
								pendQuote:  pq,
								pendLogfmt: tc.l1Pend,
							},
							diagRawLineEntry{
								rawLine:    l2Raw,
								cleanLine:  l2Raw,
								pendQuote:  diagOpenQuotePlain,
								pendLogfmt: true,
							},
						)
						outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
							retained, 0, len(retained), segLines, false,
							false, "", "", false, false, false, diagOpenQuoteNone, false, false,
							nil, nil,
							[]string{`SEC1_3B1"`, `SEC1_3B2"`}, []string{tc.ml}, nil,
						)
						checkNoForbidden(t, "3b/default/"+tc.name, outStr, "ML_0_3B", "SEC1_3B", "PASS_3B")
						if !strings.Contains(outStr, "tail_3b=1") {
							t.Fatalf("3b/default/%s expected tail_3b=1, got %q", tc.name, outStr)
						}
						if hasKnownBarrier(rebuiltBarriers, tc.wantPos, true) {
							t.Fatalf("3b/default/%s must not emit stale open barrier, got %+v", tc.name, rebuiltBarriers)
						}
						if tc.l1Pend && !hasKnownBarrier(rebuiltBarriers, tc.wantPos, false) {
							t.Fatalf("3b/default/%s expected closed barrier at %d, got %+v", tc.name, tc.wantPos, rebuiltBarriers)
						}
					})
				})
			}
		})

		t.Run("3c_inline_and_coalesced_trailing_marker", func(t *testing.T) {
			t.Parallel()
			t.Run("barriered", func(t *testing.T) {
				l2Raw := `{"client_secret":"PASS_3C1"}`
				ml := "ML_0_3C1\ntok=INL_20C;SEC_CLOSE_20C"
				cPref := "vis0=1 "
				t.Run("tainted_cPref", func(t *testing.T) {
					retained, segLines := buildTaintedEntries(
						`vis0=1 msg="ML_0_3C1`,
						diagRawLineEntry{
							rawLine:            `tok=INL_20C;SEC_CLOSE_20C" tail_3c=1`,
							cleanLine:          cPref + `tok=[REDACTED];[REDACTED] tail_3c=1`,
							collapsedPrefixLen: len(cPref),
							overlapPreserved:   true,
							pendQuote:          diagOpenQuotePlain,
							pendLogfmt:         true,
							quoteBarriersRel: []diagQuoteBarrier{
								{pos: len(cPref) + len(`tok=[REDACTED];[REDACTED]`), enterLogfmtKnown: true, enterLogfmtQuoted: false},
							},
						},
						diagRawLineEntry{
							rawLine:    l2Raw,
							cleanLine:  l2Raw,
							pendQuote:  diagOpenQuotePlain,
							pendLogfmt: true,
						},
					)
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil,
						[]string{"INL_20C", `SEC_CLOSE_20C"`}, []string{ml}, nil,
					)
					checkNoForbidden(t, "3c/tainted/barriered", outStr, "ML_0_3C1", "INL_20C", "SEC_CLOSE_20C", "PASS_3C1")
					if hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) || hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), true) || !hasUnknownBarrier(rebuiltBarriers, len("[REDACTED]")) {
						t.Fatalf("3c/tainted/barriered expected fail-closed unknown barrier at %d for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", len("[REDACTED]"), rebuiltBarriers)
					}
				})

				t.Run("default_coalesced_first_collapse", func(t *testing.T) {
					retained, segLines := buildEntries(
						diagRawLineEntry{
							rawLine:   `vis0=1 msg="ML_0_3C1`,
							cleanLine: `vis0=1 msg="ML_0_3C1`,
						},
						diagRawLineEntry{
							rawLine:    `tok=INL_20C;SEC_CLOSE_20C" tail_3c=1`,
							cleanLine:  `tok=[REDACTED];[REDACTED] tail_3c=1`,
							pendQuote:  diagOpenQuotePlain,
							pendLogfmt: true,
							quoteBarriersRel: []diagQuoteBarrier{
								{pos: len(`tok=[REDACTED];[REDACTED]`), enterLogfmtKnown: true, enterLogfmtQuoted: false},
							},
						},
						diagRawLineEntry{
							rawLine:    l2Raw,
							cleanLine:  l2Raw,
							pendQuote:  diagOpenQuotePlain,
							pendLogfmt: true,
						},
					)
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil,
						[]string{"INL_20C", `SEC_CLOSE_20C"`}, []string{ml}, nil,
					)
					checkNoForbidden(t, "3c/first/barriered", outStr, "ML_0_3C1", "INL_20C", "SEC_CLOSE_20C", "PASS_3C1")
					if !strings.Contains(outStr, "tail_3c=1") {
						t.Fatalf("3c/first/barriered expected tail_3c=1, got %q", outStr)
					}
					if !hasKnownBarrier(rebuiltBarriers, len(`vis0=1 msg="[REDACTED]`), false) {
						t.Fatalf("3c/first/barriered expected closed barrier at %d, got %+v", len(`vis0=1 msg="[REDACTED]`), rebuiltBarriers)
					}
				})
			})

			t.Run("unbarriered", func(t *testing.T) {
				l2Raw := `{"client_secret":"PASS_3C2"}`
				ml := "ML_0_3C2\nmsg=\"OPEN_1 SEC_A PART2 SEC_B"
				cPref := "vis0=1 "
				t.Run("tainted_cPref", func(t *testing.T) {
					retained, segLines := buildTaintedEntries(
						`vis0=1 ML_0_3C2`,
						diagRawLineEntry{
							rawLine:            `msg="OPEN_1 SEC_A PART2 SEC_B" tail_3c2=1`,
							cleanLine:          cPref + `msg="OPEN_1 [REDACTED] PART2 [REDACTED] tail_3c2=1`,
							collapsedPrefixLen: len(cPref),
							overlapPreserved:   true,
						},
						diagRawLineEntry{
							rawLine:    l2Raw,
							cleanLine:  l2Raw,
							pendQuote:  diagOpenQuotePlain,
							pendLogfmt: true,
						},
					)
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil,
						[]string{"SEC_A", `SEC_B"`}, []string{ml}, nil,
					)
					checkNoForbidden(t, "3c/tainted/unbarriered", outStr, "ML_0_3C2", "OPEN_1", "SEC_A", "SEC_B", "PASS_3C2")
					if !strings.Contains(outStr, "tail_3c2=1") {
						t.Fatalf("3c/tainted/unbarriered expected tail_3c2=1, got %q", outStr)
					}
					if !hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) {
						t.Fatalf("3c/tainted/unbarriered expected closed barrier at %d, got %+v", len("[REDACTED]"), rebuiltBarriers)
					}
				})

				t.Run("first_collapse_overlapPreserved", func(t *testing.T) {
					retained, segLines := buildEntries(
						diagRawLineEntry{
							rawLine:   `vis0=1 ML_0_3C2`,
							cleanLine: `vis0=1 ML_0_3C2`,
						},
						diagRawLineEntry{
							rawLine:          `msg="OPEN_1 SEC_A PART2 SEC_B" tail_3c2=1`,
							cleanLine:        `msg="OPEN_1 [REDACTED] PART2 [REDACTED] tail_3c2=1`,
							overlapPreserved: true,
						},
						diagRawLineEntry{
							rawLine:    l2Raw,
							cleanLine:  l2Raw,
							pendQuote:  diagOpenQuotePlain,
							pendLogfmt: true,
						},
					)
					outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
						retained, 0, len(retained), segLines, false,
						false, "", "", false, false, false, diagOpenQuoteNone, false, false,
						nil, nil,
						[]string{"SEC_A", `SEC_B"`}, []string{ml}, nil,
					)
					checkNoForbidden(t, "3c/first/unbarriered", outStr, "ML_0_3C2", "OPEN_1", "SEC_A", "SEC_B", "PASS_3C2")
					if !strings.Contains(outStr, "tail_3c2=1") {
						t.Fatalf("3c/first/unbarriered expected tail_3c2=1, got %q", outStr)
					}
					if hasKnownBarrier(rebuiltBarriers, len("vis0=1 [REDACTED]"), true) {
						t.Fatalf("3c/first/unbarriered must not emit stale open barrier, got %+v", rebuiltBarriers)
					}
				})
			})
		})

		t.Run("4_boundedDiagBuffer_PEM_multiline_parity", func(t *testing.T) {
			t.Parallel()
			cases := []struct {
				name      string
				pemLines  []string
				pemML     string
				nonPEM    []string
				nonPEMML  string
				forbidden []string
			}{
				{
					name: "4a_middle_full_line_PEM_close_quote",
					pemLines: []string{
						`vis=1 msg="BEFORE ML1_4A1`,
						`-----BEGIN PRIVATE KEY-----close"pem_4A1-----END PRIVATE KEY-----`,
						`ML3_4A1 close_after" k_vis=ok {"client_secret":"PASS_4A1"}`,
					},
					pemML: "ML1_4A1\n-----BEGIN PRIVATE KEY-----close\"pem_4A1-----END PRIVATE KEY-----\nML3_4A1",
					nonPEM: []string{
						`vis=1 msg="BEFORE ML1_4A1`,
						`close"pem_4A1`,
						`ML3_4A1 close_after" k_vis=ok {"client_secret":"PASS_4A1"}`,
					},
					nonPEMML:  "ML1_4A1\nclose\"pem_4A1\nML3_4A1",
					forbidden: []string{"ML1_4A1", `close"pem_4A1`, "ML3_4A1", "PASS_4A1", "PRIVATE KEY"},
				},
				{
					name: "4a_middle_full_line_PEM_open_quote",
					pemLines: []string{
						`vis=1 ML1_4A2`,
						`-----BEGIN PRIVATE KEY-----msg="OPEN_IN_PEM_4A2-----END PRIVATE KEY-----`,
						`ML3_4A2 k_vis=ok {"client_secret":"PASS_4A2"}`,
					},
					pemML: "ML1_4A2\n-----BEGIN PRIVATE KEY-----msg=\"OPEN_IN_PEM_4A2-----END PRIVATE KEY-----\nML3_4A2",
					nonPEM: []string{
						`vis=1 ML1_4A2`,
						`msg="OPEN_IN_PEM_4A2`,
						`ML3_4A2 k_vis=ok {"client_secret":"PASS_4A2"}`,
					},
					nonPEMML:  "ML1_4A2\nmsg=\"OPEN_IN_PEM_4A2\nML3_4A2",
					forbidden: []string{"ML1_4A2", "OPEN_IN_PEM_4A2", "ML3_4A2", "PASS_4A2", "PRIVATE KEY"},
				},
				{
					name: "4b_first_line_l1_PEM_inline",
					pemLines: []string{
						`vis=1 msg="BEFORE -----BEGIN PRIVATE KEY-----close"pem_4B1-----END PRIVATE KEY-----`,
						`ML2_4B1`,
						`ML3_4B1 close_after" k_vis=ok {"client_secret":"PASS_4B1"}`,
					},
					pemML: "-----BEGIN PRIVATE KEY-----close\"pem_4B1-----END PRIVATE KEY-----\nML2_4B1\nML3_4B1",
					nonPEM: []string{
						`vis=1 msg="BEFORE NONPEM_START_4B1_close"pem_4B1`,
						`ML2_4B1`,
						`ML3_4B1 close_after" k_vis=ok {"client_secret":"PASS_4B1"}`,
					},
					nonPEMML:  "NONPEM_START_4B1_close\"pem_4B1\nML2_4B1\nML3_4B1",
					forbidden: []string{`close"pem_4B1`, "ML2_4B1", "ML3_4B1", "PASS_4B1", "PRIVATE KEY"},
				},
				{
					name: "4b_first_line_l1_PEM_multiline",
					pemLines: []string{
						`vis=1 -----BEGIN PRIVATE KEY-----`,
						`PEM_BODY_4B2 msg="OPEN`,
						`-----END PRIVATE KEY----- k_vis=ok {"client_secret":"PASS_4B2"}`,
					},
					pemML: "-----BEGIN PRIVATE KEY-----\nPEM_BODY_4B2 msg=\"OPEN\n-----END PRIVATE KEY-----",
					nonPEM: []string{
						`vis=1 NONPEM_BEGIN_4B2`,
						`PEM_BODY_4B2 msg="OPEN`,
						`NONPEM_END_4B2 k_vis=ok {"client_secret":"PASS_4B2"}`,
					},
					nonPEMML:  "NONPEM_BEGIN_4B2\nPEM_BODY_4B2 msg=\"OPEN\nNONPEM_END_4B2",
					forbidden: []string{"PEM_BODY_4B2", "PASS_4B2", "PRIVATE KEY"},
				},
				{
					name: "4c_last_line_l3_PEM",
					pemLines: []string{
						`vis=1 ML1_4C`,
						`ML2_4C msg="OPEN_IN_4C`,
						`-----BEGIN PRIVATE KEY-----BODY_4C-----END PRIVATE KEY----- k_vis=ok {"client_secret":"PASS_4C"}`,
					},
					pemML: "ML1_4C\nML2_4C msg=\"OPEN_IN_4C\n-----BEGIN PRIVATE KEY-----BODY_4C-----END PRIVATE KEY-----",
					nonPEM: []string{
						`vis=1 ML1_4C`,
						`ML2_4C msg="OPEN_IN_4C`,
						`NONPEM_TAIL_4C k_vis=ok {"client_secret":"PASS_4C"}`,
					},
					nonPEMML:  "ML1_4C\nML2_4C msg=\"OPEN_IN_4C\nNONPEM_TAIL_4C",
					forbidden: []string{"ML1_4C", "ML2_4C", "OPEN_IN_4C", "BODY_4C", "PASS_4C", "PRIVATE KEY"},
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					pemInput := strings.Join(tc.pemLines, "\n") + "\n"
					nonPEMInput := strings.Join(tc.nonPEM, "\n") + "\n"

					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.pemML)
					if _, err := buf.Write([]byte(pemInput)); err != nil {
						t.Fatalf("Write failed: %v", err)
					}
					got := buf.String()

					directPEM := sanitizeCollectorDiagnosticsWithExporterID(
						pemInput,
						collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, tc.pemML),
						nil,
					)
					wantNonPEM := strings.TrimSuffix(
						sanitizeCollectorDiagnosticsWithExporterID(
							nonPEMInput,
							collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, tc.nonPEMML),
							nil,
						),
						"\n",
					)

					checkNoForbidden(t, tc.name+"/buf", got, tc.forbidden...)
					checkNoForbidden(t, tc.name+"/directPEM", directPEM, tc.forbidden...)
					if strings.Contains(got, "[REDACTED_PRIVATE_KEY]") {
						t.Fatalf("%s expected collapsed [REDACTED] without [REDACTED_PRIVATE_KEY], got %q", tc.name, got)
					}
					if !strings.Contains(got, "k_vis=ok") {
						t.Fatalf("%s swallowed visible k_vis=ok in %q", tc.name, got)
					}
					if got != wantNonPEM {
						t.Fatalf("%s buf parity mismatch:\n got: %q\nwant: %q", tc.name, got, wantNonPEM)
					}
				})
			}
		})

		t.Run("5_linear_scaling", func(t *testing.T) {
			runPreservedTailBench := func(n int, useTrimmedTail bool) time.Duration {
				cPref := "vis0=1 "
				barriers := make([]diagQuoteBarrier, 0, n+2)
				var l1Raw, l1Clean strings.Builder
				l1Raw.WriteString("SEC_SCALE_LEAD ")
				l1Clean.WriteString(cPref)
				l1Clean.WriteString("[REDACTED] ")
				barriers = append(barriers, diagQuoteBarrier{
					pos:               len(cPref) + len("[REDACTED]"),
					enterLogfmtKnown:  true,
					enterLogfmtQuoted: true,
				})
				for i := range n {
					tok := "seg_"
					l1Raw.WriteString(tok)
					l1Clean.WriteString(tok)
					barriers = append(barriers, diagQuoteBarrier{
						pos:               l1Clean.Len(),
						enterLogfmtKnown:  true,
						enterLogfmtQuoted: i%2 == 0,
					})
				}
				l1Raw.WriteString(` close_scale" ML_SCALE_TAIL tail_scale=1`)
				l1Clean.WriteString(` close_scale" ML_SCALE_TAIL tail_scale=1`)
				retained, segLines := buildTaintedEntries(
					`vis0=1 msg="ML_SCALE_0`,
					diagRawLineEntry{
						rawLine:            l1Raw.String(),
						cleanLine:          l1Clean.String(),
						collapsedPrefixLen: len(cPref),
						trimmedTail:        useTrimmedTail,
						overlapPreserved:   !useTrimmedTail,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
						quoteBarriersRel:   barriers,
					},
				)
				extra := []diagSpan{{
					start: 0,
					end:   len(l1Raw.String()) - len(" tail_scale=1"),
					kind:  diagSpanCred,
					repl:  "[REDACTED]",
				}}
				ml := "ML_SCALE_0\n" + l1Raw.String()[:len(l1Raw.String())-len(" tail_scale=1")]
				start := time.Now()
				tailOut, tailBarriers, _ := applyExtraSpansToPreservedTailWithBarriersMeta(segLines[1], extra)
				_ = tailOut
				_ = tailBarriers
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					[]string{"SEC_SCALE_LEAD"}, []string{ml}, nil,
				)
				elapsed := time.Since(start)
				checkNoForbidden(t, "5_linear_scaling", outStr, "ML_SCALE_0", "SEC_SCALE_LEAD", "ML_SCALE_TAIL")
				if !strings.Contains(outStr, "tail_scale=1") {
					t.Fatalf("5_linear_scaling expected tail_scale=1 in output, got %q", outStr)
				}
				if hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), false) || hasKnownBarrier(rebuiltBarriers, len("[REDACTED]"), true) || !hasUnknownBarrier(rebuiltBarriers, len("[REDACTED]")) {
					t.Fatalf("5_linear_scaling expected fail-closed unknown barrier at %d for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", len("[REDACTED]"), rebuiltBarriers)
				}
				return elapsed
			}

			for _, useTrim := range []bool{false, true} {
				name := "preserved_tail_overlapPreserved"
				if useTrim {
					name = "preserved_tail_trimmedTail"
				}
				t.Run(name, func(t *testing.T) {
					dSmall := runPreservedTailBench(250, useTrim)
					dLarge := runPreservedTailBench(4000, useTrim)
					if dLarge > 40*dSmall+500*time.Millisecond {
						t.Fatalf("%s expected sub-quadratic scaling (n=250: %v, n=4000: %v)", name, dSmall, dLarge)
					}
				})
			}

			t.Run("downgradePEMSpansOverlappingExtra", func(t *testing.T) {
				runDowngrade := func(n int) time.Duration {
					spans := make([]diagSpan, n)
					extra := make([]diagSpan, n)
					for i := range n {
						pos := (n - 1 - i) * 100
						spans[i] = diagSpan{start: pos, end: pos + 50, kind: diagSpanPEM, repl: "[REDACTED_PRIVATE_KEY]"}
						extra[i] = diagSpan{start: i*100 + 10, end: i*100 + 40, kind: diagSpanCred, repl: "[REDACTED]"}
					}
					start := time.Now()
					downgradePEMSpansOverlappingExtra(spans, extra)
					elapsed := time.Since(start)
					for i, sp := range spans {
						if sp.kind != diagSpanCred || sp.repl != "[REDACTED]" {
							t.Fatalf("expected span %d downgraded, got %+v", i, sp)
						}
					}
					return elapsed
				}
				dSmall := runDowngrade(250)
				dLarge := runDowngrade(4000)
				if dLarge > 40*dSmall+100*time.Millisecond {
					t.Fatalf("downgradePEMSpansOverlappingExtra expected sub-quadratic scaling (n=250: %v, n=4000: %v)", dSmall, dLarge)
				}
			})
		})
	})

	t.Run("i177_s21_review_followups", func(t *testing.T) {
		t.Parallel()
		hasKnownBarrier := func(barriers []diagQuoteBarrier, pos int, wantQuoted bool) bool {
			for _, br := range barriers {
				if br.pos == pos && br.enterLogfmtKnown && br.enterLogfmtQuoted == wantQuoted {
					return true
				}
			}
			return false
		}
		hasAnyKnownBarrier := func(barriers []diagQuoteBarrier) bool {
			for _, br := range barriers {
				if br.enterLogfmtKnown {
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

		t.Run("1_leadCleanEnd_unredacted_gap_both_polarities", func(t *testing.T) {
			t.Run("1a_open_to_close_in_gap_then_reopen_no_leak", func(t *testing.T) {
				var buf BoundedDiagBuffer
				mlA := "ML_A_1\nML_A_2\""
				mlB := "ML_B_1\nML_B_2"
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlA, mlB)
				input := strings.Join([]string{
					`vis=0 {"client_secret":"SEC_OPEN_0`,
					`ML_A_1`,
					`ML_A_2" vis=1 msg="OPEN_1 ML_B_1`,
					`ML_B_2 {"client_secret":"PART1" k_vis=ok`,
				}, "\n") + "\n"
				if _, err := buf.Write([]byte(input)); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
				got := buf.String()
				wantDirect := strings.TrimSuffix(
					sanitizeCollectorDiagnosticsWithExporterID(
						input,
						collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, mlA, mlB),
						nil,
					),
					"\n",
				)
				checkNoForbidden(t, "1a/buf", got, "SEC_OPEN_0", "ML_A_1", "ML_A_2", "ML_B_1", "ML_B_2", "PART1")
				if !strings.Contains(got, "k_vis=ok") {
					t.Fatalf("1a/buf swallowed visible k_vis=ok in %q", got)
				}
				if got != wantDirect {
					t.Fatalf("1a parity mismatch:\n got: %q\nwant: %q", got, wantDirect)
				}
			})

			t.Run("1b_closed_to_open_in_gap_preserves_barriers", func(t *testing.T) {
				var buf BoundedDiagBuffer
				mlA := "ML_A_B1\nML_A_B2"
				mlB := "ML_B_B1\nML_B_B2"
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlA, mlB)
				input := strings.Join([]string{
					`vis=0 msg="OPEN_B0`,
					`close_b" ML_A_B1`,
					`ML_A_B2 vis=1 msg="OPEN_B1 ML_B_B1`,
					`ML_B_B2 {"client_secret":"PART1_B" k_vis=ok`,
				}, "\n") + "\n"
				if _, err := buf.Write([]byte(input)); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
				got := buf.String()
				wantDirect := strings.TrimSuffix(
					sanitizeCollectorDiagnosticsWithExporterID(
						input,
						collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, mlA, mlB),
						nil,
					),
					"\n",
				)
				checkNoForbidden(t, "1b/buf", got, "ML_A_B1", "ML_A_B2", "ML_B_B1", "ML_B_B2", "PART1_B")
				if !strings.Contains(got, "k_vis=ok") {
					t.Fatalf("1b/buf swallowed visible k_vis=ok in %q", got)
				}
				if got != wantDirect {
					t.Fatalf("1b parity mismatch:\n got: %q\nwant: %q", got, wantDirect)
				}
			})

			t.Run("1c_direct_segment_unredacted_gap_metadata", func(t *testing.T) {
				cPref := "vis=1 "
				l1Clean := cPref + "[REDACTED] k=\"OPEN ML2_21A"
				l2 := `NEXT_21A tail_21a=1`
				l3 := `{"client_secret":"PASS_21A"} LEAK_21_S1C`
				var b strings.Builder
				b.WriteString(l1Clean)
				b.WriteByte('\n')
				l1End := b.Len()
				l2Start := b.Len()
				b.WriteString(l2)
				b.WriteByte('\n')
				l2End := b.Len()
				l3Start := b.Len()
				b.WriteString(l3)
				b.WriteByte('\n')
				l3End := b.Len()
				retained := b.String()
				segLines := []diagRawLineEntry{
					{
						rawLine:                `level=info msg="open_21a `,
						rawWithNL:              "level=info msg=\"open_21a \n",
						cleanStart:             0,
						cleanEnd:               l1End,
						metaID:                 1,
						metaMinID:              1,
						metaMaxID:              1,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
					},
					{
						rawLine:            `PRE_21A k="OPEN ML2_21A`,
						rawWithNL:          "PRE_21A k=\"OPEN ML2_21A\n",
						cleanLine:          l1Clean,
						cleanStart:         0,
						cleanEnd:           l1End,
						metaID:             2,
						metaMinID:          1,
						metaMaxID:          2,
						collapsedPrefixLen: len(cPref),
						overlapPreserved:   true,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len(cPref) + len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: true},
						},
					},
					{
						rawLine:    l2,
						rawWithNL:  l2 + "\n",
						cleanLine:  l2,
						cleanStart: l2Start,
						cleanEnd:   l2End,
						metaID:     3,
						metaMinID:  3,
						metaMaxID:  3,
						pendQuote:  diagOpenQuotePlain,
						pendLogfmt: true,
					},
					{
						rawLine:    l3,
						rawWithNL:  l3 + "\n",
						cleanLine:  l3,
						cleanStart: l3Start,
						cleanEnd:   l3End,
						metaID:     4,
						metaMinID:  4,
						metaMaxID:  4,
						pendQuote:  diagOpenQuoteNone,
						pendLogfmt: false,
					},
				}
				segLines[0].rawLine = "level=info msg=\"open_21a ML0_21C"
				segLines[0].rawWithNL = segLines[0].rawLine + "\n"
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					[]string{"PRE_21A", "LEAK_21_S1C"},
					[]string{"ML0_21C\nPRE_21A", "ML2_21A\nNEXT_21A"},
					nil,
				)
				checkNoForbidden(t, "1c", outStr, "PRE_21A", "ML2_21A", "NEXT_21A", "PASS_21A", "LEAK_21_S1C")
				if hasAnyKnownBarrier(rebuiltBarriers) || len(rebuiltBarriers) == 0 {
					t.Fatalf("1c expected fail-closed unknown barriers for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", rebuiltBarriers)
				}
			})
		})

		t.Run("2_trimmedTail_and_opaque_remaining_fail_closed", func(t *testing.T) {
			t.Run("2a_trimmedTail_unbarriered_leading_redacted", func(t *testing.T) {
				cPref := "vis0=1 "
				l1Clean := cPref + "[REDACTED] vis_gap ML_2A"
				var b strings.Builder
				b.WriteString(l1Clean)
				b.WriteByte('\n')
				l1End := b.Len()
				retained := b.String()
				segLines := []diagRawLineEntry{
					{
						rawLine:                `vis0=1 msg="ML0_21_2A`,
						rawWithNL:              "vis0=1 msg=\"ML0_21_2A\n",
						cleanStart:             0,
						cleanEnd:               l1End,
						metaID:                 1,
						metaMinID:              1,
						metaMaxID:              1,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
					},
					{
						rawLine:            `ML_2A`,
						rawWithNL:          "ML_2A\n",
						cleanLine:          l1Clean,
						cleanStart:         0,
						cleanEnd:           l1End,
						metaID:             2,
						metaMinID:          1,
						metaMaxID:          2,
						collapsedPrefixLen: len(cPref),
						trimmedTail:        true,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
					},
				}
				_, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					nil, []string{"ML0_21_2A\nML_2A"}, nil,
				)
				if hasAnyKnownBarrier(rebuiltBarriers) {
					t.Fatalf("2a expected fail-closed (no known barrier), got %+v", rebuiltBarriers)
				}
			})

			t.Run("2b_trimmedTail_opaque_intermediate_redacted_fails_closed", func(t *testing.T) {
				cPref := "vis0=1 "
				l1Clean := cPref + "[REDACTED] [REDACTED] tail_2b=1"
				var b strings.Builder
				b.WriteString(l1Clean)
				b.WriteByte('\n')
				l1End := b.Len()
				retained := b.String()
				segLines := []diagRawLineEntry{
					{
						rawLine:                `vis0=1 ML0_21_2B`,
						rawWithNL:              "vis0=1 ML0_21_2B\n",
						cleanStart:             0,
						cleanEnd:               l1End,
						metaID:                 1,
						metaMinID:              1,
						metaMaxID:              1,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
					},
					{
						rawLine:            `RAW_TRIM_2B tail_2b=1`,
						rawWithNL:          "RAW_TRIM_2B tail_2b=1\n",
						cleanLine:          l1Clean,
						cleanStart:         0,
						cleanEnd:           l1End,
						metaID:             2,
						metaMinID:          1,
						metaMaxID:          2,
						collapsedPrefixLen: len(cPref),
						trimmedTail:        true,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
						quoteBarriersRel: []diagQuoteBarrier{
							{pos: len(cPref) + len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: true},
						},
					},
				}
				_, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					nil, []string{"ML0_21_2B\nRAW_TRIM_2B"}, nil,
				)
				if hasAnyKnownBarrier(rebuiltBarriers) {
					t.Fatalf("2b expected fail-closed (no known barrier across opaque [REDACTED]), got %+v", rebuiltBarriers)
				}
			})

			t.Run("2c_trimmedTail_curPos_zero_midline_INFO_not_reset", func(t *testing.T) {
				cPref := "vis0=1 "
				l1Clean := cPref + "INFO\tstill_open_2c ML_2C"
				var b strings.Builder
				b.WriteString(l1Clean)
				b.WriteByte('\n')
				l1End := b.Len()
				retained := b.String()
				segLines := []diagRawLineEntry{
					{
						rawLine:                `vis0=1 msg="ML0_21_2C`,
						rawWithNL:              "vis0=1 msg=\"ML0_21_2C\n",
						cleanStart:             0,
						cleanEnd:               l1End,
						metaID:                 1,
						metaMinID:              1,
						metaMaxID:              1,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
					},
					{
						rawLine:            `TRIMMED_2C`,
						rawWithNL:          "TRIMMED_2C\n",
						cleanLine:          l1Clean,
						cleanStart:         0,
						cleanEnd:           l1End,
						metaID:             2,
						metaMinID:          1,
						metaMaxID:          2,
						collapsedPrefixLen: len(cPref),
						trimmedTail:        true,
						pendQuote:          diagOpenQuotePlain,
						pendLogfmt:         true,
					},
				}
				_, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil,
					nil, []string{"ML0_21_2C\nTRIMMED_2C"}, nil,
				)
				if hasAnyKnownBarrier(rebuiltBarriers) || len(rebuiltBarriers) == 0 {
					t.Fatalf("2c expected fail-closed unknown barrier for tainted cPref with inherited pendQuote/pendLogfmt, got %+v", rebuiltBarriers)
				}
			})
		})

		t.Run("3_inPEM_closing_line_crossChain_effPEMOff_and_restart", func(t *testing.T) {
			t.Run("3a_inPEM_end_line_inline_secret_then_open_quote_before_ml", func(t *testing.T) {
				var buf BoundedDiagBuffer
				ml := "CLOSE_\"ML1_3A\nML2_3A"
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, "secret_tok_3a", ml)
				pemInput := strings.Join([]string{
					`-----BEGIN PRIVATE KEY-----`,
					`-----END PRIVATE KEY----- vis=secret_tok_3a tail="OPEN CLOSE_"ML1_3A`,
					`ML2_3A {"client_secret":"PART1_3A" k_vis=ok`,
				}, "\n") + "\n"
				nonPEMInput := strings.Join([]string{
					`PRE_NONPEM_3A`,
					` vis=secret_tok_3a tail="OPEN CLOSE_"ML1_3A`,
					`ML2_3A {"client_secret":"PART1_3A" k_vis=ok`,
				}, "\n") + "\n"
				if _, err := buf.Write([]byte(pemInput)); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
				got := buf.String()
				wantNonPEM := strings.TrimSuffix(
					sanitizeCollectorDiagnosticsWithExporterID(
						nonPEMInput,
						collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, "secret_tok_3a", ml),
						nil,
					),
					"\n",
				)
				checkNoForbidden(t, "3a", got, "secret_tok_3a", `CLOSE_"ML1_3A`, "ML2_3A", "PART1_3A")
				if !strings.Contains(got, "k_vis=ok") {
					t.Fatalf("3a swallowed visible k_vis=ok in %q", got)
				}
				if strings.TrimPrefix(got, "[REDACTED_PRIVATE_KEY]\n") != strings.TrimPrefix(wantNonPEM, "PRE_NONPEM_3A\n") {
					t.Fatalf("3a parity mismatch:\n got: %q\nwant: %q", got, wantNonPEM)
				}
			})

			t.Run("3b_crossChainActive_restarts_after_inPEM_end_span", func(t *testing.T) {
				var buf BoundedDiagBuffer
				mlA := "ML_A_3B\n-----BEGIN PRIVATE KEY-----\nPEM_BODY_3B\n-----END PRIVATE KEY-----"
				mlB := "ML_B1_3B\nML_B2_3B"
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlA, mlB)
				pemInput := strings.Join([]string{
					`vis=0 ML_A_3B`,
					`-----BEGIN PRIVATE KEY-----`,
					`PEM_BODY_3B`,
					`-----END PRIVATE KEY----- mid="OPEN ML_B1_3B`,
					`ML_B2_3B {"client_secret":"PART1_3B" k_vis=ok`,
				}, "\n") + "\n"
				nonPEMInput := strings.Join([]string{
					`vis=0 NONPEM_A_START_3B`,
					`PEM_BODY_3B`,
					`NONPEM_A_END_3B mid="OPEN ML_B1_3B`,
					`ML_B2_3B {"client_secret":"PART1_3B" k_vis=ok`,
				}, "\n") + "\n"
				nonPEMMLA := "NONPEM_A_START_3B\nPEM_BODY_3B\nNONPEM_A_END_3B"
				if _, err := buf.Write([]byte(pemInput)); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
				got := buf.String()
				wantNonPEM := strings.TrimSuffix(
					sanitizeCollectorDiagnosticsWithExporterID(
						nonPEMInput,
						collectCollectorCredentialSecrets(bigqueryexporter.CredentialsConfig{}, nonPEMMLA, mlB),
						nil,
					),
					"\n",
				)
				checkNoForbidden(t, "3b", got, "ML_A_3B", "PEM_BODY_3B", "ML_B1_3B", "ML_B2_3B", "PART1_3B", "PRIVATE KEY")
				if !strings.Contains(got, "k_vis=ok") {
					t.Fatalf("3b swallowed visible k_vis=ok in %q", got)
				}
				if got != wantNonPEM {
					t.Fatalf("3b parity mismatch:\n got: %q\nwant: %q", got, wantNonPEM)
				}
			})
		})

		t.Run("4_three_line_collapse_middle_full_line_REDACTED", func(t *testing.T) {
			l0 := `vis0=1 msg="ML_4_0`
			l1 := `ML_4_1`
			l2 := `ML_4_2" {"client_secret":"PASS_4"}`
			l3 := `{"client_secret":"PASS_4_NEXT"}`
			var b strings.Builder
			b.WriteString(l0 + "\n")
			l0End := b.Len()
			b.WriteString(l1 + "\n")
			l1End := b.Len()
			b.WriteString(l2 + "\n")
			l2End := b.Len()
			b.WriteString(l3 + "\n")
			l3End := b.Len()
			retained := b.String()
			segLines := []diagRawLineEntry{
				{
					rawLine: l0, rawWithNL: l0 + "\n", cleanLine: l0,
					cleanStart: 0, cleanEnd: l0End, metaID: 1, metaMinID: 1, metaMaxID: 1,
				},
				{
					rawLine: l1, rawWithNL: l1 + "\n", cleanLine: `[REDACTED]`,
					cleanStart: l0End, cleanEnd: l1End, metaID: 2, metaMinID: 2, metaMaxID: 2,
					trimmedTail: true, pendQuote: diagOpenQuotePlain, pendLogfmt: true,
					quoteBarriersRel: []diagQuoteBarrier{
						{pos: len("[REDACTED]"), enterLogfmtKnown: true, enterLogfmtQuoted: true},
					},
				},
				{
					rawLine: l2, rawWithNL: l2 + "\n", cleanLine: l2,
					cleanStart: l1End, cleanEnd: l2End, metaID: 3, metaMinID: 3, metaMaxID: 3,
					pendQuote: diagOpenQuotePlain, pendLogfmt: true,
				},
				{
					rawLine: l3, rawWithNL: l3 + "\n", cleanLine: l3,
					cleanStart: l2End, cleanEnd: l3End, metaID: 4, metaMinID: 4, metaMaxID: 4,
					pendQuote: diagOpenQuotePlain, pendLogfmt: true,
				},
			}
			ml := "ML_4_0\nML_4_1\nML_4_2\""
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil,
				nil, []string{ml}, nil,
			)
			checkNoForbidden(t, "4", outStr, "ML_4_0", "ML_4_1", "ML_4_2", "PASS_4", "PASS_4_NEXT")
			wantPos := len(`vis0=1 msg="[REDACTED]`)
			if !hasKnownBarrier(rebuiltBarriers, wantPos, false) || hasKnownBarrier(rebuiltBarriers, wantPos, true) {
				t.Fatalf("4 expected single closed barrier at %d (and no stale open barrier), got %+v", wantPos, rebuiltBarriers)
			}
		})
	})

	t.Run("i177_s22_review_followups", func(t *testing.T) {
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

		t.Run("1a_trimmedTail_INFO_tab_lenExtra_0_no_leak", func(t *testing.T) {
			l0 := "level=info msg=\"open_22_1a ML0_22A\n"
			l1Clean := "vis=1 [REDACTED] vis_tail=1\n"
			l2 := `k_close=" k_22=1 {\"client_secret\":\"VAL_22_1A" k=v t=1` + "\n"
			l3 := "LEAK_22_1A\n"
			retained := l0 + l1Clean + l2 + l3
			segLines := []diagRawLineEntry{
				{
					rawLine:    strings.TrimSuffix(l0, "\n"),
					rawWithNL:  l0,
					cleanLine:  strings.TrimSuffix(l0, "\n"),
					cleanStart: 0,
					cleanEnd:   len(l0),
					exitQuote:  diagOpenQuoteNone,
					metaID:     1,
					metaMinID:  1,
					metaMaxID:  1,
				},
				{
					rawLine:                "PRE_0_22A",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             len(l0),
					cleanEnd:               len(l0),
					metaID:                 2,
					metaMinID:              2,
					metaMaxID:              2,
				},
				{
					rawLine:            "INFO\tSEC_22A vis_tail=1",
					rawWithNL:          "INFO\tSEC_22A vis_tail=1\n",
					cleanLine:          strings.TrimSuffix(l1Clean, "\n"),
					collapsedPrefixLen: len("vis=1 "),
					trimmedTail:        true,
					pendQuote:          diagOpenQuoteNone,
					pendLogfmt:         true,
					cleanStart:         len(l0),
					cleanEnd:           len(l0) + len(l1Clean),
					metaID:             3,
					metaMinID:          2,
					metaMaxID:          3,
				},
				{
					rawLine:    strings.TrimSuffix(l2, "\n"),
					rawWithNL:  l2,
					cleanLine:  strings.TrimSuffix(l2, "\n"),
					pendQuote:  diagOpenQuotePlain,
					pendLogfmt: true,
					cleanStart: len(l0) + len(l1Clean),
					cleanEnd:   len(l0) + len(l1Clean) + len(l2),
					metaID:     4,
					metaMinID:  4,
					metaMaxID:  4,
				},
				{
					rawLine:    strings.TrimSuffix(l3, "\n"),
					rawWithNL:  l3,
					cleanLine:  strings.TrimSuffix(l3, "\n"),
					pendQuote:  diagOpenQuotePlain,
					pendLogfmt: true,
					cleanStart: len(l0) + len(l1Clean) + len(l2),
					cleanEnd:   len(retained),
					metaID:     5,
					metaMinID:  5,
					metaMaxID:  5,
				},
			}
			prepSec, mlSec := buildTestSecrets("ML0_22A\nPRE_0_22A", "INFO\tSEC_22A")
			// Untainted trimmedTail INFO\t (PRE_0_22A already tracked) preserves open logfmt state cleanly with zero leaks.
			untaintedSeg := slices.Clone(segLines)
			untaintedSeg[1].collapsedAppliedSpans = []diagSpan{{
				start: 0,
				end:   len("PRE_0_22A"),
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			}}
			untaintedSeg[2].cleanLine = "[REDACTED] vis_tail=1"
			untaintedSeg[2].collapsedPrefixLen = 0
			untaintedSeg[2].quoteBarriersRel = []diagQuoteBarrier{{
				pos:               len("[REDACTED]"),
				enterLogfmtKnown:  true,
				enterLogfmtQuoted: true,
			}}
			untaintedRetained := l0 + "[REDACTED] vis_tail=1\n" + l2 + l3
			untaintedSeg[2].cleanStart = len(l0)
			untaintedSeg[2].cleanEnd = len(l0) + len("[REDACTED] vis_tail=1\n")
			untaintedSeg[3].cleanStart = untaintedSeg[2].cleanEnd
			untaintedSeg[3].cleanEnd = untaintedSeg[3].cleanStart + len(l2)
			untaintedSeg[4].cleanStart = untaintedSeg[3].cleanEnd
			untaintedSeg[4].cleanEnd = len(untaintedRetained)
			outUntainted, _, _, _, rebuiltBarriersUntainted, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				untaintedRetained, 0, len(untaintedRetained), untaintedSeg, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "1a/untainted", outUntainted, "ML0_22A", "PRE_0_22A", "SEC_22A", "VAL_22_1A", "LEAK_22_1A")
			wantPosUntainted := len("level=info msg=\"open_22_1a [REDACTED]\n[REDACTED]")
			if !hasKnownBarrier(rebuiltBarriersUntainted, wantPosUntainted, true) || hasKnownBarrier(rebuiltBarriersUntainted, wantPosUntainted, false) {
				t.Fatalf("1a/untainted expected open logfmt barrier at %d, got %+v (out=%q)", wantPosUntainted, rebuiltBarriersUntainted, outUntainted)
			}
			// Tainted collapsed prefix with inherited pendLogfmt=true fails closed rather than trusting stale prefix state.
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			// Fail-closed unknown barrier resets subInLogfmt=false before l2 (`k_close="`), so k_close="` opens a logfmt quote closed after VAL_22_1A (non-credential LEAK_22_1A stays outside; covered in untainted).
			checkNoForbidden(t, "1a/tainted", outStr, "ML0_22A", "PRE_0_22A", "SEC_22A", "VAL_22_1A")
			wantPos := len("level=info msg=\"open_22_1a [REDACTED]\n[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, wantPos, true) || hasKnownBarrier(rebuiltBarriers, wantPos, false) || !hasUnknownBarrier(rebuiltBarriers, wantPos) {
				t.Fatalf("1a/tainted expected fail-closed unknown barrier at %d, got %+v (out=%q)", wantPos, rebuiltBarriers, outStr)
			}
		})

		t.Run("1b_trimmedTail_INFO_tab_with_extra_no_leak", func(t *testing.T) {
			l0 := "level=info msg=\"open_22_1b ML0_22B\n"
			l1 := "vis=1 INFO\tML_22B\n"
			l2 := "NEXT_22B tail_22b=1\n"
			l3 := `k_close=" k_22b=1 {\"client_secret\":\"VAL_22_1B" k=v t=1` + "\n"
			l4 := "LEAK_22_1B\n"
			retained := l0 + l1 + l2 + l3 + l4
			segLines := []diagRawLineEntry{
				{
					rawLine:    strings.TrimSuffix(l0, "\n"),
					rawWithNL:  l0,
					cleanLine:  strings.TrimSuffix(l0, "\n"),
					cleanStart: 0,
					cleanEnd:   len(l0),
					exitQuote:  diagOpenQuotePlain,
					metaID:     1,
					metaMinID:  1,
					metaMaxID:  1,
				},
				{
					rawLine:                "PRE_0_22B",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             len(l0),
					cleanEnd:               len(l0),
					metaID:                 2,
					metaMinID:              2,
					metaMaxID:              2,
				},
				{
					rawLine:            "INFO\tML_22B",
					rawWithNL:          "INFO\tML_22B\n",
					cleanLine:          strings.TrimSuffix(l1, "\n"),
					collapsedPrefixLen: len("vis=1 "),
					trimmedTail:        true,
					pendQuote:          diagOpenQuotePlain,
					pendLogfmt:         true,
					cleanStart:         len(l0),
					cleanEnd:           len(l0) + len(l1),
					metaID:             3,
					metaMinID:          2,
					metaMaxID:          3,
				},
				{
					rawLine:    strings.TrimSuffix(l2, "\n"),
					rawWithNL:  l2,
					cleanLine:  strings.TrimSuffix(l2, "\n"),
					pendQuote:  diagOpenQuotePlain,
					pendLogfmt: true,
					cleanStart: len(l0) + len(l1),
					cleanEnd:   len(l0) + len(l1) + len(l2),
					metaID:     4,
					metaMinID:  4,
					metaMaxID:  4,
				},
				{
					rawLine:    strings.TrimSuffix(l3, "\n"),
					rawWithNL:  l3,
					cleanLine:  strings.TrimSuffix(l3, "\n"),
					pendQuote:  diagOpenQuotePlain,
					pendLogfmt: true,
					cleanStart: len(l0) + len(l1) + len(l2),
					cleanEnd:   len(l0) + len(l1) + len(l2) + len(l3),
					metaID:     5,
					metaMinID:  5,
					metaMaxID:  5,
				},
				{
					rawLine:    strings.TrimSuffix(l4, "\n"),
					rawWithNL:  l4,
					cleanLine:  strings.TrimSuffix(l4, "\n"),
					pendQuote:  diagOpenQuotePlain,
					pendLogfmt: true,
					cleanStart: len(l0) + len(l1) + len(l2) + len(l3),
					cleanEnd:   len(retained),
					metaID:     6,
					metaMinID:  6,
					metaMaxID:  6,
				},
			}
			prepSec, mlSec := buildTestSecrets("ML0_22B\nPRE_0_22B", "INFO\tML_22B\nNEXT_22B")
			// Untainted trimmedTail INFO\t (PRE_0_22B already tracked) preserves open logfmt state cleanly with zero leaks.
			untaintedL1 := "[REDACTED]\n"
			untaintedRetained := l0 + untaintedL1 + l2 + l3 + l4
			untaintedSeg := slices.Clone(segLines)
			untaintedSeg[1].collapsedAppliedSpans = []diagSpan{{
				start: 0,
				end:   len("PRE_0_22B"),
				kind:  diagSpanCred,
				repl:  "[REDACTED]",
			}}
			untaintedSeg[2].cleanLine = "[REDACTED]"
			untaintedSeg[2].collapsedPrefixLen = 0
			untaintedSeg[2].quoteBarriersRel = []diagQuoteBarrier{{
				pos:               len("[REDACTED]"),
				enterLogfmtKnown:  true,
				enterLogfmtQuoted: true,
			}}
			untaintedSeg[2].cleanStart = len(l0)
			untaintedSeg[2].cleanEnd = len(l0) + len(untaintedL1)
			untaintedSeg[3].cleanStart = untaintedSeg[2].cleanEnd
			untaintedSeg[3].cleanEnd = untaintedSeg[3].cleanStart + len(l2)
			untaintedSeg[4].cleanStart = untaintedSeg[3].cleanEnd
			untaintedSeg[4].cleanEnd = untaintedSeg[4].cleanStart + len(l3)
			untaintedSeg[5].cleanStart = untaintedSeg[4].cleanEnd
			untaintedSeg[5].cleanEnd = len(untaintedRetained)
			outUntainted, _, _, _, rebuiltBarriersUntainted, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				untaintedRetained, 0, len(untaintedRetained), untaintedSeg, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "1b/untainted", outUntainted, "ML0_22B", "PRE_0_22B", "ML_22B", "NEXT_22B", "VAL_22_1B", "LEAK_22_1B")
			wantPosUntainted := len("level=info msg=\"open_22_1b [REDACTED]\n[REDACTED]")
			if !hasKnownBarrier(rebuiltBarriersUntainted, wantPosUntainted, true) || hasKnownBarrier(rebuiltBarriersUntainted, wantPosUntainted, false) {
				t.Fatalf("1b/untainted expected open logfmt barrier at %d, got %+v (out=%q)", wantPosUntainted, rebuiltBarriersUntainted, outUntainted)
			}
			// Tainted collapsed prefix with inherited pendQuote/pendLogfmt fails closed rather than trusting stale prefix state.
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			// Fail-closed unknown barrier resets subInLogfmt=false before l3 (`k_close="`), so k_close="` opens a logfmt quote closed after VAL_22_1B (non-credential LEAK_22_1B stays outside; covered in untainted).
			checkNoForbidden(t, "1b/tainted", outStr, "ML0_22B", "PRE_0_22B", "ML_22B", "NEXT_22B", "VAL_22_1B")
			wantPos := len("level=info msg=\"open_22_1b [REDACTED]\n[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, wantPos, true) || hasKnownBarrier(rebuiltBarriers, wantPos, false) || !hasUnknownBarrier(rebuiltBarriers, wantPos) {
				t.Fatalf("1b/tainted expected fail-closed unknown barrier at %d, got %+v (out=%q)", wantPos, rebuiltBarriers, outStr)
			}
		})

		t.Run("1c_trimmedTail_INFO_tab_helper_and_collapse_close", func(t *testing.T) {
			prepSec, _ := buildTestSecrets("INFO\tSEC_22C")
			cleanQuoted, _, _, _, nextQQuoted, _, leadExitQuoted, hasLeadQuoted, leadRawQuoted := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixAndRawOpts(
				"INFO\tSEC_22C tail=1",
				false, false, false,
				diagOpenQuotePlain, true,
				prepSec, nil, nil,
				false, false,
			)
			if cleanQuoted != "[REDACTED]" || !hasLeadQuoted || !leadExitQuoted || nextQQuoted != diagOpenQuotePlain || leadRawQuoted != "INFO\tSEC_22C tail=1" {
				t.Fatalf("1c expected trimmed pending quoted INFO line not to drop pendQuote: clean=%q nextQ=%v leadExit=%v hasLead=%v leadRaw=%q", cleanQuoted, nextQQuoted, leadExitQuoted, hasLeadQuoted, leadRawQuoted)
			}
			cleanNone, _, _, _, _, _, leadExitNone, hasLeadNone, _ := sanitizePEMLineWithLogfmtPendingStateExtraCredSpansAndLeadPrefixAndRawOpts(
				"INFO\tSEC_22C tail=1",
				false, false, false,
				diagOpenQuoteNone, true,
				prepSec, nil, nil,
				false, false,
			)
			if !hasLeadNone || !leadExitNone || cleanNone != "[REDACTED] tail=1" {
				t.Fatalf("1c expected trimmed non-pending INFO line to preserve logfmt exit: clean=%q leadExit=%v hasLead=%v", cleanNone, leadExitNone, hasLeadNone)
			}

			// Verify trimmedTail line beginning with INFO\t still records spanClosedQuote when collapsing (:4499).
			l0 := "level=info msg=\"open_22c\n"
			l1 := "INFO\tKEEP_22C SEC_22C\" tail_ok\n"
			l2 := "NEXT_22C {\"client_secret\":\"PASS_22C\"}\n"
			retained := l0 + l1 + l2
			segLines := []diagRawLineEntry{
				{
					rawLine:    strings.TrimSuffix(l0, "\n"),
					cleanLine:  strings.TrimSuffix(l0, "\n"),
					cleanStart: 0,
					cleanEnd:   len(l0),
					exitQuote:  diagOpenQuotePlain,
				},
				{
					rawLine:     strings.TrimSuffix(l1, "\n"),
					cleanLine:   strings.TrimSuffix(l1, "\n"),
					trimmedTail: true,
					pendQuote:   diagOpenQuotePlain,
					pendLogfmt:  true,
					exitQuote:   diagOpenQuoteNone,
					cleanStart:  len(l0),
					cleanEnd:    len(l0) + len(l1),
				},
				{
					rawLine:    strings.TrimSuffix(l2, "\n"),
					cleanLine:  strings.TrimSuffix(l2, "\n"),
					pendQuote:  diagOpenQuoteNone,
					pendLogfmt: false,
					cleanStart: len(l0) + len(l1),
					cleanEnd:   len(retained),
				},
			}
			prepCol, mlCol := buildTestSecrets("SEC_22C\" tail_ok\nNEXT_22C")
			outCol, _, _, _, rebuiltBarriersCol, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepCol, mlCol, nil,
			)
			checkNoForbidden(t, "1c_collapse", outCol, "SEC_22C", "NEXT_22C", "PASS_22C")
			if !hasUnknownBarrier(rebuiltBarriersCol, len(l0)) || hasKnownBarrier(rebuiltBarriersCol, len(l0), true) {
				t.Fatalf("1c_collapse expected fail-closed barrier at %d from trimmedTail spanClosedQuote, got %+v (out=%q)", len(l0), rebuiltBarriersCol, outCol)
			}
		})

		t.Run("2_trimmedTail_partial_probe_does_not_reach_cleanRest_fails_closed", func(t *testing.T) {
			cPref := "vis0=1 "
			l1Clean := cPref + "[REDACTED] tail=1\n"
			l2 := `{"client_secret":"LEAK_S22_2"}` + "\n"
			retained := l1Clean + l2
			segLines := []diagRawLineEntry{
				{
					rawLine:                "PRE_22_2 ML_22_2",
					collapsedIntoNext:      true,
					collapsedPrefixContrib: true,
					cleanStart:             0,
					cleanEnd:               0,
				},
				{
					rawLine:           "ML_22_2_CONT",
					collapsedIntoNext: true,
					cleanStart:        0,
					cleanEnd:          0,
				},
				{
					rawLine:            `SECRET_22_A close" tail=1`,
					cleanLine:          strings.TrimSuffix(l1Clean, "\n"),
					collapsedPrefixLen: len(cPref),
					trimmedTail:        true,
					pendQuote:          diagOpenQuotePlain,
					pendLogfmt:         true,
					cleanStart:         0,
					cleanEnd:           len(l1Clean),
				},
				{
					rawLine:    strings.TrimSuffix(l2, "\n"),
					cleanLine:  strings.TrimSuffix(l2, "\n"),
					pendQuote:  diagOpenQuotePlain,
					pendLogfmt: true,
					cleanStart: len(l1Clean),
					cleanEnd:   len(retained),
				},
			}
			prepSec, mlSec := buildTestSecrets("ML_22_2\nML_22_2_CONT", "SECRET_22_A")
			outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
				retained, 0, len(retained), segLines, false,
				false, "", "", false, false, false, diagOpenQuoteNone, false, false,
				nil, nil, prepSec, mlSec, nil,
			)
			checkNoForbidden(t, "2", outStr, "ML_22_2", "ML_22_2_CONT", "SECRET_22_A", "LEAK_S22_2")
			markerPos := len("[REDACTED]")
			if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
				t.Fatalf("2 expected fail-closed unknown barrier at %d when probeClean does not cover close\", got %+v", markerPos, rebuiltBarriers)
			}
		})

		t.Run("3_untrimmed_unbarriered_leading_redacted_fails_closed", func(t *testing.T) {
			runCase := func(t *testing.T, name string, barriers []diagQuoteBarrier, line1Raw, line1Clean string, line1PendQuote diagOpenQuoteKind, quoteAfter, quoteKnown bool, extraMLSec string) {
				t.Helper()
				l2 := line1Clean + "\n"
				l3Raw := `k_after=1 {"client_secret":"LEAK_S22_3"}`
				mlList := []string{`ML_PRE_22_3` + "\n" + `vis0=1 msg="ML_A_22_3`}
				if extraMLSec != "" {
					l3Raw = `NEXT_TAIL_22C k_after=1 {"client_secret":"LEAK_S22_3"}`
					mlList = append(mlList, extraMLSec)
				}
				l3 := l3Raw + "\n"
				retained := l2 + l3
				segLines := []diagRawLineEntry{
					{
						rawLine:                "ML_PRE_22_3",
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:                `vis0=1 msg="ML_A_22_3`,
						collapsedIntoNext:      true,
						collapsedPrefixContrib: true,
						cleanStart:             0,
						cleanEnd:               0,
					},
					{
						rawLine:            line1Raw,
						cleanLine:          line1Clean,
						collapsedPrefixLen: len(`vis0=1 msg="`),
						overlapPreserved:   true,
						trimmedTail:        false,
						pendQuote:          line1PendQuote,
						pendLogfmt:         true,
						exitQuote:          diagOpenQuoteNone,
						quoteBarrierAfter:  quoteAfter,
						quoteBarrierKnown:  quoteKnown,
						quoteBarriersRel:   barriers,
						cleanStart:         0,
						cleanEnd:           len(l2),
					},
					{
						rawLine:    l3Raw,
						cleanLine:  l3Raw,
						cleanStart: len(l2),
						cleanEnd:   len(retained),
					},
				}
				prepSec, mlSec := buildTestSecrets(mlList...)
				outStr, _, _, _, rebuiltBarriers, _, _, _, _ := sanitizeSegmentWithMultilineRecoveryFull(
					retained, 0, len(retained), segLines, false,
					false, "", "", false, false, false, diagOpenQuoteNone, false, false,
					nil, nil, prepSec, mlSec, nil,
				)
				checkNoForbidden(t, name, outStr, "ML_PRE_22_3", "ML_A_22_3", "LEAK_S22_3")
				markerPos := len("[REDACTED]")
				if hasKnownBarrier(rebuiltBarriers, markerPos, true) || hasKnownBarrier(rebuiltBarriers, markerPos, false) || !hasUnknownBarrier(rebuiltBarriers, markerPos) {
					t.Fatalf("%s expected fail-closed unknown barrier at %d, got %+v (out=%q)", name, markerPos, rebuiltBarriers, outStr)
				}
			}
			t.Run("3a_unknown_barrier_at_marker_consumedEnd_ge_startPos", func(t *testing.T) {
				runCase(
					t, "3a",
					[]diagQuoteBarrier{{pos: len(`vis0=1 msg="[REDACTED]`), enterLogfmtKnown: false}},
					`PREV_ML1" tail_1`,
					`vis0=1 msg="[REDACTED] tail_1`,
					diagOpenQuoteNone, false, false, "",
				)
			})
			t.Run("3b_empty_barriers_consumedEnd_ge_startPos", func(t *testing.T) {
				runCase(
					t, "3b",
					nil,
					`PREV_ML1" tail_1`,
					`vis0=1 msg="[REDACTED] tail_1`,
					diagOpenQuoteNone, false, false, "",
				)
			})
			t.Run("3c_consumedEnd_lt_startPos_with_tail_extra", func(t *testing.T) {
				runCase(
					t, "3c",
					[]diagQuoteBarrier{{pos: len(`vis0=1 msg="[REDACTED]`), enterLogfmtKnown: false}},
					`PREV_ML1" vis_ok SEC_TAIL_22C`,
					`vis0=1 msg="[REDACTED] tail_mismatch`,
					diagOpenQuoteNone, true, false, "SEC_TAIL_22C\nNEXT_TAIL_22C",
				)
			})
			t.Run("3d_crossChain_failClosedPreserved_visPrefix_empty_unknown", func(t *testing.T) {
				runCase(
					t, "3d",
					[]diagQuoteBarrier{{pos: len(`vis0=1 msg="[REDACTED]`), enterLogfmtKnown: false}},
					`PREV_ML1" SEC_TAIL_22C`,
					`vis0=1 msg="[REDACTED] tail_mismatch`,
					diagOpenQuoteNone, true, false, "SEC_TAIL_22C\nNEXT_TAIL_22C",
				)
			})
		})

		t.Run("4_cPref_fresh_meta_does_not_inherit_tail_failClosed", func(t *testing.T) {
			for _, tc := range []struct {
				name          string
				cPref         string
				wantLeadValid bool
				wantLeadEnd   int
			}{
				{
					name:          "redacted_cPref",
					cPref:         "[REDACTED] ",
					wantLeadValid: true,
					wantLeadEnd:   len("[REDACTED]"),
				},
				{
					name:          "literal_cPref",
					cPref:         "vis0=1 ",
					wantLeadValid: false,
					wantLeadEnd:   0,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ent := diagRawLineEntry{
						rawLine:            "TAIL_SECRET_22_4 vis=ok",
						cleanLine:          tc.cPref + "TAIL_MISMATCH_PREFIX_22_4 vis=ok",
						collapsedPrefixLen: len(tc.cPref),
					}
					extra := []diagSpan{{
						start: 0,
						end:   len("TAIL_SECRET_22_4"),
						kind:  diagSpanCred,
						repl:  "[REDACTED]",
					}}
					out, _, meta := applyExtraSpansToPreservedTailWithBarriersMeta(ent, extra)
					checkNoForbidden(t, tc.name, out, "TAIL_SECRET_22_4")
					if meta.usedFailClosed || meta.failClosedRawEnd != 0 {
						t.Fatalf("%s inherited stale tail fail-closed metadata: %+v", tc.name, meta)
					}
					if meta.leadCleanValid != tc.wantLeadValid || meta.leadCleanEnd != tc.wantLeadEnd {
						t.Fatalf("%s unexpected leadClean metadata: got %+v (want valid=%v end=%d)", tc.name, meta, tc.wantLeadValid, tc.wantLeadEnd)
					}
				})
			}
		})
	})

}
