// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package diagredact

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

func TestCollectorIssue191DiagRedactionFollowUps(t *testing.T) {
	assertParity := func(t *testing.T, label, input string, creds bigqueryexporter.CredentialsConfig, extraSecrets []string, forbidden, required []string) string {
		t.Helper()
		prepared := collectCollectorCredentialSecrets(creds, extraSecrets...)
		whole := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(input, prepared, nil))
		for _, bad := range forbidden {
			if strings.Contains(whole, bad) {
				t.Fatalf("%s whole output leaked %q:\n%s", label, bad, whole)
			}
		}
		for _, want := range required {
			if !strings.Contains(whole, want) {
				t.Fatalf("%s whole output missing %q:\n%s", label, want, whole)
			}
		}
		for _, step := range diagParityChunkSteps(len(input), []int{0, 1, 7, 64}) {
			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(creds, extraSecrets...)
			writeDiagBoundaryChunks(t, &buf, input, step)
			got := buf.String()
			if got != whole {
				t.Fatalf("%s stream/whole mismatch (step=%d):\ngot:\n%s\nwant:\n%s", label, step, got, whole)
			}
		}
		return whole
	}

	t.Run("1_sibling_credentials_after_escaped_quote_fallback", func(t *testing.T) {
		t.Parallel()
		line := "ts=2026-11-28T00:00:00Z level=error msg=\"oauth failed: {\\\"access_token\\\":\\\"ACC_191_1\" refresh_token=RT_191_1 client_secret=\"CS_191_1\" credentials.file=/tmp/sa-191.json authorization=\"Bearer BR_191_1\" component=bq\n" +
			"ts=2026-11-28T00:00:00Z level=info component=next_rec status=ok\n"
		assertParity(
			t,
			"single_line_escaped_logfmt_suffix",
			line,
			bigqueryexporter.CredentialsConfig{},
			nil,
			[]string{"ACC_191_1", "RT_191_1", "CS_191_1", "/tmp/sa-191.json", "BR_191_1"},
			[]string{"[REDACTED]", "component=bq", "component=next_rec", "status=ok"},
		)

		// Split across lines inside an open escaped logfmt value that later closes via bare quote + sibling credentials.
		splitInput := "ts=2026-11-28T00:00:00Z level=error msg=\"oauth failed: {\\\"access_token\\\":\\\"PART1_191_1\n" +
			"PART2_191_1\" refresh_token=RT_SPLIT_191_1 credentials_file=\"creds-split.json\" component=bq\n" +
			"2026-11-28T00:00:00Z info next=visible_split_ok\n"
		assertParity(
			t,
			"multiline_escaped_logfmt_suffix",
			splitInput,
			bigqueryexporter.CredentialsConfig{},
			nil,
			[]string{"PART1_191_1", "PART2_191_1", "RT_SPLIT_191_1", "creds-split.json"},
			[]string{"[REDACTED]", "component=bq", "next=visible_split_ok"},
		)
	})

	t.Run("2_standalone_ext_hint_and_dotted_logger_preserve_context", func(t *testing.T) {
		t.Parallel()
		safeCtxLine := "level=error msg=\"credentials: open /tmp/sa-191-2.json: permission denied\" hint=\"expected a .json file\" logger=\"collector.bq.log\" component=bq\n"
		assertParity(
			t,
			"hint_and_dotted_logger",
			safeCtxLine,
			bigqueryexporter.CredentialsConfig{},
			nil,
			[]string{"/tmp/sa-191-2.json"},
			[]string{"[REDACTED]: permission denied", `hint="expected a .json file"`, `logger="collector.bq.log"`, "component=bq"},
		)

		for _, safeLogger := range []struct {
			name   string
			logger string
		}{
			{name: "collector_bq_log", logger: `"collector.bq.log"`},
			{name: "otel_exporter_bq", logger: `"otel.exporter.bq"`},
			{name: "cloud_google_com_bq", logger: `cloud.google.com.bq`},
		} {
			t.Run(safeLogger.name, func(t *testing.T) {
				line := "level=error msg=\"credentials: open /tmp/sa-191-2b.json: permission denied\" logger=" + safeLogger.logger + " component=bq\n"
				assertParity(
					t,
					safeLogger.name,
					line,
					bigqueryexporter.CredentialsConfig{},
					nil,
					[]string{"/tmp/sa-191-2b.json"},
					[]string{"[REDACTED]: permission denied", "logger=" + safeLogger.logger, "component=bq"},
				)
			})
		}

		// Negative safety controls: unsafe/config logger identifiers, dotfiles, and non-word-stem filenames stay redacted.
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			required  []string
		}{
			{
				name:      "unsafe_pem_logger",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2c.json: permission denied\" logger=\"prod.pem\" component=bq\n",
				forbidden: []string{"/tmp/sa-191-2c.json", "prod.pem"},
				required:  []string{"[REDACTED]: permission denied", "component=bq"},
			},
			{
				name:      "unsafe_creds_segment_logger",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2d.json: permission denied\" logger=\"secret.creds.json\" component=bq\n",
				forbidden: []string{"/tmp/sa-191-2d.json", "secret.creds.json"},
				required:  []string{"[REDACTED]: permission denied", "component=bq"},
			},
			{
				name:      "unsafe_foo_json_config_ext_logger",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2e.json: permission denied\" logger=\"foo.json\" component=bq\n",
				forbidden: []string{"/tmp/sa-191-2e.json", "foo.json"},
				required:  []string{"[REDACTED]: permission denied", `logger="[REDACTED]"`, "component=bq"},
			},
			{
				name:      "unsafe_unquoted_prod_key_json_logger",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2f.json: permission denied\" logger=prod-key.json component=bq\n",
				forbidden: []string{"/tmp/sa-191-2f.json", "prod-key.json"},
				required:  []string{"[REDACTED]: permission denied", "logger=[REDACTED]", "component=bq"},
			},
			{
				name:      "unsafe_quoted_my_secret_json_logger",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2g.json: permission denied\" logger=\"my_secret.json\" component=bq\n",
				forbidden: []string{"/tmp/sa-191-2g.json", "my_secret.json"},
				required:  []string{"[REDACTED]: permission denied", `logger="[REDACTED]"`, "component=bq"},
			},
			{
				name:      "unsafe_unquoted_oauth_token_json_logger",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2h.json: permission denied\" logger=oauth_token.json component=bq\n",
				forbidden: []string{"/tmp/sa-191-2h.json", "oauth_token.json"},
				required:  []string{"[REDACTED]: permission denied", "logger=[REDACTED]", "component=bq"},
			},
			{
				name:      "real_pem_extra_with_errno",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2i.json: permission denied\" extra=\"prod.pem: permission denied\" component=bq\n",
				forbidden: []string{"/tmp/sa-191-2i.json", "prod.pem"},
				required:  []string{"[REDACTED]: permission denied", `extra="[REDACTED]"`, "component=bq"},
			},
			{
				name:      "real_json_key_extra",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2j.json: permission denied\" extra=\"prod-key.json, rotated\" component=bq\n",
				forbidden: []string{"/tmp/sa-191-2j.json", "prod-key.json"},
				required:  []string{"[REDACTED]: permission denied", `extra="[REDACTED]"`, "component=bq"},
			},
			{
				name:      "dotfile_env_with_errno",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2k.json: permission denied\" extra=\".env: permission denied\" component=bq\n",
				forbidden: []string{"/tmp/sa-191-2k.json", ".env"},
				required:  []string{"[REDACTED]: permission denied", `extra="[REDACTED]"`, "component=bq"},
			},
			{
				name:      "parenthesized_stem_sa_json",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2l.json: permission denied\" note=\"sa (1).json\" component=bq\n",
				forbidden: []string{"/tmp/sa-191-2l.json", "sa (1).json"},
				required:  []string{"[REDACTED]: permission denied", `note="[REDACTED]"`, "component=bq"},
			},
			{
				name:      "bracketed_stem_key_pem",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2m.json: permission denied\" note=\"key[prod].pem\" component=bq\n",
				forbidden: []string{"/tmp/sa-191-2m.json", "key[prod].pem"},
				required:  []string{"[REDACTED]: permission denied", `note="[REDACTED]"`, "component=bq"},
			},
			{
				name:      "parenthesized_creds_prod_json",
				line:      "level=error msg=\"credentials: open /tmp/sa-191-2n.json: permission denied\" note=\"creds (prod).json\" component=bq\n",
				forbidden: []string{"/tmp/sa-191-2n.json", "creds (prod).json"},
				required:  []string{"[REDACTED]: permission denied", `note="[REDACTED]"`, "component=bq"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, bigqueryexporter.CredentialsConfig{}, nil, tc.forbidden, tc.required)
			})
		}
	})

	t.Run("3_repeated_truncated_escaped_logfmt_fields", func(t *testing.T) {
		t.Parallel()
		const fieldCount = 2048
		parts := make([]string, 0, fieldCount+3)
		parts = append(parts, "level=error")
		for i := range fieldCount {
			parts = append(parts, `k`+strconv.Itoa(i)+`="{\"access_token\":\"SEC_191_3_`+strconv.Itoa(i)+`"`)
		}
		parts = append(parts, "refresh_token=RT_191_3_END", "component=visible_191_3")
		line := strings.Join(parts, " ") + "\n"
		spans, _ := collectQuotedDiagSpansWithOpenState(line, reDiagJSONSecretEscapedPrefix, true, true)
		if len(spans) <= fieldCount {
			t.Fatalf("expected inner + suffix spans (> %d), got %d", fieldCount, len(spans))
		}
		out := sanitizeCollectorDiagnosticsWithExporterID(line, nil, nil)
		if strings.Contains(out, "SEC_191_3_") || strings.Contains(out, "RT_191_3_END") {
			t.Fatalf("repeated truncated fields leaked secret: %q", out[max(0, len(out)-200):])
		}
		if !strings.Contains(out, "component=visible_191_3") {
			t.Fatalf("repeated truncated fields swallowed component=visible_191_3: %q", out[max(0, len(out)-200):])
		}
	})

	t.Run("4_eviction_common_last_line_no_rebuild_alloc_storm", func(t *testing.T) {
		mlSecret := "{\n  \"type\": \"service_account\",\n  \"private_key_id\": \"SECRET_KID_191_4\",\n  \"private_key\": \"" + strings.Repeat("B", 2048) + "\"\n}"
		fillLine := "k=" + strings.Repeat("x", 500) + "\n"

		t.Run("no_alloc_storm_on_lone_brace_evictions", func(t *testing.T) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
			var buf BoundedDiagBuffer
			buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
			authFillLine := "Authorization: Bearer " + strings.Repeat("x", 500) + "\n" // 523 raw bytes -> 33 clean bytes
			authFiller := strings.Repeat(authFillLine, 140)
			if _, err := buf.Write([]byte(authFiller)); err != nil {
				t.Fatalf("fill write failed: %v", err)
			}
			if buf.truncated {
				t.Fatalf("shrinkable filler unexpectedly truncated buffer: retained=%d rawBytes=%d", buf.retained.Len(), buf.rawBytes)
			}
			if buf.rawBytes > collectorMaxDiagBytes {
				t.Fatalf("expected initial overflow eviction to bring rawBytes <= %d, got %d", collectorMaxDiagBytes, buf.rawBytes)
			}
			if len(buf.rawLines) >= 140 {
				t.Fatalf("expected pre-eviction rawLines dropped, still holding %d entries", len(buf.rawLines))
			}

			braceChunk := []byte("}\n")
			var allocTotal uint64
			const braceRounds = 16
			for range braceRounds {
				// Top up right to collectorMaxDiagBytes with shrinkable records so every "}\n" enters eviction.
				for buf.rawBytes < collectorMaxDiagBytes {
					rem := collectorMaxDiagBytes - buf.rawBytes
					var padLine string
					if rem >= 24 {
						padLine = "Authorization: Bearer " + strings.Repeat("p", rem-23) + "\n"
					} else {
						padLine = "Authorization: Bearer q\n"
					}
					if _, err := buf.Write([]byte(padLine)); err != nil {
						t.Fatalf("pad write failed: %v", err)
					}
					if buf.truncated {
						t.Fatalf("shrinkable pad unexpectedly truncated buffer")
					}
				}
				if buf.rawBytes != collectorMaxDiagBytes {
					t.Fatalf("expected rawBytes == %d before brace eviction probe, got %d", collectorMaxDiagBytes, buf.rawBytes)
				}
				preCount := len(buf.rawLines)
				runtime.GC()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				if _, err := buf.Write(braceChunk); err != nil {
					t.Fatalf("brace write failed: %v", err)
				}
				runtime.ReadMemStats(&after)
				allocTotal += after.TotalAlloc - before.TotalAlloc
				if buf.truncated {
					t.Fatalf("buffer unexpectedly truncated during brace eviction")
				}
				if buf.evictMatchDirty {
					t.Fatalf("expected lone '}' write without preceding spec lines to keep evictMatchDirty=false")
				}
				if buf.rawBytes > collectorMaxDiagBytes || len(buf.rawLines) >= preCount+1 {
					t.Fatalf("expected brace write to exercise raw eviction: rawBytes=%d len=%d pre=%d", buf.rawBytes, len(buf.rawLines), preCount)
				}
			}
			const maxAllowedBytes = 32 * 1024 // < 2 KiB per eviction vs > 100 KiB if multiline evict scans run
			if allocTotal > maxAllowedBytes {
				t.Fatalf("unexpected eviction rebuild allocation on lone '}': got %d bytes > %d", allocTotal, maxAllowedBytes)
			}
			if _, err := buf.Write([]byte("POST_EVICT_VISIBLE\n")); err != nil {
				t.Fatalf("post-evict write failed: %v", err)
			}
			if buf.truncated {
				t.Fatalf("expected live buffer after brace evictions, got truncated")
			}
			got := buf.String()
			if !strings.Contains(got, "POST_EVICT_VISIBLE") {
				t.Fatalf("buffer dropped post-eviction write after brace evictions: tail=%q", got[max(0, len(got)-120):])
			}
			if strings.Contains(got, strings.Repeat("x", 32)) {
				t.Fatalf("raw bearer secret leaked after shrinkable eviction")
			}
		})

		t.Run("real_multiline_match_during_eviction_still_redacts", func(t *testing.T) {
			t.Parallel()
			compactFiller := strings.Repeat(fillLine, 60) // ~30 KB retained (< 64 KB limit)
			bearerEvict := strings.Repeat("Authorization: Bearer "+strings.Repeat("z", 10000)+"\n", 7)
			payload := compactFiller + mlSecret + "\n" + bearerEvict + "visible_191_4_end\n"
			for _, step := range diagParityChunkSteps(len(payload), []int{0, 1, 64}) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
				writeDiagBoundaryChunks(t, &buf, payload, step)
				got := buf.String()
				secretBodyFrag := strings.Repeat("B", 64)
				if !strings.Contains(mlSecret, secretBodyFrag) {
					t.Fatalf("test invariant broken: mlSecret missing body fragment")
				}
				for _, bad := range []string{"SECRET_KID_191_4", secretBodyFrag} {
					if strings.Contains(got, bad) {
						t.Fatalf("step=%d leaked real multiline secret %q during eviction", step, bad)
					}
				}
				if !strings.Contains(got, "visible_191_4_end") {
					t.Fatalf("step=%d lost visible_191_4_end", step)
				}
			}
		})
	})

	t.Run("5_sibling_filename_masking_order_independent", func(t *testing.T) {
		t.Parallel()
		extraBefore := "extra=\"sample.pem: permission denied\" msg=\"credentials: open /secret/key-191-5.json: permission denied\" component=bq\n"
		extraAfter := "msg=\"credentials: open /secret/key-191-5.json: permission denied\" extra=\"sample.pem: permission denied\" component=bq\n"

		gotBefore := assertParity(
			t,
			"extra_before_msg",
			extraBefore,
			bigqueryexporter.CredentialsConfig{},
			nil,
			[]string{"sample.pem", "/secret/key-191-5.json"},
			[]string{`extra="[REDACTED]"`, `msg="credentials: open [REDACTED]: permission denied"`, "component=bq"},
		)
		gotAfter := assertParity(
			t,
			"extra_after_msg",
			extraAfter,
			bigqueryexporter.CredentialsConfig{},
			nil,
			[]string{"sample.pem", "/secret/key-191-5.json"},
			[]string{`msg="credentials: open [REDACTED]: permission denied"`, `extra="[REDACTED]"`, "component=bq"},
		)
		if !strings.Contains(gotBefore, `msg="credentials: open [REDACTED]: permission denied"`) ||
			!strings.Contains(gotAfter, `msg="credentials: open [REDACTED]: permission denied"`) {
			t.Fatalf("expected redaction with preserved msg/component context in both field orders: before=%q after=%q", gotBefore, gotAfter)
		}
	})

	t.Run("6_pending_explicit_bearer_header_redacts_before_newline", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			chunks    []string
			forbidden []string
			wantExact string
		}{
			{
				name:      "1_byte_token",
				chunks:    []string{"Authorization: Bearer a"},
				forbidden: []string{" a"},
				wantExact: "Authorization: Bearer [REDACTED]",
			},
			{
				name:      "7_byte_token",
				chunks:    []string{"Authorization: Bearer abc1234"},
				forbidden: []string{"abc1234"},
				wantExact: "Authorization: Bearer [REDACTED]",
			},
			{
				name:      "proxy_auth_short_token_trailing_spaces",
				chunks:    []string{"Proxy-Authorization: Bearer x_1  "},
				forbidden: []string{"x_1"},
				wantExact: "Proxy-Authorization: Bearer [REDACTED]",
			},
			{
				name:      "folded_multiline_short_pending_token",
				chunks:    []string{"Authorization: Bearer\n", "  ab12"},
				forbidden: []string{"ab12"},
				wantExact: "Authorization: Bearer\n  [REDACTED]",
			},
			{
				name:      "non_auth_prose_short_word_preserved",
				chunks:    []string{"waiting for bearer tok"},
				wantExact: "waiting for bearer tok",
			},
			{
				name:      "completed_auth_header_multiword_prose_preserved",
				chunks:    []string{"Authorization: Bearer token is ok\n"},
				wantExact: "Authorization: Bearer token is ok",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var buf BoundedDiagBuffer
				for _, ch := range tc.chunks {
					if _, err := buf.Write([]byte(ch)); err != nil {
						t.Fatalf("write failed: %v", err)
					}
				}
				got := buf.String()
				for _, bad := range tc.forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("%s leaked %q in %q", tc.name, bad, got)
					}
				}
				if got != tc.wantExact {
					t.Fatalf("%s got=%q want=%q", tc.name, got, tc.wantExact)
				}
			})
		}

		// Split across lines where a trailing escaped JSON quote ends before an explicit Bearer pending segment.
		var splitBuf BoundedDiagBuffer
		_, _ = splitBuf.Write([]byte("msg=\"open\n"))
		_, _ = splitBuf.Write([]byte("close\" Authorization: Bearer ab99"))
		gotSplit := splitBuf.String()
		if strings.Contains(gotSplit, "ab99") || !strings.Contains(gotSplit, "Authorization: Bearer [REDACTED]") {
			t.Fatalf("pending explicit bearer after line-closing quote leaked: %q", gotSplit)
		}
	})

	t.Run("7_trailing_connection_errno_suffixes_preserved", func(t *testing.T) {
		t.Parallel()
		for _, suffix := range []string{
			"connection reset by peer",
			"connection refused",
			"connection timed out",
			"connection aborted",
			"network is unreachable",
			"no route to host",
			"host is down",
			"software caused connection abort",
			"an existing connection was forcibly closed by the remote host",
			"no connection could be made because the target machine actively refused it",
		} {
			if !shouldStripTrailingErrnoSuffix("/x/y.json", suffix) {
				t.Fatalf("expected shouldStripTrailingErrnoSuffix true for %q", suffix)
			}
		}
		if shouldStripTrailingErrnoSuffix("/x/y.json", "unexpected custom explanation") {
			t.Fatalf("expected shouldStripTrailingErrnoSuffix false for arbitrary non-errno prose")
		}

		line := "level=error msg=\"credentials: open /x/y-191-7.json: connection reset by peer\" component=bq\n"
		assertParity(
			t,
			"connection_reset_by_peer",
			line,
			bigqueryexporter.CredentialsConfig{},
			nil,
			[]string{"/x/y-191-7.json"},
			[]string{`msg="credentials: open [REDACTED]: connection reset by peer"`, "component=bq"},
		)
	})

	t.Run("8_s2_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("A_tail_cache_negative_isolation_and_suffix_collect", func(t *testing.T) {
			// Invalid probe earlier on a line must not poison subsequent valid escaped JSON+logfmt fields.
			negThenValidLine := `a="foo" bad_tok b="bar" refresh_token=RT_NEG_ISOLATE component=visible_a1`
			var negTC logfmtTailLineCache
			negTC.lineStart = -1
			negTC.invalidAtAbs = -1
			posA := strings.Index(negThenValidLine, `a="`) + 3
			posB := strings.Index(negThenValidLine, `b="`) + 3
			relBad, extraBad := findEscapedQuoteOuterCloseWithTailCache(negThenValidLine, 0, len(negThenValidLine), posA, true, true, &negTC)
			if relBad >= 0 || len(extraBad) != 0 {
				t.Fatalf("expected invalid tail probe to fail, got rel=%d extra=%d", relBad, len(extraBad))
			}
			relGood, extraGood := findEscapedQuoteOuterCloseWithTailCache(negThenValidLine, 0, len(negThenValidLine), posB, true, true, &negTC)
			if relGood < 0 || len(extraGood) == 0 {
				t.Fatalf("negative cache poisoned later valid field on same line: rel=%d extra=%d", relGood, len(extraGood))
			}

			truncatedPair := `level=error a="{\"access_token\":\"AT_191_A1\"" b="{\"client_secret\":\"CS_191_A1" refresh_token=RT_191_A1 component=visible_a1` + "\n"
			assertParity(
				t,
				"truncated_second_field_tail_secret",
				truncatedPair,
				bigqueryexporter.CredentialsConfig{},
				nil,
				[]string{"AT_191_A1", "CS_191_A1", "RT_191_A1"},
				[]string{"component=visible_a1", "[REDACTED]"},
			)

			// Cross-pass right-to-left scan: later JSON secret field runs first, then earlier cred-file field
			// runs before middle sibling secret; neither middle nor tail suffix secrets may be dropped.
			crossPass := `level=error a="credentials file: \"TOK_191_A2_A" refresh_token=RT_MID_191_A2 b="{\"access_token\":\"TOK_191_A2_B\"" client_secret=CS_END_191_A2 component=visible_a2` + "\n"
			assertParity(
				t,
				"cross_pass_right_to_left_suffix_spans",
				crossPass,
				bigqueryexporter.CredentialsConfig{},
				nil,
				[]string{"TOK_191_A2_A", "RT_MID_191_A2", "TOK_191_A2_B", "CS_END_191_A2"},
				[]string{"component=visible_a2", "[REDACTED]"},
			)

			// Direct tail-cache call order: collectSuffixSpans=false followed by collectSuffixSpans=true at a later offset
			// must still return suffix spans, and an earlier valid offset must backtrack and collect missing spans.
			directLine := `a="foo" b="bar" c="baz" refresh_token=RT_DIRECT_S2 component=ok`
			var tc logfmtTailLineCache
			tc.lineStart = -1
			tc.invalidAtAbs = -1
			gap0 := strings.Index(directLine, ` b=`) + 1
			gap1 := strings.Index(directLine, ` c=`) + 1
			rel0, extra0 := findEscapedQuoteOuterCloseWithTailCache(directLine, 0, len(directLine), 3, true, false, &tc)
			if rel0 < 0 || len(extra0) != 0 {
				t.Fatalf("collectSuffixSpans=false returned rel=%d extra=%d, want rel>=0 extra=0", rel0, len(extra0))
			}
			rel1, extra1 := findEscapedQuoteOuterCloseWithTailCache(directLine, 0, len(directLine), gap0+3, true, true, &tc)
			if rel1 < 0 || len(extra1) == 0 {
				t.Fatalf("collectSuffixSpans=true after false cache hit dropped suffix spans: rel=%d extra=%d (gap1=%d)", rel1, len(extra1), gap1)
			}
			rel2, extra2 := findEscapedQuoteOuterCloseWithTailCache(directLine, 0, len(directLine), gap1+3, true, true, &tc)
			if rel2 < 0 || len(extra2) != 0 {
				t.Fatalf("already-emitted later offset expected O(1) cache hit without dup spans: rel=%d extra=%d", rel2, len(extra2))
			}
		})

		t.Run("B_crossed_multiline_pending_explicit_bearer", func(t *testing.T) {
			mlSecret := "{\n  \"type\": \"service_account\",\n  \"private_key_id\": \"ML_S2_B_KID\"\n}"
			for _, step := range []int{0, 1, 13} {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
				payload := mlSecret + " Authorization: Bearer ab"
				writeDiagBoundaryChunks(t, &buf, payload, step)
				got := buf.String()
				if strings.Contains(got, "ML_S2_B_KID") || strings.Contains(got, " ab") {
					t.Fatalf("step=%d leaked crossed multiline or pending explicit bearer: %q", step, got)
				}
				if !strings.Contains(got, "Authorization: Bearer [REDACTED]") {
					t.Fatalf("step=%d missing redacted pending explicit bearer: %q", step, got)
				}
			}

			// Crossed multiline boundary must not bleed prior retained line's pending Bearer into rebuilt pending prose.
			mlSplit := "START_S2_B\nEND_S2_B"
			var proseBuf BoundedDiagBuffer
			proseBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSplit)
			_, _ = proseBuf.Write([]byte("Authorization: Bearer\nSTART_S2_B\nEND_S2_B tok ok\n"))
			// Verify single-line non-crossed vs crossed pending without trailing \n.
			var crossedBuf BoundedDiagBuffer
			crossedBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSplit)
			_, _ = crossedBuf.Write([]byte("Authorization: Bearer\nSTART_S2_B\nEND_S2_B word Authorization: Bearer xy"))
			gotCross := crossedBuf.String()
			if strings.Contains(gotCross, "START_S2_B") || strings.Contains(gotCross, "END_S2_B") || strings.Contains(gotCross, " xy") {
				t.Fatalf("crossed pending leaked secret: %q", gotCross)
			}
			if !strings.Contains(gotCross, " word Authorization: Bearer [REDACTED]") {
				t.Fatalf("crossed pending altered non-bearer word or missed inline header bearer: %q", gotCross)
			}
		})

		t.Run("C_logfmt_target_isolation_and_unsafe_siblings", func(t *testing.T) {
			// 1. Safe credentials prose must not steal targetSpan or get masked.
			assertParity(
				t,
				"cred_prose_before_real_open",
				"msg=\"credentials: invalid json\" err=\"credentials: open /sec/k-191-c1.json: permission denied\" component=bq\n",
				bigqueryexporter.CredentialsConfig{},
				nil,
				[]string{"/sec/k-191-c1.json"},
				[]string{`msg="credentials: invalid json"`, `err="credentials: open [REDACTED]: permission denied"`, "component=bq"},
			)

			// 2. Unsafe key with open operand must still redact when paired with real target or cred prose.
			assertParity(
				t,
				"secret_open_token_before_real_open",
				"secret=\"open MY_SECRET_TOKEN_C2\" msg=\"credentials: open /sec/k-191-c2.json: permission denied\" component=bq\n",
				bigqueryexporter.CredentialsConfig{},
				nil,
				[]string{"MY_SECRET_TOKEN_C2", "/sec/k-191-c2.json"},
				[]string{`secret="[REDACTED]"`, `msg="credentials: open [REDACTED]: permission denied"`, "component=bq"},
			)
			assertParity(
				t,
				"secret_open_token_with_cred_prose_only",
				"msg=\"credentials: invalid json\" secret=\"open MY_SECRET_TOKEN_C2B\" component=bq\n",
				bigqueryexporter.CredentialsConfig{},
				nil,
				[]string{"MY_SECRET_TOKEN_C2B"},
				[]string{`msg="credentials: invalid json"`, `secret="[REDACTED]"`, "component=bq"},
			)

			// 3. Non-target open prose in extra= before or after real msg= must redact extra without stealing targetSpan.
			for _, tc := range []struct {
				name string
				line string
			}{
				{
					name: "open_prose_before_msg",
					line: "extra=\"open failed for prod-c3.pem\" msg=\"credentials: open /sec/k-191-c3.json: permission denied\" component=bq\n",
				},
				{
					name: "open_prose_after_msg",
					line: "msg=\"credentials: open /sec/k-191-c3.json: permission denied\" extra=\"open failed for prod-c3.pem\" component=bq\n",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(
						t,
						tc.name,
						tc.line,
						bigqueryexporter.CredentialsConfig{},
						nil,
						[]string{"prod-c3.pem", "/sec/k-191-c3.json"},
						[]string{`extra="[REDACTED]"`, `msg="credentials: open [REDACTED]: permission denied"`, "component=bq"},
					)
				})
			}

			// 4. Two valid path-error targets on one line must fail closed safely without leaks.
			assertParity(
				t,
				"ambiguous_dual_targets_fail_closed",
				"err=\"credentials: open /sec/a-c4.json: permission denied\" msg=\"credentials: open /sec/b-c4.json: permission denied\" component=bq\n",
				bigqueryexporter.CredentialsConfig{},
				nil,
				[]string{"/sec/a-c4.json", "/sec/b-c4.json"},
				[]string{"[REDACTED]"},
			)
		})

		t.Run("E_folded_auth_header_across_newline", func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				chunks []string
				want   string
			}{
				{
					name:   "single_write_auth_newline_bearer_abc",
					chunks: []string{"Authorization:\n  Bearer abc"},
					want:   "Authorization:\n  Bearer [REDACTED]",
				},
				{
					name:   "split_chunks_auth_newline_bearer_abc",
					chunks: []string{"Authorization:\n", "  Bearer abc"},
					want:   "Authorization:\n  Bearer [REDACTED]",
				},
				{
					name:   "proxy_auth_blank_line_folded_short_tok",
					chunks: []string{"Proxy-Authorization:\n", "   \n", "  Bearer x12"},
					want:   "Proxy-Authorization:\n   \n  Bearer [REDACTED]",
				},
				{
					name:   "three_line_folded_header_bearer_short_tok",
					chunks: []string{"Authorization:\n", "  Bearer\n", "  ab2"},
					want:   "Authorization:\n  Bearer\n  [REDACTED]",
				},
				{
					name:   "non_auth_colon_newline_not_redacted",
					chunks: []string{"status:\n", "  Bearer abc"},
					want:   "status:\n  Bearer abc",
				},
				{
					name:   "folded_multiword_prose_not_redacted",
					chunks: []string{"Authorization:\n", "  Bearer token is ok"},
					want:   "Authorization:\n  Bearer token is ok",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					for _, ch := range tc.chunks {
						if _, err := buf.Write([]byte(ch)); err != nil {
							t.Fatalf("write failed: %v", err)
						}
					}
					if got := buf.String(); got != tc.want {
						t.Fatalf("%s = %q, want %q", tc.name, got, tc.want)
					}
				})
			}
		})

		t.Run("F_overlong_bearer_explicit_provenance", func(t *testing.T) {
			// 1. Stale explicit header from prior line must not poison non-auth overlong line.
			var nonAuthOverlong BoundedDiagBuffer
			_, _ = nonAuthOverlong.Write([]byte("Authorization: Bearer\n"))
			_, _ = nonAuthOverlong.Write([]byte("note bearer " + strings.Repeat(" ", collectorMaxPendingDiagLineBytes+256) + "\n"))
			_, _ = nonAuthOverlong.Write([]byte("tok"))
			if got := nonAuthOverlong.String(); !strings.HasSuffix(got, "\ntok") {
				t.Fatalf("stale explicit header leaked across non-auth overlong line: %q", got)
			}

			// 2. Explicit auth header before 70KB trailing spaces on an overlong line must preserve explicit provenance.
			var authOverlong BoundedDiagBuffer
			_, _ = authOverlong.Write([]byte("log prefix Authorization: Bearer" + strings.Repeat(" ", collectorMaxPendingDiagLineBytes+256) + "\n"))
			_, _ = authOverlong.Write([]byte("  abc"))
			gotAuth := authOverlong.String()
			if strings.Contains(gotAuth, "abc") || !strings.HasSuffix(gotAuth, "\n  [REDACTED]") {
				t.Fatalf("overlong explicit Authorization header lost provenance and leaked short token: %q", gotAuth)
			}

			// 3. Folded Authorization:\n followed by >64KB spaces + Bearer must keep explicit provenance.
			var foldedAuthOverlong BoundedDiagBuffer
			_, _ = foldedAuthOverlong.Write([]byte("Authorization:\n"))
			_, _ = foldedAuthOverlong.Write([]byte(strings.Repeat(" ", collectorMaxPendingDiagLineBytes+256) + "Bearer\n"))
			_, _ = foldedAuthOverlong.Write([]byte("  xyz"))
			gotFolded := foldedAuthOverlong.String()
			if strings.Contains(gotFolded, "xyz") || !strings.HasSuffix(gotFolded, "\n  [REDACTED]") {
				t.Fatalf("folded Authorization + overlong spaces + Bearer leaked short token: %q", gotFolded)
			}
		})
	})

	t.Run("9_s3_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("unquoted_fail_closed_siblings_match_quoted_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				required  []string
			}{
				{
					name:      "unquoted_eq_sibling",
					line:      "level=error msg=\"credentials: open /sec/k-s3-1.json: permission denied\" extra=key_file=sa_secret component=bq\n",
					forbidden: []string{"key_file=sa_secret", "/sec/k-s3-1.json"},
					required:  []string{`msg="credentials: open [REDACTED]: permission denied"`, "extra=[REDACTED]", "component=bq"},
				},
				{
					name:      "unquoted_query_and_fragment_sibling",
					line:      "level=error msg=\"credentials: open /sec/k-s3-2.json: permission denied\" query=a?sa=prod_account#frag component=bq\n",
					forbidden: []string{"a?sa=prod_account#frag", "/sec/k-s3-2.json"},
					required:  []string{`msg="credentials: open [REDACTED]: permission denied"`, "query=[REDACTED]", "component=bq"},
				},
				{
					name:      "unquoted_unsafe_caller_sibling",
					line:      "level=error msg=\"credentials: open /sec/k-s3-3.json: permission denied\" caller=sa_prod_key component=bq\n",
					forbidden: []string{"sa_prod_key", "/sec/k-s3-3.json"},
					required:  []string{`msg="credentials: open [REDACTED]: permission denied"`, "caller=[REDACTED]", "component=bq"},
				},
				{
					name:      "unquoted_safe_caller_source_location_preserved",
					line:      "level=error msg=\"credentials: open /sec/k-s3-4.json: permission denied\" caller=collector/soak.go:42 component=bq\n",
					forbidden: []string{"/sec/k-s3-4.json"},
					required:  []string{`msg="credentials: open [REDACTED]: permission denied"`, "caller=collector/soak.go:42", "component=bq"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, bigqueryexporter.CredentialsConfig{}, nil, tc.forbidden, tc.required)
				})
			}
		})

		t.Run("invalid_logfmt_prose_line_preserves_earlier_eq_hint", func(t *testing.T) {
			for _, tc := range []struct {
				name string
				line string
			}{
				{
					name: "hint_before_freeform_cred_prose",
					line: `hint="a=b" failed while loading credentials: invalid json` + "\n",
				},
				{
					name: "freeform_word_between_hint_and_cred_prose",
					line: `failed while hint="a=b" loading credentials: invalid json` + "\n",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					want := strings.TrimSpace(tc.line)
					got := assertParity(t, tc.name, tc.line, bigqueryexporter.CredentialsConfig{}, nil, nil, []string{`hint="a=b"`, "credentials: invalid json"})
					if got != want {
						t.Fatalf("%s altered non-logfmt line: got=%q want=%q", tc.name, got, want)
					}
				})
			}
		})

		t.Run("overlong_header_only_provenance", func(t *testing.T) {
			overSpaces := strings.Repeat(" ", collectorMaxPendingDiagLineBytes+256)
			for _, tc := range []struct {
				name      string
				chunks    []string
				forbidden []string
				wantTail  string
			}{
				{
					name:      "authorization_colon_overlong_spaces_then_folded_short_bearer",
					chunks:    []string{"Authorization:" + overSpaces + "\n", "  Bearer abc"},
					forbidden: []string{"abc"},
					wantTail:  "\n  Bearer [REDACTED]",
				},
				{
					name:      "proxy_auth_indented_overlong_spaces_then_crlf_folded_short_bearer",
					chunks:    []string{"  \tProxy-Authorization:" + overSpaces + "\r\n", "  Bearer r12"},
					forbidden: []string{"r12"},
					wantTail:  "\n  Bearer [REDACTED]",
				},
				{
					name:     "authorization_with_nonspace_value_clears_header_only_provenance",
					chunks:   []string{"Authorization: foo" + overSpaces + "\n", "  Bearer abc"},
					wantTail: "\n  Bearer abc",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					for _, ch := range tc.chunks {
						if _, err := buf.Write([]byte(ch)); err != nil {
							t.Fatalf("write failed: %v", err)
						}
					}
					got := buf.String()
					for _, bad := range tc.forbidden {
						if strings.Contains(got, bad) {
							t.Fatalf("%s leaked %q in %q", tc.name, bad, got)
						}
					}
					if !strings.HasSuffix(got, tc.wantTail) {
						t.Fatalf("%s got=%q want suffix %q", tc.name, got, tc.wantTail)
					}
				})
			}
		})
	})

	t.Run("10_s4_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("invalid_logfmt_retains_hard_unsafe_spans_without_overredacting_eq_hint", func(t *testing.T) {
			assertChunkParityWithStep3 := func(t *testing.T, name, line string, forbidden, required []string, wantExact string) {
				t.Helper()
				gotWhole := assertParity(t, name, line, bigqueryexporter.CredentialsConfig{}, nil, forbidden, required)
				if wantExact != "" && gotWhole != wantExact {
					t.Fatalf("%s whole output = %q, want %q", name, gotWhole, wantExact)
				}
				var buf3 BoundedDiagBuffer
				buf3.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				writeDiagBoundaryChunks(t, &buf3, line, 3)
				got3 := buf3.String()
				if got3 != gotWhole {
					t.Fatalf("%s 3-byte chunk parity mismatch:\ngot:\n%s\nwant:\n%s", name, got3, gotWhole)
				}
			}

			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				required  []string
				wantExact string
			}{
				{
					name:      "unsafe_pem_sibling_before_freeform_cred_prose",
					line:      "level=error extra=\"sample.pem\" failed while loading credentials: invalid json\n",
					forbidden: []string{"sample.pem"},
					required:  []string{`extra="[REDACTED]"`, "failed while loading credentials: invalid json"},
				},
				{
					name:      "cred_file_key_before_freeform_cred_prose",
					line:      "credentials_file=\"/sec/sa-key.json\" failed while loading credentials: invalid json\n",
					forbidden: []string{"/sec/sa-key.json"},
					required:  []string{`credentials_file="[REDACTED]"`, "failed while loading credentials: invalid json"},
				},
				{
					name:      "unsafe_path_sibling_before_garbage_and_open_msg",
					line:      "level=error extra=\"/sec/secret-key.json\" garbage msg=\"credentials: open /sec/k-s3-1.json: permission denied\"\n",
					forbidden: []string{"/sec/secret-key.json", "/sec/k-s3-1.json"},
					required:  []string{`extra="[REDACTED]"`, "[REDACTED]"},
				},
				{
					name:      "unsafe_pem_before_open_msg_and_unclosed_quote",
					line:      "level=error extra=\"sample.pem\" msg=\"credentials: open /sec/k-s3-1.json: permission denied\" note=\"unclosed\n",
					forbidden: []string{"sample.pem", "/sec/k-s3-1.json"},
					required:  []string{`extra="[REDACTED]"`, "[REDACTED]"},
				},
				{
					name:      "unquoted_unsafe_caller_before_open_msg_and_comma_tags",
					line:      "level=error caller=sa_prod_key msg=\"credentials: open /sec/k-s3-1.json: permission denied\" tags=a,b\n",
					forbidden: []string{"sa_prod_key", "/sec/k-s3-1.json"},
					required:  []string{"caller=[REDACTED]", "[REDACTED]"},
				},
				{
					name:      "benign_eq_hint_before_freeform_cred_prose_preserved",
					line:      `hint="a=b" failed while loading credentials: invalid json` + "\n",
					required:  []string{`hint="a=b"`, "failed while loading credentials: invalid json"},
					wantExact: `hint="a=b" failed while loading credentials: invalid json`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertChunkParityWithStep3(t, tc.name, tc.line, tc.forbidden, tc.required, tc.wantExact)
				})
			}
		})

		t.Run("overlong_crlf_prefix_spaced_bearer_and_pem_parity", func(t *testing.T) {
			overSpaces := strings.Repeat(" ", collectorMaxPendingDiagLineBytes+256)
			spaces70 := strings.Repeat(" ", 70)
			for _, tc := range []struct {
				name      string
				chunks    []string
				forbidden []string
				wantTail  string
			}{
				{
					name:      "crlf_split_across_write_calls_preserves_header_only",
					chunks:    []string{"  \tProxy-Authorization:" + overSpaces + "\r", "\n", "  Bearer r12"},
					forbidden: []string{"r12"},
					wantTail:  "\n  Bearer [REDACTED]",
				},
				{
					name:      "log_prefix_authorization_overlong_spaces",
					chunks:    []string{"log prefix Authorization:" + overSpaces + "\n", "  Bearer abc"},
					forbidden: []string{"abc"},
					wantTail:  "\n  Bearer [REDACTED]",
				},
				{
					name:      "timestamp_prefix_authorization_overlong_spaces",
					chunks:    []string{"2026-11-28T00:00:00Z Authorization:" + overSpaces + "\n", "  Bearer abc"},
					forbidden: []string{"abc"},
					wantTail:  "\n  Bearer [REDACTED]",
				},
				{
					name:      "auth_70_spaces_bearer_overlong_spaces_short_tok",
					chunks:    []string{"Authorization:" + spaces70 + "Bearer " + overSpaces + "\n", "  abc"},
					forbidden: []string{"abc"},
					wantTail:  "\n  [REDACTED]",
				},
				{
					name:      "auth_overlong_spaces_bearer_at_eol",
					chunks:    []string{"Authorization:" + overSpaces + "Bearer\n", "  abc"},
					forbidden: []string{"abc"},
					wantTail:  "\n  [REDACTED]",
				},
				{
					name:      "proxy_auth_70_spaces_bearer_overlong_spaces_short_tok",
					chunks:    []string{"Proxy-Authorization:" + spaces70 + "Bearer " + overSpaces + "\n", "  xyz"},
					forbidden: []string{"xyz"},
					wantTail:  "\n  [REDACTED]",
				},
				{
					name:     "non_auth_x_other_70_spaces_bearer_negative_control",
					chunks:   []string{"X-Other:" + spaces70 + "Bearer " + overSpaces + "\n", "  abc"},
					wantTail: "\n  abc",
				},
				{
					name:      "mid_line_pem_end_followed_by_overlong_auth_header",
					chunks:    []string{"-----END PRIVATE KEY----- Authorization:" + overSpaces + "\n", "  Bearer abc"},
					forbidden: []string{"abc"},
					wantTail:  "\n  Bearer [REDACTED]",
				},
				{
					name:      "closed_pem_block_followed_by_overlong_auth_header",
					chunks:    []string{"-----BEGIN PRIVATE KEY-----\nMIISECRET\n-----END PRIVATE KEY----- Authorization:" + overSpaces + "\n", "  Bearer abc"},
					forbidden: []string{"MIISECRET", "abc"},
					wantTail:  "\n  Bearer [REDACTED]",
				},
				{
					name:      "overlong_auth_header_before_closed_pem_does_not_bleed_after_pem",
					chunks:    []string{"Authorization:" + overSpaces + "-----BEGIN PRIVATE KEY-----MIISECRET-----END PRIVATE KEY-----\n", "  Bearer abc"},
					forbidden: []string{"MIISECRET"},
					wantTail:  "\n  Bearer abc",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					for _, ch := range tc.chunks {
						if _, err := buf.Write([]byte(ch)); err != nil {
							t.Fatalf("write failed: %v", err)
						}
					}
					got := buf.String()
					for _, bad := range tc.forbidden {
						if strings.Contains(got, bad) {
							t.Fatalf("%s leaked %q in %q", tc.name, bad, got)
						}
					}
					if !strings.HasSuffix(got, tc.wantTail) {
						t.Fatalf("%s got=%q want suffix %q", tc.name, got, tc.wantTail)
					}
				})
			}
		})
	})

}

func TestCollectorIssue195DiagRedactionFollowUps(t *testing.T) {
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

	t.Run("1_sibling_credential_keys_and_http_headers", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			required  []string
			wantExact string
		}{
			{
				name:      "quoted_and_unquoted_creds_and_http_headers_after_msg",
				line:      `level=error msg="credentials: open /sec/k-195-1.json: permission denied" password=s3cr3t passwd="p2" passphrase=p3 authorization="Basic xyz" proxy_authorization=pauth cookie="sid=abc" set-cookie=c2 set_cookie="c3" http.request.header.authorization="Bearer tok" http.request.header.cookie="ck=1" http.response.header.set_cookie="sc=2" http.header.x-api-key=k123 component=bq` + "\n",
				forbidden: []string{"/sec/k-195-1.json", "s3cr3t", "p2", "p3", "Basic xyz", "pauth", "sid=abc", "c2", "c3", "Bearer tok", "ck=1", "sc=2", "k123"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" password=[REDACTED] passwd="[REDACTED]" passphrase=[REDACTED] authorization="[REDACTED]" proxy_authorization=[REDACTED] cookie="[REDACTED]" set-cookie=[REDACTED] set_cookie="[REDACTED]" http.request.header.authorization="[REDACTED]" http.request.header.cookie="[REDACTED]" http.response.header.set_cookie="[REDACTED]" http.header.x-api-key=[REDACTED] component=bq`,
			},
			{
				name:      "sensitive_keys_before_and_after_msg_preserve_framing",
				line:      `password="pw_before" db.password=dbpw user_password="upw" msg="credentials: open /sec/k-195-2.json: permission denied" http.request.header.proxy_authorization="Basic p" component=bq` + "\n",
				forbidden: []string{"pw_before", "dbpw", "upw", "/sec/k-195-2.json", "Basic p"},
				wantExact: `password="[REDACTED]" db.password=[REDACTED] user_password="[REDACTED]" msg="credentials: open [REDACTED]: permission denied" http.request.header.proxy_authorization="[REDACTED]" component=bq`,
			},
			{
				name:      "credentials_file_field_with_password_auth_cookie_headers",
				line:      `credentials_file="/sec/sa-195.json" password=s3cr3t authorization="Basic xyz" cookie="sid=abc" http.request.header.authorization="Bearer tok" component=bq` + "\n",
				forbidden: []string{"/sec/sa-195.json", "s3cr3t", "Basic xyz", "sid=abc", "Bearer tok"},
				wantExact: `credentials_file="[REDACTED]" password=[REDACTED] authorization="[REDACTED]" cookie="[REDACTED]" http.request.header.authorization="[REDACTED]" component=bq`,
			},
			{
				name:      "benign_negative_controls_preserved_alongside_redacted_path",
				line:      `msg="credentials: open /sec/k-195-3.json: permission denied" opt=Config.client_id auth.mode=mtls http.request.header.x-request-id=req-123 component=bq` + "\n",
				forbidden: []string{"/sec/k-195-3.json"},
				required:  []string{"component=bq", "[REDACTED]"},
				wantExact: `msg="credentials: open [REDACTED]: permission denied" opt=Config.client_id auth.mode=mtls http.request.header.x-request-id=req-123 component=bq`,
			},
			{
				name:      "invalid_logfmt_before_garbage_still_redacts_hard_unsafe_siblings",
				line:      `level=error password=s3cr3t http.request.header.authorization="Bearer tok" garbage credentials` + "\n",
				forbidden: []string{"s3cr3t", "Bearer tok"},
				required:  []string{"[REDACTED]"},
				wantExact: `level=error password=[REDACTED] http.request.header.authorization="[REDACTED]" garbage credentials`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if isCredentialBearingLogfmtKey("http.request.header.content-type") || isCredentialBearingLogfmtKey("auth.mode") {
					t.Fatalf("unexpected credential classification for safe header/mode key")
				}
				req := tc.required
				if len(req) == 0 {
					req = []string{"component=", "[REDACTED]"}
				}
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, req, tc.wantExact)
			})
		}
	})

	t.Run("2_unicode_stems_and_rotated_compressed_extensions", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			required  []string
			wantExact string
		}{
			{
				name:      "unicode_accented_cafe_json_sibling",
				line:      `level=error msg="credentials: open /sec/u-1.json: permission denied" extra="café.json" component=bq` + "\n",
				forbidden: []string{"/sec/u-1.json", "café.json"},
				required:  []string{`msg="credentials: open [REDACTED]: permission denied"`, `extra="[REDACTED]"`, "component=bq"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" extra="[REDACTED]" component=bq`,
			},
			{
				name:      "unicode_combining_mark_stem_json_sibling",
				line:      `level=error msg="credentials: open /sec/u-2.json: permission denied" extra="cafe` + "\u0301" + `.json" component=bq` + "\n",
				forbidden: []string{"/sec/u-2.json", "cafe\u0301.json"},
				required:  []string{`extra="[REDACTED]"`, "component=bq"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" extra="[REDACTED]" component=bq`,
			},
			{
				name:      "unicode_cjk_stem_json_sibling",
				line:      `level=error msg="credentials: open /sec/u-3.json: permission denied" extra=部署.json component=bq` + "\n",
				forbidden: []string{"/sec/u-3.json", "部署.json"},
				required:  []string{`extra=[REDACTED]`, "component=bq"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" extra=[REDACTED] component=bq`,
			},
			{
				name:      "unicode_cyrillic_stem_pem_sibling",
				line:      `level=error msg="credentials: open /sec/u-4.json: permission denied" extra=ключ.pem component=bq` + "\n",
				forbidden: []string{"/sec/u-4.json", "ключ.pem"},
				required:  []string{`extra=[REDACTED]`, "component=bq"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" extra=[REDACTED] component=bq`,
			},
			{
				name:      "unicode_stem_yaml_parenthesized_and_dotfile_env",
				line:      `level=error msg="credentials: open /sec/u-5.json: permission denied" a="日本語 (1).yaml" b=.env component=bq` + "\n",
				forbidden: []string{"/sec/u-5.json", "日本語 (1).yaml", ".env"},
				required:  []string{`a="[REDACTED]"`, `b=[REDACTED]`, "component=bq"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" a="[REDACTED]" b=[REDACTED] component=bq`,
			},
			{
				name:      "truncated_escaped_tail_unicode_filename_operand",
				line:      `level=error msg="{\"client_secret\":\"SEC_U6` + `" extra="部署.json" component=bq` + "\n",
				forbidden: []string{"SEC_U6", "部署.json"},
				required:  []string{`extra="[REDACTED]"`, "component=bq"},
				wantExact: `level=error msg="{\"client_secret\":\"[REDACTED]` + `" extra="[REDACTED]" component=bq` + "",
			},
			{
				name:      "negative_control_standalone_dot_json_prose_preserved",
				line:      `level=error msg="credentials: open /sec/u-7.json: permission denied" hint="expected a .json file" component=bq` + "\n",
				forbidden: []string{"/sec/u-7.json"},
				required:  []string{`hint="expected a .json file"`, "component=bq"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" hint="expected a .json file" component=bq`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.required, tc.wantExact)
			})
		}
	})

	t.Run("3_eq_and_fail_closed_siblings_preserve_primary_framing", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			required  []string
			wantExact string
		}{
			{
				name:      "quoted_label_env_eq_staging_masks_only_label_preserves_errno_and_component",
				line:      `level=error msg="credentials: open /sec/k-195-3a.json: permission denied" label="env=staging" component=bq` + "\n",
				forbidden: []string{"/sec/k-195-3a.json", "env=staging"},
				required:  []string{`msg="credentials: open [REDACTED]: permission denied"`, `label="[REDACTED]"`, "component=bq"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" label="[REDACTED]" component=bq`,
			},
			{
				name:      "unquoted_label_env_eq_staging_and_order_swap",
				line:      `label=env=staging query="a?x=1&y=2#z" msg="credentials: open /sec/k-195-3b.json: permission denied" component=bq` + "\n",
				forbidden: []string{"env=staging", "a?x=1&y=2#z", "/sec/k-195-3b.json"},
				required:  []string{`label=[REDACTED]`, `query="[REDACTED]"`, `msg="credentials: open [REDACTED]: permission denied"`, "component=bq"},
				wantExact: `label=[REDACTED] query="[REDACTED]" msg="credentials: open [REDACTED]: permission denied" component=bq`,
			},
			{
				name:      "genuine_ambiguity_dual_path_targets_both_masked",
				line:      `msg="credentials: open /sec/k-195-3c.json: permission denied" extra="open /sec/k-195-3d.json: permission denied" component=bq` + "\n",
				forbidden: []string{"/sec/k-195-3c.json", "/sec/k-195-3d.json"},
				required:  []string{`msg="[REDACTED]"`, `extra="[REDACTED]"`, "component=bq"},
				wantExact: `msg="[REDACTED]" extra="[REDACTED]" component=bq`,
			},
			{
				name:      "genuine_ambiguity_invalid_logfmt_unclosed_quote_fails_closed",
				line:      `level=error label="unclosed msg="credentials: open /sec/k-195-3e.json: permission denied" component=bq` + "\n",
				forbidden: []string{"/sec/k-195-3e.json", "component=bq"},
				required:  []string{"[REDACTED]"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.required, tc.wantExact)
			})
		}
	})

	t.Run("smaller_1_primary_credentials_status_prose", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			required  []string
			wantExact string
		}{
			{
				name:      "msg_failed_to_refresh_adc_preserved",
				line:      `level=error msg="failed to refresh application default credentials" component=bq` + "\n",
				wantExact: `level=error msg="failed to refresh application default credentials" component=bq`,
			},
			{
				name:      "err_adc_expired_mid_string_credentials_preserved",
				line:      `level=error err="application default credentials expired" label="env=prod" component=bq` + "\n",
				forbidden: []string{"env=prod"},
				wantExact: `level=error err="application default credentials expired" label="[REDACTED]" component=bq`,
			},
			{
				name:      "error_could_not_find_default_credentials_with_msg_path_error",
				line:      `level=error msg="credentials: open /sec/k-s1.json: permission denied" error="could not find default credentials" component=bq` + "\n",
				forbidden: []string{"/sec/k-s1.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" error="could not find default credentials" component=bq`,
			},
			{
				name:      "non_primary_extra_key_with_status_prose_still_redacted",
				line:      `level=error extra="failed to refresh application default credentials" component=bq` + "\n",
				forbidden: []string{"failed to refresh application default credentials"},
				wantExact: `level=error extra="[REDACTED]" component=bq`,
			},
			{
				name:      "msg_credentials_unknown_word_huntertwo_redacted",
				line:      `level=error msg="credentials huntertwo" component=bq` + "\n",
				forbidden: []string{"huntertwo"},
				wantExact: `level=error msg="[REDACTED]" component=bq`,
			},
			{
				name:      "msg_credentials_raw_secret_redacted",
				line:      `level=error msg="credentials: RAW_SECRET" component=bq` + "\n",
				forbidden: []string{"RAW_SECRET"},
				wantExact: `level=error msg="[REDACTED]" component=bq`,
			},
			{
				name:      "msg_status_prose_with_filename_operand_redacted",
				line:      `level=error msg="failed to refresh credentials from sa.json" component=bq` + "\n",
				forbidden: []string{"sa.json"},
				wantExact: `level=error msg="[REDACTED]" component=bq`,
			},
			{
				name:      "msg_status_prose_with_path_operand_redacted",
				line:      `level=error msg="failed to refresh application default credentials /sec/adc.json" component=bq` + "\n",
				forbidden: []string{"/sec/adc.json"},
				wantExact: `level=error msg="[REDACTED]" component=bq`,
			},
			{
				name:      "msg_status_prose_with_tok_123_redacted",
				line:      `level=error msg="failed to refresh application default credentials tok_123" component=bq` + "\n",
				forbidden: []string{"tok_123"},
				wantExact: `level=error msg="[REDACTED]" component=bq`,
			},
			{
				name:      "msg_default_credentials_hyphenated_failed_preserved",
				line:      `level=error msg="default-credentials failed" component=bq` + "\n",
				wantExact: `level=error msg="default-credentials failed" component=bq`,
			},
			{
				name:      "extra_default_credentials_failed_still_redacted",
				line:      `level=error extra="default-credentials failed" component=bq` + "\n",
				forbidden: []string{"default-credentials"},
				wantExact: `level=error extra="[REDACTED]" component=bq`,
			},
			{
				name:      "msg_default_credentials_unknown_word_redacted",
				line:      `level=error msg="default-credentials huntertwo" component=bq` + "\n",
				forbidden: []string{"huntertwo"},
				wantExact: `level=error msg="[REDACTED]" component=bq`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
			})
		}
	})

	t.Run("smaller_2_rotated_compressed_logger_and_filenames", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			required  []string
			wantExact string
		}{
			{
				name:      "logger_service_account_pem_gz_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=service-account.pem.gz component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "service-account.pem.gz"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "logger_account_pem_1_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=account.pem.1 component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "account.pem.1"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "logger_sa_json_bak_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger="sa.json.bak" component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "sa.json.bak"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger="[REDACTED]" component=bq`,
			},
			{
				name:      "logger_collector_bq_log_gz_and_app_pem_log_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=collector.bq.log.gz component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "collector.bq.log.gz"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "logger_app_pem_log_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=app.pem.log component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "app.pem.log"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "extra_rotated_compressed_pem_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" extra="service-account.pem.gz" note=account.pem.1 component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "service-account.pem.gz", "account.pem.1"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" extra="[REDACTED]" note=[REDACTED] component=bq`,
			},
			{
				name:      "clean_logger_collector_bq_log_preserved",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=collector.bq.log component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=collector.bq.log component=bq`,
			},
			{
				name:      "clean_logger_otel_exporter_bq_preserved",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=otel.exporter.bq component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=otel.exporter.bq component=bq`,
			},
			{
				name:      "clean_logger_cloud_google_com_bq_preserved",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=cloud.google.com.bq component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=cloud.google.com.bq component=bq`,
			},
			{
				name:      "logger_old1_bak1_timestamp_enc_and_versioned_yaml_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=sa.json.old1 component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "sa.json.old1"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "logger_bak1_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=sa.json.bak1 component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "sa.json.bak1"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "logger_iso_timestamp_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=sa.json.20261129T000000Z component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "sa.json.20261129T000000Z"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "logger_enc_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=sa.json.enc component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "sa.json.enc"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "logger_yaml_v1_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=app.yaml.v1 component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "app.yaml.v1"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "unicode_symbol_and_emoji_filename_stems_redacted",
				line:      "level=error msg=\"credentials: open /sec/k-s2.json: permission denied\" a=\"🔑.json\" b=\"★.json\" c=\"⚠️.json\" d=\"café.json\" component=bq\n",
				forbidden: []string{"/sec/k-s2.json", "🔑.json", "★.json", "⚠️.json", "café.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" a="[REDACTED]" b="[REDACTED]" c="[REDACTED]" d="[REDACTED]" component=bq`,
			},
			{
				name:      "invalid_utf8_filename_stem_redacted",
				line:      "level=error msg=\"credentials: open /sec/k-s2.json: permission denied\" a=\"sa\xff.json\" b=\"\xff.json\" component=bq\n",
				forbidden: []string{"/sec/k-s2.json", "sa\xff.json", "\xff.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" a="[REDACTED]" b="[REDACTED]" component=bq`,
			},
			{
				name:      "unicode_nbsp_before_extension_prose_preserved",
				line:      "level=error msg=\"credentials: open /sec/k-s2.json: permission denied\" hint=\"expected\u00a0.json file\" component=bq\n",
				forbidden: []string{"/sec/k-s2.json"},
				wantExact: "level=error msg=\"credentials: open [REDACTED]: permission denied\" hint=\"expected\u00a0.json file\" component=bq",
			},
			{
				name:      "logger_old_underscore_bak_dash_backup_rotated_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=sa.json.old_1 component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "sa.json.old_1"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "logger_bak_dash_2_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=sa.json.bak-2 component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "sa.json.bak-2"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "logger_backup_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=sa.json.backup component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "sa.json.backup"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "logger_rotated1_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=sa.json.rotated1 component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "sa.json.rotated1"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "logger_collector_bq_log_old_underscore_1_redacted",
				line:      `level=error msg="credentials: open /sec/k-s2.json: permission denied" logger=collector.bq.log.old_1 component=bq` + "\n",
				forbidden: []string{"/sec/k-s2.json", "collector.bq.log.old_1"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
			},
			{
				name:      "unicode_closing_and_dash_punct_stems_redacted",
				line:      "level=error msg=\"credentials: open /sec/k-s2.json: permission denied\" a=\"日本語（1）.yaml\" b=\"sa\u2014.json\" component=bq\n",
				forbidden: []string{"/sec/k-s2.json", "日本語（1）.yaml", "sa\u2014.json"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" a="[REDACTED]" b="[REDACTED]" component=bq`,
			},
			{
				name:      "unicode_opening_punct_before_extension_prose_preserved",
				line:      "level=error msg=\"credentials: open /sec/k-s2.json: permission denied\" hint=\"expected （.json file\" component=bq\n",
				forbidden: []string{"/sec/k-s2.json"},
				wantExact: "level=error msg=\"credentials: open [REDACTED]: permission denied\" hint=\"expected （.json file\" component=bq",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
			})
		}
	})

	t.Run("smaller_4_http_auth_header_prefix_zero_alloc", func(t *testing.T) {
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
		longAuth := strings.Repeat("Bearer foo ", 4096) + "Authorization: "
		longEqAuth := strings.Repeat("Bearer foo ", 4096) + "auth="
		longEqAuthorization := strings.Repeat("Bearer foo ", 4096) + "Proxy-Authorization="
		longNonAuth := strings.Repeat("Bearer foo ", 4096) + "X-Custom-Header: "
		longEscJSON := strings.Repeat("Bearer foo ", 4096) + `{\"Proxy-Authorization\":\"`
		longTripleEscJSON := strings.Repeat("Bearer foo ", 4096) + `{\\\"Authorization\\\":\\\"`
		if !isHTTPAuthHeaderPrefixBeforeBearer(longAuth) || !isHTTPAuthHeaderPrefixBeforeBearer(longEqAuth) || !isHTTPAuthHeaderPrefixBeforeBearer(longEqAuthorization) {
			t.Fatalf("expected true for Authorization/auth prefix")
		}
		if isHTTPAuthHeaderPrefixBeforeBearer(longNonAuth) {
			t.Fatalf("expected false for X-Custom-Header prefix")
		}
		if !isHTTPAuthHeaderPrefixBeforeBearer(longEscJSON) || !isHTTPAuthHeaderPrefixBeforeBearer(longTripleEscJSON) {
			t.Fatalf("expected true for escaped/nested JSON auth header prefix")
		}
		allocs := testing.AllocsPerRun(50, func() {
			if !isHTTPAuthHeaderPrefixBeforeBearer(longAuth) ||
				!isHTTPAuthHeaderPrefixBeforeBearer(longEqAuth) ||
				!isHTTPAuthHeaderPrefixBeforeBearer(longEqAuthorization) ||
				isHTTPAuthHeaderPrefixBeforeBearer(longNonAuth) ||
				!isHTTPAuthHeaderPrefixBeforeBearer(longEscJSON) ||
				!isHTTPAuthHeaderPrefixBeforeBearer(longTripleEscJSON) {
				t.Fatal("unexpected mismatch")
			}
		})
		if allocs != 0 {
			t.Fatalf("expected 0 heap allocations in isHTTPAuthHeaderPrefixBeforeBearer, got %.1f", allocs)
		}
	})

	t.Run("smaller_5_and_6_truncated_tail_cache_trimmed_end_and_http_headers", func(t *testing.T) {
		t.Parallel()
		const fields = 1024
		var sb strings.Builder
		sb.WriteString("level=error")
		for i := range fields {
			fmt.Fprintf(&sb, ` k%d="{\"access_token\":\"S_195_%d"`, i, i)
		}
		sb.WriteString(` http.request.header.authorization="Bearer hdr_tok_1" http.request.header.authorization.0=hdr_idx_0 http.request.header.cookie[0]="ck_idx_0" http.response.header.set_cookie.0=sc_idx_0 http.header.x-api-key.1=k_idx_1 bearer=b_bare_1 jwt=j_bare_1 auth.jwt=j_dot_1 user_bearer="b_suf_1" http.request.header.proxy_authorization=proxy_tok_2 http.request.header.cookie="c=v" http.response.header.set_cookie="sc=1" http.header.x-api-key=k_s6 db.password="db_pw_s6" extra="🔑.json" broken="sa` + "\xff" + `.json" component=bq`)
		sb.WriteString(strings.Repeat(" ", 16384))
		sb.WriteByte('\n')
		line := sb.String()
		assertParity(
			t,
			"padded_truncated_tail_with_http_headers",
			line,
			nil,
			[]string{
				"S_195_0", "S_195_1023", "hdr_tok_1", "hdr_idx_0", "ck_idx_0", "sc_idx_0", "k_idx_1",
				"b_bare_1", "j_bare_1", "j_dot_1", "b_suf_1", "proxy_tok_2", "c=v", "sc=1", "k_s6", "db_pw_s6",
				"🔑.json", "sa\xff.json",
			},
			[]string{
				`http.request.header.authorization="[REDACTED]"`,
				`http.request.header.authorization.0=[REDACTED]`,
				`http.request.header.cookie[0]="[REDACTED]"`,
				`http.response.header.set_cookie.0=[REDACTED]`,
				`http.header.x-api-key.1=[REDACTED]`,
				`bearer=[REDACTED]`,
				`jwt=[REDACTED]`,
				`auth.jwt=[REDACTED]`,
				`user_bearer="[REDACTED]"`,
				`http.request.header.proxy_authorization=[REDACTED]`,
				`http.request.header.cookie="[REDACTED]"`,
				`http.response.header.set_cookie="[REDACTED]"`,
				`http.header.x-api-key=[REDACTED]`,
				`db.password="[REDACTED]"`,
				`extra="[REDACTED]"`,
				`broken="[REDACTED]"`,
				"component=bq",
			},
			"",
		)

		assertParity(
			t,
			"logfmt_indexed_headers_and_bearer_jwt_keys",
			"level=error msg=\"credentials: open /sec/k-idx.json: permission denied\" http.request.header.authorization.0=tok0 http.request.header.cookie[0]=sid0 http.response.header.set_cookie.0=sc0 http.header.x-api-key.1=k1 upstream.x-api-key=ak1 rpc.api_key=ak2 svc.api-key=ak3 gw.x_api_key=ak4 bearer=br1 jwt=jw1 auth.jwt=jw2 user.bearer=br2 component=bq\n",
			nil,
			[]string{"/sec/k-idx.json", "tok0", "sid0", "sc0", "k1", "ak1", "ak2", "ak3", "ak4", "br1", "jw1", "jw2", "br2"},
			nil,
			"level=error msg=\"credentials: open [REDACTED]: permission denied\" http.request.header.authorization.0=[REDACTED] http.request.header.cookie[0]=[REDACTED] http.response.header.set_cookie.0=[REDACTED] http.header.x-api-key.1=[REDACTED] upstream.x-api-key=[REDACTED] rpc.api_key=[REDACTED] svc.api-key=[REDACTED] gw.x_api_key=[REDACTED] bearer=[REDACTED] jwt=[REDACTED] auth.jwt=[REDACTED] user.bearer=[REDACTED] component=bq",
		)

		for _, dk := range []string{"upstream.x-api-key", "rpc.api_key", "svc.api-key", "gw.x_api_key", "auth.jwt", "user.bearer"} {
			if !isCredentialBearingLogfmtKey(dk) {
				t.Fatalf("isCredentialBearingLogfmtKey(%q) = false, want true", dk)
			}
		}
	})

	t.Run("smaller_7_completed_short_explicit_bearer_consistency", func(t *testing.T) {
		t.Parallel()
		mlSecret := "ML_HEAD_195\nML_TAIL_195"
		for _, tc := range []struct {
			name      string
			payload   string
			forbidden []string
			wantExact string
		}{
			{
				name:      "inline_auth_short_completed_matches_pending",
				payload:   "Authorization: Bearer ab\n",
				forbidden: []string{" ab"},
				wantExact: "Authorization: Bearer [REDACTED]",
			},
			{
				name:      "inline_proxy_auth_1byte_completed",
				payload:   "Proxy-Authorization: Bearer x\n",
				forbidden: []string{" x"},
				wantExact: "Proxy-Authorization: Bearer [REDACTED]",
			},
			{
				name:      "wrapped_auth_bearer_short_completed_no_false_next_line_fold",
				payload:   "Authorization: Bearer\n  ab\n  ok\n",
				forbidden: []string{"\n  ab"},
				wantExact: "Authorization: Bearer\n  [REDACTED]\n  ok",
			},
			{
				name:      "inline_short_bearer_does_not_fold_next_indented_short_line",
				payload:   "Authorization: Bearer ab\n  ok\n",
				wantExact: "Authorization: Bearer [REDACTED]\n  ok",
			},
			{
				name:      "inline_short_bearer_followed_by_unindented_next_line",
				payload:   "Authorization: Bearer ab\nafter_ok\n",
				wantExact: "Authorization: Bearer [REDACTED]\nafter_ok",
			},
			{
				name:      "folded_header_colon_then_bearer_short_completed",
				payload:   "Authorization:\n  Bearer ab\n",
				forbidden: []string{" ab"},
				wantExact: "Authorization:\n  Bearer [REDACTED]",
			},
			{
				name:      "folded_proxy_auth_blank_line_bearer_short_completed",
				payload:   "Proxy-Authorization:\n   \n  Bearer x12\n",
				forbidden: []string{"x12"},
				wantExact: "Proxy-Authorization:\n   \n  Bearer [REDACTED]",
			},
			{
				name:      "three_line_folded_header_bearer_short_completed",
				payload:   "Authorization:\n  Bearer\n  ab2\n",
				forbidden: []string{"ab2"},
				wantExact: "Authorization:\n  Bearer\n  [REDACTED]",
			},
			{
				name:      "logfmt_quoted_inline_auth_short_completed",
				payload:   `level=error msg="Authorization: Bearer ab" component=bq` + "\n",
				forbidden: []string{" ab"},
				wantExact: `level=error msg="Authorization: Bearer [REDACTED]" component=bq`,
			},
			{
				name:      "json_quoted_inline_auth_short_completed",
				payload:   `{"h":"Authorization: Bearer ab"}` + "\n",
				forbidden: []string{" ab"},
				wantExact: `{"h":"Authorization: Bearer [REDACTED]"}`,
			},
			{
				name:      "json_double_escaped_newline_before_quote",
				payload:   `{"Authorization":"Bearer ab\\n"}` + "\n",
				forbidden: []string{"Bearer ab"},
				wantExact: `{"Authorization":"Bearer [REDACTED]\\n"}`,
			},
			{
				name:      "double_escaped_newline_at_eol",
				payload:   `Authorization: Bearer ab\\n` + "\n",
				forbidden: []string{"Bearer ab"},
				wantExact: `Authorization: Bearer [REDACTED]\\n`,
			},
			{
				name:      "escaped_tab_before_closing_quote",
				payload:   `Authorization: Bearer ab\t"` + "\n",
				forbidden: []string{"Bearer ab"},
				wantExact: `Authorization: Bearer [REDACTED]\t"`,
			},
			{
				name:      "comma_delimiter_trailer",
				payload:   "Authorization: Bearer xy, other=1\n",
				forbidden: []string{"Bearer xy"},
				wantExact: "Authorization: Bearer [REDACTED], other=1",
			},
			{
				name:      "semicolon_delimiter_trailer",
				payload:   "Authorization: Bearer xy; other=1\n",
				forbidden: []string{"Bearer xy"},
				wantExact: "Authorization: Bearer [REDACTED]; other=1",
			},
			{
				name:      "paren_delimiter_trailer",
				payload:   "(Authorization: Bearer xy)\n",
				forbidden: []string{"Bearer xy"},
				wantExact: "(Authorization: Bearer [REDACTED])",
			},
			{
				name:      "bracket_delimiter_trailer",
				payload:   "[Authorization: Bearer xy]\n",
				forbidden: []string{"Bearer xy"},
				wantExact: "[Authorization: Bearer [REDACTED]]",
			},
			{
				name:      "json_even_backslash_before_closing_quote",
				payload:   `{"Authorization":"Bearer xy\\"}` + "\n",
				forbidden: []string{"Bearer xy"},
				wantExact: `{"Authorization":"Bearer [REDACTED]\\"}`,
			},
			{
				name:      "triple_escaped_nested_json_auth_bearer",
				payload:   `msg="{\"inner\":\"{\\\"Authorization\\\":\\\"Bearer xy\\\"}\"}"` + "\n",
				forbidden: []string{"Bearer xy"},
				wantExact: `msg="{\"inner\":\"{\\\"Authorization\\\":\\\"Bearer [REDACTED]\\\"}\"}"`,
			},
			{
				name:      "brace_delimiter_trailer",
				payload:   "{Authorization: Bearer xy}\n",
				forbidden: []string{"Bearer xy"},
				wantExact: "{Authorization: Bearer [REDACTED]}",
			},
			{
				name:      "negative_control_auth_multiword_prose_preserved",
				payload:   "Authorization: Bearer token is ok\n",
				wantExact: "Authorization: Bearer token is ok",
			},
			{
				name:      "negative_control_escaped_tab_multiword_prose_preserved",
				payload:   `Authorization: Bearer ab\t is ok` + "\n",
				wantExact: `Authorization: Bearer ab\t is ok`,
			},
			{
				name:      "negative_control_non_header_bearer_prose_preserved",
				payload:   "bearer foo\nbearer token\nwaiting for bearer tok\nstatus:\n  Bearer abc\n",
				wantExact: "bearer foo\nbearer token\nwaiting for bearer tok\nstatus:\n  Bearer abc",
			},
			{
				name:      "negative_control_escaped_folded_connection_refused_preserved",
				payload:   `Authorization: Bearer abc\n  connection\trefused` + "\n",
				wantExact: `Authorization: Bearer abc\n  connection\trefused`,
			},
			{
				name:      "negative_control_escaped_folded_short_words_preserved",
				payload:   `Authorization: Bearer abc\n  conn` + "\n",
				wantExact: `Authorization: Bearer abc\n  conn`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.payload, nil, tc.forbidden, nil, tc.wantExact)
				assertParity(
					t,
					tc.name+"_with_multiline_recovery",
					mlSecret+"\n"+tc.payload,
					[]string{mlSecret},
					append(slices.Clone(tc.forbidden), "ML_HEAD_195", "ML_TAIL_195"),
					nil,
					"[REDACTED]\n"+tc.wantExact,
				)
			})
		}

		// Verify pending-to-completed continuity: never un-redacts when "\n" arrives.
		for _, p := range []struct {
			name       string
			pending    string
			afterNL    string
			wantBefore string
			wantAfter  string
		}{
			{
				name:       "inline_continuity",
				pending:    "Authorization: Bearer ab",
				afterNL:    "\nafter_ok\n",
				wantBefore: "Authorization: Bearer [REDACTED]",
				wantAfter:  "Authorization: Bearer [REDACTED]\nafter_ok",
			},
			{
				name:       "comma_delimiter_pending_continuity",
				pending:    "Authorization: Bearer xy, other=1",
				afterNL:    "\nafter_ok\n",
				wantBefore: "Authorization: Bearer [REDACTED], other=1",
				wantAfter:  "Authorization: Bearer [REDACTED], other=1\nafter_ok",
			},
			{
				name:       "paren_delimiter_pending_continuity",
				pending:    "(Authorization: Bearer xy)",
				afterNL:    "\nafter_ok\n",
				wantBefore: "(Authorization: Bearer [REDACTED])",
				wantAfter:  "(Authorization: Bearer [REDACTED])\nafter_ok",
			},
			{
				name:       "json_double_escaped_newline_pending_continuity",
				pending:    `{"Authorization":"Bearer ab\\n"}`,
				afterNL:    "\nafter_ok\n",
				wantBefore: `{"Authorization":"Bearer [REDACTED]\\n"}`,
				wantAfter:  `{"Authorization":"Bearer [REDACTED]\\n"}` + "\nafter_ok",
			},
			{
				name:       "json_even_backslash_pending_continuity",
				pending:    `{"Authorization":"Bearer xy\\"}`,
				afterNL:    "\nafter_ok\n",
				wantBefore: `{"Authorization":"Bearer [REDACTED]\\"}`,
				wantAfter:  `{"Authorization":"Bearer [REDACTED]\\"}` + "\nafter_ok",
			},
			{
				name:       "triple_escaped_nested_json_pending_continuity",
				pending:    `msg="{\"inner\":\"{\\\"Authorization\\\":\\\"Bearer xy\\\"}\"}"`,
				afterNL:    "\nafter_ok\n",
				wantBefore: `msg="{\"inner\":\"{\\\"Authorization\\\":\\\"Bearer [REDACTED]\\\"}\"}"`,
				wantAfter:  `msg="{\"inner\":\"{\\\"Authorization\\\":\\\"Bearer [REDACTED]\\\"}\"}"` + "\nafter_ok",
			},
			{
				name:       "escaped_folded_prose_pending_to_completed_parity",
				pending:    `Authorization: Bearer abc\n  connection\trefused`,
				afterNL:    "\nafter_ok\n",
				wantBefore: `Authorization: Bearer abc\n  connection\trefused`,
				wantAfter:  `Authorization: Bearer abc\n  connection\trefused` + "\nafter_ok",
			},
			{
				name:       "escaped_folded_short_words_pending_to_completed_parity",
				pending:    `Authorization: Bearer abc\n  conn`,
				afterNL:    "\nafter_ok\n",
				wantBefore: `Authorization: Bearer abc\n  conn`,
				wantAfter:  `Authorization: Bearer abc\n  conn` + "\nafter_ok",
			},
			{
				name:       "folded_continuity",
				pending:    "Authorization:\n  Bearer ab",
				afterNL:    "\nafter_ok\n",
				wantBefore: "Authorization:\n  Bearer [REDACTED]",
				wantAfter:  "Authorization:\n  Bearer [REDACTED]\nafter_ok",
			},
			{
				name:       "wrapped_continuity",
				pending:    "Authorization: Bearer\n  ab",
				afterNL:    "\nafter_ok\n",
				wantBefore: "Authorization: Bearer\n  [REDACTED]",
				wantAfter:  "Authorization: Bearer\n  [REDACTED]\nafter_ok",
			},
		} {
			t.Run(p.name, func(t *testing.T) {
				var buf BoundedDiagBuffer
				if _, err := buf.Write([]byte(p.pending)); err != nil {
					t.Fatalf("pending write failed: %v", err)
				}
				if got := buf.String(); got != p.wantBefore {
					t.Fatalf("pending = %q, want %q", got, p.wantBefore)
				}
				if _, err := buf.Write([]byte(p.afterNL)); err != nil {
					t.Fatalf("afterNL write failed: %v", err)
				}
				if got := buf.String(); got != p.wantAfter {
					t.Fatalf("completed = %q, want %q", got, p.wantAfter)
				}
			})
		}

		t.Run("explicit_bearer_multiline_recovery_and_overflow_materialization", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				mlSecret  string
				input     string
				wantExact string
				forbidden []string
			}{
				{
					name:      "pending_folded_auth_header_only_under_multiline_rebuild",
					mlSecret:  "START_ML_195\nEND_ML_195",
					input:     "START_ML_195\nEND_ML_195\nAuthorization:\n  Bearer qk",
					wantExact: "[REDACTED]\nAuthorization:\n  Bearer [REDACTED]",
					forbidden: []string{"START_ML_195", "END_ML_195", "qk"},
				},
				{
					name:      "pending_wrapped_explicit_bearer_under_multiline_rebuild",
					mlSecret:  "START_ML_195\nEND_ML_195",
					input:     "START_ML_195\nEND_ML_195\nAuthorization: Bearer \n  qk",
					wantExact: "[REDACTED]\nAuthorization: Bearer \n  [REDACTED]",
					forbidden: []string{"START_ML_195", "END_ML_195", "qk"},
				},
				{
					name:      "completed_folded_auth_header_with_crossed_multiline_overlap",
					mlSecret:  "START_ML_195 Authorization:\n  Bearer",
					input:     "prefix START_ML_195 Authorization:\n  Bearer qk\nafter_ok\n",
					wantExact: "prefix [REDACTED] [REDACTED]\nafter_ok",
					forbidden: []string{"START_ML_195", "qk"},
				},
				{
					name:      "pending_wrapped_bearer_with_crossed_multiline_overlap",
					mlSecret:  "START_ML_195 Authorization: Bearer \n  ",
					input:     "prefix START_ML_195 Authorization: Bearer \n  qk",
					wantExact: "prefix [REDACTED]",
					forbidden: []string{"START_ML_195", "qk"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, tc.mlSecret)
					for _, b := range []byte(tc.input) {
						if _, err := buf.Write([]byte{b}); err != nil {
							t.Fatalf("byte write failed: %v", err)
						}
					}
					got := buf.String()
					for _, f := range tc.forbidden {
						if strings.Contains(got, f) {
							t.Fatalf("byte stream leaked %q in %q", f, got)
						}
					}
					if got != tc.wantExact {
						t.Fatalf("got %q, want %q", got, tc.wantExact)
					}
				})
			}

			for _, ov := range []struct {
				name        string
				mlSuffixHdr string
				mlSuffixCnt string
				headerTail  string
				cont        string
				forbidden   string
			}{
				{
					name:        "overflow_materialize_folded_auth_header",
					mlSuffixHdr: " Authorization:",
					mlSuffixCnt: "  Bearer",
					headerTail:  "Authorization:\n",
					cont:        "  Bearer qk\n",
					forbidden:   "qk",
				},
				{
					name:        "overflow_materialize_wrapped_explicit_bearer",
					mlSuffixHdr: " Authorization: Bearer ",
					mlSuffixCnt: "  ",
					headerTail:  "Authorization: Bearer \n",
					cont:        "  qk\n",
					forbidden:   "qk",
				},
			} {
				t.Run(ov.name, func(t *testing.T) {
					mlBigHead := "ML_OV_HEAD_" + strings.Repeat("H", 200)
					mlBig := mlBigHead + ov.mlSuffixHdr + "\n" + ov.mlSuffixCnt
					ovHeader := mlBigHead + " " + ov.headerTail
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlBig)
					padLine := "pad_" + strings.Repeat("p", 500) + "\n"
					targetBeforeHeader := collectorMaxDiagBytes - len(ovHeader) - len(ov.cont)/2
					for buf.retained.Len()+len(padLine) <= targetBeforeHeader {
						if _, err := buf.Write([]byte(padLine)); err != nil {
							t.Fatalf("pad write failed: %v", err)
						}
					}
					if rem := targetBeforeHeader - buf.retained.Len(); rem >= 2 {
						fill := "f" + strings.Repeat("z", rem-2) + "\n"
						if _, err := buf.Write([]byte(fill)); err != nil {
							t.Fatalf("fill write failed: %v", err)
						}
					}
					if _, err := buf.Write([]byte(ovHeader)); err != nil {
						t.Fatalf("header write failed: %v", err)
					}
					if _, err := buf.Write([]byte(ov.cont)); err != nil {
						t.Fatalf("cont write failed: %v", err)
					}
					if buf.truncated {
						t.Fatalf("expected tryMaterializeCompletedLineLocked to handle overflow without truncating")
					}
					got := buf.String()
					if strings.Contains(got, ov.forbidden) || !strings.Contains(got, "[REDACTED]") {
						t.Fatalf("overflow materialize failed: got tail %q", got[max(0, len(got)-80):])
					}
					// Subsequent write + another multiline completion triggers rebuild over materialized b.rawLines.
					if _, err := buf.Write([]byte(mlBig + "after\n")); err != nil {
						t.Fatalf("post write failed: %v", err)
					}
					gotAfter := buf.String()
					if strings.Contains(gotAfter, ov.forbidden) {
						t.Fatalf("post-overflow rebuild leaked %q", ov.forbidden)
					}
				})
			}

			for _, ovPres := range []struct {
				name        string
				contSuffix  string
				wantPresent string
				forbidden   string
			}{
				{
					name:        "overflow_materialize_preserves_escaped_folded_prose",
					contSuffix:  ` Authorization: Bearer abc\n  connection\trefused` + "\n",
					wantPresent: `Authorization: Bearer abc\n  connection\trefused`,
				},
				{
					name:        "overflow_materialize_preserves_escaped_folded_short_words",
					contSuffix:  ` Authorization: Bearer abc\n  conn` + "\n",
					wantPresent: `Authorization: Bearer abc\n  conn`,
				},
				{
					name:        "overflow_materialize_crlf_redacts_explicit_short_bearer",
					contSuffix:  " Authorization: Bearer qk\r\n",
					wantPresent: "Authorization: Bearer [REDACTED]",
					forbidden:   "qk",
				},
			} {
				t.Run(ovPres.name, func(t *testing.T) {
					mlBigHead := "ML_OV_HEAD_" + strings.Repeat("H", 200)
					mlBigTail := "ML_OV_TAIL_" + strings.Repeat("T", 40)
					mlBig := mlBigHead + "\n" + mlBigTail
					ovHeader := mlBigHead + "\n"
					ovCont := mlBigTail + ovPres.contSuffix
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlBig)
					padLine := "pad_" + strings.Repeat("p", 500) + "\n"
					targetBeforeHeader := collectorMaxDiagBytes - len(ovHeader) - len(ovCont)/2
					for buf.retained.Len()+len(padLine) <= targetBeforeHeader {
						if _, err := buf.Write([]byte(padLine)); err != nil {
							t.Fatalf("pad write failed: %v", err)
						}
					}
					if rem := targetBeforeHeader - buf.retained.Len(); rem >= 2 {
						fill := "f" + strings.Repeat("z", rem-2) + "\n"
						if _, err := buf.Write([]byte(fill)); err != nil {
							t.Fatalf("fill write failed: %v", err)
						}
					}
					if _, err := buf.Write([]byte(ovHeader)); err != nil {
						t.Fatalf("header write failed: %v", err)
					}
					if _, err := buf.Write([]byte(ovCont)); err != nil {
						t.Fatalf("cont write failed: %v", err)
					}
					if buf.truncated {
						t.Fatalf("expected tryMaterializeCompletedLineLocked to handle overflow without truncating")
					}
					got := buf.String()
					if ovPres.forbidden != "" && strings.Contains(got, ovPres.forbidden) {
						t.Fatalf("overflow materialize leaked %q in tail %q", ovPres.forbidden, got[max(0, len(got)-120):])
					}
					if !strings.Contains(got, ovPres.wantPresent) {
						t.Fatalf("overflow materialize missing %q in tail %q", ovPres.wantPresent, got[max(0, len(got)-120):])
					}
				})
			}
		})
	})

}

func TestCollectorIssue197DiagRedactionFollowUpsPart1(t *testing.T) {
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
	minDurationOf := func(trials int, fn func()) time.Duration {
		var best time.Duration
		for trial := range trials {
			t0 := time.Now()
			fn()
			d := time.Since(t0)
			if trial == 0 || d < best {
				best = d
			}
		}
		return best
	}
	minDuration := func(fn func()) time.Duration {
		return minDurationOf(5, fn)
	}

	t.Run("1_http_header_iap_jwt_assertion_and_leaf_suffixes", func(t *testing.T) {
		t.Parallel()
		for _, leaf := range []string{
			"x-goog-iap-jwt-assertion",
			"x_goog_iap_jwt_assertion",
			"x-goog-iap-jwt-assertion[0]",
			"iap-jwt-assertion",
			"jwt-assertion",
			"x-goog-api-key",
			"x-auth-token",
			"x-api-token",
			"x-csrf-token",
			"x-xsrf-token",
			"x-amz-security-token",
			"custom_jwt_assertion",
			"custom-api-key",
			"custom_access_token",
		} {
			if !isHTTPHeaderCredentialLeaf(leaf) {
				t.Fatalf("isHTTPHeaderCredentialLeaf(%q) = false, want true", leaf)
			}
		}
		for _, leaf := range []string{"x-request-id", "content-type", "prompt_tokens", "x-page-token"} {
			if isHTTPHeaderCredentialLeaf(leaf) {
				t.Fatalf("isHTTPHeaderCredentialLeaf(%q) = true, want false", leaf)
			}
		}
		for _, key := range []string{
			"http.request.header.x-goog-iap-jwt-assertion[0]",
			"x-goog-iap-jwt-assertion",
			"http.header.x-goog-api-key",
			"http.request.header.x-csrf-token",
			"http.request.header.x-amz-security-token",
			"upstream.x-api-token",
		} {
			if !isCredentialBearingLogfmtKey(key) {
				t.Fatalf("isCredentialBearingLogfmtKey(%q) = false, want true", key)
			}
		}
		if !hasCredentialLeafSuffix("foo_jwt_assertion") || !hasCredentialLeafSuffix("bar-api-key") || hasCredentialLeafSuffix("prompt_tokens") {
			t.Fatalf("unexpected hasCredentialLeafSuffix results")
		}

		assertParity(
			t,
			"iap_assertion_and_headers_in_cred_error",
			`level=error msg="credentials: open /sec/k-197-1.json: permission denied" http.request.header.x-goog-iap-jwt-assertion[0]=eyJhbGciOiJSUzI1NiJ9.p1.s1 http.header.x-goog-api-key="gak_197" http.request.header.x-csrf-token=csrf_197 x-request-id=req_197 component=bq`+"\n",
			nil,
			[]string{"/sec/k-197-1.json", "eyJhbGciOiJSUzI1NiJ9", "gak_197", "csrf_197"},
			[]string{"x-request-id=req_197", "component=bq"},
			`level=error msg="credentials: open [REDACTED]: permission denied" http.request.header.x-goog-iap-jwt-assertion[0]=[REDACTED] http.header.x-goog-api-key="[REDACTED]" http.request.header.x-csrf-token=[REDACTED] x-request-id=req_197 component=bq`,
		)
	})

	t.Run("2_status_prose_path_op_errno_precedence", func(t *testing.T) {
		t.Parallel()
		for _, unsafeVal := range []string{
			"open config: permission denied",
			"open identity: permission denied",
			"failed to open identity: permission denied",
			"stat config.json: no such file or directory",
			"CreateFile identity: access is denied.",
		} {
			if isSafePrimaryCredentialsStatusProse(unsafeVal) {
				t.Fatalf("isSafePrimaryCredentialsStatusProse(%q) = true, want false", unsafeVal)
			}
		}
		for _, safeVal := range []string{
			"failed to refresh application default credentials",
			"default-credentials failed",
			"could not find default credentials",
		} {
			if !isSafePrimaryCredentialsStatusProse(safeVal) {
				t.Fatalf("isSafePrimaryCredentialsStatusProse(%q) = false, want true", safeVal)
			}
		}

		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			wantExact string
		}{
			{
				name:      "open_config_permission_denied_redacts_operand",
				line:      `level=error msg="credentials: open config: permission denied" component=bq` + "\n",
				forbidden: []string{"open config"},
				wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" component=bq`,
			},
			{
				name:      "open_identity_permission_denied_redacts_operand",
				line:      `level=error msg="credentials: failed to open identity: permission denied" component=bq` + "\n",
				forbidden: []string{"open identity"},
				wantExact: `level=error msg="credentials: failed to open [REDACTED]: permission denied" component=bq`,
			},
			{
				name:      "standalone_status_prose_remains_visible",
				line:      `level=error msg="failed to refresh application default credentials" error="could not find default credentials" component=bq` + "\n",
				wantExact: `level=error msg="failed to refresh application default credentials" error="could not find default credentials" component=bq`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
			})
		}
	})

	t.Run("3_logger_identifier_real_last_segment_rejection", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{
			"collector.bq.log.bak",
			"collector.bq.tmp",
			"collector.bq.old_1",
			"collector.bq.gz",
			"creds.json",
			"auth.key",
		} {
			if isSafeLogfmtLoggerIdentifier("logger", bad) {
				t.Fatalf("isSafeLogfmtLoggerIdentifier(%q) = true, want false", bad)
			}
		}
		for _, safe := range []string{
			"collector.bq.log",
			"otel.exporter.bq",
			"cloud.google.com.bq",
			"v1.2.collector",
		} {
			if !isSafeLogfmtLoggerIdentifier("logger", safe) {
				t.Fatalf("isSafeLogfmtLoggerIdentifier(%q) = false, want true", safe)
			}
		}

		assertParity(
			t,
			"rotation_suffix_logger_redacted_real_logger_preserved",
			`level=error logger=collector.bq.log.bak msg="credentials: open /sec/k-197-3.json: permission denied"`+"\n"+`level=error logger=collector.bq.log msg="credentials: open /sec/k-197-3b.json: permission denied"`+"\n",
			nil,
			[]string{"collector.bq.log.bak", "/sec/k-197-3.json", "/sec/k-197-3b.json"},
			[]string{"logger=collector.bq.log"},
			`level=error logger=[REDACTED] msg="credentials: open [REDACTED]: permission denied"`+"\n"+`level=error logger=collector.bq.log msg="credentials: open [REDACTED]: permission denied"`,
		)
	})

	t.Run("4_logfmt_unquoted_comma_empty_and_unclosed_quote", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			wantExact string
		}{
			{
				name:      "all_unquoted_credentials_line_no_eq_quote",
				line:      "level=info credentials_file=sample.json password=secret197 component=bq\n",
				forbidden: []string{"sample.json", "secret197"},
				wantExact: "level=info credentials_file=[REDACTED] password=[REDACTED] component=bq",
			},
			{
				name:      "comma_separated_unquoted_kv_and_empty_and_internal_commas",
				line:      "credentials_file=sample.json,password=s2,empty=,tags=a,b, a=,b empty2= component=bq\n",
				forbidden: []string{"sample.json", "s2"},
				wantExact: "credentials_file=[REDACTED],password=[REDACTED],empty=,tags=a,b, a=,b empty2= component=bq",
			},
			{
				name:      "quoted_field_comma_before_credential_sibling",
				line:      `msg="credentials: open /sec/k-197-4.json: permission denied", password="pw_197_comma" component=bq` + "\n",
				forbidden: []string{"/sec/k-197-4.json", "pw_197_comma"},
				wantExact: `msg="credentials: open [REDACTED]: permission denied", password="[REDACTED]" component=bq`,
			},
			{
				name:      "unclosed_credential_quote_redacts_on_invalid_break",
				line:      `level=error extra="sample.pem" msg="failed to refresh application default credentials" password="unclosed_secret_197` + "\n",
				forbidden: []string{"sample.pem", "unclosed_secret_197"},
				wantExact: `level=error extra="[REDACTED]" msg="failed to refresh application default credentials" password="[REDACTED]`,
			},
			{
				name:      "unclosed_credential_quote_after_unquoted_creds_field",
				line:      `level=info credentials_file=sample.json password="unclosed_secret_197b` + "\n",
				forbidden: []string{"sample.json", "unclosed_secret_197b"},
				wantExact: `level=info credentials_file=[REDACTED] password="[REDACTED]`,
			},
			{
				name:      "unclosed_credential_quote_after_open_msg_fails_closed",
				line:      `level=error extra="sample.pem" msg="credentials: open /sec/k-197-4b.json" password="unclosed_secret_197c` + "\n",
				forbidden: []string{"sample.pem", "/sec/k-197-4b.json", "unclosed_secret_197c"},
			},
			{
				name:      "non_logfmt_comma_path_after_quote_preserved_behavior",
				line:      `note="\" credentials.file: required",secret_dir/sa.json` + "\n",
				forbidden: []string{"secret_dir", "sa.json", "required"},
				wantExact: `note="\" credentials.file: [REDACTED]`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
			})
		}
	})

	t.Run("5_unicode_number_filename_stems", func(t *testing.T) {
		t.Parallel()
		for _, stem := range []string{"部署①", "service²", "keyⅢ"} {
			if !isLogfmtFilenameStemBeforeDot(stem) {
				t.Fatalf("isLogfmtFilenameStemBeforeDot(%q) = false, want true", stem)
			}
		}
		for _, nonStem := range []string{"", "expected ", "prefix\t"} {
			if isLogfmtFilenameStemBeforeDot(nonStem) {
				t.Fatalf("isLogfmtFilenameStemBeforeDot(%q) = true, want false", nonStem)
			}
		}

		assertParity(
			t,
			"unicode_number_stems_with_disallowed_exts_redacted",
			`msg="credentials: open /sec/k-197-5.json: permission denied" a="部署①.json" b="service².pem" c="keyⅢ.json" component=bq`+"\n",
			nil,
			[]string{"/sec/k-197-5.json", "部署①.json", "service².pem", "keyⅢ.json"},
			[]string{"component=bq"},
			`msg="credentials: open [REDACTED]: permission denied" a="[REDACTED]" b="[REDACTED]" c="[REDACTED]" component=bq`,
		)
	})

	t.Run("6_escaped_nl_http_header_and_json_array_bearer", func(t *testing.T) {
		for _, prefix := range []string{
			`"Authorization": ["`,
			`"Authorization":["`,
			`\"Authorization\": [\"`,
			`\"Proxy-Authorization\": [\"`,
		} {
			if !isHTTPAuthHeaderPrefixBeforeBearer(prefix) {
				t.Fatalf("isHTTPAuthHeaderPrefixBeforeBearer(%q) = false, want true", prefix)
			}
			allocs := testing.AllocsPerRun(20, func() {
				_ = isHTTPAuthHeaderPrefixBeforeBearer(prefix)
			})
			if allocs != 0 {
				t.Fatalf("isHTTPAuthHeaderPrefixBeforeBearer(%q) allocs=%v, want 0", prefix, allocs)
			}
		}

		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			wantExact string
		}{
			{
				name:      "escaped_nl_zero_indent_http_header_terminates_short_bearer",
				line:      `{"err":"Authorization: Bearer qk\nX-Trace-Id: trace_197"}` + "\n",
				forbidden: []string{"qk"},
				wantExact: `{"err":"Authorization: Bearer [REDACTED]\nX-Trace-Id: trace_197"}`,
			},
			{
				name:      "double_escaped_crlf_zero_indent_http_header_terminates_short_bearer",
				line:      `{"msg":"{\"err\":\"Authorization: Bearer qk\\r\\nContent-Type: application/json\"}"}` + "\n",
				forbidden: []string{"qk"},
				wantExact: `{"msg":"{\"err\":\"Authorization: Bearer [REDACTED]\\r\\nContent-Type: application/json\"}"}`,
			},
			{
				name:      "u000d_u000a_zero_indent_http_header_terminates_short_bearer",
				line:      `{"err":"Authorization: Bearer qk\u000d\u000aHost: example.com"}` + "\n",
				forbidden: []string{"qk"},
				wantExact: `{"err":"Authorization: Bearer [REDACTED]\u000d\u000aHost: example.com"}`,
			},
			{
				name:      "indented_escaped_nl_words_remain_prose",
				line:      `{"err":"Authorization: Bearer abc\n  connection\trefused"}` + "\n",
				wantExact: `{"err":"Authorization: Bearer abc\n  connection\trefused"}`,
			},
			{
				name:      "indented_escaped_nl_header_lookalike_remains_prose",
				line:      `{"err":"Authorization: Bearer abc\n  X-Trace-Id: trace_197"}` + "\n",
				wantExact: `{"err":"Authorization: Bearer abc\n  X-Trace-Id: trace_197"}`,
			},
			{
				name:      "json_array_wrapped_short_bearer_redacted",
				line:      `{"headers":{"Authorization":["Bearer qk"]}}` + "\n",
				forbidden: []string{"qk"},
				wantExact: `{"headers":{"Authorization":["Bearer [REDACTED]"]}}`,
			},
			{
				name:      "escaped_json_array_wrapped_short_bearer_redacted",
				line:      `{"msg":"{\"headers\":{\"Authorization\":[\"Bearer qk\"]}}"}` + "\n",
				forbidden: []string{"qk"},
				wantExact: `{"msg":"{\"headers\":{\"Authorization\":[\"Bearer [REDACTED]\"]}}"}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
			})
		}
	})

	t.Run("7_tail_cache_direct_trim_work_and_invalid_at_abs", func(t *testing.T) {
		t.Parallel()
		const (
			fieldCount = 64
			paddingLen = 16384
		)
		field := `f=\"hello\" `
		body := strings.TrimRight(strings.Repeat(field, fieldCount), " ")
		line1 := body + strings.Repeat(" ", paddingLen)
		line2 := body + strings.Repeat(" ", 128)
		raw := line1 + "\n" + line2
		line2Start := len(line1) + 1

		cache := logfmtTailLineCache{lineStart: -1, invalidAtAbs: -1}
		for i := 0; i < fieldCount; i++ {
			sliceStart := i * len(field)
			bareRel, _ := findEscapedQuoteOuterCloseWithTailCache(raw, 0, len(line1), sliceStart, false, false, &cache)
			if bareRel >= 0 {
				t.Fatalf("field %d unexpectedly matched outer close at %d", i, bareRel)
			}
		}
		if cache.trimScans != 1 || cache.trimBytesScanned != paddingLen {
			t.Fatalf("same-line repeated misses scanned trimScans=%d trimBytesScanned=%d, want 1 and %d",
				cache.trimScans, cache.trimBytesScanned, paddingLen)
		}
		if cache.invalidAtAbs != -1 {
			t.Fatalf("cache.invalidAtAbs = %d after init, want -1", cache.invalidAtAbs)
		}

		_, _ = findEscapedQuoteOuterCloseWithTailCache(raw, line2Start, len(raw), line2Start, false, false, &cache)
		if cache.trimScans != 2 || cache.trimBytesScanned != paddingLen+128 {
			t.Fatalf("second line scanned trimScans=%d trimBytesScanned=%d, want 2 and %d",
				cache.trimScans, cache.trimBytesScanned, paddingLen+128)
		}
		if cache.invalidAtAbs != -1 {
			t.Fatalf("second line cache.invalidAtAbs = %d, want -1", cache.invalidAtAbs)
		}
	})

	t.Run("8_standalone_non_credentials_logfmt_credentials", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name      string
			line      string
			forbidden []string
			required  []string
			wantExact string
		}{
			{
				name:      "standalone_explicit_credential_fields_quoted_and_unquoted",
				line:      `level=info password=pw_197 passwd="pw2_197" passphrase=pp_197 client_secret=cs_197 api_key=ak_197 x-api-key="xak_197" access_token=at_197 refresh_token=rt_197 cookie="sid=ck_197" set-cookie=sc_197 authorization="Basic b197" proxy-authorization="Bearer ptok_197" client_email=sa@proj.iam.gserviceaccount.com impersonate=imp@proj.iam.gserviceaccount.com db.password="dbpw_197" http.request.header.x-goog-iap-jwt-assertion[0]=eyJhbGciOiJSUzI1NiJ9.sa.sb component=bq` + "\n",
				forbidden: []string{"pw_197", "pw2_197", "pp_197", "cs_197", "ak_197", "xak_197", "at_197", "rt_197", "sid=ck_197", "sc_197", "Basic b197", "Bearer ptok_197", "sa@proj", "imp@proj", "dbpw_197", "eyJhbGciOiJSUzI1NiJ9"},
				wantExact: `level=info password=[REDACTED] passwd="[REDACTED]" passphrase=[REDACTED] client_secret=[REDACTED] api_key=[REDACTED] x-api-key="[REDACTED]" access_token=[REDACTED] refresh_token=[REDACTED] cookie="[REDACTED]" set-cookie=[REDACTED] authorization="[REDACTED]" proxy-authorization="[REDACTED]" client_email=[REDACTED] impersonate=[REDACTED] db.password="[REDACTED]" http.request.header.x-goog-iap-jwt-assertion[0]=[REDACTED] component=bq`,
			},
			{
				name:      "standalone_pending_unclosed_quoted_password_redacted",
				line:      `level=info component=bq password="unclosed_standalone_197` + "\n",
				forbidden: []string{"unclosed_standalone_197"},
				wantExact: `level=info component=bq password="[REDACTED]`,
			},
			{
				name:      "standalone_comma_and_empty_before_secret",
				line:      "level=info empty=,tags=a,b,password=comma_sec_197 component=bq\n",
				forbidden: []string{"comma_sec_197"},
				wantExact: "level=info empty=,tags=a,b,password=[REDACTED] component=bq",
			},
			{
				name:      "standalone_trailing_bearer_intro_preserved",
				line:      "level=info authorization=Bearer\n",
				wantExact: "level=info authorization=Bearer",
			},
			{
				name:      "standalone_benign_keys_preserved_verbatim",
				line:      `level=info component=bq auth.mode=mtls x-request-id=req_197 prompt_tokens=15 path=/readyz file=otel.yaml key="nested \"inner\""` + "\n",
				wantExact: `level=info component=bq auth.mode=mtls x-request-id=req_197 prompt_tokens=15 path=/readyz file=otel.yaml key="nested \"inner\""`,
			},
			{
				name:      "pem_end_with_trailing_non_kv_word_preserved",
				line:      "-----END PRIVATE KEY----- trailing_ok token=bearer_val_s17\n",
				wantExact: "-----END PRIVATE KEY----- trailing_ok token=bearer_val_s17",
			},
			{
				name:      "standalone_no_c_explicit_credential_fields_redacted",
				line:      `level=info password=pw_197 api_key=ak_197 x-api-key="xak_197" authorization="Bearer ptok_197" worker=api` + "\n",
				forbidden: []string{"pw_197", "ak_197", "xak_197", "ptok_197"},
				wantExact: `level=info password=[REDACTED] api_key=[REDACTED] x-api-key="[REDACTED]" authorization="[REDACTED]" worker=api`,
			},
			{
				name:      "standalone_no_c_benign_keys_and_token_ok_preserved",
				line:      `level=warn worker=api mode=mtls token_ok=bar path=/readyz key="val"` + "\n",
				wantExact: `level=warn worker=api mode=mtls token_ok=bar path=/readyz key="val"`,
			},
			{
				name:      "standalone_no_c_malformed_brackets_and_comma_redacted",
				line:      `level=info [user=bob password=pw_bare_197] {"ok":1},api_key=ak_bare_197` + "\n",
				forbidden: []string{"pw_bare_197", "ak_bare_197"},
				wantExact: `level=info [user=bob password=[REDACTED] {"ok":1},api_key=[REDACTED]`,
			},
			{
				name:      "standalone_no_c_json_secret_value_redacted_as_container",
				line:      `level=info api_key={"k": "ak_json_197"} worker=api` + "\n",
				forbidden: []string{"ak_json_197"},
				wantExact: `level=info api_key=[REDACTED] worker=api`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if strings.HasPrefix(tc.name, "standalone_no_c_") && strings.ContainsAny(tc.line, "cC") {
					t.Fatalf("test %s unexpectedly contains c/C: %q", tc.name, tc.line)
				}
				assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.required, tc.wantExact)
			})
		}
	})

	t.Run("9_s1_review_regressions", func(t *testing.T) {
		t.Run("cred_context_key_parity_including_unclosed_quotes", func(t *testing.T) {
			t.Parallel()
			for _, key := range []string{
				"access_token", "access-token", "refresh_token", "id_token",
				"session_token", "auth_token", "bearer_token", "api_token", "oauth_token",
				"api_key", "secret", "app.secret", "x-csrf-token", "x-xsrf-token",
				"x-amz-security-token", "cookie2", "set-cookie2", "private_key",
				"private_key_id", "credentials_json", "credentials_file", "credential_file",
			} {
				if !isCredentialBearingLogfmtKey(key) {
					t.Fatalf("isCredentialBearingLogfmtKey(%q) = false, want true", key)
				}
			}
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "cred_context_well_formed_bare_keys",
					line:      `level=error msg="credentials: open /sec/k1.json: permission denied" access_token=at1 api_key=ak1 secret=sec1 x-csrf-token=ct1 x-amz-security-token=ast1 cookie2=ck2 component=bq` + "\n",
					forbidden: []string{"/sec/k1.json", "at1", "ak1", "sec1", "ct1", "ast1", "ck2"},
					wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" access_token=[REDACTED] api_key=[REDACTED] secret=[REDACTED] x-csrf-token=[REDACTED] x-amz-security-token=[REDACTED] cookie2=[REDACTED] component=bq`,
				},
				{
					name:      "cred_context_unclosed_access_token",
					line:      `level=error msg="failed to refresh application default credentials" access_token="unclosed_tok_197` + "\n",
					forbidden: []string{"unclosed_tok_197"},
					wantExact: `level=error msg="failed to refresh application default credentials" access_token="[REDACTED]`,
				},
				{
					name:      "cred_context_unclosed_x_csrf_token",
					line:      `level=error msg="failed to refresh application default credentials" x-csrf-token="unclosed_csrf_197` + "\n",
					forbidden: []string{"unclosed_csrf_197"},
					wantExact: `level=error msg="failed to refresh application default credentials" x-csrf-token="[REDACTED]`,
				},
				{
					name:      "cred_context_unclosed_api_key",
					line:      `level=error msg="failed to refresh application default credentials" api_key="unclosed_ak_197` + "\n",
					forbidden: []string{"unclosed_ak_197"},
					wantExact: `level=error msg="failed to refresh application default credentials" api_key="[REDACTED]`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("wrapped_status_prose_after_errno_redacts_path_operand", func(t *testing.T) {
			t.Parallel()
			for _, unsafeVal := range []string{
				"open config: permission denied: default credentials failed",
				"open identity: permission denied: failed to refresh application default credentials",
				"open config: permission denied: credentials load failed",
				"open identity: permission denied: default credentials unavailable",
			} {
				if isSafePrimaryCredentialsStatusProse(unsafeVal) {
					t.Fatalf("isSafePrimaryCredentialsStatusProse(%q) = true, want false", unsafeVal)
				}
			}
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				required  []string
				wantExact string
			}{
				{
					name:      "wrapped_open_config_permission_denied",
					line:      `level=error msg="credentials: open config: permission denied: default credentials failed" component=bq` + "\n",
					forbidden: []string{"open config"},
					required:  []string{"[REDACTED]", "component=bq"},
				},
				{
					name:      "wrapped_reading_credentials_open_identity",
					line:      `level=error msg="reading credentials file: open identity: permission denied: default credentials unavailable" component=bq` + "\n",
					forbidden: []string{"open identity"},
					required:  []string{"[REDACTED]", "component=bq"},
				},
				{
					name:      "wrapped_status_prose_without_path_op_preserved",
					line:      `level=error msg="failed to refresh application default credentials: default credentials unavailable" component=bq` + "\n",
					wantExact: `level=error msg="failed to refresh application default credentials: default credentials unavailable" component=bq`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.required, tc.wantExact)
				})
			}
		})

		t.Run("multi_element_and_multiline_json_array_bearer_headers", func(t *testing.T) {
			for _, p := range []string{
				`{"headers":{"Authorization":["other","`,
				`{"headers":{"Proxy-Authorization":["Basic x","`,
				"{\"headers\":{\"Authorization\":[\n  \"other\",\n  \"",
				`{\"headers\":{\"Proxy-Authorization\":[\"Basic x\",\"`,
			} {
				if !isHTTPAuthHeaderPrefixBeforeBearer(p) {
					t.Fatalf("isHTTPAuthHeaderPrefixBeforeBearer(%q) = false, want true", p)
				}
				if allocs := testing.AllocsPerRun(20, func() { _ = isHTTPAuthHeaderPrefixBeforeBearer(p) }); allocs != 0 {
					t.Fatalf("isHTTPAuthHeaderPrefixBeforeBearer(%q) allocs=%v, want 0", p, allocs)
				}
			}
			for _, neg := range []string{
				`{"other":["not_auth","`,
				`["other","`,
				`{"headers":{"Authorization":[not_a_string,"`,
			} {
				if isHTTPAuthHeaderPrefixBeforeBearer(neg) {
					t.Fatalf("isHTTPAuthHeaderPrefixBeforeBearer(%q) = true, want false", neg)
				}
			}

			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "second_element_json_array",
					line:      `{"headers":{"Authorization":["other","Bearer qk2"]}}` + "\n",
					forbidden: []string{"qk2"},
					wantExact: `{"headers":{"Authorization":["other","Bearer [REDACTED]"]}}`,
				},
				{
					name:      "two_bearer_elements_json_array",
					line:      `{"headers":{"Authorization":["Bearer q1","Bearer qk2"]}}` + "\n",
					forbidden: []string{"q1", "qk2"},
					wantExact: `{"headers":{"Authorization":["Bearer [REDACTED]","Bearer [REDACTED]"]}}`,
				},
				{
					name:      "escaped_proxy_auth_second_element",
					line:      `{"msg":"{\"headers\":{\"Proxy-Authorization\":[\"Basic x\",\"Bearer qk2\"]}}"}` + "\n",
					forbidden: []string{"Basic x", "qk2"},
					wantExact: `{"msg":"{\"headers\":{\"Proxy-Authorization\":[\"[REDACTED]\",\"Bearer [REDACTED]\"]}}"}`,
				},
				{
					name:      "multiline_json_array_single_element",
					line:      "{\"headers\":{\"Authorization\":[\n  \"Bearer qk2\"\n]}}\n",
					forbidden: []string{"qk2"},
					wantExact: "{\"headers\":{\"Authorization\":[\n  \"Bearer [REDACTED]\"\n]}}",
				},
				{
					name:      "multiline_json_array_multi_element_separate_lines",
					line:      "{\"headers\":{\"Authorization\":[\n  \"other\",\n  \"Bearer qk2\"\n]}}\n",
					forbidden: []string{"qk2"},
					wantExact: "{\"headers\":{\"Authorization\":[\n  \"other\",\n  \"Bearer [REDACTED]\"\n]}}",
				},
				{
					name:      "multiline_json_array_multi_element_same_line",
					line:      "{\"headers\":{\"Authorization\":[\n  \"other\", \"Bearer qk2\"\n]}}\n",
					forbidden: []string{"qk2"},
					wantExact: "{\"headers\":{\"Authorization\":[\n  \"other\", \"Bearer [REDACTED]\"\n]}}",
				},
				{
					name:      "non_auth_json_array_short_token_preserved",
					line:      `{"other":["not_auth","Bearer qk2"]}` + "\n",
					wantExact: `{"other":["not_auth","Bearer qk2"]}`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
					for _, step := range diagParityChunkSteps(len(tc.line), []int{2, 5, 13, 17}) {
						var buf BoundedDiagBuffer
						writeDiagBoundaryChunks(t, &buf, tc.line, step)
						if got := buf.String(); got != direct {
							t.Fatalf("%s extra step=%d mismatch:\ngot:\n%s\nwant:\n%s", tc.name, step, got, direct)
						}
					}
				})
			}

			t.Run("bounded_large_array_zero_alloc_prefix_and_redaction", func(t *testing.T) {
				elems50 := strings.Repeat(`"other",`, 50)
				prefix50 := `{"headers":{"Authorization":[` + elems50 + `"`
				if !isHTTPAuthHeaderPrefixBeforeBearer(prefix50) {
					t.Fatalf("isHTTPAuthHeaderPrefixBeforeBearer(50 elems) = false, want true")
				}
				if allocs := testing.AllocsPerRun(20, func() { _ = isHTTPAuthHeaderPrefixBeforeBearer(prefix50) }); allocs != 0 {
					t.Fatalf("isHTTPAuthHeaderPrefixBeforeBearer(50 elems) allocs=%v, want 0", allocs)
				}
				line50 := prefix50 + `Bearer qk50"]}}` + "\n"
				assertParity(t, "50_element_array", line50, nil, []string{"qk50"}, []string{`"Bearer [REDACTED]"`}, prefix50+`Bearer [REDACTED]"]}}`)

				// Adversarial 2,000-element short Bearer array triggers bounded lookback cleanly with 0 allocs in prefix check.
				longArr := `{"headers":{"Authorization":[` + strings.Repeat(`"Bearer q",`, 2000) + `"end"]}}`
				longPrefix := `{"headers":{"Authorization":[` + strings.Repeat(`"other",`, 2000) + `"`
				if allocs := testing.AllocsPerRun(10, func() { _ = isHTTPAuthHeaderPrefixBeforeBearer(longPrefix) }); allocs != 0 {
					t.Fatalf("isHTTPAuthHeaderPrefixBeforeBearer(2000 elems) allocs=%v, want 0", allocs)
				}
				gotLong := applyDiagRedactionSpans(longArr, collectBearerTokenSpans(longArr))
				if !strings.Contains(gotLong, `"Bearer [REDACTED]"`) || !strings.Contains(gotLong, `"end"`) {
					t.Fatalf("unexpected 2000-element array redaction tail: %q", gotLong[max(0, len(gotLong)-120):])
				}
			})

			t.Run("overflow_materialized_second_array_element", func(t *testing.T) {
				mlHead := "ML_ARR_OV_" + strings.Repeat("H", 200)
				mlTail := "ML_ARR_TAIL_" + strings.Repeat("T", 40)
				mlBig := mlHead + "\n" + mlTail
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlBig)
				padLine := "pad_" + strings.Repeat("p", 500) + "\n"
				ovCont := mlTail + ` {"headers":{"Authorization":["other","Bearer qk_ov"]}}` + "\n"
				targetBefore := collectorMaxDiagBytes - len(mlHead) - 1 - len(ovCont)/2
				for buf.retained.Len()+len(padLine) <= targetBefore {
					if _, err := buf.Write([]byte(padLine)); err != nil {
						t.Fatalf("pad write failed: %v", err)
					}
				}
				if _, err := buf.Write([]byte(mlHead + "\n" + ovCont)); err != nil {
					t.Fatalf("overflow write failed: %v", err)
				}
				got := buf.String()
				if strings.Contains(got, "qk_ov") || !strings.Contains(got, "Bearer [REDACTED]") {
					t.Fatalf("overflow array element leaked or missing redaction in tail: %q", got[max(0, len(got)-140):])
				}
			})
		})

		t.Run("logfmt_malformed_tokens_unclosed_prefix_and_structured_commas", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "unquoted_backslash_password",
					line:      `level=info password=dom\sec197 component=bq` + "\n",
					forbidden: []string{`dom\sec197`},
					wantExact: `level=info password=[REDACTED] component=bq`,
				},
				{
					name:      "unquoted_backslash_after_cred_file",
					line:      `level=info credentials_file=sa.json password=dom\sec197 component=bq` + "\n",
					forbidden: []string{"sa.json", `dom\sec197`},
					wantExact: `level=info credentials_file=[REDACTED] password=[REDACTED] component=bq`,
				},
				{
					name:      "unquoted_braces_client_secret",
					line:      `level=info client_secret={raw_cs_197} component=bq` + "\n",
					forbidden: []string{"raw_cs_197"},
					wantExact: `level=info client_secret=[REDACTED] component=bq`,
				},
				{
					name:      "unquoted_quote_api_key",
					line:      `level=info api_key=key"quoted197 component=bq` + "\n",
					forbidden: []string{"quoted197"},
					wantExact: `level=info api_key=[REDACTED] component=bq`,
				},
				{
					name:      "malformed_json_value_before_password",
					line:      `level=info err={"msg":"bad"} password=pw_after_json_197 component=bq` + "\n",
					forbidden: []string{"pw_after_json_197"},
					wantExact: `level=info err={"msg":"bad"} password=[REDACTED] component=bq`,
				},
				{
					name:      "malformed_backslash_msg_before_password",
					line:      `level=info msg=a\b password=pw_after_bs_197 component=bq` + "\n",
					forbidden: []string{"pw_after_bs_197"},
					wantExact: `level=info msg=a\b password=[REDACTED] component=bq`,
				},
				{
					name:      "malformed_token_after_safe_cred_status_before_pem",
					line:      `level=error msg="failed to refresh application default credentials" b=x\y extra="sample.pem"` + "\n",
					forbidden: []string{`x\y`, "sample.pem"},
					wantExact: `level=error msg="failed to refresh application default credentials" b=[REDACTED] extra="[REDACTED]"`,
				},
				{
					name:      "closed_quoted_password_followed_by_comma_not_kv",
					line:      `level=info password="pw_quoted_197",not_kv` + "\n",
					forbidden: []string{"pw_quoted_197"},
					wantExact: `level=info password="[REDACTED]",not_kv`,
				},
				{
					name:      "closed_quoted_password_followed_by_trailing_word",
					line:      `level=info password="pw_quoted_junk"trailing` + "\n",
					forbidden: []string{"pw_quoted_junk"},
					wantExact: `level=info password="[REDACTED]"trailing`,
				},
				{
					name:      "unclosed_quote_unsafe_ext_prefix_before_open",
					line:      `level=error msg="credentials: open /sec/k-unclosed.json" extra="secret.pem open /sec/k2.json` + "\n",
					forbidden: []string{"/sec/k-unclosed.json", "secret.pem", "/sec/k2.json"},
				},
				{
					name:      "structured_set_cookie_comma_no_split",
					line:      `level=info set-cookie=Path=/,sid=secret_197 component=bq` + "\n",
					forbidden: []string{"secret_197"},
					wantExact: `level=info set-cookie=[REDACTED] component=bq`,
				},
				{
					name:      "structured_cookie_sub_assignments_no_split",
					line:      `level=info cookie=a=secret1,b=secret2 component=bq` + "\n",
					forbidden: []string{"secret1", "secret2"},
					wantExact: `level=info cookie=[REDACTED] component=bq`,
				},
				{
					name:      "structured_authorization_sigv4_comma_no_split",
					line:      `level=info authorization=AWS4-HMAC-SHA256,Signature=deadbeef component=bq` + "\n",
					forbidden: []string{"deadbeef"},
					wantExact: `level=info authorization=[REDACTED] component=bq`,
				},
				{
					name:      "custom_secret_eq_before_comma_no_split",
					line:      `level=info custom_secret=k1=v1,k2=v2 component=bq` + "\n",
					forbidden: []string{"v1", "v2"},
					wantExact: `level=info custom_secret=[REDACTED] component=bq`,
				},
				{
					name:      "hint_eq_with_non_logfmt_credentials_json_prose_preserved",
					line:      `level=error hint="a=b" failed while loading credentials: invalid json` + "\n",
					wantExact: `level=error hint="a=b" failed while loading credentials: invalid json`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("logger_intermediate_ext_and_rejected_suffixes_redacted", func(t *testing.T) {
			t.Parallel()
			for _, bad := range []string{
				"service-account.json.log",
				"collector.bq.gz",
				"collector.bq.bak_1",
				"service-account.bak",
				"service-account.tmp",
			} {
				if isSafeLogfmtLoggerIdentifier("logger", bad) {
					t.Fatalf("isSafeLogfmtLoggerIdentifier(%q) = true, want false", bad)
				}
				if !isUnsafeLogfmtSiblingValue("logger", bad) {
					t.Fatalf("isUnsafeLogfmtSiblingValue(logger, %q) = false, want true", bad)
				}
			}
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "logger_service_account_json_log",
					line:      `level=error msg="credentials: open /sec/k3c.json: permission denied" logger=service-account.json.log component=bq` + "\n",
					forbidden: []string{"service-account.json.log", "/sec/k3c.json"},
					wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
				},
				{
					name:      "logger_collector_bq_gz_and_bak_1",
					line:      `level=error msg="credentials: open /sec/k3d.json: permission denied" logger=collector.bq.gz component=bq` + "\n" + `level=error msg="credentials: open /sec/k3e.json: permission denied" logger=collector.bq.bak_1 component=bq` + "\n",
					forbidden: []string{"collector.bq.gz", "collector.bq.bak_1", "/sec/k3d.json", "/sec/k3e.json"},
					wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq` + "\n" + `level=error msg="credentials: open [REDACTED]: permission denied" logger=[REDACTED] component=bq`,
				},
				{
					name:      "clean_loggers_preserved",
					line:      `level=error msg="credentials: open /sec/k3f.json: permission denied" logger=collector.bq.log component=bq` + "\n" + `level=error msg="credentials: open /sec/k3g.json: permission denied" logger=v1.2.collector component=bq` + "\n",
					forbidden: []string{"/sec/k3f.json", "/sec/k3g.json"},
					wantExact: `level=error msg="credentials: open [REDACTED]: permission denied" logger=collector.bq.log component=bq` + "\n" + `level=error msg="credentials: open [REDACTED]: permission denied" logger=v1.2.collector component=bq`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("standalone_logfmt_before_trailing_json_object", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "colon_space_trailing_json",
					line:      `level=info password=pw_197 detail: {"ok":1}` + "\n",
					forbidden: []string{"pw_197"},
					wantExact: `level=info password=[REDACTED] detail: {"ok":1}`,
				},
				{
					name:      "space_trailing_json",
					line:      `level=info password=pw_197 {"ok":1}` + "\n",
					forbidden: []string{"pw_197"},
					wantExact: `level=info password=[REDACTED] {"ok":1}`,
				},
				{
					name:      "standalone_prefix_and_json_secret",
					line:      `level=info password=pw_197 detail: {"client_secret":"cs_197"}` + "\n",
					forbidden: []string{"pw_197", "cs_197"},
					wantExact: `level=info password=[REDACTED] detail: {"client_secret":"[REDACTED]"}`,
				},
				{
					name:      "json_only_with_eq_preserved",
					line:      `{"level":"info","msg":"a=b","k":"v"}` + "\n",
					wantExact: `{"level":"info","msg":"a=b","k":"v"}`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("looks_like_http_header_prefix_after_newline_direct", func(t *testing.T) {
			t.Parallel()
			if !looksLikeHTTPHeaderPrefixAfterNewline("X-Trace-Id: abc") {
				t.Fatalf("expected valid header prefix")
			}
			for _, bad := range []string{"", ": abc", "http://example.com", "1-Header: v", "NoColon"} {
				if looksLikeHTTPHeaderPrefixAfterNewline(bad) {
					t.Fatalf("looksLikeHTTPHeaderPrefixAfterNewline(%q) = true, want false", bad)
				}
			}
		})
	})

	t.Run("10_s2_review_regressions", func(t *testing.T) {
		t.Run("folded_json_array_continuation_multiple_bearer_elements", func(t *testing.T) {
			t.Parallel()
			directLine := `  "Bearer q1", "Bearer qk2"`
			gotSpans := collectFoldedAuthHeaderBearerSpans(directLine)
			if got := applyDiagRedactionSpans(directLine, gotSpans); got != `  "Bearer [REDACTED]", "Bearer [REDACTED]"` {
				t.Fatalf("collectFoldedAuthHeaderBearerSpans(%q) -> %q", directLine, got)
			}
			escLine := `  \"Bearer q1\", \"Bearer qk2\"`
			if got := applyDiagRedactionSpans(escLine, collectFoldedAuthHeaderBearerSpans(escLine)); got != `  \"Bearer [REDACTED]\", \"Bearer [REDACTED]\"` {
				t.Fatalf("collectFoldedAuthHeaderBearerSpans(%q) -> %q", escLine, got)
			}

			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "multiline_two_short_bearer_same_line",
					line:      "{\"headers\":{\"Authorization\":[\n  \"Bearer qk1\", \"Bearer qk2\"\n]}}\n",
					forbidden: []string{"qk1", "qk2"},
					wantExact: "{\"headers\":{\"Authorization\":[\n  \"Bearer [REDACTED]\", \"Bearer [REDACTED]\"\n]}}",
				},
				{
					name:      "multiline_long_then_short_bearer_same_line",
					line:      "{\"headers\":{\"Authorization\":[\n  \"Bearer long_tok_1234\", \"Bearer qk2\"\n]}}\n",
					forbidden: []string{"long_tok_1234", "qk2"},
					wantExact: "{\"headers\":{\"Authorization\":[\n  \"Bearer [REDACTED]\", \"Bearer [REDACTED]\"\n]}}",
				},
				{
					name:      "multiline_three_elements_short_bearer_same_line",
					line:      "{\"headers\":{\"Proxy-Authorization\":[\n  \"Bearer q1\", \"other\", \"Bearer qk3\"\n]}}\n",
					forbidden: []string{"q1", "qk3"},
					wantExact: "{\"headers\":{\"Proxy-Authorization\":[\n  \"Bearer [REDACTED]\", \"other\", \"Bearer [REDACTED]\"\n]}}",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					direct := assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
					for _, step := range diagParityChunkSteps(len(tc.line), []int{2, 5, 13, 17}) {
						var buf BoundedDiagBuffer
						writeDiagBoundaryChunks(t, &buf, tc.line, step)
						if got := buf.String(); got != direct {
							t.Fatalf("%s step=%d mismatch:\ngot:\n%s\nwant:\n%s", tc.name, step, got, direct)
						}
					}
				})
			}
		})

		t.Run("cred_context_logfmt_prefix_before_trailing_json_object", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "trailing_json_carries_credentials_context",
					line:      `level=info password=pw_197 detail: {"msg":"credentials: failed to load"}` + "\n",
					forbidden: []string{"pw_197"},
					wantExact: `level=info password=[REDACTED] detail: {"msg":"credentials: failed to load"}`,
				},
				{
					name:      "leading_credentials_file_and_password_before_trailing_json",
					line:      `level=info credentials_file=sample.json password=pw_197 detail: {"ok":1}` + "\n",
					forbidden: []string{"sample.json", "pw_197"},
					wantExact: `level=info credentials_file=[REDACTED] password=[REDACTED] detail: {"ok":1}`,
				},
				{
					name:      "extra_pem_and_msg_open_path_preserves_quote_framing_before_detail_json",
					line:      `level=error extra="sample.pem" msg="credentials: open /sec/k1.json: permission denied" detail: {"ok":1}` + "\n",
					forbidden: []string{"sample.pem", "/sec/k1.json"},
					wantExact: `level=error extra="[REDACTED]" msg="credentials: open [REDACTED]: permission denied" detail: {"ok":1}`,
				},
				{
					name:      "unsafe_credentials_colon_label_not_trimmed_fails_closed",
					line:      `level=error extra="sample.pem" msg="credentials: open /sec/k1.json" credentials: {"ok":1}` + "\n",
					forbidden: []string{"sample.pem", "/sec/k1.json"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("malformed_logfmt_unmatched_quote_does_not_swallow_downstream_creds", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "unmatched_quote_12_before_password",
					line:      `level=info 12" password=pw_after_quote_197 component=bq` + "\n",
					forbidden: []string{"pw_after_quote_197"},
					wantExact: `level=info 12" password=[REDACTED] component=bq`,
				},
				{
					name:      "paired_unmatched_quotes_around_password_still_redacted",
					line:      `level=info 12" password=pw_after_quote2_197 34" component=bq` + "\n",
					forbidden: []string{"pw_after_quote2_197"},
					wantExact: `level=info 12" password=[REDACTED] 34" component=bq`,
				},
				{
					name:      "double_quote_trailing_garbage_before_password",
					line:      `level=info msg="ok""trailing password=pw_after_q2_197 component=bq` + "\n",
					forbidden: []string{"pw_after_q2_197"},
					wantExact: `level=info msg="ok""trailing password=[REDACTED] component=bq`,
				},
				{
					name:      "comma_bad_quote_before_password",
					line:      `level=info a="x",bad" password=pw_after_q3_197 component=bq` + "\n",
					forbidden: []string{"pw_after_q3_197"},
					wantExact: `level=info a="x",bad" password=[REDACTED] component=bq`,
				},
				{
					name:      "balanced_json_container_with_spaced_string_before_password",
					line:      `err={"msg":"bad foo"} password=pw_after_json_197 component=bq` + "\n",
					forbidden: []string{"pw_after_json_197"},
					wantExact: `err={"msg":"bad foo"} password=[REDACTED] component=bq`,
				},
				{
					name:      "balanced_json_container_in_credential_key_redacted_whole",
					line:      `level=info client_secret={"k": "v"} component=bq` + "\n",
					forbidden: []string{`"k"`, `"v"`},
					wantExact: `level=info client_secret=[REDACTED] component=bq`,
				},
				{
					name:      "unclosed_brace_before_password_still_redacted",
					line:      `err={unclosed password=pw_after_unclosed_197 component=bq` + "\n",
					forbidden: []string{"pw_after_unclosed_197"},
					wantExact: `err={unclosed password=[REDACTED] component=bq`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("bounded_array_continuation_even_backslash_and_escaped_comma_pending", func(t *testing.T) {
			longContPrefix := `  ` + strings.Repeat(`"other",`, 600) + `"`
			bStart := len(longContPrefix)
			longContFull := longContPrefix + `Bearer q"`
			if isJSONArrayElementsOnlyPrefix(longContFull, 2, bStart) {
				t.Fatalf("expected 600-elem (>4096B) continuation prefix to obey lookback bound")
			}
			if allocs := testing.AllocsPerRun(20, func() {
				_ = isJSONArrayElementsOnlyPrefix(longContFull, 2, bStart)
			}); allocs != 0 {
				t.Fatalf("isJSONArrayElementsOnlyPrefix bounded lookback allocs=%v, want 0", allocs)
			}
			longContLine := "{\"headers\":{\"Authorization\":[\n  " + strings.Repeat(`"other",`, 600) + "\"Bearer qk\"\n]}}\n"
			assertParity(t, "long_continuation_direct_stream_parity", longContLine, nil, nil, []string{`"Bearer qk"`}, "")

			if isJSONArrayElementsOnlyPrefix(`  \\"Bearer q"`, 2, 5) {
				t.Fatalf("expected even-backslash quote prefix to return false")
			}
			if isJSONArrayElementsOnlyPrefix(`  "x",\\"Bearer q"`, 2, 9) {
				t.Fatalf("expected even-backslash quote after comma to return false")
			}

			for _, arrLine := range []string{
				`{"headers":{"Authorization":["other",`,
				`{\"headers\":{\"Authorization\":[\"other\",`,
			} {
				if isPendingExplicitAuthHeaderOnlyLine("", arrLine) {
					t.Fatalf("array opener %q must not arm plain header-only state", arrLine)
				}
				hdrOnly, arrState := detectPendingExplicitAuthHeaderAndArrayState("", arrLine, 1)
				if hdrOnly || !arrState.active {
					t.Fatalf("detectPendingExplicitAuthHeaderAndArrayState(%q) = (hdr=%v, active=%v), want (false, true)", arrLine, hdrOnly, arrState.active)
				}
			}
			escMultiLine := `{\"headers\":{\"Authorization\":[\"other\",` + "\n" + `  \"Bearer qk2\"` + "\n]}}\n"
			assertParity(t, "escaped_quote_comma_split_array", escMultiLine, nil, []string{"qk2"}, nil, `{\"headers\":{\"Authorization\":[\"other\",`+"\n"+`  \"Bearer [REDACTED]\"`+"\n]}}")
		})

		t.Run("escaped_trailing_backslash_array_element_before_bearer", func(t *testing.T) {
			t.Parallel()
			if _, ok := findPrevJSONArrayStringStart(`[\"a\\\\\",`, 9, true, 1, 0); !ok {
				t.Fatalf("expected findPrevJSONArrayStringStart to accept escaped trailing backslash (bsClose=5, valQuoteBS=1)")
			}
			if _, ok := findPrevJSONArrayStringStart(`[\"a\"\",`, 6, true, 1, 0); ok {
				t.Fatalf("expected findPrevJSONArrayStringStart to reject even bsClose=2 when valQuoteBS=1")
			}
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "escaped_single_trailing_backslash",
					line:      `{"msg":"{\"headers\":{\"Authorization\":[\"a\\\\\",\"Bearer qk2\"]}}"}` + "\n",
					forbidden: []string{"qk2"},
					wantExact: `{"msg":"{\"headers\":{\"Authorization\":[\"a\\\\\",\"Bearer [REDACTED]\"]}}"}`,
				},
				{
					name:      "escaped_double_trailing_backslash",
					line:      `{"msg":"{\"headers\":{\"Authorization\":[\"a\\\\\\\\\",\"Bearer qk2\"]}}"}` + "\n",
					forbidden: []string{"qk2"},
					wantExact: `{"msg":"{\"headers\":{\"Authorization\":[\"a\\\\\\\\\",\"Bearer [REDACTED]\"]}}"}`,
				},
				{
					name:      "plain_trailing_backslash",
					line:      `{"headers":{"Authorization":["a\\","Bearer qk2"]}}` + "\n",
					forbidden: []string{"qk2"},
					wantExact: `{"headers":{"Authorization":["a\\","Bearer [REDACTED]"]}}`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})
	})

	t.Run("11_s3_review_regressions", func(t *testing.T) {
		t.Run("folded_auth_header_only_vs_json_array_lookback_parity", func(t *testing.T) {
			t.Parallel()
			b4095A := strings.Repeat("a", 2045)
			b4095B := strings.Repeat("b", 2041)
			b4096B := strings.Repeat("b", 2042)
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "plain_header_colon_does_not_arm_json_array_elements",
					line:      "Authorization:\n  \"other\", \"Bearer qk\"\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: "Authorization:\n  \"other\", \"Bearer qk\"",
				},
				{
					name:      "plain_header_colon_only_redacts_element_zero_not_second_array_element",
					line:      "Authorization:\n  \"Bearer qk1\", \"Bearer qk2\"\n",
					forbidden: []string{"qk1"},
					preserved: []string{`"Bearer qk2"`},
					wantExact: "Authorization:\n  \"Bearer [REDACTED]\", \"Bearer qk2\"",
				},
				{
					name:      "plain_header_colon_redacts_unquoted_and_quoted_folded_bearer",
					line:      "Authorization:\n  Bearer qk1\nProxy-Authorization:\n  \"Bearer qk2\"\n",
					forbidden: []string{"qk1", "qk2"},
					wantExact: "Authorization:\n  Bearer [REDACTED]\nProxy-Authorization:\n  \"Bearer [REDACTED]\"",
				},
				{
					name:      "array_opener_does_not_redact_unquoted_bearer",
					line:      "{\"headers\":{\"Authorization\":[\n  Bearer qk1\n]}}\n",
					preserved: []string{"Bearer qk1"},
					wantExact: "{\"headers\":{\"Authorization\":[\n  Bearer qk1\n]}}",
				},
				{
					name:      "multiline_array_boundary_4095_redacted",
					line:      `{"Authorization":["` + b4095A + `",` + "\n" + `  "` + b4095B + `", "Bearer qk"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{"Authorization":["` + b4095A + `",` + "\n" + `  "` + b4095B + `", "Bearer [REDACTED]"` + "\n]}",
				},
				{
					name:      "multiline_array_boundary_4096_preserved",
					line:      `{"Authorization":["` + b4095A + `",` + "\n" + `  "` + b4096B + `", "Bearer qk"` + "\n]}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `{"Authorization":["` + b4095A + `",` + "\n" + `  "` + b4096B + `", "Bearer qk"` + "\n]}",
				},
				{
					name:      "multiline_array_element_zero_after_4096_bytes_across_lines_preserved",
					line:      `{"Authorization":["` + b4095A + `",` + "\n" + `  "` + strings.Repeat("b", 2048) + `",` + "\n" + `  "Bearer qk"` + "\n]}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `{"Authorization":["` + b4095A + `",` + "\n" + `  "` + strings.Repeat("b", 2048) + `",` + "\n" + `  "Bearer qk"` + "\n]}",
				},
				{
					name:      "array_blank_line_5000_spaces_before_elem0_redacted_before_elem1_preserved",
					line:      "{\"headers\":{\"Authorization\":[\n" + strings.Repeat(" ", 5000) + "\n  \"Bearer qk1\"\n]}}\n{\"headers\":{\"Authorization\":[\n" + strings.Repeat(" ", 5000) + "\n  \"other\", \"Bearer qk2\"\n]}}\n",
					forbidden: []string{"qk1"},
					preserved: []string{`"Bearer qk2"`},
					wantExact: "{\"headers\":{\"Authorization\":[\n" + strings.Repeat(" ", 5000) + "\n  \"Bearer [REDACTED]\"\n]}}\n{\"headers\":{\"Authorization\":[\n" + strings.Repeat(" ", 5000) + "\n  \"other\", \"Bearer qk2\"\n]}}",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})

		t.Run("logfmt_container_and_malformed_sibling_redaction", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				wantExact string
			}{
				{
					name:      "bracket_container_on_non_credential_key",
					line:      "fields=[user=alice password=secret_197] component=bq\n",
					forbidden: []string{"secret_197"},
					wantExact: "fields=[user=alice password=[REDACTED] component=bq",
				},
				{
					name:      "bracket_container_with_comma_on_non_credential_key",
					line:      "fields=[user=alice, password=secret_197] component=bq\n",
					forbidden: []string{"secret_197"},
					wantExact: "fields=[user=alice, password=[REDACTED] component=bq",
				},
				{
					name:      "standalone_malformed_brackets",
					line:      "[user=alice password=secret_197]\n",
					forbidden: []string{"secret_197"},
					wantExact: "[user=alice password=[REDACTED]",
				},
				{
					name:      "standalone_malformed_braces",
					line:      "{user=alice password=secret_197}\n",
					forbidden: []string{"secret_197"},
					wantExact: "{user=alice password=[REDACTED]",
				},
				{
					name:      "malformed_json_then_comma_password",
					line:      `{"ok":1},password=secret_197` + "\n",
					forbidden: []string{"secret_197"},
					wantExact: `{"ok":1},password=[REDACTED]`,
				},
				{
					name:      "json_value_followed_by_password_sibling",
					line:      `err={"msg":"bad foo"} password=pw_after_json_197` + "\n",
					forbidden: []string{"pw_after_json_197"},
					wantExact: `err={"msg":"bad foo"} password=[REDACTED]`,
				},
				{
					name:      "standalone_credential_key_json_container_still_redacted_whole",
					line:      `level=info client_secret={"k": "secret_197"} component=bq` + "\n",
					forbidden: []string{"secret_197"},
					wantExact: `level=info client_secret=[REDACTED] component=bq`,
				},
				{
					name:      "cred_context_non_credential_container_sibling_redacted",
					line:      `msg="default credentials failed" err=[user=alice password=secret_197] component=bq` + "\n",
					forbidden: []string{"secret_197"},
					wantExact: `msg="default credentials failed" err=[REDACTED] password=[REDACTED] component=bq`,
				},
				{
					name:      "cred_context_credential_key_json_container_redacted_whole",
					line:      `msg="default credentials failed" secret={"k": "secret_197"} component=bq` + "\n",
					forbidden: []string{"secret_197"},
					wantExact: `msg="default credentials failed" secret=[REDACTED] component=bq`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, nil, tc.wantExact)
				})
			}
		})

		t.Run("path_op_recognized_errno_linear_time", func(t *testing.T) {
			if !hasPathOpWithRecognizedErrno("credentials: open config.json: permission denied") {
				t.Fatalf("expected hasPathOpWithRecognizedErrno to match recognized errno")
			}
			if !hasPathOpWithRecognizedErrno("open a: open b: permission denied") {
				t.Fatalf("expected nested path op with trailing errno to match")
			}
			if hasPathOpWithRecognizedErrno("credentials: open a: unknown detail") {
				t.Fatalf("expected unrecognized errno to return false")
			}
			if isSafePrimaryCredentialsStatusProse("credentials: open config.json: permission denied") {
				t.Fatalf("expected path op errno prose to be unsafe")
			}
			if !isSafePrimaryCredentialsStatusProse("failed to refresh application default credentials") {
				t.Fatalf("expected plain credentials status prose to stay safe")
			}
			pathOpFloor := 80 * time.Millisecond
			sanFloor := 100 * time.Millisecond
			if runtime.GOOS == "windows" {
				pathOpFloor = 750 * time.Millisecond
				sanFloor = 750 * time.Millisecond
			}
			for _, pat := range []struct {
				name   string
				prefix string
				rep    string
			}{
				{name: "repeated_open_a", prefix: "credentials: ", rep: "open a: "},
				{name: "single_open_repeated_colons", prefix: "open ", rep: "a: "},
			} {
				small := pat.prefix + strings.Repeat(pat.rep, 500)
				large := pat.prefix + strings.Repeat(pat.rep, 4000)
				_ = hasPathOpWithRecognizedErrno(small)
				durSmall := minDurationOf(3, func() {
					for range 4 {
						if hasPathOpWithRecognizedErrno(small) {
							t.Fatalf("%s(small) unexpectedly matched", pat.name)
						}
					}
				})
				durLarge := minDurationOf(3, func() {
					for range 4 {
						if hasPathOpWithRecognizedErrno(large) {
							t.Fatalf("%s(large) unexpectedly matched", pat.name)
						}
					}
				})
				t.Logf("%s: 4x(500)=%v 4x(4000)=%v", pat.name, durSmall, durLarge)
				maxLinear := max(pathOpFloor, 24*durSmall)
				if durLarge > maxLinear || durLarge > 2*time.Second {
					t.Fatalf("%s 8x linear bound exceeded: 4x(500)=%v 4x(4000)=%v (max=%v)", pat.name, durSmall, durLarge, maxLinear)
				}
			}
			smallPayload := `msg="credentials: ` + strings.Repeat("open a: ", 500) + "\"\n"
			fullPayload := `msg="credentials: ` + strings.Repeat("open a: ", 4000) + "\"\n"
			_ = sanitizeCollectorDiagnosticsWithExporterID(smallPayload, nil, nil)
			var gotSmall, got string
			durSmallSan := minDurationOf(3, func() {
				gotSmall = sanitizeCollectorDiagnosticsWithExporterID(smallPayload, nil, nil)
			})
			durSan := minDurationOf(3, func() {
				got = sanitizeCollectorDiagnosticsWithExporterID(fullPayload, nil, nil)
			})
			t.Logf("sanitizeCollectorDiagnosticsWithExporterID repeated open a: 500=%v (len=%d) 4000=%v (len=%d)", durSmallSan, len(gotSmall), durSan, len(got))
			maxSanLinear := max(sanFloor, 24*durSmallSan)
			if durSan > maxSanLinear || durSan > 4*time.Second {
				t.Fatalf("sanitizeCollectorDiagnosticsWithExporterID exceeded linear bound: 500=%v 4000=%v (max=%v)", durSmallSan, durSan, maxSanLinear)
			}
		})
	})

	t.Run("12_s4_review_regressions", func(t *testing.T) {
		t.Run("scanLogfmtUnquotedFieldEnd_comma_heavy_linear_time", func(t *testing.T) {
			assertParity(t, "comma_before_eq_splits", "level=info password=sec_val,a=1\n", nil, []string{"sec_val"}, nil, "level=info password=[REDACTED],a=1")
			assertParity(t, "eq_before_comma_keeps_whole_cred_token", "level=info password=k=sec_v_197,a=1\n", nil, []string{"sec_v_197", "a=1"}, nil, "level=info password=[REDACTED]")

			smallIn := "password=" + strings.Repeat("a,", 4000)
			largeIn := "password=" + strings.Repeat("a,", 32000)
			if vEnd, nextIdx, _ := scanLogfmtUnquotedFieldEnd(smallIn, "password", len("password="), false); vEnd == 0 || nextIdx == 0 {
				t.Fatalf("unexpected zero scan result for small input")
			}
			if vEnd, nextIdx, _ := scanLogfmtUnquotedFieldEnd(largeIn, "password", len("password="), false); vEnd == 0 || nextIdx == 0 {
				t.Fatalf("unexpected zero scan result for large input")
			}
			durSmall := minDuration(func() {
				for range 4 {
					_, _, _ = scanLogfmtUnquotedFieldEnd(smallIn, "password", len("password="), false)
				}
			})
			durLarge := minDuration(func() {
				for range 4 {
					_, _, _ = scanLogfmtUnquotedFieldEnd(largeIn, "password", len("password="), false)
				}
			})
			t.Logf("scanLogfmtUnquotedFieldEnd comma-heavy (min-of-5): 4x(4k)=%v 4x(32k)=%v", durSmall, durLarge)
			maxLinear := max(80*time.Millisecond, 24*durSmall)
			if durLarge > maxLinear || durLarge > 1*time.Second {
				t.Fatalf("scanLogfmtUnquotedFieldEnd exceeded linear bound: 4k=%v 32k=%v (max=%v)", durSmall, durLarge, maxLinear)
			}

			heavy50k := "level=info password=" + strings.Repeat("a,", 50000) + "a\n"
			out50k := sanitizeCollectorDiagnosticsWithExporterID(heavy50k, nil, nil)
			if strings.TrimSpace(out50k) != "level=info password=[REDACTED]" {
				t.Fatalf("unexpected 50k comma output: %q", out50k)
			}
			durFull := minDuration(func() {
				_ = sanitizeCollectorDiagnosticsWithExporterID(heavy50k, nil, nil)
			})
			t.Logf("sanitizeCollectorDiagnosticsWithExporterID 50k commas (min-of-5): %v len=%d", durFull, len(out50k))
			if durFull > 2*time.Second {
				t.Fatalf("50k comma full sanitize exceeded linear bound: %v", durFull)
			}
		})

		t.Run("hasPathOpWithRecognizedErrno_action_prefix_linear_time", func(t *testing.T) {
			if !hasPathOpWithRecognizedErrno("failed to open identity: permission denied") {
				t.Fatalf("expected failed to open identity with errno to still match")
			}
			smallAction := "credentials: open failed to load: " + strings.Repeat("permission denied: ", 500)
			largeAction := "credentials: open failed to load: " + strings.Repeat("permission denied: ", 4000)
			if hasPathOpWithRecognizedErrno(smallAction) {
				t.Fatalf("expected action-prefix window to short-circuit false for small input")
			}
			if hasPathOpWithRecognizedErrno(largeAction) {
				t.Fatalf("expected action-prefix window to short-circuit false for large input")
			}
			durSmall := minDuration(func() {
				for range 2 {
					_ = hasPathOpWithRecognizedErrno(smallAction)
				}
			})
			durLarge := minDuration(func() {
				for range 2 {
					_ = hasPathOpWithRecognizedErrno(largeAction)
				}
			})
			t.Logf("hasPathOpWithRecognizedErrno action prefix (min-of-5): 2x(500)=%v 2x(4000)=%v", durSmall, durLarge)
			maxLinear := max(150*time.Millisecond, 24*durSmall)
			if durLarge > maxLinear || durLarge > 3*time.Second {
				t.Fatalf("hasPathOpWithRecognizedErrno action-prefix exceeded linear bound: 500=%v 4000=%v (max=%v)", durSmall, durLarge, maxLinear)
			}

			minAllocs := func(s string) float64 {
				var best float64
				for trial := range 6 {
					a := testing.AllocsPerRun(1, func() { _ = hasPathOpWithRecognizedErrno(s) })
					if trial == 0 || a < best {
						best = a
					}
				}
				return best
			}
			allocSmall := minAllocs(smallAction)
			allocLarge := minAllocs(largeAction)
			t.Logf("hasPathOpWithRecognizedErrno allocs: 500=%.1f 4000=%.1f", allocSmall, allocLarge)
			// Under -race, sync.Pool.Put randomly drops pooled regexp matcher state (NFA machine /
			// backtracker bitState, 25%), adding O(1) refill allocations across reDiagPathOpPrefix
			// and reCredProseActionPrefix (via findFirstRecognizedErrnoColon). Keep the strict
			// 32-alloc floor in non-race runs while using a 128-alloc floor under -race to
			// absorb multiple O(1) pool misses; a missing action-prefix short-circuit still
			// allocates O(N) objects on 4000.
			allocFloor := 32.0
			if raceDetectorEnabled {
				allocFloor = 128.0
			}
			if allocLarge > max(allocFloor, 4*allocSmall) {
				t.Fatalf("unexpected non-linear allocs on action-prefix input: 500=%.1f 4000=%.1f (floor=%.1f)", allocSmall, allocLarge, allocFloor)
			}

			smallPayload := `msg="` + smallAction + "\"\n"
			largePayload := `msg="` + largeAction + "\"\n"
			_ = sanitizeCollectorDiagnosticsWithExporterID(smallPayload, nil, nil)
			_ = sanitizeCollectorDiagnosticsWithExporterID(largePayload, nil, nil)
			durSanSmall := minDuration(func() {
				_ = sanitizeCollectorDiagnosticsWithExporterID(smallPayload, nil, nil)
			})
			durSanLarge := minDuration(func() {
				_ = sanitizeCollectorDiagnosticsWithExporterID(largePayload, nil, nil)
			})
			t.Logf("sanitizeCollectorDiagnosticsWithExporterID action prefix (min-of-5): 500=%v 4000=%v", durSanSmall, durSanLarge)
			maxSan := max(200*time.Millisecond, 24*durSanSmall)
			if durSanLarge > maxSan || durSanLarge > 4*time.Second {
				t.Fatalf("full sanitize action-prefix exceeded linear bound: 500=%v 4000=%v (max=%v)", durSanSmall, durSanLarge, maxSan)
			}
		})

		t.Run("container_fail_budget_rejected_containers_linear_time", func(t *testing.T) {
			assertParity(t, "rejected_container_still_redacts_trailing_secret", "level=info secret=[ a ]x password=tok_197 component=bq\n", nil, []string{"tok_197"}, nil, "level=info secret=[REDACTED] a ]x password=[REDACTED] component=bq")

			const (
				smallN = 400
				largeN = 3200
			)
			smallLine := strings.Repeat("secret=[ a ", smallN) + strings.Repeat("]x ", smallN) + "\n"
			largeLine := strings.Repeat("secret=[ a ", largeN) + strings.Repeat("]x ", largeN) + "\n"
			outSmall := sanitizeCollectorDiagnosticsWithExporterID(smallLine, nil, nil)
			outLarge := sanitizeCollectorDiagnosticsWithExporterID(largeLine, nil, nil)
			if gotSmall, gotLarge := strings.Count(outSmall, "secret=[REDACTED]"), strings.Count(outLarge, "secret=[REDACTED]"); gotSmall != smallN || gotLarge != largeN {
				t.Fatalf("unexpected rejected-container redaction count: small=%d (want %d) large=%d (want %d)", gotSmall, smallN, gotLarge, largeN)
			}
			durSmall := minDuration(func() {
				_ = sanitizeCollectorDiagnosticsWithExporterID(smallLine, nil, nil)
			})
			durLarge := minDuration(func() {
				_ = sanitizeCollectorDiagnosticsWithExporterID(largeLine, nil, nil)
			})
			t.Logf("rejected containers scaling (min-of-5): %d=%v %d=%v", smallN, durSmall, largeN, durLarge)
			maxLinear := max(100*time.Millisecond, 24*durSmall)
			if durLarge > maxLinear || durLarge > 2*time.Second {
				t.Fatalf("rejected container scan exceeded linear bound: %d=%v %d=%v (max=%v)", smallN, durSmall, largeN, durLarge, maxLinear)
			}
		})

		t.Run("container_fail_budget_rejected_containers_brace_linear_time", func(t *testing.T) {
			const (
				smallN = 400
				largeN = 3200
			)
			// Exhaust containerFailBudget with two 2048-byte rejected bracket containers so
			// the last ']' sits in the prefix, then follow with repeated '{' containers
			// before a trailing '}' to pin '}' tracking in lastCloseDelimIdx and linear scaling.
			debit4096 := "secret=[ " + strings.Repeat("a", 2044) + " ]x " + "secret=[ " + strings.Repeat("a", 2044) + " ]x "
			smallBrace := debit4096 + strings.Repeat("secret={ a ", smallN) + "} \n"
			largeBrace := debit4096 + strings.Repeat("secret={ a ", largeN) + "} \n"
			outSmallBrace := sanitizeCollectorDiagnosticsWithExporterID(smallBrace, nil, nil)
			outLargeBrace := sanitizeCollectorDiagnosticsWithExporterID(largeBrace, nil, nil)
			if gotSmall, gotLarge := strings.Count(outSmallBrace, "secret=[REDACTED]"), strings.Count(outLargeBrace, "secret=[REDACTED]"); gotSmall != smallN+2 || gotLarge != largeN+2 {
				t.Fatalf("unexpected brace rejected-container redaction count: small=%d (want %d) large=%d (want %d)", gotSmall, smallN+2, gotLarge, largeN+2)
			}
			durSmallBrace := minDuration(func() {
				_ = sanitizeCollectorDiagnosticsWithExporterID(smallBrace, nil, nil)
			})
			durLargeBrace := minDuration(func() {
				_ = sanitizeCollectorDiagnosticsWithExporterID(largeBrace, nil, nil)
			})
			t.Logf("brace rejected containers scaling (min-of-5): %d=%v %d=%v", smallN, durSmallBrace, largeN, durLargeBrace)
			maxLinearBrace := max(100*time.Millisecond, 24*durSmallBrace)
			if durLargeBrace > maxLinearBrace || durLargeBrace > 2*time.Second {
				t.Fatalf("brace rejected container scan exceeded linear bound: %d=%v %d=%v (max=%v)", smallN, durSmallBrace, largeN, durLargeBrace, maxLinearBrace)
			}
		})

		t.Run("container_fail_budget_last_close_delim_scan_once_per_line", func(t *testing.T) {
			makeRejected := func(containerLen int) string {
				return "secret=[ " + strings.Repeat("a", containerLen-4) + " ]x "
			}
			debit4095 := makeRejected(2048) + makeRejected(2047)
			debit4096 := makeRejected(2048) + makeRejected(2048)

			for _, tc := range []struct {
				name       string
				line       string
				wantScans  int64
				wantActive bool
				wantSpans  int
			}{
				{
					name:       "budget_remaining_skips_close_delim_scan",
					line:       debit4095 + "password=[ SECRETPARTA SECRETPARTB",
					wantScans:  0,
					wantActive: true,
					wantSpans:  3,
				},
				{
					name:       "exhausted_bracket_candidates_scan_once",
					line:       strings.Repeat("secret=[ a ", 400) + strings.Repeat("]x ", 400),
					wantScans:  1,
					wantActive: false,
					wantSpans:  400,
				},
				{
					name:       "exhausted_brace_candidates_scan_once",
					line:       debit4096 + strings.Repeat("secret={ a ", 400) + "} ",
					wantScans:  1,
					wantActive: false,
					wantSpans:  402,
				},
				{
					name:       "exhausted_trailing_unclosed_scans_once",
					line:       debit4096 + "password=[ SECRETPARTA SECRETPARTB",
					wantScans:  1,
					wantActive: true,
					wantSpans:  3,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					// do not call t.Parallel(): mutates package-global testLogfmtCloseDelimScanHook
					var scans, scannedBytes atomic.Int64
					prevHook := testLogfmtCloseDelimScanHook
					testLogfmtCloseDelimScanHook = func(n int) {
						scans.Add(1)
						scannedBytes.Add(int64(n))
					}
					t.Cleanup(func() { testLogfmtCloseDelimScanHook = prevHook })

					_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(tc.line, 0, true, nil, true)
					if exitSt.active != tc.wantActive {
						t.Fatalf("%s: exitSt.active = %v (exitSt=%+v), want %v", tc.name, exitSt.active, exitSt, tc.wantActive)
					}
					if len(spans) != tc.wantSpans {
						t.Fatalf("%s: got %d spans, want %d", tc.name, len(spans), tc.wantSpans)
					}
					if gotScans := scans.Load(); gotScans != tc.wantScans {
						t.Fatalf("%s: lastCloseDelimIdx scan count = %d, want %d", tc.name, gotScans, tc.wantScans)
					}
					wantBytes := tc.wantScans * int64(len(tc.line))
					if gotBytes := scannedBytes.Load(); gotBytes != wantBytes {
						t.Fatalf("%s: lastCloseDelimIdx scanned bytes = %d, want %d", tc.name, gotBytes, wantBytes)
					}
				})
			}

			t.Run("multiline_sanitizer_scans_constant_per_line_regardless_of_candidates", func(t *testing.T) {
				// do not call t.Parallel(): mutates package-global testLogfmtCloseDelimScanHook
				runMultiline := func(n int) (map[int]int64, int, int) {
					line1 := strings.Repeat("secret=[ a ", n) + strings.Repeat("]x ", n)
					line2 := debit4096 + strings.Repeat("secret={ a ", n) + "} "
					if len(line1) == len(line2) {
						t.Fatalf("n=%d: test setup requires distinct line lengths, got %d", n, len(line1))
					}
					scansByLen := make(map[int]int64, 2)
					prevHook := testLogfmtCloseDelimScanHook
					testLogfmtCloseDelimScanHook = func(lineLen int) {
						scansByLen[lineLen]++
					}
					defer func() { testLogfmtCloseDelimScanHook = prevHook }()

					got := sanitizeCollectorDiagnosticsWithExporterID(line1+"\n"+line2+"\n", nil, nil)
					wantSecrets := 2*n + 2
					if count := strings.Count(got, "secret=[REDACTED]"); count != wantSecrets {
						t.Fatalf("n=%d: multiline sanitized secret count = %d, want %d", n, count, wantSecrets)
					}
					return scansByLen, len(line1), len(line2)
				}
				scans400, len1_400, len2_400 := runMultiline(400)
				scans800, len1_800, len2_800 := runMultiline(800)
				if len(scans400) != 2 || len(scans800) != 2 {
					t.Fatalf("unexpected distinct scanned line lengths: n=400 %v, n=800 %v", scans400, scans800)
				}
				if scans400[len1_400] != scans400[len2_400] {
					t.Fatalf("per-line scan count skewed across equivalent lines: line1 (len=%d) got %d, line2 (len=%d) got %d",
						len1_400, scans400[len1_400], len2_400, scans400[len2_400])
				}
				// Each line currently runs 2 sanitizer passes (because credential spans touch
				// '['/'{' opens), with each pass scanning lastCloseDelimIdx at most once.
				// Allowing up to 4 per line leaves slack for a harmless extra sanitizer pass
				// while pinning per-line O(1) invariance as candidate counts double.
				for _, lineCheck := range []struct {
					label          string
					c400, c800     int64
					len400, len800 int
				}{
					{label: "line1_bracket", c400: scans400[len1_400], c800: scans800[len1_800], len400: len1_400, len800: len1_800},
					{label: "line2_brace", c400: scans400[len2_400], c800: scans800[len2_800], len400: len2_400, len800: len2_800},
				} {
					if lineCheck.c400 < 1 || lineCheck.c400 > 4 {
						t.Fatalf("%s (len=%d): lastCloseDelimIdx scan count = %d, want in [1, 4]", lineCheck.label, lineCheck.len400, lineCheck.c400)
					}
					if lineCheck.c800 != lineCheck.c400 {
						t.Fatalf("%s: lastCloseDelimIdx scan count grew with candidates: n=400 (len=%d) got %d, n=800 (len=%d) got %d",
							lineCheck.label, lineCheck.len400, lineCheck.c400, lineCheck.len800, lineCheck.c800)
					}
				}
			})
		})

		t.Run("container_fail_budget_short_found_then_rejected_debit", func(t *testing.T) {
			// Each rejected bracket container fits within maxContainerLookahead (4096) and the
			// remaining containerFailBudget so findBalancedLogfmtContainerEndWithState returns
			// ok=true before tryBalancedContainer rejects the non-delimiter trailing 'x'.
			//
			// A probe with a later quoted closing delimiter (ok="]" or ok="}") sits before
			// lastCloseDelimIdx, so it directly observes whether containerFailBudget hit 0:
			// any remaining budget (>0) enters stepDiagCredContainerLineWithMasks, skips the
			// quoted delimiter, and sets exitSt.active=true, while an exhausted budget (0)
			// falls back to single-token scanning (exitSt.active=false). Bare trailing
			// unclosed containers with no later ']' or '}' fail closed even at budget 0.
			makeRejected := func(key, sep string, containerLen int) string {
				if sep == "" {
					return key + "=[" + strings.Repeat("a", containerLen-2) + "]x "
				}
				return key + "=[" + sep + strings.Repeat("a", containerLen-2-2*len(sep)) + sep + "]x "
			}
			const (
				probeQuotedBracket = `token=[ a ok="]"`
				probeQuotedBrace   = `token=[ a ok="}"`
			)

			for _, tc := range []struct {
				name       string
				line       string
				wantActive bool
			}{
				{
					// 2 * 2048 == 4096: first container debits 4096 -> 2048; second hits the
					// exact-equality clamp (containerFailBudget == end - valStart -> 0).
					name:       "space_exact_4096_exhausts_budget",
					line:       makeRejected("secret", " ", 2048) + makeRejected("secret", " ", 2048) + probeQuotedBracket,
					wantActive: false,
				},
				{
					// Same exact-4096 exhaustion with a quoted '}' probe, pinning '}' tracking
					// in lastCloseDelimIdx alongside ']'.
					name:       "space_exact_4096_quoted_brace_exhausts_budget",
					line:       makeRejected("secret", " ", 2048) + makeRejected("secret", " ", 2048) + probeQuotedBrace,
					wantActive: false,
				},
				{
					// 2048 + 2047 == 4095: 1 byte of budget remains after two <4096 rejected containers.
					name:       "space_4095_leaves_budget",
					line:       makeRejected("secret", " ", 2048) + makeRejected("secret", " ", 2047) + probeQuotedBracket,
					wantActive: true,
				},
				{
					// Tab-delimited rejected containers debit and clamp identically.
					name:       "tab_exact_4096_exhausts_budget",
					line:       makeRejected("secret", "\t", 2048) + makeRejected("secret", "\t", 2048) + probeQuotedBracket,
					wantActive: false,
				},
				{
					// Mid-line CR-delimited rejected containers debit and clamp identically.
					name:       "cr_exact_4096_exhausts_budget",
					line:       makeRejected("secret", "\r", 2048) + makeRejected("secret", "\r", 2048) + probeQuotedBracket,
					wantActive: false,
				},
				{
					// Comma-delimited rejected containers debit and clamp identically.
					name:       "comma_exact_4096_exhausts_budget",
					line:       makeRejected("jwt", ",", 2048) + makeRejected("jwt", ",", 2048) + probeQuotedBracket,
					wantActive: false,
				},
				{
					// 2048 + 2047 == 4095: 1 byte of budget remains for comma-delimited containers.
					name:       "comma_4095_leaves_budget",
					line:       makeRejected("jwt", ",", 2048) + makeRejected("jwt", ",", 2047) + probeQuotedBracket,
					wantActive: true,
				},
				{
					// Compact containers without whitespace or comma must not debit containerFailBudget;
					// pairing with a 4095-byte spaced container catches even a 1-byte compact debit.
					name:       "compact_plus_4095_preserves_budget",
					line:       makeRejected("secret", "", 2048) + makeRejected("secret", " ", 4095) + probeQuotedBracket,
					wantActive: true,
				},
				{
					// A bare trailing unclosed container with no later ']' or '}' fails closed
					// even after exact-4096 budget exhaustion.
					name:       "bare_trailing_unclosed_4096_fails_closed",
					line:       makeRejected("secret", " ", 2048) + makeRejected("secret", " ", 2048) + "token=[ a",
					wantActive: true,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(tc.line, 0, true, nil, true)
					if exitSt.active != tc.wantActive {
						t.Fatalf("%s: exitSt.active = %v (exitSt=%+v), want %v", tc.name, exitSt.active, exitSt, tc.wantActive)
					}
					if len(spans) != 3 {
						t.Fatalf("%s: got %d credential spans, want 3", tc.name, len(spans))
					}
				})
			}
		})

		t.Run("container_fail_budget_exhausted_trailing_unclosed_fail_closed", func(t *testing.T) {
			makeRejected := func(key, sep string, containerLen int) string {
				return key + "=[" + sep + strings.Repeat("a", containerLen-2-2*len(sep)) + sep + "]x "
			}
			debit4095 := makeRejected("secret", " ", 2048) + makeRejected("secret", " ", 2047)
			debit4096 := makeRejected("secret", " ", 2048) + makeRejected("secret", " ", 2048)
			debit8192 := debit4096 + debit4096

			t.Run("end_to_end_masks_trailing_unclosed_and_continuation", func(t *testing.T) {
				for _, tc := range []struct {
					name   string
					prefix string
					tail   string
					secret []string
				}{
					{
						name:   "password_bracket_4095",
						prefix: debit4095,
						tail:   "password=[ SECRETPARTA SECRETPARTB\nCONT\n",
						secret: []string{"SECRETPARTA", "SECRETPARTB", "CONT"},
					},
					{
						name:   "password_bracket_4096",
						prefix: debit4096,
						tail:   "password=[ SECRETPARTA SECRETPARTB\nCONT\n",
						secret: []string{"SECRETPARTA", "SECRETPARTB", "CONT"},
					},
					{
						name:   "password_bracket_8192",
						prefix: debit8192,
						tail:   "password=[ SECRETPARTA SECRETPARTB\nCONT\n",
						secret: []string{"SECRETPARTA", "SECRETPARTB", "CONT"},
					},
					{
						name:   "client_secret_brace_4095",
						prefix: debit4095,
						tail:   "client_secret={ SECRETPARTA SECRETPARTB\nCONT\n",
						secret: []string{"SECRETPARTA", "SECRETPARTB", "CONT"},
					},
					{
						name:   "client_secret_brace_4096",
						prefix: debit4096,
						tail:   "client_secret={ SECRETPARTA SECRETPARTB\nCONT\n",
						secret: []string{"SECRETPARTA", "SECRETPARTB", "CONT"},
					},
					{
						name:   "client_secret_brace_8192",
						prefix: debit8192,
						tail:   "client_secret={ SECRETPARTA SECRETPARTB\nCONT\n",
						secret: []string{"SECRETPARTA", "SECRETPARTB", "CONT"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						got := sanitizeCollectorDiagnosticsWithExporterID(tc.prefix+tc.tail, nil, nil)
						for _, s := range tc.secret {
							if strings.Contains(got, s) {
								t.Fatalf("%s: leaked %q in sanitized output", tc.name, s)
							}
						}
					})
				}
			})

			t.Run("bare_and_whitespace_eol_openers_carry_over", func(t *testing.T) {
				for _, tc := range []struct {
					name   string
					prefix string
					tail   string
				}{
					{name: "bare_bracket_4096", prefix: debit4096, tail: "password=["},
					{name: "bare_bracket_crlf_4096", prefix: debit4096, tail: "password=[\r"},
					{name: "ws_only_bracket_4096", prefix: debit4096, tail: "password=[   "},
					{name: "ws_only_bracket_4095", prefix: debit4095, tail: "password=[   "},
					{name: "bare_brace_4096", prefix: debit4096, tail: "client_secret={"},
					{name: "access_token_trailing_4096", prefix: debit4096, tail: "access_token=[ a"},
				} {
					t.Run(tc.name, func(t *testing.T) {
						line := tc.prefix + tc.tail
						_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
						if !exitSt.active || exitSt.depth != 1 || exitSt.inQuote {
							t.Fatalf("%s: exitSt = %+v, want {active:true depth:1 inQuote:false}", tc.name, exitSt)
						}
						if len(spans) != 3 {
							t.Fatalf("%s: got %d credential spans, want 3", tc.name, len(spans))
						}
						got := sanitizeCollectorDiagnosticsWithExporterID(line+"\nCONT_SECRET\n", nil, nil)
						if strings.Contains(got, "CONT_SECRET") {
							t.Fatalf("%s: leaked continuation secret CONT_SECRET", tc.name)
						}
					})
				}
			})

			t.Run("nested_unclosed_tracks_depth_and_quote_state", func(t *testing.T) {
				line := debit4096 + `password=[ {"k": "v`
				_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
				if !exitSt.active || exitSt.depth != 2 || !exitSt.inQuote {
					t.Fatalf("nested unclosed exitSt = %+v, want {active:true depth:2 inQuote:true}", exitSt)
				}
				if len(spans) != 3 {
					t.Fatalf("nested unclosed got %d spans, want 3", len(spans))
				}
				got := sanitizeCollectorDiagnosticsWithExporterID(line+"\nCONT_NESTED_SECRET\n", nil, nil)
				if strings.Contains(got, "CONT_NESTED_SECRET") {
					t.Fatalf("nested unclosed leaked continuation secret")
				}
			})

			t.Run("auth_array_intro_masks_to_eol_without_carryover", func(t *testing.T) {
				line := debit4096 + "authorization=[ SECRET_AUTH_VAL"
				_, spans, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
				if exitSt.active {
					t.Fatalf("authorization=[ SECRET: exitSt = %+v, want inactive", exitSt)
				}
				if len(spans) != 3 {
					t.Fatalf("authorization=[ SECRET: got %d spans, want 3", len(spans))
				}
				got := sanitizeCollectorDiagnosticsWithExporterID(line+"\nlevel=info safe_next=ok\n", nil, nil)
				if strings.Contains(got, "SECRET_AUTH_VAL") {
					t.Fatalf("authorization=[ SECRET leaked SECRET_AUTH_VAL")
				}
				if !strings.Contains(got, "safe_next=ok") {
					t.Fatalf("authorization=[ SECRET unexpectedly masked following line")
				}

				for _, emptyTail := range []string{"authorization=[", "authorization=[   "} {
					_, _, emptyExit := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(debit4096+emptyTail, 0, true, nil, true)
					if emptyExit.active {
						t.Fatalf("%q: exitSt = %+v, want inactive", emptyTail, emptyExit)
					}
				}
			})

			t.Run("auth_array_post_exhaustion_no_leak_and_linear_time", func(t *testing.T) {
				for _, tc := range []struct {
					name      string
					payload   string
					forbidden []string
					required  []string
				}{
					{
						name:      "balanced_spaced_auth_array_redacts_and_preserves_trailing_field",
						payload:   debit4096 + "authorization=[ SECRET_AUTH_BAL ] y=z\n",
						forbidden: []string{"SECRET_AUTH_BAL"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "balanced_compact_auth_array_redacts_and_preserves_trailing_field",
						payload:   debit4096 + "authorization=[SECRET_AUTH_COMPACT] y=z\n",
						forbidden: []string{"SECRET_AUTH_COMPACT"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "rejected_trailing_char_redacts_token_and_preserves_trailing_field",
						payload:   debit4096 + "authorization=[ SECRET_AUTH_REJ ]x y=z\nlevel=info safe_next=ok\n",
						forbidden: []string{"SECRET_AUTH_REJ"},
						required:  []string{"authorization=[REDACTED] y=z", "level=info safe_next=ok"},
					},
					{
						name:      "compact_rejected_suffix_preserves_later_carryover",
						payload:   debit4096 + "authorization=[AUTHSEKRIT]x secret={ SEKRIT_S\nCONT_SEKRIT ] y=z\n",
						forbidden: []string{"AUTHSEKRIT", "SEKRIT_S", "CONT_SEKRIT"},
						required:  []string{"authorization=[REDACTED] secret=[REDACTED]", "y=z"},
					},
					{
						name:      "compact_equals_suffix_preserves_later_carryover",
						payload:   debit4096 + "Authorization=[X]=x password=[ SEKRIT_S\nCONT_SEKRIT ] y=z\n",
						forbidden: []string{"SEKRIT_S", "CONT_SEKRIT"},
						required:  []string{"Authorization=[REDACTED] password=[REDACTED]", "y=z"},
					},
					{
						name:      "compact_semicolon_array_preserves_later_carryover",
						payload:   debit4096 + "proxy-authorization=[A;B] client_secret={ SEKRIT_S\nCONT_SEKRIT ] y=z\n",
						forbidden: []string{"A;B", "SEKRIT_S", "CONT_SEKRIT"},
						required:  []string{"proxy-authorization=[REDACTED] client_secret=[REDACTED]", "y=z"},
					},
					{
						name:      "spaced_rejected_suffix_preserves_later_carryover",
						payload:   debit4096 + "authorization=[ X ]x secret={ SEKRIT_S\nCONT_SEKRIT ] y=z\n",
						forbidden: []string{"SEKRIT_S", "CONT_SEKRIT"},
						required:  []string{"authorization=[REDACTED] secret=[REDACTED]", "y=z"},
					},
					{
						name:      "rejected_dot_tail_redacts_full_token",
						payload:   debit4096 + "authorization=[X]x.SEKRIT2 y=z\n",
						forbidden: []string{"SEKRIT2"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "compact_dot_tail_redacts_full_token",
						payload:   debit4096 + "authorization=[SEKRIT1].SEKRIT2 y=z\n",
						forbidden: []string{"SEKRIT1", "SEKRIT2"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "jwt_dot_tail_redacts_full_token",
						payload:   debit4096 + "authorization=[JWT]hdr.SECRET_PAYLOAD_123 y=z\n",
						forbidden: []string{"SECRET_PAYLOAD_123"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "basic_colon_tail_redacts_full_token",
						payload:   debit4096 + "authorization=[Basic]user:SECRET_PASS_123 y=z\n",
						forbidden: []string{"SECRET_PASS_123"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "spaced_rejected_colon_tail_redacts_full_token",
						payload:   debit4096 + "authorization=[ SECRET_SP ]x:SECRET_COLON_123 y=z\n",
						forbidden: []string{"SECRET_SP", "SECRET_COLON_123"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "bearer_comma_param_tail_redacts_full_token",
						payload:   debit4096 + "authorization=[Bearer]tok1,tok2=SECRET_PARAM y=z\n",
						forbidden: []string{"SECRET_PARAM"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "compact_comma_tail_redacts_full_token",
						payload:   debit4096 + "authorization=[X]a,SECRET_COMMA_123 y=z\n",
						forbidden: []string{"SECRET_COMMA_123"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "rejected_semicolon_tail_redacts_full_token",
						payload:   debit4096 + "authorization=[X]x;SEKRIT2 y=z\n",
						forbidden: []string{"SEKRIT2"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "rejected_quote_tail_redacts_unquoted_token",
						payload:   debit4096 + "authorization=[X]x\"SEKRIT2 SEKRIT3\" y=z\n",
						forbidden: []string{"SEKRIT2"},
						required:  []string{"authorization=[REDACTED]", "y=z"},
					},
					{
						name:      "compact_rbracket_tail_redacts_full_token",
						payload:   debit4096 + "authorization=[X]a]SECRET_RBRACK_123 y=z\n",
						forbidden: []string{"SECRET_RBRACK_123"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "rejected_rparen_tail_redacts_full_token",
						payload:   debit4096 + "authorization=[X]x)SEKRIT2 y=z\n",
						forbidden: []string{"SEKRIT2"},
						required:  []string{"authorization=[REDACTED] y=z"},
					},
					{
						name:      "http_header_dot_tail_redacts_full_token",
						payload:   debit4096 + "http.request.header.authorization=[X]x.SEKRIT2 y=z\n",
						forbidden: []string{"SEKRIT2"},
						required:  []string{"http.request.header.authorization=[REDACTED] y=z"},
					},
					{
						name:      "punctuation_tail_preserves_later_carryover",
						payload:   debit4096 + "authorization=[Basic]user:SECRET_PASS_123 secret={ SEKRIT_S\nCONT_SEKRIT ] y=z\n",
						forbidden: []string{"SECRET_PASS_123", "SEKRIT_S", "CONT_SEKRIT"},
						required:  []string{"authorization=[REDACTED] secret=[REDACTED]", "y=z"},
					},
					{
						name:      "unclosed_with_later_quoted_bracket_fails_closed_without_carryover",
						payload:   debit4096 + "authorization=[ SECRET_AUTH_QUOTED ok=\"]\"\nlevel=info safe_next=ok\n",
						forbidden: []string{"SECRET_AUTH_QUOTED"},
						required:  []string{"authorization=[REDACTED]", "level=info safe_next=ok"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						assertParity(t, tc.name, tc.payload, nil, tc.forbidden, tc.required, "")
					})
				}

				t.Run("rejected_quote_tail_marks_invalid_logfmt", func(t *testing.T) {
					// Use comma-separated rejected containers with a framed string field so the
					// prefix exhausts containerFailBudget while keeping a valid logfmt context.
					debit4096Logfmt := `msg="credentials: open /creds/key.json: permission denied" ` + makeRejected("secret", ",", 2048) + makeRejected("secret", ",", 2048)
					validCtx, _, validExit := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(debit4096Logfmt+"authorization=[X]x y=z", 0, true, nil, true)
					if validExit.active || validCtx == nil {
						t.Fatalf("expected valid logfmt context on clean rejected auth-array control, got ctx=%+v exit=%+v", validCtx, validExit)
					}
					line := debit4096Logfmt + `authorization=[X]x"SEKRIT2 y=z`
					ctx, _, exitSt := buildLineLogfmtContextAndCredentialSpansWithContainerAndEnclosingMasks(line, 0, true, nil, true)
					if exitSt.active {
						t.Fatalf("expected inactive exit state, got %+v", exitSt)
					}
					if ctx != nil {
						t.Fatalf("expected nil logfmt context when rejected auth-array token contains quote, got %+v", ctx)
					}
				})

				const (
					smallN = 400
					largeN = 3200
				)
				for _, tc := range []struct {
					name         string
					smallPayload string
					largePayload string
					forbidden    string
					required     string
					wantSmallCnt int
					wantLargeCnt int
				}{
					{
						name:         "repeated_balanced_auth_arrays_linear_time",
						smallPayload: debit4096 + strings.Repeat("authorization=[ AUTH_BAL_TOK ] ", smallN) + "component=bq\n",
						largePayload: debit4096 + strings.Repeat("authorization=[ AUTH_BAL_TOK ] ", largeN) + "component=bq\n",
						forbidden:    "AUTH_BAL_TOK",
						required:     "component=bq",
						wantSmallCnt: smallN,
						wantLargeCnt: largeN,
					},
					{
						name:         "repeated_flat_rejected_auth_arrays_linear_time",
						smallPayload: debit4096 + strings.Repeat("authorization=[ AUTH_FLAT_REJ ]x ", smallN) + "y=z\n",
						largePayload: debit4096 + strings.Repeat("authorization=[ AUTH_FLAT_REJ ]x ", largeN) + "y=z\n",
						forbidden:    "AUTH_FLAT_REJ",
						required:     "y=z",
						wantSmallCnt: smallN,
						wantLargeCnt: largeN,
					},
					{
						name:         "repeated_punctuation_tail_auth_arrays_linear_time",
						smallPayload: debit4096 + strings.Repeat("authorization=[Basic]user:AUTH_PUNCT_TOK ", smallN) + "y=z\n",
						largePayload: debit4096 + strings.Repeat("authorization=[Basic]user:AUTH_PUNCT_TOK ", largeN) + "y=z\n",
						forbidden:    "AUTH_PUNCT_TOK",
						required:     "y=z",
						wantSmallCnt: smallN,
						wantLargeCnt: largeN,
					},
					{
						name:         "repeated_rejected_auth_arrays_linear_time",
						smallPayload: debit4096 + strings.Repeat("authorization=[ AUTH_REJ_TOK ", smallN) + strings.Repeat("]x ", smallN) + "\n",
						largePayload: debit4096 + strings.Repeat("authorization=[ AUTH_REJ_TOK ", largeN) + strings.Repeat("]x ", largeN) + "\n",
						forbidden:    "AUTH_REJ_TOK",
						wantSmallCnt: 1,
						wantLargeCnt: 1,
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						outSmall := sanitizeCollectorDiagnosticsWithExporterID(tc.smallPayload, nil, nil)
						outLarge := sanitizeCollectorDiagnosticsWithExporterID(tc.largePayload, nil, nil)
						if strings.Contains(outSmall, tc.forbidden) || strings.Contains(outLarge, tc.forbidden) {
							t.Fatalf("%s leaked %q", tc.name, tc.forbidden)
						}
						if tc.required != "" && (!strings.Contains(outSmall, tc.required) || !strings.Contains(outLarge, tc.required)) {
							t.Fatalf("%s lost required trailing field %q", tc.name, tc.required)
						}
						if gotSmall, gotLarge := strings.Count(outSmall, "authorization=[REDACTED]"), strings.Count(outLarge, "authorization=[REDACTED]"); gotSmall != tc.wantSmallCnt || gotLarge != tc.wantLargeCnt {
							t.Fatalf("%s: auth redaction counts small=%d (want %d) large=%d (want %d)", tc.name, gotSmall, tc.wantSmallCnt, gotLarge, tc.wantLargeCnt)
						}
						durSmall := minDuration(func() {
							_ = sanitizeCollectorDiagnosticsWithExporterID(tc.smallPayload, nil, nil)
						})
						durLarge := minDuration(func() {
							_ = sanitizeCollectorDiagnosticsWithExporterID(tc.largePayload, nil, nil)
						})
						t.Logf("%s scaling (min-of-5): %d=%v %d=%v", tc.name, smallN, durSmall, largeN, durLarge)
						maxLinear := max(100*time.Millisecond, 24*durSmall)
						if durLarge > maxLinear || durLarge > 2*time.Second {
							t.Fatalf("%s exceeded linear bound: %d=%v %d=%v (max=%v)", tc.name, smallN, durSmall, largeN, durLarge, maxLinear)
						}
					})
				}
			})

			t.Run("streaming_recovery_on_following_line_parity", func(t *testing.T) {
				for _, tc := range []struct {
					name      string
					payload   string
					forbidden []string
					required  []string
				}{
					{
						name: "bracket_closes_on_following_line",
						payload: "level=info service=collector " + debit4096 + "password=[ SECRETPARTA SECRETPARTB\n" +
							"CONT_SECRET_1]\n" +
							"level=info component=bq status=ok\n",
						forbidden: []string{"SECRETPARTA", "SECRETPARTB", "CONT_SECRET_1"},
						required:  []string{"level=info service=collector ", "password=[REDACTED]", "level=info component=bq status=ok"},
					},
					{
						name: "brace_closes_with_trailing_field_on_following_line",
						payload: "level=info service=ingester " + debit4096 + "client_secret={ SECRETPARTA SECRETPARTB\n" +
							"CONT_SECRET_2} component=bq\n" +
							"level=info recovered=true\n",
						forbidden: []string{"SECRETPARTA", "SECRETPARTB", "CONT_SECRET_2"},
						required:  []string{"level=info service=ingester ", "client_secret=[REDACTED]", "component=bq", "level=info recovered=true"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						assertParity(t, tc.name, tc.payload, nil, tc.forbidden, tc.required, "")
					})
				}
			})
		})

		t.Run("multiline_json_auth_array_quote_escaping_parity", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "triple_escaped_comma_opener",
					line:      `{\\\"headers\\\":{\\\"Authorization\\\":[\\\"other\\\",` + "\n" + `  \\\"Bearer qk2\\\"` + "\n]}}\n",
					forbidden: []string{"qk2"},
					wantExact: `{\\\"headers\\\":{\\\"Authorization\\\":[\\\"other\\\",` + "\n" + `  \\\"Bearer [REDACTED]\\\"` + "\n]}}",
				},
				{
					name:      "triple_escaped_multiline_continuation",
					line:      `{\\\"headers\\\":{\\\"Authorization\\\":[` + "\n" + `  \\\"other1\\\",` + "\n" + `  \\\"other2\\\", \\\"Bearer qk2\\\"` + "\n]}}\n",
					forbidden: []string{"qk2"},
					wantExact: `{\\\"headers\\\":{\\\"Authorization\\\":[` + "\n" + `  \\\"other1\\\",` + "\n" + `  \\\"other2\\\", \\\"Bearer [REDACTED]\\\"` + "\n]}}",
				},
				{
					name:      "triple_escaped_trailing_backslash_comma_opener",
					line:      `{\\\"headers\\\":{\\\"Authorization\\\":[\\\"a` + strings.Repeat(`\`, 11) + `",` + "\n" + `  \\\"Bearer qk2\\\"` + "\n]}}\n",
					forbidden: []string{"qk2"},
					wantExact: `{\\\"headers\\\":{\\\"Authorization\\\":[\\\"a` + strings.Repeat(`\`, 11) + `",` + "\n" + `  \\\"Bearer [REDACTED]\\\"` + "\n]}}",
				},
				{
					name:      "mixed_escaping_plain_opener_escaped_elem_then_plain_bearer",
					line:      `{"Authorization":[` + "\n" + `  \"other\",` + "\n" + `  "Bearer qk"` + "\n]}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `{"Authorization":[` + "\n" + `  \"other\",` + "\n" + `  "Bearer qk"` + "\n]}",
				},
				{
					name:      "mixed_escaping_plain_elem_then_escaped_bearer",
					line:      `{"Authorization":[` + "\n" + `  "other",` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `{"Authorization":[` + "\n" + `  "other",` + "\n" + `  \"Bearer qk\"` + "\n]}",
				},
				{
					name:      "mixed_escaping_opener_plain_elem_then_escaped_bearer",
					line:      `{"Authorization":["other",` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `{"Authorization":["other",` + "\n" + `  \"Bearer qk\"` + "\n]}",
				},
				{
					name:      "mixed_escaping_latched_elem0_bearer_then_escaped_bearer",
					line:      `{"Authorization":[` + "\n" + `  "Bearer qk1",` + "\n" + `  \"Bearer qk2\"` + "\n]}\n",
					forbidden: []string{"qk1"},
					preserved: []string{`\"Bearer qk2\"`},
					wantExact: `{"Authorization":[` + "\n" + `  "Bearer [REDACTED]",` + "\n" + `  \"Bearer qk2\"` + "\n]}",
				},
				{
					name:      "plain_opener_consistent_escaped_array_redacts_matching_direct",
					line:      `{"Authorization":[` + "\n" + `  \"other\",` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{"Authorization":[` + "\n" + `  \"other\",` + "\n" + `  \"Bearer [REDACTED]\"` + "\n]}",
				},
				{
					name:      "triple_escaped_mixed_with_plain_bearer_preserved",
					line:      `{\\\"Authorization\\\":[` + "\n" + `  \\\"other\\\",` + "\n" + `  "Bearer qk"` + "\n]}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `{\\\"Authorization\\\":[` + "\n" + `  \\\"other\\\",` + "\n" + `  "Bearer qk"` + "\n]}",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})
	})

	t.Run("13_s5_review_regressions", func(t *testing.T) {
		t.Run("comma_separated_logfmt_pairs_linear_time", func(t *testing.T) {
			assertParity(t, "cookie_comma_suppresses_internal_split", "cookie=sid=123,password=sec_197 bar=ok\n", nil, []string{"123", "sec_197"}, nil, "cookie=[REDACTED] bar=ok")
			assertParity(t, "cred_eq_before_comma_redacts_whole", "level=info password=k=sec_197,a=1\n", nil, []string{"sec_197", "a=1"}, nil, "level=info password=[REDACTED]")

			for _, pat := range []struct {
				name  string
				unit  string
				want  string
				small int
				large int
			}{
				{name: "benign_kv_pairs", unit: "a=1,", want: "a=1,", small: 2000, large: 16000},
				{name: "password_kv_pairs", unit: "password=x,", want: "password=[REDACTED],", small: 2000, large: 16000},
			} {
				t.Run(pat.name, func(t *testing.T) {
					smallIn := strings.Repeat(pat.unit, pat.small) + "tail=ok\n"
					largeIn := strings.Repeat(pat.unit, pat.large) + "tail=ok\n"
					wantSmall := strings.Repeat(pat.want, pat.small) + "tail=ok"
					wantLarge := strings.Repeat(pat.want, pat.large) + "tail=ok"

					if got := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(smallIn, nil, nil)); got != wantSmall {
						t.Fatalf("%s small mismatch (len=%d vs %d)", pat.name, len(got), len(wantSmall))
					}
					if got := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(largeIn, nil, nil)); got != wantLarge {
						t.Fatalf("%s large mismatch (len=%d vs %d)", pat.name, len(got), len(wantLarge))
					}
					durSmall := minDuration(func() {
						_ = sanitizeCollectorDiagnosticsWithExporterID(smallIn, nil, nil)
					})
					durLarge := minDuration(func() {
						_ = sanitizeCollectorDiagnosticsWithExporterID(largeIn, nil, nil)
					})
					t.Logf("%s scaling (min-of-5): %d=%v %d=%v", pat.name, pat.small, durSmall, pat.large, durLarge)
					maxLinear := max(100*time.Millisecond, 24*durSmall)
					if durLarge > maxLinear || durLarge > 3*time.Second {
						t.Fatalf("%s 8x linear bound exceeded: %d=%v %d=%v (max=%v)", pat.name, pat.small, durSmall, pat.large, durLarge, maxLinear)
					}
				})
			}
		})

		t.Run("escaped_array_bare_and_outer_quote_fail_closed_parity", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "triple_escaped_bare_quote_in_element_fails_closed",
					line:      `{\\\"Authorization\\\":[` + "\n" + `  \\\"a", "b\\\",` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}\n",
					preserved: []string{`\\\"Bearer qk\\\"`},
					wantExact: `{\\\"Authorization\\\":[` + "\n" + `  \\\"a", "b\\\",` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}",
				},
				{
					name:      "cross_object_bare_quote_bleed_fails_closed",
					line:      `{"msg":"{\"Authorization\":[\"foo"} {"other":"bar\",\"Bearer qk\"]}"}` + "\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `{"msg":"{\"Authorization\":[\"foo"} {"other":"bar\",\"Bearer qk\"]}"}`,
				},
				{
					name:      "singleline_nested_outer_quote_terminator_fails_closed",
					line:      `{\\\"Authorization\\\":[\\\"a\", \"b\\\",\\\"Bearer qk\\\"]}` + "\n",
					preserved: []string{`\\\"Bearer qk\\\"`},
					wantExact: `{\\\"Authorization\\\":[\\\"a\", \"b\\\",\\\"Bearer qk\\\"]}`,
				},
				{
					name:      "multiline_nested_outer_quote_terminator_fails_closed",
					line:      `{\\\"Authorization\\\":[` + "\n" + `  \\\"a\", \"b\\\",` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}\n",
					preserved: []string{`\\\"Bearer qk\\\"`},
					wantExact: `{\\\"Authorization\\\":[` + "\n" + `  \\\"a\", \"b\\\",` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}",
				},
				{
					name:      "outer_even_two_backslashes_quote_fails_closed",
					line:      `{"msg":"{\"Authorization\":[\"foo\\"} other:\"bar\",\"Bearer qk\"]}"}` + "\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `{"msg":"{\"Authorization\":[\"foo\\"} other:\"bar\",\"Bearer qk\"]}"}`,
				},
				{
					name:      "valid_inner_escaped_quote_inside_single_escaped_array_redacts",
					line:      `{"msg":"{\"Authorization\":[\"a\\\"b\",\"Bearer qk\"]}"}` + "\n",
					forbidden: []string{"qk"},
					wantExact: `{"msg":"{\"Authorization\":[\"a\\\"b\",\"Bearer [REDACTED]\"]}"}`,
				},
				{
					name:      "multiline_valid_inner_escaped_quote_inside_single_escaped_array_redacts",
					line:      "{\\\"Authorization\\\":[\n  \\\"a\\\\\\\"b\\\",\n  \\\"Bearer qk\\\"\n]}\n",
					forbidden: []string{"qk"},
					wantExact: "{\\\"Authorization\\\":[\n  \\\"a\\\\\\\"b\\\",\n  \\\"Bearer [REDACTED]\\\"\n]}",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})

		t.Run("container_fail_budget_compact_no_whitespace_does_not_starve_later_secret", func(t *testing.T) {
			compact400 := strings.Repeat("secret=[abcdefghij] ", 400) + `client_secret={"k": "sec_after"}` + "\n"
			wantCompact := strings.Repeat("secret=[REDACTED] ", 400) + "client_secret=[REDACTED]"
			assertParity(t, "compact_non_ws_containers_preserve_budget", compact400, nil, []string{"sec_after"}, nil, wantCompact)

			compactBadDelim400 := strings.Repeat("secret=[abcdefghij]x ", 400) + `client_secret={"k": "sec_after"}` + "\n"
			wantCompactBadDelim := strings.Repeat("secret=[REDACTED] ", 400) + "client_secret=[REDACTED]"
			assertParity(t, "compact_non_ws_rejected_delim_containers_preserve_budget", compactBadDelim400, nil, []string{"sec_after"}, nil, wantCompactBadDelim)

			const (
				smallN = 400
				largeN = 3200
			)
			smallWS := strings.Repeat("secret=[ a ", smallN) + strings.Repeat("]x ", smallN) + "\n"
			largeWS := strings.Repeat("secret=[ a ", largeN) + strings.Repeat("]x ", largeN) + "\n"
			outSmall := sanitizeCollectorDiagnosticsWithExporterID(smallWS, nil, nil)
			outLarge := sanitizeCollectorDiagnosticsWithExporterID(largeWS, nil, nil)
			if gotSmall, gotLarge := strings.Count(outSmall, "secret=[REDACTED]"), strings.Count(outLarge, "secret=[REDACTED]"); gotSmall != smallN || gotLarge != largeN {
				t.Fatalf("unexpected rejected-ws redaction count: small=%d (want %d) large=%d (want %d)", gotSmall, smallN, gotLarge, largeN)
			}
			durSmall := minDuration(func() {
				_ = sanitizeCollectorDiagnosticsWithExporterID(smallWS, nil, nil)
			})
			durLarge := minDuration(func() {
				_ = sanitizeCollectorDiagnosticsWithExporterID(largeWS, nil, nil)
			})
			t.Logf("rejected ws containers scaling (min-of-5): %d=%v %d=%v", smallN, durSmall, largeN, durLarge)
			maxLinear := max(100*time.Millisecond, 24*durSmall)
			if durLarge > maxLinear || durLarge > 2*time.Second {
				t.Fatalf("rejected ws container scan exceeded linear bound: %d=%v %d=%v (max=%v)", smallN, durSmall, largeN, durLarge, maxLinear)
			}
		})
	})

	t.Run("14_s6_review_regressions", func(t *testing.T) {
		t.Run("double_escaped_inner_quote_and_depth1_backslash_outer_parity", func(t *testing.T) {
			t.Parallel()
			sl11 := strings.Repeat(`\`, 11)
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "valid_double_escaped_inner_quote_redacts",
					line:      `{\\\"Authorization\\\":[` + "\n" + `  \\\"a\\\\\\\"b\\\",` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{\\\"Authorization\\\":[` + "\n" + `  \\\"a\\\\\\\"b\\\",` + "\n" + `  \\\"Bearer [REDACTED]\\\"` + "\n]}",
				},
				{
					name:      "valid_double_escaped_trailing_backslash_redacts",
					line:      `{\\\"Authorization\\\":[` + "\n" + `  \\\"a` + sl11 + `",` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{\\\"Authorization\\\":[` + "\n" + `  \\\"a` + sl11 + `",` + "\n" + `  \\\"Bearer [REDACTED]\\\"` + "\n]}",
				},
				{
					name:      "depth1_backslash_terminated_outer_quote_singleline_fails_closed",
					line:      `{\\\"Authorization\\\":[\\\"foo\\\\\"} {\"other\":\\\"bar\\\",\\\"Bearer qk\\\"]}` + "\n",
					preserved: []string{`\\\"Bearer qk\\\"`},
					wantExact: `{\\\"Authorization\\\":[\\\"foo\\\\\"} {\"other\":\\\"bar\\\",\\\"Bearer qk\\\"]}`,
				},
				{
					name:      "depth1_backslash_terminated_outer_quote_multiline_inner_fails_closed",
					line:      `{\\\"Authorization\\\":[` + "\n" + `  \\\"a\\\\\"b\\\",` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}\n",
					preserved: []string{`\\\"Bearer qk\\\"`},
					wantExact: `{\\\"Authorization\\\":[` + "\n" + `  \\\"a\\\\\"b\\\",` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}",
				},
				{
					name:      "depth1_backslash_terminated_outer_quote_multiline_close_fails_closed",
					line:      `{\\\"Authorization\\\":[` + "\n" + `  \\\"a\\\\\",` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}\n",
					preserved: []string{`\\\"Bearer qk\\\"`},
					wantExact: `{\\\"Authorization\\\":[` + "\n" + `  \\\"a\\\\\",` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}",
				},
				{
					name:      "double_escaped_comma_opener_7bs_inner_quote_unclosed_fails_closed",
					line:      `{\\\"headers\\\":{\\\"Authorization\\\":[\\\"a\\\\\\\",` + "\n" + `  \\\"Bearer qk2\\\"` + "\n]}}\n",
					preserved: []string{`\\\"Bearer qk2\\\"`},
					wantExact: `{\\\"headers\\\":{\\\"Authorization\\\":[\\\"a\\\\\\\",` + "\n" + `  \\\"Bearer qk2\\\"` + "\n]}}",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})

		t.Run("container_fail_budget_comma_split_containers_linear_time", func(t *testing.T) {
			assertParity(t, "comma_container_with_secret_still_redacts", "jwt=[,secret_tok_197,]x password=pw_after_197\n", nil, []string{"secret_tok_197", "pw_after_197"}, nil, "")

			smallN, largeN := 600, 4800
			if raceDetectorEnabled {
				smallN, largeN = 400, 3200
			}
			smallComma := strings.Repeat("jwt=[,", smallN) + strings.Repeat("]x", smallN) + "\n"
			largeComma := strings.Repeat("jwt=[,", largeN) + strings.Repeat("]x", largeN) + "\n"
			outSmall := sanitizeCollectorDiagnosticsWithExporterID(smallComma, nil, nil)
			outLarge := sanitizeCollectorDiagnosticsWithExporterID(largeComma, nil, nil)
			if gotSmall, gotLarge := strings.Count(outSmall, "jwt=[REDACTED]"), strings.Count(outLarge, "jwt=[REDACTED]"); gotSmall != smallN || gotLarge != largeN {
				t.Fatalf("unexpected rejected-comma redaction count: small=%d (want %d) large=%d (want %d)", gotSmall, smallN, gotLarge, largeN)
			}
			durSmall := minDuration(func() {
				_ = sanitizeCollectorDiagnosticsWithExporterID(smallComma, nil, nil)
			})
			durLarge := minDuration(func() {
				_ = sanitizeCollectorDiagnosticsWithExporterID(largeComma, nil, nil)
			})
			t.Logf("rejected comma containers scaling (min-of-5): %d=%v %d=%v", smallN, durSmall, largeN, durLarge)
			maxLinear := max(100*time.Millisecond, 24*durSmall)
			if durLarge > maxLinear || durLarge > 2*time.Second {
				t.Fatalf("rejected comma container scan exceeded linear bound: %d=%v %d=%v (max=%v)", smallN, durSmall, largeN, durLarge, maxLinear)
			}
		})

		t.Run("multiline_json_auth_array_inter_element_whitespace_parity", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "plain_vertical_and_tab_between_elements",
					line:      "{\"Authorization\":[\n  \"a\",\v\"b\",\f\"c\",\t\"d\",\n  \"Bearer qk\"\n]}\n",
					forbidden: []string{"qk"},
					wantExact: "{\"Authorization\":[\n  \"a\",\v\"b\",\f\"c\",\t\"d\",\n  \"Bearer [REDACTED]\"\n]}",
				},
				{
					name:      "escaped_literal_tab_nl_cr_between_elements",
					line:      "{\\\"Authorization\\\":[\n  \\\"a\\\",\\t\\\"b\\\",\\n\\\"c\\\",\\r\\\"d\\\",\n  \\\"Bearer qk\\\"\n]}\n",
					forbidden: []string{"qk"},
					wantExact: "{\\\"Authorization\\\":[\n  \\\"a\\\",\\t\\\"b\\\",\\n\\\"c\\\",\\r\\\"d\\\",\n  \\\"Bearer [REDACTED]\\\"\n]}",
				},
				{
					name:      "escaped_literal_tab_before_elem0_after_bracket",
					line:      "{\"Authorization\":[\n  \\t\\\"a\\\",\n  \\\"Bearer qk\\\"\n]}\n",
					forbidden: []string{"qk"},
					wantExact: "{\"Authorization\":[\n  \\t\\\"a\\\",\n  \\\"Bearer [REDACTED]\\\"\n]}",
				},
				{
					name:      "plain_array_rejects_escaped_tab_between_elements",
					line:      "{\"Authorization\":[\n  \"a\",\\t\"b\",\n  \"Bearer qk\"\n]}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: "{\"Authorization\":[\n  \"a\",\\t\"b\",\n  \"Bearer qk\"\n]}",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})
	})

	t.Run("15_s7_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("escaped_whitespace_symmetry_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "plain_array_escaped_tab_before_bearer_preserved",
					line:      `{"Authorization":[` + "\n" + `  "\t Bearer qk"` + "\n]}\n",
					preserved: []string{`"\t Bearer qk"`},
					wantExact: `{"Authorization":[` + "\n" + `  "\t Bearer qk"` + "\n]}",
				},
				{
					name:      "escaped_array_escaped_tab_before_bearer_preserved",
					line:      `{\"Authorization\":[` + "\n" + `  \"\t Bearer qk\"` + "\n]}\n",
					preserved: []string{`\"\t Bearer qk\"`},
					wantExact: `{\"Authorization\":[` + "\n" + `  \"\t Bearer qk\"` + "\n]}",
				},
				{
					name:      "double_escaped_array_escaped_tab_before_open_bracket_redacts",
					line:      `{\\\"Authorization\\\":\t[` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{\\\"Authorization\\\":\t[` + "\n" + `  \\\"Bearer [REDACTED]\\\"` + "\n]}",
				},
				{
					name:      "single_escaped_array_escaped_tab_before_open_bracket_redacts",
					line:      `{\"Authorization\":\t[` + "\n" + `  \"other\",` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{\"Authorization\":\t[` + "\n" + `  \"other\",` + "\n" + `  \"Bearer [REDACTED]\"` + "\n]}",
				},
				{
					name:      "plain_array_escaped_tab_before_open_bracket_preserved",
					line:      `{"Authorization":\t[` + "\n" + `  "Bearer qk"` + "\n]}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `{"Authorization":\t[` + "\n" + `  "Bearer qk"` + "\n]}",
				},
				{
					name:      "escaped_key_escaped_tab_before_open_bracket_plain_elem_preserved",
					line:      `{\"Authorization\":\t[` + "\n" + `  "Bearer qk"` + "\n]}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `{\"Authorization\":\t[` + "\n" + `  "Bearer qk"` + "\n]}",
				},
				{
					name:      "double_escaped_array_escaped_tab_after_continuation_comma_redacts",
					line:      `{\\\"Authorization\\\":[` + "\n" + `  \\\"other\\\",\t` + "\n" + `  \\\"Bearer qk\\\"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{\\\"Authorization\\\":[` + "\n" + `  \\\"other\\\",\t` + "\n" + `  \\\"Bearer [REDACTED]\\\"` + "\n]}",
				},
				{
					name:      "plain_array_escaped_tab_after_continuation_comma_preserved",
					line:      `{"Authorization":[` + "\n" + `  "other",\t` + "\n" + `  "Bearer qk"` + "\n]}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `{"Authorization":[` + "\n" + `  "other",\t` + "\n" + `  "Bearer qk"` + "\n]}",
				},
				{
					name:      "escaped_array_escaped_tab_after_open_bracket_redacts",
					line:      `{\"Authorization\":[\t` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{\"Authorization\":[\t` + "\n" + `  \"Bearer [REDACTED]\"` + "\n]}",
				},
				{
					name:      "plain_array_escaped_tab_after_open_bracket_preserved",
					line:      `{"Authorization":[\t` + "\n" + `  "Bearer qk"` + "\n]}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `{"Authorization":[\t` + "\n" + `  "Bearer qk"` + "\n]}",
				},
				{
					name:      "escaped_array_escaped_tab_after_comma_opener_redacts",
					line:      `{\"Authorization\":[\"other\",\t` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{\"Authorization\":[\"other\",\t` + "\n" + `  \"Bearer [REDACTED]\"` + "\n]}",
				},
				{
					name:      "plain_array_escaped_tab_after_comma_opener_preserved",
					line:      `{"Authorization":["other",\t` + "\n" + `  "Bearer qk"` + "\n]}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `{"Authorization":["other",\t` + "\n" + `  "Bearer qk"` + "\n]}",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})

		t.Run("compact_bracket_comma_kv_redacted_whole", func(t *testing.T) {
			assertParity(t, "api_key_comma_kv_bracket_whole", "level=info api_key=[v1,sig=secret_197] component=bq\n", nil, []string{"secret_197", "v1", "sig"}, nil, "level=info api_key=[REDACTED] component=bq")
			assertParity(t, "secret_comma_kv_bracket_whole", "level=info secret=[a,b=secret_197] component=bq\n", nil, []string{"secret_197", "b="}, nil, "level=info secret=[REDACTED] component=bq")
			assertParity(t, "compact_comma_free_bracket_preserves_safe_status_fast_path", `level=info secret=[abcdefghij] msg="default credentials failed"`+"\n", nil, []string{"abcdefghij"}, []string{`msg="default credentials failed"`}, `level=info secret=[REDACTED] msg="default credentials failed"`)
		})

		t.Run("depth3_escaped_comma_opener_and_inner_quote_parity", func(t *testing.T) {
			sl7 := strings.Repeat(`\`, 7)
			sl15 := strings.Repeat(`\`, 15)
			sl19 := strings.Repeat(`\`, 19)
			sl23 := strings.Repeat(`\`, 23)
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "depth3_trailing_backslash_comma_opener_23bs_redacts",
					line:      `{` + sl7 + `"Authorization` + sl7 + `":[` + sl7 + `"a` + sl23 + `",` + "\n" + `  ` + sl7 + `"Bearer qk` + sl7 + `"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{` + sl7 + `"Authorization` + sl7 + `":[` + sl7 + `"a` + sl23 + `",` + "\n" + `  ` + sl7 + `"Bearer [REDACTED]` + sl7 + `"` + "\n]}",
				},
				{
					name:      "depth3_inner_escaped_quote_15bs_continuation_redacts",
					line:      `{` + sl7 + `"Authorization` + sl7 + `":[` + "\n" + `  ` + sl7 + `"a` + sl15 + `"b` + sl7 + `",` + "\n" + `  ` + sl7 + `"Bearer qk` + sl7 + `"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{` + sl7 + `"Authorization` + sl7 + `":[` + "\n" + `  ` + sl7 + `"a` + sl15 + `"b` + sl7 + `",` + "\n" + `  ` + sl7 + `"Bearer [REDACTED]` + sl7 + `"` + "\n]}",
				},
				{
					name:      "depth3_non_period_19bs_comma_opener_fails_closed",
					line:      `{` + sl7 + `"Authorization` + sl7 + `":[` + sl7 + `"a` + sl19 + `",` + "\n" + `  ` + sl7 + `"Bearer qk` + sl7 + `"` + "\n]}\n",
					preserved: []string{"Bearer qk"},
					wantExact: `{` + sl7 + `"Authorization` + sl7 + `":[` + sl7 + `"a` + sl19 + `",` + "\n" + `  ` + sl7 + `"Bearer qk` + sl7 + `"` + "\n]}",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})
	})

	t.Run("16_s8_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("escaped_ws_only_continuation_lines_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "comma_opener_escaped_nl_only_line_redacts",
					line:      `{\"headers\":{\"Authorization\":[\"other\",` + "\n" + `\n` + "\n" + `  \"Bearer qk\"` + "\n]}}\n",
					forbidden: []string{"qk"},
					wantExact: `{\"headers\":{\"Authorization\":[\"other\",` + "\n" + `\n` + "\n" + `  \"Bearer [REDACTED]\"` + "\n]}}",
				},
				{
					name:      "open_bracket_escaped_tab_only_line_redacts",
					line:      `{\"Authorization\":[` + "\n" + `  \t` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{\"Authorization\":[` + "\n" + `  \t` + "\n" + `  \"Bearer [REDACTED]\"` + "\n]}",
				},
				{
					name:      "open_bracket_escaped_ws_line_rejects_following_plain_bearer",
					line:      `{"Authorization":[` + "\n" + `  \t` + "\n" + `  "Bearer qk"` + "\n]}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `{"Authorization":[` + "\n" + `  \t` + "\n" + `  "Bearer qk"` + "\n]}",
				},
				{
					name:      "plain_latched_comma_opener_drops_on_escaped_ws_line",
					line:      `{"Authorization":["other",` + "\n" + `  \t` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `{"Authorization":["other",` + "\n" + `  \t` + "\n" + `  \"Bearer qk\"` + "\n]}",
				},
				{
					name:      "escaped_even_backslash_n_not_treated_as_escaped_ws",
					line:      `{\"Authorization\":[` + "\n" + `  \\n` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `{\"Authorization\":[` + "\n" + `  \\n` + "\n" + `  \"Bearer qk\"` + "\n]}",
				},
				{
					name:      "header_colon_escaped_ws_only_line_redacts_escaped",
					line:      `{\"Authorization\":` + "\n" + `  \t` + "\n" + `  \"Bearer qk\"` + "\n}\n",
					forbidden: []string{"qk"},
					wantExact: `{\"Authorization\":` + "\n" + `  \t` + "\n" + `  \"Bearer [REDACTED]\"` + "\n}",
				},
				{
					name:      "header_colon_escaped_ws_only_line_preserves_plain_quoted",
					line:      `{\"Authorization\":` + "\n" + `  \t` + "\n" + `  "Bearer qk"` + "\n}\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `{\"Authorization\":` + "\n" + `  \t` + "\n" + `  "Bearer qk"` + "\n}",
				},
				{
					name:      "header_colon_escaped_ws_only_line_preserves_bare_bearer",
					line:      `{\"Authorization\":` + "\n" + `  \t` + "\n" + `  Bearer qk` + "\n",
					preserved: []string{"Bearer qk"},
					wantExact: `{\"Authorization\":` + "\n" + `  \t` + "\n" + `  Bearer qk`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}

			t.Run("overflow_materialization_with_escaped_ws_only_line_and_unterminated_bearer", func(t *testing.T) {
				secretLine1 := "ML_ESC_OV_" + strings.Repeat("H", 200)
				secretLine2 := "ML_ESC_TAIL_" + strings.Repeat("T", 40)
				mlSecret := secretLine1 + "\n" + secretLine2
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
				padLine := "pad_" + strings.Repeat("p", 500) + "\n"
				ovOpener := secretLine2 + ` {\"headers\":{\"Authorization\":[\"other\",` + "\n"
				targetBefore := collectorMaxDiagBytes - len(secretLine1) - 1 - len(ovOpener)/2
				for buf.retained.Len()+len(padLine) <= targetBefore {
					if _, err := buf.Write([]byte(padLine)); err != nil {
						t.Fatalf("pad write failed: %v", err)
					}
				}
				tailSeq := secretLine1 + "\n" + ovOpener +
					`  \t` + "\n" +
					`  \"Bearer qk_overflow\"` + "\n]}}\n" +
					`\"Authorization\":\t` + "\n" +
					`  \"Bearer qk_unterm\"`
				writeDiagBoundaryChunks(t, &buf, tailSeq, 17)
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("overflow test unexpectedly hit hard truncation instead of overflow recovery")
				}
				if strings.Contains(got, secretLine1) || strings.Contains(got, secretLine2) {
					t.Fatalf("overflow path leaked multiline secret:\n%s", got[max(0, len(got)-300):])
				}
				if strings.Contains(got, "qk_overflow") || strings.Contains(got, "qk_unterm") {
					t.Fatalf("overflow path leaked Bearer secret across escaped-WS-only or unterminated lines:\n%s", got[max(0, len(got)-300):])
				}
				if strings.Count(got, `\"Bearer [REDACTED]\"`) != 2 {
					t.Fatalf("expected 2 redacted Bearer markers in overflow tail, got:\n%s", got[max(0, len(got)-300):])
				}
			})
		})

		t.Run("equals_delimited_openers_and_escaped_ws_header_colons_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "auth_eq_open_bracket_redacts",
					line:      "auth=[\n  \"Bearer qk\"\n]\n",
					forbidden: []string{"qk"},
					wantExact: "auth=[\n  \"Bearer [REDACTED]\"\n]",
				},
				{
					name:      "authorization_eq_open_bracket_redacts",
					line:      "Authorization=[\n  \"Bearer qk\"\n]\n",
					forbidden: []string{"qk"},
					wantExact: "Authorization=[REDACTED]\n  \"Bearer [REDACTED]\"\n]",
				},
				{
					name:      "proxy_authorization_eq_open_bracket_redacts",
					line:      "Proxy-Authorization=[\n  \"Bearer qk\"\n]\n",
					forbidden: []string{"qk"},
					wantExact: "Proxy-Authorization=[REDACTED]\n  \"Bearer [REDACTED]\"\n]",
				},
				{
					name:      "auth_colon_not_matched",
					line:      "auth:[\n  \"Bearer qk\"\n]\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: "auth:[\n  \"Bearer qk\"\n]",
				},
				{
					name:      "escaped_auth_header_colon_trailing_escaped_tab_redacts",
					line:      `\"Authorization\":\t` + "\n" + `  \"Bearer qk\"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":\t` + "\n" + `  \"Bearer [REDACTED]\"`,
				},
				{
					name:      "escaped_auth_header_colon_trailing_escaped_tab_bare_bearer_preserved",
					line:      `\"Authorization\":\t` + "\n" + `  Bearer qk` + "\n",
					preserved: []string{"Bearer qk"},
					wantExact: `\"Authorization\":\t` + "\n" + `  Bearer qk`,
				},
				{
					name:      "escaped_auth_header_colon_trailing_escaped_tab_plain_quoted_preserved",
					line:      `\"Authorization\":\t` + "\n" + `  "Bearer qk"` + "\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `\"Authorization\":\t` + "\n" + `  "Bearer qk"`,
				},
				{
					name:      "auth_eq_trailing_escaped_tab_escaped_bearer_redacts",
					line:      `auth=\t` + "\n" + `  \"Bearer qk\"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `auth=\t` + "\n" + `  \"Bearer [REDACTED]\"`,
				},
				{
					name:      "auth_eq_no_bracket_bare_bearer_preserved",
					line:      "auth=\n  Bearer qk\n",
					preserved: []string{"Bearer qk"},
					wantExact: "auth=\n  Bearer qk",
				},
				{
					name:      "auth_eq_no_bracket_plain_quoted_redacts",
					line:      "auth=\n  \"Bearer qk\"\n",
					forbidden: []string{"qk"},
					wantExact: "auth=\n  \"Bearer [REDACTED]\"",
				},
				{
					name:      "authorization_eq_escaped_tab_before_open_bracket_redacts",
					line:      `Authorization=\t[` + "\n" + `  \"Bearer qk\"` + "\n]\n",
					forbidden: []string{"qk"},
					wantExact: "Authorization=[REDACTED]\n  \\\"Bearer [REDACTED]\\\"\n]",
				},
				{
					name:      "authorization_eq_escaped_tab_before_open_bracket_plain_preserved",
					line:      `Authorization=\t[` + "\n" + `  "Bearer qk"` + "\n]\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: "Authorization=[REDACTED]\n  \"Bearer qk\"\n]",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})

		t.Run("val_quote_bs1_unified_fail_closed_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "single_escaped_bare_quote_in_array_element_fails_closed",
					line:      `{\"Authorization\":[` + "\n" + `  \"a" "b\",` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `{\"Authorization\":[` + "\n" + `  \"a" "b\",` + "\n" + `  \"Bearer qk\"` + "\n]}",
				},
				{
					name:      "single_escaped_even_2bs_outer_quote_multiline_inner_fails_closed",
					line:      `{\"Authorization\":[` + "\n" + `  \"a\\"b\",` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `{\"Authorization\":[` + "\n" + `  \"a\\"b\",` + "\n" + `  \"Bearer qk\"` + "\n]}",
				},
				{
					name:      "single_escaped_even_2bs_outer_quote_multiline_close_fails_closed",
					line:      `{\"Authorization\":[` + "\n" + `  \"a\\",` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `{\"Authorization\":[` + "\n" + `  \"a\\",` + "\n" + `  \"Bearer qk\"` + "\n]}",
				},
				{
					name:      "single_escaped_valid_trailing_backslash_5bs_redacts",
					line:      `{\"Authorization\":[` + "\n" + `  \"a\\\\\",` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{\"Authorization\":[` + "\n" + `  \"a\\\\\",` + "\n" + `  \"Bearer [REDACTED]\"` + "\n]}",
				},
				{
					name:      "single_escaped_valid_inner_quote_3bs_redacts",
					line:      `{\"Authorization\":[` + "\n" + `  \"a\\\"b\",` + "\n" + `  \"Bearer qk\"` + "\n]}\n",
					forbidden: []string{"qk"},
					wantExact: `{\"Authorization\":[` + "\n" + `  \"a\\\"b\",` + "\n" + `  \"Bearer [REDACTED]\"` + "\n]}",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})
	})

	t.Run("17_s9_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("next_line_open_bracket_continuation_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "json_header_next_line_single_elem_array_redacts",
					line:      `"Authorization":` + "\n" + `  ["Bearer qk"]` + "\n",
					forbidden: []string{"qk"},
					wantExact: `"Authorization":` + "\n" + `  ["Bearer [REDACTED]"]`,
				},
				{
					name:      "json_header_next_line_multi_elem_array_redacts",
					line:      `"Authorization":` + "\n" + `  ["other", "Bearer qk"]` + "\n",
					forbidden: []string{"qk"},
					wantExact: `"Authorization":` + "\n" + `  ["other", "Bearer [REDACTED]"]`,
				},
				{
					name:      "json_header_next_line_two_bearer_elems_redacts_both",
					line:      `"Authorization":` + "\n" + `  ["Bearer qk1", "Bearer qk2"]` + "\n",
					forbidden: []string{"qk1", "qk2"},
					wantExact: `"Authorization":` + "\n" + `  ["Bearer [REDACTED]", "Bearer [REDACTED]"]`,
				},
				{
					name:      "json_header_next_line_bearer_comma_then_third_line_bearer_redacts_both",
					line:      `"Authorization":` + "\n" + `  ["Bearer qk1",` + "\n" + `  "Bearer qk2"]` + "\n",
					forbidden: []string{"qk1", "qk2"},
					wantExact: `"Authorization":` + "\n" + `  ["Bearer [REDACTED]",` + "\n" + `  "Bearer [REDACTED]"]`,
				},
				{
					name:      "json_header_next_line_open_bracket_then_bearer_redacts",
					line:      `"Authorization":` + "\n" + `  [` + "\n" + `    "Bearer qk"` + "\n  ]\n",
					forbidden: []string{"qk"},
					wantExact: `"Authorization":` + "\n" + `  [` + "\n" + `    "Bearer [REDACTED]"` + "\n  ]",
				},
				{
					name:      "json_header_next_line_comma_elem_then_bearer_redacts",
					line:      `"Authorization":` + "\n" + `  ["other",` + "\n" + `    "Bearer qk"` + "\n  ]\n",
					forbidden: []string{"qk"},
					wantExact: `"Authorization":` + "\n" + `  ["other",` + "\n" + `    "Bearer [REDACTED]"` + "\n  ]",
				},
				{
					name:      "unquoted_header_next_line_open_bracket_unterminated_redacts",
					line:      "Authorization:\n  [\n  \"Bearer qk\"",
					forbidden: []string{"qk"},
					wantExact: "Authorization:\n  [\n  \"Bearer [REDACTED]\"",
				},
				{
					name:      "unquoted_header_next_line_comma_elem_unterminated_redacts",
					line:      "Authorization:\n  [\"other\",\n  \"Bearer qk\"",
					forbidden: []string{"qk"},
					wantExact: "Authorization:\n  [\"other\",\n  \"Bearer [REDACTED]\"",
				},
				{
					name:      "auth_eq_next_line_open_bracket_unterminated_redacts",
					line:      "auth=\n  [\n  \"Bearer qk\"",
					forbidden: []string{"qk"},
					wantExact: "auth=\n  [\n  \"Bearer [REDACTED]\"",
				},
				{
					name:      "auth_eq_next_line_single_elem_unterminated_redacts",
					line:      "auth=\n  [\"Bearer qk\"",
					forbidden: []string{"qk"},
					wantExact: "auth=\n  [\"Bearer [REDACTED]\"",
				},
				{
					name:      "escaped_header_next_line_open_bracket_unterminated_redacts",
					line:      `\"Authorization\":` + "\n" + `  [` + "\n" + `  \"Bearer qk\"`,
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  [` + "\n" + `  \"Bearer [REDACTED]\"`,
				},
				{
					name:      "escaped_header_next_line_escaped_tab_before_bracket_redacts_escaped",
					line:      `\"Authorization\":` + "\n" + `  \t[` + "\n" + `  \"Bearer qk\"` + "\n]\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  \t[` + "\n" + `  \"Bearer [REDACTED]\"` + "\n]",
				},
				{
					name:      "escaped_header_next_line_escaped_tab_before_bracket_preserves_plain",
					line:      `\"Authorization\":` + "\n" + `  \t[` + "\n" + `  "Bearer qk"` + "\n]\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `\"Authorization\":` + "\n" + `  \t[` + "\n" + `  "Bearer qk"` + "\n]",
				},
				{
					name:      "escaped_header_next_line_open_bracket_trailing_escaped_tab_redacts",
					line:      `\"Authorization\":` + "\n" + `  [\t` + "\n" + `  \"Bearer qk\"` + "\n]\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  [\t` + "\n" + `  \"Bearer [REDACTED]\"` + "\n]",
				},
				{
					name:      "escaped_tab_header_next_line_plain_single_elem_preserved",
					line:      `\"Authorization\":\t` + "\n" + `  ["Bearer qk"]` + "\n",
					preserved: []string{`["Bearer qk"]`},
					wantExact: `\"Authorization\":\t` + "\n" + `  ["Bearer qk"]`,
				},
				{
					name:      "escaped_tab_header_next_line_escaped_single_elem_redacts",
					line:      `\"Authorization\":\t` + "\n" + `  [\"Bearer qk\"]` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":\t` + "\n" + `  [\"Bearer [REDACTED]\"]`,
				},
				{
					name:      "header_next_line_unquoted_bearer_in_bracket_preserved",
					line:      `"Authorization":` + "\n" + `  [Bearer qk]` + "\n",
					preserved: []string{"[Bearer qk]"},
					wantExact: `"Authorization":` + "\n" + `  [Bearer qk]`,
				},
				{
					name:      "header_next_line_closed_array_then_bearer_preserved",
					line:      `"Authorization":` + "\n" + `  ["other"] "Bearer qk"` + "\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `"Authorization":` + "\n" + `  ["other"] "Bearer qk"`,
				},
				{
					name:      "escaped_tab_before_bracket_mixed_plain_elem_and_escaped_bearer_preserved",
					line:      `\"Authorization\":` + "\n" + `  \t["other", \"Bearer qk\"]` + "\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `\"Authorization\":` + "\n" + `  \t["other", \"Bearer qk\"]`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}

			t.Run("overflow_materialization_with_next_line_open_bracket_and_unterminated_bearer", func(t *testing.T) {
				secretLine1 := "ML_BRK_OV_" + strings.Repeat("H", 200)
				secretLine2 := "ML_BRK_TAIL_" + strings.Repeat("T", 40)
				mlSecret := secretLine1 + "\n" + secretLine2
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
				padLine := "pad_" + strings.Repeat("p", 500) + "\n"
				ovHeader := secretLine2 + " {\"Authorization\":\n"
				targetBefore := collectorMaxDiagBytes - len(secretLine1) - 1 - len(ovHeader)/2
				for buf.retained.Len()+len(padLine) <= targetBefore {
					if _, err := buf.Write([]byte(padLine)); err != nil {
						t.Fatalf("pad write failed: %v", err)
					}
				}
				tailSeq := secretLine1 + "\n" + ovHeader +
					`  ["other",` + "\n" +
					`  "Bearer qk_ov_unterm"`
				writeDiagBoundaryChunks(t, &buf, tailSeq, 19)
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("overflow test unexpectedly hit hard truncation instead of overflow recovery")
				}
				if strings.Contains(got, secretLine1) || strings.Contains(got, secretLine2) {
					t.Fatalf("overflow path leaked multiline secret:\n%s", got[max(0, len(got)-300):])
				}
				if strings.Contains(got, "qk_ov_unterm") {
					t.Fatalf("overflow path leaked Bearer token on unterminated continuation line:\n%s", got[max(0, len(got)-300):])
				}
				if !strings.Contains(got, `"Bearer [REDACTED]"`) {
					t.Fatalf("expected redacted Bearer token in overflow tail:\n%s", got[max(0, len(got)-300):])
				}
			})
		})

		t.Run("folded_quoted_leading_http_whitespace_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "authorization_colon_quoted_leading_spaces_redacts",
					line:      "Authorization:\n  \"  Bearer qk\"\n",
					forbidden: []string{"qk"},
					wantExact: "Authorization:\n  \"  Bearer [REDACTED]\"",
				},
				{
					name:      "auth_eq_quoted_leading_spaces_redacts",
					line:      "auth=\n  \"  Bearer qk\"\n",
					forbidden: []string{"qk"},
					wantExact: "auth=\n  \"  Bearer [REDACTED]\"",
				},
				{
					name:      "escaped_authorization_colon_quoted_leading_spaces_redacts",
					line:      `\"Authorization\":` + "\n" + `  \"  Bearer qk\"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  \"  Bearer [REDACTED]\"`,
				},
				{
					name:      "authorization_colon_quoted_leading_http_tabs_spaces_redacts",
					line:      "Authorization:\n  \"\t\v\f Bearer qk\"\n",
					forbidden: []string{"qk"},
					wantExact: "Authorization:\n  \"\t\v\f Bearer [REDACTED]\"",
				},
				{
					name:      "authorization_colon_quoted_escaped_tab_before_bearer_preserved",
					line:      "Authorization:\n  \"\\t Bearer qk\"\n",
					preserved: []string{`"\t Bearer qk"`},
					wantExact: "Authorization:\n  \"\\t Bearer qk\"",
				},
				{
					name:      "auth_eq_quoted_escaped_tab_before_bearer_preserved",
					line:      "auth=\n  \"\\t Bearer qk\"\n",
					preserved: []string{`"\t Bearer qk"`},
					wantExact: "auth=\n  \"\\t Bearer qk\"",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})

		t.Run("plain_quoted_equals_quote_escaping_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "plain_quoted_key_eq_array_rejects_escaped_bearer",
					line:      `"Authorization"=[` + "\n" + `  \"Bearer qk\"` + "\n]\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `"Authorization"=[` + "\n" + `  \"Bearer qk\"` + "\n]",
				},
				{
					name:      "plain_quoted_key_eq_header_rejects_escaped_bearer",
					line:      `"Authorization"=` + "\n" + `  \"Bearer qk\"` + "\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `"Authorization"=` + "\n" + `  \"Bearer qk\"`,
				},
				{
					name:      "plain_quoted_key_eq_header_with_escaped_ws_line_rejects_escaped_bearer",
					line:      `"Authorization"=` + "\n" + `  \t` + "\n" + `  \"Bearer qk\"` + "\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `"Authorization"=` + "\n" + `  \t` + "\n" + `  \"Bearer qk\"`,
				},
				{
					name:      "plain_quoted_key_eq_header_next_line_bracket_rejects_escaped_bearer",
					line:      `"Authorization"=` + "\n" + `  [` + "\n" + `  \"Bearer qk\"` + "\n]\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `"Authorization"=` + "\n" + `  [` + "\n" + `  \"Bearer qk\"` + "\n]",
				},
				{
					name:      "plain_quoted_key_eq_array_escaped_ws_elem_rejects_escaped_bearer",
					line:      `"Authorization"=[` + "\n" + `  \t \"Bearer qk\"` + "\n]\n",
					preserved: []string{`\"Bearer qk\"`},
					wantExact: `"Authorization"=[` + "\n" + `  \t \"Bearer qk\"` + "\n]",
				},
				{
					name:      "plain_quoted_key_eq_array_redacts_plain_bearer",
					line:      `"Authorization"=[` + "\n" + `  "Bearer qk"` + "\n]\n",
					forbidden: []string{"qk"},
					wantExact: `"Authorization"=[` + "\n" + `  "Bearer [REDACTED]"` + "\n]",
				},
				{
					name:      "plain_quoted_key_eq_header_redacts_plain_bearer",
					line:      `"Authorization"=` + "\n" + `  "Bearer qk"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `"Authorization"=` + "\n" + `  "Bearer [REDACTED]"`,
				},
				{
					name:      "escaped_quoted_key_eq_array_redacts_escaped_and_preserves_plain",
					line:      `\"Authorization\"=[` + "\n" + `  \"Bearer qk\"` + "\n]\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\"=[` + "\n" + `  \"Bearer [REDACTED]\"` + "\n]",
				},
				{
					name:      "escaped_quoted_key_eq_array_preserves_plain_bearer",
					line:      `\"Authorization\"=[` + "\n" + `  "Bearer qk"` + "\n]\n",
					preserved: []string{`"Bearer qk"`},
					wantExact: `\"Authorization\"=[` + "\n" + `  "Bearer qk"` + "\n]",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})

		t.Run("raw_newline_json_string_boundary_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "unterminated_raw_newline_first_element_preserves_parity",
					line:      "{\"Authorization\":[\"unterminated\nfoo\",\n  \"Bearer qk\"",
					preserved: []string{`"Bearer qk"`},
					wantExact: "{\"Authorization\":[\"unterminated\nfoo\",\n  \"Bearer qk\"",
				},
				{
					name:      "unterminated_raw_newline_middle_element_preserves_parity",
					line:      "{\"Authorization\":[\"a\",\n  \"unterminated\nfoo\",\n  \"Bearer qk\"",
					preserved: []string{`"Bearer qk"`},
					wantExact: "{\"Authorization\":[\"a\",\n  \"unterminated\nfoo\",\n  \"Bearer qk\"",
				},
				{
					name:      "escaped_newline_inside_single_escaped_element_redacts_parity",
					line:      `{\"Authorization\":[\"a\",` + "\n" + `  \"ok\nfoo\",` + "\n" + `  \"Bearer qk\"`,
					forbidden: []string{"qk"},
					wantExact: `{\"Authorization\":[\"a\",` + "\n" + `  \"ok\nfoo\",` + "\n" + `  \"Bearer [REDACTED]\"`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})
	})

	t.Run("18_s10_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("folded_quoted_or_bracketed_bearer_intro_parity", func(t *testing.T) {
			redactedElemSecret := strings.Repeat("S", 100)
			for _, tc := range []struct {
				name         string
				line         string
				extraSecrets []string
				forbidden    []string
				preserved    []string
				wantExact    string
			}{
				{
					name:      "authorization_colon_quoted_folded_bearer_token",
					line:      "\"Authorization\":\n  \"Bearer\n  qk\"\n",
					forbidden: []string{"qk"},
					wantExact: "\"Authorization\":\n  \"Bearer\n  [REDACTED]\"",
				},
				{
					name:      "authorization_colon_escaped_quoted_folded_bearer_token",
					line:      `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  qk\"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  [REDACTED]\"`,
				},
				{
					name:      "authorization_colon_unquoted_folded_bearer_token",
					line:      "Authorization:\n  Bearer\n  qk\n",
					forbidden: []string{"qk"},
					wantExact: "Authorization:\n  Bearer\n  [REDACTED]",
				},
				{
					name:      "authorization_colon_escaped_ws_escaped_quoted_folded_bearer_token",
					line:      `\"Authorization\":` + "\n" + `  \n  \"Bearer` + "\n" + `  qk\"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  \n  \"Bearer` + "\n" + `  [REDACTED]\"`,
				},
				{
					name:      "authorization_colon_escaped_ws_blank_line_then_escaped_folded_bearer",
					line:      `\"Authorization\":` + "\n" + `  \n` + "\n" + `  \"Bearer` + "\n" + `  qk\"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  \n` + "\n" + `  \"Bearer` + "\n" + `  [REDACTED]\"`,
				},
				{
					name:      "authorization_colon_escaped_ws_plain_quoted_folded_bearer_rejected",
					line:      `"Authorization":` + "\n" + `  \n  "Bearer` + "\n" + `  qk"` + "\n",
					preserved: []string{"qk"},
					wantExact: `"Authorization":` + "\n" + `  \n  "Bearer` + "\n" + `  qk"`,
				},
				{
					name:      "authorization_colon_same_line_bracket_folded_bearer_token",
					line:      "\"Authorization\":\n  [\"Bearer\n  qk\"]\n",
					forbidden: []string{"qk"},
					wantExact: "\"Authorization\":\n  [\"Bearer\n  [REDACTED]\"]",
				},
				{
					name:      "authorization_colon_same_line_bracket_comma_folded_bearer_token",
					line:      "\"Authorization\":\n  [\"other\", \"Bearer\n  qk\"]\n",
					forbidden: []string{"qk"},
					wantExact: "\"Authorization\":\n  [\"other\", \"Bearer\n  [REDACTED]\"]",
				},
				{
					name:      "authorization_array_open_then_quoted_folded_bearer_token",
					line:      "\"Authorization\": [\n  \"Bearer\n  qk\"]\n",
					forbidden: []string{"qk"},
					wantExact: "\"Authorization\": [\n  \"Bearer\n  [REDACTED]\"]",
				},
				{
					name:      "authorization_array_open_then_comma_folded_bearer_token",
					line:      "\"Authorization\": [\n  \"other\", \"Bearer\n  qk\"]\n",
					forbidden: []string{"qk"},
					wantExact: "\"Authorization\": [\n  \"other\", \"Bearer\n  [REDACTED]\"]",
				},
				{
					name:      "authorization_array_comma_then_escaped_quoted_folded_bearer_token",
					line:      `\"Authorization\":[\"a\",` + "\n" + `  \"Bearer` + "\n" + `  qk\"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":[\"a\",` + "\n" + `  \"Bearer` + "\n" + `  [REDACTED]\"`,
				},
				{
					name:      "authorization_array_unquoted_folded_bearer_rejected",
					line:      "\"Authorization\": [\n  Bearer\n  qk]\n",
					preserved: []string{"qk"},
					wantExact: "\"Authorization\": [\n  Bearer\n  qk]",
				},
				{
					name:      "authorization_eq_quoted_folded_bearer_token",
					line:      "\"Authorization\"=\n  \"Bearer\n  qk\"\n",
					forbidden: []string{"qk"},
					wantExact: "\"Authorization\"=\n  \"Bearer\n  [REDACTED]\"",
				},
				{
					name:      "authorization_eq_escaped_rejected",
					line:      `"Authorization"=` + "\n" + `  \"Bearer` + "\n" + `  qk\"` + "\n",
					preserved: []string{"qk"},
					wantExact: `"Authorization"=` + "\n" + `  \"Bearer` + "\n" + `  qk\"`,
				},
				{
					name:      "escaped_authorization_eq_escaped_folded_bearer_token",
					line:      `\"Authorization\"=` + "\n" + `  \"Bearer` + "\n" + `  qk\"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\"=` + "\n" + `  \"Bearer` + "\n" + `  [REDACTED]\"`,
				},
				{
					name:      "unquoted_auth_eq_quoted_folded_bearer_token",
					line:      "auth=\n  \"Bearer\n  qk\"\n",
					forbidden: []string{"qk"},
					wantExact: "auth=\n  \"Bearer\n  [REDACTED]\"",
				},
				{
					name:      "unquoted_auth_eq_unquoted_folded_bearer_rejected",
					line:      "auth=\n  Bearer\n  qk\n",
					preserved: []string{"qk"},
					wantExact: "auth=\n  Bearer\n  qk",
				},
				{
					name:      "authorization_array_over_4096_lookback_comma_folded_bearer_rejected",
					line:      "\"Authorization\": [\n  \"" + strings.Repeat("x", 4100) + "\", \"Bearer\n  qk\"]\n",
					preserved: []string{"qk"},
					wantExact: "\"Authorization\": [\n  \"" + strings.Repeat("x", 4100) + "\", \"Bearer\n  qk\"]",
				},
				{
					name:         "authorization_array_redacted_elem_then_folded_bearer_redacts_parity",
					line:         "\"Authorization\": [\n  \"" + redactedElemSecret + "\", \"Bearer\n  qk\"]\n",
					extraSecrets: []string{redactedElemSecret},
					forbidden:    []string{redactedElemSecret, "qk"},
					wantExact:    "\"Authorization\": [\n  \"[REDACTED]\", \"Bearer\n  [REDACTED]\"]",
				},
				{
					name:      "unterminated_trailing_token_after_folded_bracket_bearer",
					line:      "\"Authorization\": [\n  \"other\", \"Bearer\n  qk_eof\"",
					forbidden: []string{"qk_eof"},
					wantExact: "\"Authorization\": [\n  \"other\", \"Bearer\n  [REDACTED]\"",
				},
				{
					name:      "folded_quoted_bearer_with_blank_line_before_token",
					line:      "\"Authorization\": [\n  \"Bearer\n    \n  qk\"]\n",
					forbidden: []string{"qk"},
					wantExact: "\"Authorization\": [\n  \"Bearer\n    \n  [REDACTED]\"]",
				},
				{
					name:      "multiple_bearers_same_continuation_line_last_folded",
					line:      "\"Authorization\":\n  [\"Bearer qk1\", \"Bearer\n  qk2\"]\n",
					forbidden: []string{"qk1", "qk2"},
					wantExact: "\"Authorization\":\n  [\"Bearer [REDACTED]\", \"Bearer\n  [REDACTED]\"]",
				},
				{
					name:      "authorization_colon_comma_without_bracket_preserves_token",
					line:      "\"Authorization\":\n  \"other\", \"Bearer\n  qk\"\n",
					preserved: []string{"qk"},
					wantExact: "\"Authorization\":\n  \"other\", \"Bearer\n  qk\"",
				},
				{
					name:      "folded_non_array_prefix_before_quoted_bearer_preserves_token",
					line:      "\"Authorization\":\n  prefix_junk \"Bearer\n  qk\"\n",
					preserved: []string{"qk"},
					wantExact: "\"Authorization\":\n  prefix_junk \"Bearer\n  qk\"",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, tc.extraSecrets, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}

			t.Run("overflow_materialization_with_folded_bracket_bearer_unterminated", func(t *testing.T) {
				secretLine1 := "ML_FOLD_OV_" + strings.Repeat("H", 200)
				secretLine2 := "ML_FOLD_TAIL_" + strings.Repeat("T", 40)
				mlSecret := secretLine1 + "\n" + secretLine2
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
				padLine := "pad_" + strings.Repeat("p", 500) + "\n"
				ovHeader := secretLine2 + " {\"Authorization\": [\n"
				targetBefore := collectorMaxDiagBytes - len(secretLine1) - 1 - len(ovHeader)/2
				for buf.retained.Len()+len(padLine) <= targetBefore {
					if _, err := buf.Write([]byte(padLine)); err != nil {
						t.Fatalf("pad write failed: %v", err)
					}
				}
				tailSeq := secretLine1 + "\n" + ovHeader +
					`  "other", "Bearer` + "\n" +
					`  qk_ov_folded_eof`
				writeDiagBoundaryChunks(t, &buf, tailSeq, 19)
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("overflow test unexpectedly hit hard truncation instead of overflow recovery")
				}
				if strings.Contains(got, secretLine1) || strings.Contains(got, secretLine2) {
					t.Fatalf("overflow path leaked multiline secret:\n%s", got[max(0, len(got)-300):])
				}
				if strings.Contains(got, "qk_ov_folded_eof") {
					t.Fatalf("overflow path leaked folded Bearer token on unterminated trailing line:\n%s", got[max(0, len(got)-300):])
				}
				if !strings.Contains(got, "  [REDACTED]") {
					t.Fatalf("expected redacted folded Bearer token in overflow tail:\n%s", got[max(0, len(got)-300):])
				}
			})
		})

		t.Run("embedded_cr_folded_header_and_array_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "folded_unquoted_cr_before_bearer_redacts",
					line:      "Authorization:\n  \rBearer qk\n",
					forbidden: []string{"qk"},
					wantExact: "Authorization:\n  \rBearer [REDACTED]",
				},
				{
					name:      "folded_plain_quoted_cr_before_quote_redacts",
					line:      "\"Authorization\":\n  \r\"Bearer qk\"\n",
					forbidden: []string{"qk"},
					wantExact: "\"Authorization\":\n  \r\"Bearer [REDACTED]\"",
				},
				{
					name:      "folded_escaped_quoted_cr_before_quote_redacts",
					line:      `\"Authorization\":` + "\n  \r" + `\"Bearer qk\"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n  \r" + `\"Bearer [REDACTED]\"`,
				},
				{
					name:      "folded_cr_before_bracket_array_redacts",
					line:      "\"Authorization\":\n  \r[\"a\",\n  \r\"Bearer qk\"]\n",
					forbidden: []string{"qk"},
					wantExact: "\"Authorization\":\n  \r[\"a\",\n  \r\"Bearer [REDACTED]\"]",
				},
				{
					name:      "folded_array_element_cr_before_elem_redacts",
					line:      "\"Authorization\": [\n  \r\"a\",\n  \"Bearer qk\"]\n",
					forbidden: []string{"qk"},
					wantExact: "\"Authorization\": [\n  \r\"a\",\n  \"Bearer [REDACTED]\"]",
				},
				{
					name:      "folded_array_cr_before_folded_bearer_then_token_redacts",
					line:      "\"Authorization\": [\n  \r\"Bearer\n  qk\"]\n",
					forbidden: []string{"qk"},
					wantExact: "\"Authorization\": [\n  \r\"Bearer\n  [REDACTED]\"]",
				},
				{
					name:      "folded_cr_inside_quotes_before_bearer_preserved",
					line:      "\"Authorization\": [\n  \"\rBearer qk\"]\n",
					preserved: []string{`Bearer qk`},
					wantExact: "\"Authorization\": [\n  \"\rBearer qk\"]",
				},
				{
					name:      "folded_cr_inside_quotes_before_folded_bearer_preserved",
					line:      "\"Authorization\": [\n  \"\rBearer\n  qk\"]\n",
					preserved: []string{"qk"},
					wantExact: "\"Authorization\": [\n  \"\rBearer\n  qk\"]",
				},
				{
					name:      "header_only_cr_inside_quotes_before_bearer_preserved",
					line:      "\"Authorization\":\n  \"\rBearer qk\"\n",
					preserved: []string{`Bearer qk`},
					wantExact: "\"Authorization\":\n  \"\rBearer qk\"",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})

		t.Run("escaped_quote_depth_power_of_two_minus_one_parity", func(t *testing.T) {
			bs3 := strings.Repeat(`\`, 3)
			bs5 := strings.Repeat(`\`, 5)
			bs7 := strings.Repeat(`\`, 7)
			bs11 := strings.Repeat(`\`, 11)
			bs17 := strings.Repeat(`\`, 17)
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "val_bs5_close_bs17_rejected_parity",
					line:      `{\"Authorization\":[` + bs5 + `"a` + bs17 + `",` + "\n" + `  ` + bs5 + `"Bearer qk` + bs5 + `"` + "\n",
					preserved: []string{"Bearer qk"},
					wantExact: `{\"Authorization\":[` + bs5 + `"a` + bs17 + `",` + "\n" + `  ` + bs5 + `"Bearer qk` + bs5 + `"`,
				},
				{
					name:      "val_bs5_after_escaped_ws_comma_rejected_parity",
					line:      `{\"Authorization\":[` + "\n" + `  \"a\",` + "\n" + `  ` + bs5 + `"Bearer qk` + bs5 + `"` + "\n",
					preserved: []string{"Bearer qk"},
					wantExact: `{\"Authorization\":[` + "\n" + `  \"a\",` + "\n" + `  ` + bs5 + `"Bearer qk` + bs5 + `"`,
				},
				{
					name:      "val_bs5_same_line_comma_rejected_parity",
					line:      `{\"Authorization\":[\"a\", ` + bs5 + `"Bearer qk` + bs5 + `"` + "\n",
					preserved: []string{"Bearer qk"},
					wantExact: `{\"Authorization\":[\"a\", ` + bs5 + `"Bearer qk` + bs5 + `"`,
				},
				{
					name:      "val_bs1_close_bs5_valid_inner_literal_backslash_redacts_parity",
					line:      `{\"Authorization\":[\"a\\\\\",` + "\n" + `  \"Bearer qk\"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `{\"Authorization\":[\"a\\\\\",` + "\n" + `  \"Bearer [REDACTED]\"`,
				},
				{
					name:      "val_bs3_close_bs11_valid_double_escaped_literal_backslash_redacts_parity",
					line:      `\"Authorization\":[` + bs3 + `"a` + bs11 + `",` + "\n" + `  ` + bs3 + `"Bearer qk` + bs3 + `"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":[` + bs3 + `"a` + bs11 + `",` + "\n" + `  ` + bs3 + `"Bearer [REDACTED]` + bs3 + `"`,
				},
				{
					name:      "val_bs7_valid_triple_escaped_redacts_parity",
					line:      `\"Authorization\":[` + bs7 + `"a` + bs7 + `",` + "\n" + `  ` + bs7 + `"Bearer qk` + bs7 + `"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":[` + bs7 + `"a` + bs7 + `",` + "\n" + `  ` + bs7 + `"Bearer [REDACTED]` + bs7 + `"`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}
		})
	})

	t.Run("19_s11_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("escaped_ws_separator_lines_between_folded_bearer_and_token_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				forbidden []string
				preserved []string
				wantExact string
			}{
				{
					name:      "colon_folded_bearer_then_escaped_tab_line_then_qk_unterminated",
					line:      `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \t` + "\n" + `  qk\"`,
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \t` + "\n" + `  [REDACTED]\"`,
				},
				{
					name:      "colon_folded_bearer_then_escaped_nl_line_then_qk_unterminated",
					line:      `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \n` + "\n" + `  qk\"`,
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \n` + "\n" + `  [REDACTED]\"`,
				},
				{
					name:      "array_folded_bearer_then_escaped_tab_line_then_qk_unterminated",
					line:      `"Authorization": [` + "\n" + `  "Bearer` + "\n" + `  \t` + "\n" + `  qk"`,
					forbidden: []string{"qk"},
					wantExact: `"Authorization": [` + "\n" + `  "Bearer` + "\n" + `  \t` + "\n" + `  [REDACTED]"`,
				},
				{
					name:      "unquoted_colon_folded_bearer_then_escaped_tab_line_then_qk_unterminated",
					line:      "Authorization:\n  Bearer\n" + `  \t` + "\n  qk",
					forbidden: []string{"qk"},
					wantExact: "Authorization:\n  Bearer\n" + `  \t` + "\n  [REDACTED]",
				},
				{
					name:      "colon_folded_bearer_then_escaped_tab_line_then_qk_terminated",
					line:      `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \t` + "\n" + `  qk\"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \t` + "\n" + `  [REDACTED]\"`,
				},
				{
					name:      "array_folded_bearer_then_multiple_escaped_ws_lines_then_qk",
					line:      `"Authorization": [` + "\n" + `  "Bearer` + "\n" + `  \t` + "\n" + `  \r` + "\n" + `  \u000a` + "\n" + `  \\n` + "\n" + `  qk"]` + "\n",
					forbidden: []string{"qk"},
					wantExact: `"Authorization": [` + "\n" + `  "Bearer` + "\n" + `  \t` + "\n" + `  \r` + "\n" + `  \u000a` + "\n" + `  \\n` + "\n" + `  [REDACTED]"]`,
				},
				{
					name:      "inline_explicit_bearer_then_escaped_ws_line_then_qk",
					line:      `"Authorization": "Bearer` + "\n" + `  \t` + "\n" + `  qk"` + "\n",
					forbidden: []string{"qk"},
					wantExact: `"Authorization": "Bearer` + "\n" + `  \t` + "\n" + `  [REDACTED]"`,
				},
				{
					name:      "unquoted_colon_folded_bearer_then_escaped_fv_u000d_lines_then_qk",
					line:      "Authorization:\n  Bearer\n" + `  \f \v \u000d` + "\n  qk\n",
					forbidden: []string{"qk"},
					wantExact: "Authorization:\n  Bearer\n" + `  \f \v \u000d` + "\n  [REDACTED]",
				},
				{
					name:      "non_explicit_folded_bearer_then_escaped_tab_line_preserves_short_token",
					line:      "foo Bearer\n" + `  \t` + "\n  qk\n",
					preserved: []string{"qk"},
					wantExact: "foo Bearer\n" + `  \t` + "\n  qk",
				},
				{
					name:      "non_explicit_folded_bearer_then_escaped_tab_line_redacts_long_token",
					line:      "foo Bearer\n" + `  \t` + "\n  tok123456\n",
					forbidden: []string{"tok123456"},
					wantExact: "foo Bearer\n" + `  \t` + "\n  [REDACTED]",
				},
				{
					name:      "folded_bearer_then_unterminated_escaped_ws_line_only",
					line:      `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \t`,
					preserved: []string{"Bearer", `\t`},
					wantExact: `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \t`,
				},
				{
					name:      "negative_non_whitespace_escape_drops_pending_bearer",
					line:      `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \x` + "\n" + `  qk\"` + "\n",
					preserved: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \x` + "\n" + `  qk\"`,
				},
				{
					name:      "negative_plain_text_line_drops_pending_bearer",
					line:      `"Authorization": [` + "\n" + `  "Bearer` + "\n  @other\n" + `  qk"` + "\n",
					preserved: []string{"@other", "qk"},
					wantExact: `"Authorization": [` + "\n" + `  "Bearer` + "\n  @other\n" + `  qk"`,
				},
				{
					name:      "negative_closing_quote_line_drops_pending_bearer",
					line:      `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \"` + "\n" + `  qk\"` + "\n",
					preserved: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \"` + "\n" + `  qk\"`,
				},
				{
					name:      "negative_trailing_lone_backslash_line_drops_pending_bearer",
					line:      `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \` + "\n" + `  qk\"` + "\n",
					preserved: []string{"qk"},
					wantExact: `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \` + "\n" + `  qk\"`,
				},
				{
					name:      "negative_non_sep_unicode_escape_u0008_drops_pending_bearer",
					line:      "Authorization:\n  Bearer\n" + `  \u0008` + "\n  qk\n",
					preserved: []string{"qk"},
					wantExact: "Authorization:\n  Bearer\n" + `  \u0008` + "\n  qk",
				},
				{
					name:      "negative_bearer_fold_long_token_does_not_bridge_across_escaped_nl_line",
					line:      "Authorization: Bearer tok_12345678\n" + `  \n` + "\n  suffix99\n",
					forbidden: []string{"tok_12345678"},
					preserved: []string{"suffix99"},
					wantExact: "Authorization: Bearer [REDACTED]\n" + `  \n` + "\n  suffix99",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, tc.forbidden, tc.preserved, tc.wantExact)
				})
			}

			for _, term := range []struct {
				name   string
				suffix string
			}{
				{name: "unterminated", suffix: ""},
				{name: "terminated", suffix: "\n"},
			} {
				t.Run("overflow_materialization_escaped_ws_after_folded_bearer_"+term.name, func(t *testing.T) {
					secretLine1 := "ML_ESCWS_OV_" + strings.Repeat("H", 200)
					secretLine2 := "ML_ESCWS_TAIL_" + strings.Repeat("T", 40)
					mlSecret := secretLine1 + "\n" + secretLine2
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
					padLine := "pad_" + strings.Repeat("p", 500) + "\n"
					ovHeader := secretLine2 + ` \"Authorization\":` + "\n"
					targetBefore := collectorMaxDiagBytes - len(secretLine1) - 1 - len(ovHeader)/2
					for buf.retained.Len()+len(padLine) <= targetBefore {
						if _, err := buf.Write([]byte(padLine)); err != nil {
							t.Fatalf("pad write failed: %v", err)
						}
					}
					tok := "qk_ov_esc_" + term.name
					tailSeq := secretLine1 + "\n" + ovHeader +
						`  \"Bearer` + "\n" +
						`  \t` + "\n" +
						`  ` + tok + `\"` + term.suffix
					writeDiagBoundaryChunks(t, &buf, tailSeq, 19)
					got := buf.String()
					if strings.Contains(got, "[diagnostics truncated]") {
						t.Fatalf("overflow test unexpectedly hit hard truncation instead of overflow recovery")
					}
					if strings.Contains(got, secretLine1) || strings.Contains(got, secretLine2) {
						t.Fatalf("overflow path leaked multiline secret:\n%s", got[max(0, len(got)-300):])
					}
					if strings.Contains(got, tok) {
						t.Fatalf("overflow path leaked Bearer token after escaped-ws line:\n%s", got[max(0, len(got)-300):])
					}
					if !strings.Contains(got, `  [REDACTED]\"`) {
						t.Fatalf("expected redacted Bearer token in overflow tail:\n%s", got[max(0, len(got)-300):])
					}
				})
			}

			t.Run("overlong_escaped_ws_continuation_line_preserves_explicit_bearer", func(t *testing.T) {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
				payload := `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" +
					strings.Repeat(` \t`, 90000) + "\n" +
					`  qk_after_overlong\"` + "\n"
				writeDiagBoundaryChunks(t, &buf, payload, 4096)
				got := buf.String()
				if !strings.Contains(got, "[overlong diagnostic line omitted]") {
					t.Fatalf("expected overlong marker in output:\n%s", got)
				}
				if strings.Contains(got, "qk_after_overlong") {
					t.Fatalf("leaked Bearer token after overlong escaped-ws continuation line:\n%s", got)
				}
				if !strings.Contains(got, `  [REDACTED]\"`) {
					t.Fatalf("expected redacted Bearer token after overlong escaped-ws line:\n%s", got)
				}
			})
		})
	})

	t.Run("20_s12_review_regressions", func(t *testing.T) {
		t.Parallel()
		t.Run("overlong_escaped_ws_continuation_lines", func(t *testing.T) {
			t.Run("explicit_bearer_overlong_escaped_ws_variants", func(t *testing.T) {
				for _, tc := range []struct {
					name      string
					header    string
					body      string
					tail      string
					step      int
					wantSub   []string
					forbidden []string
					preserved []string
				}{
					{
						name:      "short_qk_after_90k_escaped_tab_terminated",
						header:    `\"Authorization\":` + "\n" + `  \"Bearer` + "\n",
						body:      strings.Repeat(` \t`, 90000) + "\n",
						tail:      `  qk_t\"` + "\n",
						step:      4096,
						wantSub:   []string{"[overlong diagnostic line omitted]", `  [REDACTED]\"`},
						forbidden: []string{"qk_t"},
					},
					{
						name:      "short_qk_after_90k_escaped_tab_unterminated",
						header:    `\"Authorization\":` + "\n" + `  \"Bearer` + "\n",
						body:      strings.Repeat(` \t`, 90000) + "\n",
						tail:      `  qk_u\"`,
						step:      4096,
						wantSub:   []string{"[overlong diagnostic line omitted]", `  [REDACTED]\"`},
						forbidden: []string{"qk_u"},
					},
					{
						name:      "short_qk_after_90k_uppercase_escaped_T",
						header:    `\"Authorization\":` + "\n" + `  \"Bearer` + "\n",
						body:      strings.Repeat(` \T`, 90000) + "\n",
						tail:      `  qk_T\"` + "\n",
						step:      4096,
						wantSub:   []string{"[overlong diagnostic line omitted]", `  [REDACTED]\"`},
						forbidden: []string{"qk_T"},
					},
					{
						name:      "short_qk_after_90k_escaped_nl",
						header:    `\"Authorization\":` + "\n" + `  \"Bearer` + "\n",
						body:      strings.Repeat(` \n`, 90000) + "\n",
						tail:      `  qk_n\"` + "\n",
						step:      4096,
						wantSub:   []string{"[overlong diagnostic line omitted]", `  [REDACTED]\"`},
						forbidden: []string{"qk_n"},
					},
					{
						name:      "chunk_split_across_escaped_tab_and_u000a",
						header:    "Authorization:\n  Bearer\n",
						body:      strings.Repeat(` \t`, 50000) + strings.Repeat(` \u000a`, 25000) + "\n",
						tail:      "  qk_s\n",
						step:      257,
						wantSub:   []string{"[overlong diagnostic line omitted]", "  [REDACTED]"},
						forbidden: []string{"qk_s"},
					},
					{
						name:      "non_explicit_after_90k_escaped_tab_preserves_short",
						header:    "foo Bearer\n",
						body:      strings.Repeat(` \t`, 90000) + "\n",
						tail:      "  qk\n",
						step:      4096,
						wantSub:   []string{"[overlong diagnostic line omitted]", "  qk"},
						preserved: []string{"qk"},
					},
					{
						name:      "non_explicit_after_90k_escaped_tab_redacts_long",
						header:    "foo Bearer\n",
						body:      strings.Repeat(` \t`, 90000) + "\n",
						tail:      "  tok123456\n",
						step:      4096,
						wantSub:   []string{"[overlong diagnostic line omitted]", "  [REDACTED]"},
						forbidden: []string{"tok123456"},
					},
					{
						name:      "negative_non_escaped_ws_prefix_before_90k_escaped_tab_drops_bearer",
						header:    `\"Authorization\":` + "\n" + `  \"Bearer` + "\n",
						body:      "benign_non_token_prefix " + strings.Repeat(` \t`, 90000) + "\n",
						tail:      `  qk_p\"` + "\n",
						step:      4096,
						wantSub:   []string{"[overlong diagnostic line omitted]", `  qk_p\"`},
						preserved: []string{"qk_p"},
					},
					{
						name:      "negative_non_escaped_ws_prefix_long_token_after_dropped_bearer",
						header:    `\"Authorization\":` + "\n" + `  \"Bearer` + "\n",
						body:      "benign_non_token_prefix " + strings.Repeat(` \t`, 90000) + "\n",
						tail:      `  tok_dropped_999\"` + "\n",
						step:      4096,
						wantSub:   []string{"[overlong diagnostic line omitted]", `  tok_dropped_999\"`},
						preserved: []string{"tok_dropped_999"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.header+tc.body+tc.tail, tc.step)
						got := buf.String()
						for _, sub := range tc.wantSub {
							if !strings.Contains(got, sub) {
								t.Fatalf("%s missing %q:\n%s", tc.name, sub, got)
							}
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s leaked %q:\n%s", tc.name, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s over-redacted %q:\n%s", tc.name, keep, got)
							}
						}
					})
				}
			})

			t.Run("auth_header_only_and_auth_array_overlong_escaped_ws", func(t *testing.T) {
				for _, tc := range []struct {
					name      string
					payload   string
					forbidden []string
					preserved []string
				}{
					{
						name:      "header_only_escaped_tab_allows_escaped_quoted_bearer",
						payload:   `\"Authorization\":` + "\n" + strings.Repeat(` \t`, 90000) + "\n" + `  \"Bearer qk_e\"` + "\n",
						forbidden: []string{"qk_e"},
					},
					{
						name:      "header_only_escaped_tab_rejects_plain_quoted_bearer",
						payload:   `\"Authorization\":` + "\n" + strings.Repeat(` \t`, 90000) + "\n" + `  "Bearer qk_p"` + "\n",
						preserved: []string{"qk_p"},
					},
					{
						name:      "header_only_uppercase_T_drops_header_only_state",
						payload:   `\"Authorization\":` + "\n" + strings.Repeat(` \T`, 90000) + "\n" + `  \"Bearer qk_uT\"` + "\n",
						preserved: []string{"qk_uT"},
					},
					{
						name:      "auth_array_comma_escaped_tab_allows_first_element_quoted_bearer",
						payload:   `\"Authorization\": [\"a\",` + "\n" + strings.Repeat(` \t`, 90000) + "\n" + `  \"Bearer qk_1\"]` + "\n",
						forbidden: []string{"qk_1"},
					},
					{
						name:      "auth_array_comma_escaped_tab_rejects_second_element_over_lookback",
						payload:   `\"Authorization\": [\"a\",` + "\n" + strings.Repeat(` \t`, 90000) + "\n" + `  \"b\", \"Bearer qk_2\"]` + "\n",
						preserved: []string{"qk_2"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						writeDiagBoundaryChunks(t, &buf, tc.payload, 4096)
						got := buf.String()
						if !strings.Contains(got, "[overlong diagnostic line omitted]") {
							t.Fatalf("%s missing overlong marker:\n%s", tc.name, got)
						}
						for _, bad := range tc.forbidden {
							if strings.Contains(got, bad) {
								t.Fatalf("%s leaked %q:\n%s", tc.name, bad, got)
							}
						}
						for _, keep := range tc.preserved {
							if !strings.Contains(got, keep) {
								t.Fatalf("%s over-redacted %q:\n%s", tc.name, keep, got)
							}
						}
					})
				}
			})
		})

		t.Run("folded_short_bearer_head_and_multiline_splits", func(t *testing.T) {
			t.Run("multi_segment_redaction_and_non_leak_parity", func(t *testing.T) {
				for _, tc := range []struct {
					name      string
					input     string
					forbidden []string
					preserved []string
				}{
					{
						name:      "explicit_escaped_tab_bearer_token_bearer_plus_qk_terminated",
						input:     `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \t` + "\n" + `  Bearer` + "\n" + `  qk_2b\"` + "\n",
						forbidden: []string{"qk_2b"},
					},
					{
						name:      "explicit_escaped_tab_bearer_token_bearer_plus_qk_unterminated",
						input:     `\"Authorization\":` + "\n" + `  \"Bearer` + "\n" + `  \t` + "\n" + `  Bearer` + "\n" + `  qk_2b\"`,
						forbidden: []string{"qk_2b"},
					},
					{
						name:      "folded_bearer_4_plus_4_terminated",
						input:     `"Authorization": "Bearer` + "\n  abcd\n  efgh\"\n",
						forbidden: []string{"abcd", "efgh"},
					},
					{
						name:      "folded_bearer_4_plus_4_unterminated",
						input:     `"Authorization": "Bearer` + "\n  abcd\n  efgh\"",
						forbidden: []string{"abcd", "efgh"},
					},
					{
						name:      "same_line_explicit_4_plus_4_terminated",
						input:     `"Authorization": "Bearer abcd` + "\n  efgh\"\n",
						forbidden: []string{"abcd", "efgh"},
					},
					{
						name:      "same_line_explicit_4_plus_4_unterminated",
						input:     `"Authorization": "Bearer abcd` + "\n  efgh\"",
						forbidden: []string{"abcd", "efgh"},
					},
					{
						name:      "same_line_explicit_bearer_word_plus_qk",
						input:     "Authorization: Bearer Bearer\n  qk\n",
						forbidden: []string{"qk"},
					},
					{
						name:      "folded_auth_header_then_same_line_bearer_4_plus_4",
						input:     "Authorization:\n  Bearer abcd\n  efgh\n",
						forbidden: []string{"abcd", "efgh"},
					},
					{
						name:      "auth_array_same_line_bearer_4_plus_4",
						input:     "\"Authorization\": [\n  \"Bearer abcd\n  efgh\"]\n",
						forbidden: []string{"abcd", "efgh"},
					},
					{
						name:      "explicit_3_line_split_2_2_4_terminated",
						input:     "Authorization: Bearer\n  ab\n  cd\n  efgh\nafter prose\n",
						forbidden: []string{"\n  ab", "\n  cd", "\n  efgh"},
						preserved: []string{"after prose"},
					},
					{
						name:      "explicit_3_line_split_2_2_4_unterminated",
						input:     "Authorization: Bearer\n  ab\n  cd\n  efgh",
						forbidden: []string{"\n  ab", "\n  cd", "\n  efgh"},
					},
					{
						name:      "same_line_explicit_3_line_split_2_2_4",
						input:     "Authorization: Bearer ab\n  cd\n  efgh\nafter prose\n",
						forbidden: []string{"Bearer ab", "\n  cd", "\n  efgh"},
						preserved: []string{"after prose"},
					},
					{
						name:      "non_explicit_2_line_split_4_4",
						input:     "foo Bearer\n  abcd\n  efgh\nafter prose\n",
						forbidden: []string{"abcd", "efgh"},
						preserved: []string{"after prose"},
					},
					{
						name:      "non_explicit_3_line_split_2_2_4_terminated",
						input:     "foo Bearer\n  ab\n  cd\n  efgh\nafter prose\n",
						forbidden: []string{"\n  ab", "\n  cd", "\n  efgh"},
						preserved: []string{"after prose"},
					},
					{
						name:      "non_explicit_3_line_split_2_2_4_unterminated",
						input:     "foo Bearer\n  ab\n  cd\n  efgh",
						forbidden: []string{"\n  ab", "\n  cd", "\n  efgh"},
					},
					{
						name:      "non_explicit_same_line_4_plus_4",
						input:     "foo Bearer abcd\n  efgh\nafter prose\n",
						forbidden: []string{"abcd", "efgh"},
						preserved: []string{"after prose"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(tc.input, nil, nil))
						for _, bad := range tc.forbidden {
							if strings.Contains(direct, bad) {
								t.Fatalf("%s whole output unexpectedly kept %q:\n%s", tc.name, bad, direct)
							}
						}
						for _, step := range diagParityChunkSteps(len(tc.input), paritySteps) {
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
									t.Fatalf("%s step=%d over-redacted %q:\n%s", tc.name, step, keep, got)
								}
							}
						}
					})
				}
			})

			t.Run("negative_exact_parity_lt8_and_prose_boundaries", func(t *testing.T) {
				for _, tc := range []struct {
					name      string
					input     string
					wantExact string
				}{
					{
						name:      "explicit_4_plus_2_preserves_tail_terminated",
						input:     "Authorization: Bearer abcd\n  xy\n",
						wantExact: "Authorization: Bearer [REDACTED]\n  xy",
					},
					{
						name:      "explicit_4_plus_2_preserves_tail_unterminated",
						input:     "Authorization: Bearer abcd\n  xy",
						wantExact: "Authorization: Bearer [REDACTED]\n  xy",
					},
					{
						name:      "explicit_2_plus_2_plus_1_preserves_cd_and_x",
						input:     "Authorization: Bearer ab\n  cd\n  x\n",
						wantExact: "Authorization: Bearer [REDACTED]\n  cd\n  x",
					},
					{
						name:      "non_explicit_2_plus_2_plus_1_preserves_all",
						input:     "foo Bearer ab\n  cd\n  x\n",
						wantExact: "foo Bearer ab\n  cd\n  x",
					},
					{
						name:      "closing_quote_before_eol_does_not_fold",
						input:     "\"Authorization\": \"Bearer abcd\"\n  efgh\n",
						wantExact: "\"Authorization\": \"Bearer [REDACTED]\"\n  efgh",
					},
					{
						name:      "explicit_4_followed_by_prose_with_space_preserved",
						input:     "Authorization: Bearer abcd\n  connection refused\n",
						wantExact: "Authorization: Bearer [REDACTED]\n  connection refused",
					},
					{
						name:      "explicit_4_with_trailing_space_before_nl_does_not_fold",
						input:     "Authorization: Bearer abcd \n  efgh\n",
						wantExact: "Authorization: Bearer [REDACTED] \n  efgh",
					},
					{
						name:      "explicit_bearer_word_plus_1b_preserved",
						input:     "Authorization: Bearer Bearer\n  x\n",
						wantExact: "Authorization: Bearer [REDACTED]\n  x",
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						assertParity(t, tc.name, tc.input, nil, nil, nil, tc.wantExact)
					})
				}
			})

			t.Run("overflow_materialization_3line_short_splits", func(t *testing.T) {
				for _, variant := range []struct {
					name       string
					bearerLine string
					seqLines   string
					forbidden  []string
				}{
					{
						name:       "explicit_3line_split",
						bearerLine: "Authorization: Bearer\n",
						seqLines:   "  ab\n  cd\n",
						forbidden:  []string{"\n  ab", "\n  cd", "  efgh"},
					},
					{
						name:       "non_explicit_3line_split",
						bearerLine: "foo Bearer\n",
						seqLines:   "  ab\n  cd\n",
						forbidden:  []string{"\n  ab", "\n  cd", "  efgh"},
					},
				} {
					for _, term := range []struct {
						name   string
						suffix string
					}{
						{name: "terminated", suffix: "\n"},
						{name: "unterminated", suffix: ""},
					} {
						t.Run(variant.name+"_"+term.name, func(t *testing.T) {
							secretLine1 := "ML_SFOLD_" + strings.Repeat("H", 200)
							secretLine2 := "ML_SFOLD_T_" + strings.Repeat("T", 40)
							mlSecret := secretLine1 + "\n" + secretLine2
							var buf BoundedDiagBuffer
							buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
							padLine := "pad_" + strings.Repeat("p", 500) + "\n"
							ovLine := secretLine2 + " " + variant.bearerLine
							targetBefore := collectorMaxDiagBytes - len(secretLine1) - 1 - len(ovLine)/2
							for buf.retained.Len()+len(padLine) <= targetBefore {
								if _, err := buf.Write([]byte(padLine)); err != nil {
									t.Fatalf("pad write failed: %v", err)
								}
							}
							tailSeq := secretLine1 + "\n" + ovLine + variant.seqLines + "  efgh" + term.suffix
							writeDiagBoundaryChunks(t, &buf, tailSeq, 17)
							got := buf.String()
							if strings.Contains(got, "[diagnostics truncated]") {
								t.Fatalf("overflow test hit unexpected truncation:\n%s", got[max(0, len(got)-300):])
							}
							if strings.Contains(got, secretLine1) || strings.Contains(got, secretLine2) {
								t.Fatalf("overflow test leaked multiline secret:\n%s", got[max(0, len(got)-300):])
							}
							for _, bad := range variant.forbidden {
								if strings.Contains(got, bad) {
									t.Fatalf("overflow test leaked %q:\n%s", bad, got[max(0, len(got)-300):])
								}
							}
							if !strings.Contains(got, "  [REDACTED]") {
								t.Fatalf("expected redacted tail in overflow test:\n%s", got[max(0, len(got)-300):])
							}
						})
					}
				}
			})
		})

		t.Run("uppercase_escaped_bearer_separators_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				wantExact string
			}{
				{
					name:      "explicit_upper_T_terminated",
					line:      `Authorization: Bearer\Tqk_uT` + "\n",
					wantExact: `Authorization: Bearer\T[REDACTED]`,
				},
				{
					name:      "explicit_upper_N_unterminated",
					line:      `Authorization: Bearer\N  qk_uN`,
					wantExact: `Authorization: Bearer\N  [REDACTED]`,
				},
				{
					name:      "explicit_upper_R_F_V_U000A_U000D_terminated",
					line:      `Authorization: Bearer\R\F\V\U000A\U000D  qk_mix` + "\n",
					wantExact: `Authorization: Bearer\R\F\V\U000A\U000D  [REDACTED]`,
				},
				{
					name:      "folded_upper_F_V_U000C_U0009_lines",
					line:      "Authorization:\n  Bearer\n" + `  \F \V \U0009 \U000C \u000A \u000B \u000D` + "\n  qk_fold\n",
					wantExact: "Authorization:\n  Bearer\n" + `  \F \V \U0009 \U000C \u000A \u000B \u000D` + "\n  [REDACTED]",
				},
				{
					name:      "non_explicit_upper_T_long_token",
					line:      `foo Bearer\Ttok_upper_1234` + "\n",
					wantExact: `foo Bearer\T[REDACTED]`,
				},
				{
					name:      "non_explicit_upper_R_short_token_preserved",
					line:      `foo Bearer\Rqk` + "\n",
					wantExact: `foo Bearer\Rqk`,
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, nil, nil, tc.wantExact)
				})
			}
		})

		t.Run("unicode_non_ascii_whitespace_blank_line_parity", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				line      string
				wantExact string
			}{
				{
					name:      "nbsp_breaks_auth_array_lookback",
					line:      "\"Authorization\": [\"a\",\n\u00a0\n  \"Bearer qk_nbsp\"]\n",
					wantExact: "\"Authorization\": [\"a\",\n\u00a0\n  \"Bearer qk_nbsp\"]",
				},
				{
					name:      "ideographic_space_breaks_auth_header_only",
					line:      "\"Authorization\":\n\u3000\n  \"Bearer qk_ideo\"\n",
					wantExact: "\"Authorization\":\n\u3000\n  \"Bearer qk_ideo\"",
				},
				{
					name:      "nbsp_breaks_pending_bearer",
					line:      "Authorization: Bearer\n\u00a0\n  tok_nbsp_12345\n",
					wantExact: "Authorization: Bearer\n\u00a0\n  tok_nbsp_12345",
				},
				{
					name:      "ideographic_space_breaks_pending_bearer_fold",
					line:      "Authorization: Bearer tok_head_12345\n\u3000\n  tok_cont_12345\n",
					wantExact: "Authorization: Bearer [REDACTED]\n\u3000\n  tok_cont_12345",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.line, nil, nil, nil, tc.wantExact)
				})
			}
		})
	})

	t.Run("21_s13_review_regressions", func(t *testing.T) {
		t.Parallel()
		assertRedactedStreamingAndDirect := func(t *testing.T, name, input string, extraSecrets, forbidden, preserved []string) {
			t.Helper()
			direct := strings.TrimSpace(sanitizeCollectorDiagnosticsWithExporterID(input, extraSecrets, nil))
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
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, extraSecrets...)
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

		runOverflowFoldCase := func(t *testing.T, name, seq string, forbidden, preserved []string, wantExactRedacted bool) {
			t.Helper()
			secretLine1 := "ML_S13_" + strings.Repeat("H", 200)
			secretLine2 := "ML_S13_T_" + strings.Repeat("T", 40)
			mlSecret := secretLine1 + "\n" + secretLine2
			for _, step := range []int{0, 17} {
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
				padLine := "pad13_" + strings.Repeat("p", 500) + "\n"
				ovLine := secretLine2 + " " + seq
				targetBefore := collectorMaxDiagBytes - len(secretLine1) - 1 - len(ovLine)/2
				for buf.retained.Len()+len(padLine) <= targetBefore {
					if _, err := buf.Write([]byte(padLine)); err != nil {
						t.Fatalf("%s pad write failed: %v", name, err)
					}
				}
				tailSeq := secretLine1 + "\n" + ovLine
				writeDiagBoundaryChunks(t, &buf, tailSeq, step)
				got := buf.String()
				if strings.Contains(got, "[diagnostics truncated]") {
					t.Fatalf("%s step=%d unexpected truncation:\n%s", name, step, got[max(0, len(got)-300):])
				}
				if strings.Contains(got, secretLine1) || strings.Contains(got, secretLine2) {
					t.Fatalf("%s step=%d leaked multiline secret:\n%s", name, step, got[max(0, len(got)-300):])
				}
				for _, bad := range forbidden {
					if strings.Contains(got, bad) {
						t.Fatalf("%s step=%d leaked %q:\n%s", name, step, bad, got[max(0, len(got)-300):])
					}
				}
				for _, keep := range preserved {
					if !strings.Contains(got, keep) {
						t.Fatalf("%s step=%d missing %q:\n%s", name, step, keep, got[max(0, len(got)-300):])
					}
				}
				if wantExactRedacted && !strings.Contains(got, "[REDACTED]") {
					t.Fatalf("%s step=%d missing [REDACTED]:\n%s", name, step, got[max(0, len(got)-300):])
				}
			}
		}

		t.Run("p1_1_7byte_min1_splits", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				preserved []string
			}{
				{
					name:      "same_line_7_plus_1_terminated",
					input:     "foo Bearer 1234567\n  8\nafter prose\n",
					forbidden: []string{"1234567", "\n  8"},
					preserved: []string{"after prose"},
				},
				{
					name:      "same_line_7_plus_1_unterminated",
					input:     "foo Bearer 1234567\n  8",
					forbidden: []string{"1234567", "\n  8"},
				},
				{
					name:      "3_line_4_3_1_terminated",
					input:     "foo Bearer\n  abcd\n  efg\n  h\nafter prose\n",
					forbidden: []string{"abcd", "efg", "\n  h"},
					preserved: []string{"after prose"},
				},
				{
					name:      "3_line_4_3_1_unterminated",
					input:     "foo Bearer\n  abcd\n  efg\n  h",
					forbidden: []string{"abcd", "efg", "\n  h"},
				},
				{
					name:      "4_line_2_2_3_1_terminated",
					input:     "foo Bearer\n  ab\n  cd\n  efg\n  h\nafter prose\n",
					forbidden: []string{"\n  ab", "\n  cd", "\n  efg", "\n  h"},
					preserved: []string{"after prose"},
				},
				{
					name:      "same_line_4_3_1_terminated",
					input:     "foo Bearer abcd\n  efg\n  h\nafter prose\n",
					forbidden: []string{"abcd", "efg", "\n  h"},
					preserved: []string{"after prose"},
				},
				{
					name:      "same_line_2_2_3_1_terminated",
					input:     "foo Bearer ab\n  cd\n  efg\n  h\nafter prose\n",
					forbidden: []string{"ab", "cd", "efg", "\n  h"},
					preserved: []string{"after prose"},
				},
				{
					name:      "1_plus_7_terminated",
					input:     "foo Bearer 1\n  2345678\nafter prose\n",
					forbidden: []string{"Bearer 1", "2345678"},
					preserved: []string{"after prose"},
				},
				{
					name:      "explicit_2_plus_5_plus_1_terminated",
					input:     "Authorization: Bearer ab\n  cdefg\n  h\nafter prose\n",
					forbidden: []string{"Bearer ab", "cdefg", "\n  h"},
					preserved: []string{"after prose"},
				},
				{
					name:      "explicit_2_plus_5_plus_1_unterminated",
					input:     "Authorization: Bearer ab\n  cdefg\n  h",
					forbidden: []string{"Bearer ab", "cdefg", "\n  h"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertRedactedStreamingAndDirect(t, tc.name, tc.input, nil, tc.forbidden, tc.preserved)
				})
			}

			for _, tc := range []struct {
				name      string
				input     string
				wantExact string
			}{
				{
					name:      "negative_7_byte_alone_terminated",
					input:     "foo Bearer 1234567\nafter prose\n",
					wantExact: "foo Bearer 1234567\nafter prose",
				},
				{
					name:      "negative_7_byte_alone_unterminated",
					input:     "foo Bearer 1234567",
					wantExact: "foo Bearer 1234567",
				},
				{
					name:      "negative_4_plus_3_terminated",
					input:     "foo Bearer\n  abcd\n  efg\nafter prose\n",
					wantExact: "foo Bearer\n  abcd\n  efg\nafter prose",
				},
				{
					name:      "negative_explicit_2_plus_5_terminated",
					input:     "Authorization: Bearer ab\n  cdefg\nafter prose\n",
					wantExact: "Authorization: Bearer [REDACTED]\n  cdefg\nafter prose",
				},
				{
					name:      "negative_explicit_2_plus_5_unterminated",
					input:     "Authorization: Bearer ab\n  cdefg",
					wantExact: "Authorization: Bearer [REDACTED]\n  cdefg",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.input, nil, nil, nil, tc.wantExact)
				})
			}

			for _, tc := range []struct {
				name      string
				seq       string
				forbidden []string
				preserved []string
			}{
				{
					name:      "overflow_7_plus_1_terminated",
					seq:       "foo Bearer 1234567\n  8\nafter prose\n",
					forbidden: []string{"1234567", "\n  8"},
					preserved: []string{"after prose"},
				},
				{
					name:      "overflow_7_plus_1_unterminated",
					seq:       "foo Bearer 1234567\n  8",
					forbidden: []string{"1234567", "\n  8"},
				},
				{
					name:      "overflow_explicit_2_5_1_unterminated",
					seq:       "Authorization: Bearer ab\n  cdefg\n  h",
					forbidden: []string{"cdefg", "\n  h"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					runOverflowFoldCase(t, tc.name, tc.seq, tc.forbidden, tc.preserved, true)
				})
			}
		})

		t.Run("p1_2_abandoned_short_fold_bleed", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				preserved []string
			}{
				{
					name:      "abandoned_non_indented_second_bearer_resolves",
					input:     "foo Bearer abcd\nbar Bearer wxyz\n  1234\n",
					forbidden: []string{"wxyz", "1234"},
					preserved: []string{"foo Bearer abcd"},
				},
				{
					name:      "abandoned_non_indented_second_bearer_unterminated",
					input:     "foo Bearer abcd\nbar Bearer wxyz\n  1234",
					forbidden: []string{"wxyz", "1234"},
					preserved: []string{"foo Bearer abcd"},
				},
				{
					name:      "abandoned_space_broken_second_bearer_resolves",
					input:     "foo Bearer abcd\n  bar Bearer wxyz\n  1234\n",
					forbidden: []string{"wxyz", "1234"},
					preserved: []string{"foo Bearer abcd", "  bar Bearer"},
				},
				{
					name:      "positive_consecutive_resolved_plus_new_fold",
					input:     "foo Bearer abcd\n  efgh\" foo Bearer wxyz\n  1234\n",
					forbidden: []string{"abcd", "efgh", "wxyz", "1234"},
				},
				{
					name:      "positive_consecutive_resolved_plus_new_fold_unterminated",
					input:     "foo Bearer abcd\n  efgh\" foo Bearer wxyz\n  1234",
					forbidden: []string{"abcd", "efgh", "wxyz", "1234"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertRedactedStreamingAndDirect(t, tc.name, tc.input, nil, tc.forbidden, tc.preserved)
				})
			}

			assertParity(
				t,
				"abandoned_both_short_exact_parity",
				"foo Bearer abcd\nbar Bearer wxyz\nafter prose\n",
				nil,
				nil,
				nil,
				"foo Bearer abcd\nbar Bearer wxyz\nafter prose",
			)

			runOverflowFoldCase(
				t,
				"overflow_abandoned_fold_unterminated",
				"foo Bearer abcd\nbar Bearer wxyz\n  1234",
				[]string{"wxyz", "1234"},
				[]string{"foo Bearer abcd"},
				true,
			)
			runOverflowFoldCase(
				t,
				"overflow_positive_consecutive_resolved_unterminated",
				"foo Bearer abcd\n  efgh\" foo Bearer wxyz\n  1234",
				[]string{"abcd", "efgh", "wxyz", "1234"},
				nil,
				true,
			)
		})

		t.Run("p1_3_intraline_escaped_fold_and_ge10_token_defers", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				preserved []string
			}{
				{
					name:      "explicit_wrapped_intraline_escaped_nl_terminated",
					input:     "Authorization:\n  Bearer\n" + `  xyzw\n  pq` + "\n  rs\nafter prose\n",
					forbidden: []string{"xyzw", "pq", "\n  rs"},
					preserved: []string{"after prose"},
				},
				{
					name:      "explicit_wrapped_intraline_escaped_nl_unterminated",
					input:     "Authorization:\n  Bearer\n" + `  xyzw\n  pq` + "\n  rs",
					forbidden: []string{"xyzw", "pq", "\n  rs"},
				},
				{
					name:      "trailing_intraline_escaped_nl_terminated",
					input:     `foo Bearer x123\n  y4` + "\n  z56\n",
					forbidden: []string{"x123", "y4", "z56"},
				},
				{
					name:      "trailing_intraline_u000a_terminated",
					input:     `foo Bearer x123\u000a  y4` + "\n  z56\n",
					forbidden: []string{"x123", "y4", "z56"},
				},
				{
					name:      "ge10_raw_deferred_midline_segment",
					input:     "foo Bearer abc\n" + `  d\u000a   ef` + "\n  gh\nafter prose\n",
					forbidden: []string{"abc", "ef", "gh"},
					preserved: []string{"after prose"},
				},
				{
					name:      "ge10_raw_deferred_midline_segment_unterminated",
					input:     "foo Bearer abc\n" + `  d\u000a   ef` + "\n  gh",
					forbidden: []string{"abc", "ef", "gh"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertRedactedStreamingAndDirect(t, tc.name, tc.input, nil, tc.forbidden, tc.preserved)
				})
			}

			assertParity(
				t,
				"explicit_wrapped_intraline_lt8_preserved",
				"Authorization:\n  Bearer\n"+`  xyzw\n  pq`+"\nafter prose\n",
				nil,
				nil,
				nil,
				"Authorization:\n  Bearer\n"+`  xyzw\n  pq`+"\nafter prose",
			)
			assertParity(
				t,
				"ge10_raw_deferred_lt8_preserved",
				"foo Bearer abc\n"+`  d\u000a   ef`+"\nafter prose\n",
				nil,
				nil,
				nil,
				"foo Bearer abc\n"+`  d\u000a   ef`+"\nafter prose",
			)

			runOverflowFoldCase(
				t,
				"overflow_explicit_intraline_escaped_nl_unterminated",
				"Authorization:\n  Bearer\n"+`  xyzw\n  pq`+"\n  rs",
				[]string{"xyzw", "pq", "\n  rs"},
				nil,
				true,
			)
			runOverflowFoldCase(
				t,
				"overflow_ge10_raw_deferred_unterminated",
				"foo Bearer abc\n"+`  d\u000a   ef`+"\n  gh",
				[]string{"abc", "ef", "gh"},
				nil,
				true,
			)
		})

		t.Run("p1_4_blank_lines_and_overlong_fold_completion", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				input     string
				wantExact string
			}{
				{
					name:      "ascii_blank_line_breaks_short_fold_terminated",
					input:     "foo Bearer\n  ab\n  \n  cdefgh\n",
					wantExact: "foo Bearer\n  ab\n  \n  cdefgh",
				},
				{
					name:      "ascii_blank_line_breaks_short_fold_unterminated",
					input:     "foo Bearer\n  ab\n  \n  cdefgh",
					wantExact: "foo Bearer\n  ab\n  \n  cdefgh",
				},
				{
					name:      "ascii_blank_line_breaks_long_bearer_fold",
					input:     "Authorization: Bearer tok_head_12345\n  \n  tok_cont_12345\n",
					wantExact: "Authorization: Bearer [REDACTED]\n  \n  tok_cont_12345",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					assertParity(t, tc.name, tc.input, nil, nil, nil, tc.wantExact)
				})
			}

			for _, tc := range []struct {
				name      string
				input     string
				forbidden []string
				preserved []string
			}{
				{
					name:      "overlong_eol_resolves_short_fold",
					input:     "foo Bearer\n  abcd\n  efgh" + strings.Repeat("A", 300000) + "\n",
					forbidden: []string{"abcd"},
				},
				{
					name:      "overlong_escaped_nl_resolves_short_fold",
					input:     "foo Bearer\n  abcd\n  efgh" + strings.Repeat(`\n  ijkl`, 50000) + "\n",
					forbidden: []string{"abcd"},
				},
				{
					name:      "overlong_trailing_spaces_preserves_abcd",
					input:     "foo Bearer\n  abcd\n  efgh" + strings.Repeat(" ", 300000) + "\n",
					preserved: []string{"foo Bearer\n  abcd"},
				},
				{
					name:      "overlong_quote_boundary_resolves_short_fold",
					input:     "foo Bearer\n  abcd\n  efgh\" " + strings.Repeat("x", 300000) + "\n",
					forbidden: []string{"abcd"},
				},
				{
					name:      "overlong_negative_space_after_short_piece_keeps_abcd",
					input:     "foo Bearer\n  abcd\n  efgh " + strings.Repeat("x", 300000) + "\n",
					preserved: []string{"foo Bearer\n  abcd"},
				},
				{
					name:      "overlong_spaces_between_abcd_and_efgh_keeps_abcd",
					input:     "foo Bearer\n  abcd\n" + strings.Repeat(" ", 300000) + "\n  efgh\n",
					preserved: []string{"foo Bearer\n  abcd", "  efgh"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf BoundedDiagBuffer
					buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
					writeDiagBoundaryChunks(t, &buf, tc.input, 4096)
					got := buf.String()
					if !strings.Contains(got, "[overlong diagnostic line omitted]") {
						t.Fatalf("%s missing overlong marker:\n%s", tc.name, got)
					}
					for _, bad := range tc.forbidden {
						if strings.Contains(got, bad) {
							t.Fatalf("%s leaked %q:\n%s", tc.name, bad, got)
						}
					}
					for _, keep := range tc.preserved {
						if !strings.Contains(got, keep) {
							t.Fatalf("%s missing %q:\n%s", tc.name, keep, got)
						}
					}
				})
			}
		})

		t.Run("p1_5_short_fold_expansion_respects_collectorMaxDiagBytes_cap", func(t *testing.T) {
			for _, term := range []struct {
				name   string
				suffix string
			}{
				{name: "terminated", suffix: "\n"},
				{name: "unterminated", suffix: ""},
			} {
				t.Run("expand_short_folds_near_cap_"+term.name, func(t *testing.T) {
					for _, step := range []int{0, 64} {
						var buf BoundedDiagBuffer
						buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{})
						padLine := "p13_" + strings.Repeat("x", 1020) + "\n"
						head := "foo Bearer ab\n  cd\n"
						tail := "  efgh" + term.suffix
						// Keep retained right below collectorMaxDiagBytes before expanding 2B -> 10B folds.
						reserve := len(head) + len(tail) + 6
						for buf.retained.Len()+len(padLine) <= collectorMaxDiagBytes-reserve {
							if _, err := buf.Write([]byte(padLine)); err != nil {
								t.Fatalf("pad write failed: %v", err)
							}
						}
						rem := (collectorMaxDiagBytes - reserve) - buf.retained.Len()
						if rem > 1 {
							if _, err := buf.Write([]byte(strings.Repeat("q", rem-1) + "\n")); err != nil {
								t.Fatalf("exact pad write failed: %v", err)
							}
						}
						writeDiagBoundaryChunks(t, &buf, head+tail, step)
						got := buf.String()
						if buf.retained.Len() > collectorMaxDiagBytes {
							t.Fatalf("step=%d retained.Len()=%d > cap=%d", step, buf.retained.Len(), collectorMaxDiagBytes)
						}
						if len(got) > collectorMaxDiagBytes+len("\n[diagnostics truncated]") {
							t.Fatalf("step=%d output len=%d exceeded max=%d", step, len(got), collectorMaxDiagBytes+len("\n[diagnostics truncated]"))
						}
						if !strings.Contains(got, "[diagnostics truncated]") {
							t.Fatalf("step=%d expected [diagnostics truncated] in capped output tail:\n%s", step, got[max(0, len(got)-200):])
						}
						for _, bad := range []string{"Bearer ab", "\n  cd", "efgh"} {
							if strings.Contains(got, bad) {
								t.Fatalf("step=%d leaked %q:\n%s", step, bad, got[max(0, len(got)-200):])
							}
						}
					}
				})
			}

			t.Run("expand_short_folds_at_cap_with_multiline_secret_trigger", func(t *testing.T) {
				secretLine1 := "ML_CAP13_" + strings.Repeat("A", 180)
				secretLine2 := "ML_CAP13_B_" + strings.Repeat("B", 40)
				mlSecret := secretLine1 + "\n" + secretLine2
				var buf BoundedDiagBuffer
				buf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, mlSecret)
				padLine := "pcap_" + strings.Repeat("y", 500) + "\n"
				ovLine := secretLine2 + " foo Bearer ab\n"
				// Push retained close enough to collectorMaxDiagBytes that rewriting secretLine1 -> [REDACTED]
				// or keeping long tail still redacts mlSecret while remaining strictly capped.
				for buf.retained.Len()+len(padLine) <= collectorMaxDiagBytes-len(secretLine1)-1-len(ovLine)-20 {
					if _, err := buf.Write([]byte(padLine)); err != nil {
						t.Fatalf("pad write failed: %v", err)
					}
				}
				rem := (collectorMaxDiagBytes - len(secretLine1) - 1 - len(ovLine) - 20) - buf.retained.Len()
				if rem > 1 {
					if _, err := buf.Write([]byte(strings.Repeat("z", rem-1) + "\n")); err != nil {
						t.Fatalf("exact pad write failed: %v", err)
					}
				}
				// Exceed rawBytes hysteresis / collectorMaxDiagBytes with multiline trigger + short fold tail.
				payload := secretLine1 + "\n" + ovLine + "  cd\n  efgh\n" + strings.Repeat("w", 200) + "\n"
				writeDiagBoundaryChunks(t, &buf, payload, 19)
				got := buf.String()
				if buf.retained.Len() > collectorMaxDiagBytes {
					t.Fatalf("retained.Len()=%d > cap=%d", buf.retained.Len(), collectorMaxDiagBytes)
				}
				if len(got) > collectorMaxDiagBytes+len("\n[diagnostics truncated]") {
					t.Fatalf("output len=%d exceeded max=%d", len(got), collectorMaxDiagBytes+len("\n[diagnostics truncated]"))
				}
				if strings.Contains(got, secretLine1) || strings.Contains(got, secretLine2) {
					t.Fatalf("leaked multiline secret at collectorMaxDiagBytes boundary:\n%s", got[max(0, len(got)-300):])
				}
				for _, bad := range []string{"Bearer ab", "\n  cd", "efgh"} {
					if strings.Contains(got, bad) {
						t.Fatalf("leaked short fold token %q near cap:\n%s", bad, got[max(0, len(got)-300):])
					}
				}
			})
		})
	})

}
