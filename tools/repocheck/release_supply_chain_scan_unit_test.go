// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// assertPairedLinearScaling verifies that largeWork scales within maxRatio of
// smallWork using paired, interleaved measurement rounds. Calibrating each
// workload independently to an OS-appropriate target batch window avoids
// Windows 15.625ms coarse-timer quantization and keeps small/large heap churn
// comparable across rounds; isolating GC debt before calibration and each
// measurement, alternating order, and gating fail-closed on the median paired
// per-iteration ratio absorb single-round stalls while catching quadratic
// regressions.
func assertPairedLinearScaling(t *testing.T, label string, smallWork, largeWork func(), maxRatio float64) {
	t.Helper()

	smallWork()
	largeWork()

	const (
		maxCalibIters = 1 << 18
		rounds        = 5
	)
	targetBatch := 10 * time.Millisecond
	minBatchFloor := 500 * time.Microsecond
	if runtime.GOOS == "windows" {
		// Windows time.Since can quantize to 15.625ms _INTERRUPT_TIME ticks.
		// Requiring 3 probes >= 48ms (> 3 ticks) guarantees > 46.875ms true
		// batch duration so measurement rounds never hit zero-tick deltas.
		targetBatch = 48 * time.Millisecond
		minBatchFloor = 15 * time.Millisecond
	}

	measure := func(fn func(), n int) time.Duration {
		start := time.Now()
		for range n {
			fn()
		}
		return time.Since(start)
	}

	calibrate := func(fn func()) int {
		runtime.GC()
		iters := 1
		for iters < maxCalibIters {
			d1 := measure(fn, iters)
			d2 := measure(fn, iters)
			d3 := measure(fn, iters)
			if min(d1, d2, d3) >= targetBatch {
				break
			}
			iters *= 2
		}
		return iters
	}

	smallIters := calibrate(smallWork)
	largeIters := calibrate(largeWork)

	ratios := make([]float64, 0, rounds)
	smallDurs := make([]time.Duration, 0, rounds)
	largeDurs := make([]time.Duration, 0, rounds)
	for round := range rounds {
		var dSmall, dLarge time.Duration
		if round%2 == 0 {
			runtime.GC()
			dSmall = measure(smallWork, smallIters)
			runtime.GC()
			dLarge = measure(largeWork, largeIters)
		} else {
			runtime.GC()
			dLarge = measure(largeWork, largeIters)
			runtime.GC()
			dSmall = measure(smallWork, smallIters)
		}
		smallDurs = append(smallDurs, dSmall)
		largeDurs = append(largeDurs, dLarge)
		perSmall := float64(max(dSmall, minBatchFloor)) / float64(smallIters)
		perLarge := float64(dLarge) / float64(largeIters)
		ratios = append(ratios, perLarge/perSmall)
	}

	sorted := slices.Clone(ratios)
	slices.Sort(sorted)
	medianRatio := sorted[len(sorted)/2]
	t.Logf("%s paired scaling (smallIters=%d largeIters=%d): median=%.2fx rounds=%.2f small=%v large=%v",
		label, smallIters, largeIters, medianRatio, ratios, smallDurs, largeDurs)
	if !(medianRatio <= maxRatio) {
		t.Fatalf("%s paired scaling median ratio = %.2fx, want <= %.1fx (smallIters=%d largeIters=%d rounds=%.2f small=%v large=%v)",
			label, medianRatio, maxRatio, smallIters, largeIters, ratios, smallDurs, largeDurs)
	}
}

func TestWalkAwkTokensAndBashScanState(t *testing.T) {
	t.Run("regex after operators and keywords preserves enclosing brace block", func(t *testing.T) {
		exprs := []struct {
			name string
			stmt string
		}{
			{"colon", `if (0 ? /a/ : /}/) { }`},
			{"left_bracket", `if (arr[/}/]) { }`},
			{"star", `if (1 * /}/) { }`},
			{"percent", `if (1 % /}/) { }`},
			{"caret", `if (2 ^ /}/) { }`},
			{"lt", `if (0 < /}/) { }`},
			{"gt", `if (0 > /}/) { }`},
			{"plus", `if (0 + /}/) { }`},
			{"minus", `if (0 - /}/) { }`},
			{"slash_div", `if (0 && (1 / /}/)) { }`},
			{"div_assign", `if (0) { x /= /}/ }`},
			{"else_kw", `if (0) { x = 1 } else /}/`},
			{"do_kw", `do /}/; while (0)`},
			{"return_kw", `return /}/`},
			{"print_kw", `print /}/`},
			{"printf_kw", `printf /}/`},
			{"in_kw", `if (k in /}/) { }`},
			{"delete_kw", `delete /}/`},
			{"exit_kw", `exit /}/`},
			{"if_paren_regex", `if (0) /}/`},
			{"while_paren_regex", `while (0) /}/`},
			{"for_paren_regex", `for (;0;) /}/`},
			{"nested_paren_div_then_if_regex", `if ((1 + 2) / 2 > 0) /}/`},
			{"if_regex_dq_then_comment", `if (0) /"/; x = 1 # "`},
			{"regex_tab_escape_class", `if (0) /[\t]/; if (0) /}/`},
			{"regex_backslash_class", `if (0) /[\\]/; if (0) /}/`},
			{"regex_escaped_rbracket_class", `if (0) /[\]]/; if (0) /}/`},
			{"regex_negated_rbracket_class", `if (0) /[^]]/; if (0) /}/`},
			{"regex_negated_escaped_rbracket_class", `if (0) /[^\]]/; if (0) /}/`},
		}
		for _, tc := range exprs {
			t.Run(tc.name, func(t *testing.T) {
				prog := fmt.Sprintf("function f() {\n  %s\n  sentinel = 42\n}", tc.stmt)
				openIdx := strings.IndexByte(prog, '{')
				body, err := extractAwkBraceBlock(prog, openIdx)
				if err != nil {
					t.Fatalf("extractAwkBraceBlock failed: %v", err)
				}
				if !strings.Contains(body, "sentinel = 42") {
					t.Fatalf("extracted body truncated at regex brace:\n%s", body)
				}
			})
		}
	})

	t.Run("character class escapes close regexes cleanly for portability checks", func(t *testing.T) {
		validProgs := []string{
			`BEGIN { a = /[\t]/; b = /a\/b/ }`,
			`BEGIN { a = /[\\]/; b = /a\/b/ }`,
			`BEGIN { a = /[\]]/; b = /a\/b/ }`,
			`BEGIN { a = /[^]]/; b = /a\/b/ }`,
			`BEGIN { a = /[^\]]/; b = /a\/b/ }`,
		}
		for _, prog := range validProgs {
			if err := checkAwkProgramPosixPortability("common.sh", prog); err != nil {
				t.Fatalf("checkAwkProgramPosixPortability(%q): %v", prog, err)
			}
		}
		for _, prog := range []string{
			`BEGIN { a = /[\t]/; b = /[/]/ }`,
			`BEGIN { a = /[\\]/; b = /[/]/ }`,
			`BEGIN { a = /[\]]/; b = /[/]/ }`,
			`BEGIN { a = /[^]]/; b = /[/]/ }`,
			`BEGIN { a = /[^\]]/; b = /[/]/ }`,
		} {
			if err := checkAwkProgramPosixPortability("common.sh", prog); err == nil {
				t.Fatalf("checkAwkProgramPosixPortability unexpectedly accepted unescaped '/' inside [...] after %q", prog)
			}
		}
	})

	t.Run("postfix increment and decrement keep following slash as division", func(t *testing.T) {
		for _, prog := range []string{`x++/2`, `x--/2`, `arr[0]/2`, `1 / 2 / 3`, `(a + b) / 2`, `substr(s, 1, 2) / 2`, `print(x) / 2`, `return (x) / 2`} {
			slashIdx := strings.IndexByte(prog, '/')
			var slashKind awkLexKind
			if err := walkAwkTokens(prog, func(idx int, _ byte, kind awkLexKind, _ bool) error {
				if idx == slashIdx {
					slashKind = kind
				}
				return nil
			}); err != nil {
				t.Fatalf("walkAwkTokens(%q): %v", prog, err)
			}
			if slashKind != awkLexCode {
				t.Fatalf("slash kind in %q = %v, want awkLexCode", prog, slashKind)
			}
		}
	})

	t.Run("bashScanState handles arithmetic bitshifts, ANSI-C, case in cmd subst, and FIFO heredocs", func(t *testing.T) {
		script := strings.Join([]string{
			`local hdr_file="$1" # don't trust unescaped input`,
			`echo " <<EOF"`,
			`x=1 # <<EOF`,
			`cat <<'EOF' # ignore decoy body with ' apostrophe`,
			`LC_ALL=C awk 'BEGIN { decoy = 1 }'`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { inline_ok = 1 }' <<'EOF'`,
			`LC_ALL=C awk 'BEGIN { after_inline_decoy = 1 }'`,
			`EOF`,
			`local q=$'don\'t'`,
			`local mask1=$((1 << true))`,
			`local mask2=$(((1 << true)))`,
			`local mask3="$(((1 << true)))"`,
			`(( (1 + 2) << true ))`,
			`echo ok && (( 1 << true ))`,
			`arr[1 << true]=1`,
			`arr[1<<true]=1`,
			`local -a brr=([1 << true]=x)`,
			`arr=([1 << true]=x)`,
			`local x=${s:1<<true:1}`,
			`local y=${a[1 << true]}`,
			`if [[ ${a[1 << true]} -eq 9 ]]; then :; fi`,
			`LC_ALL=C awk 'BEGIN { after_arith_ok = 1 }'`,
			`true`,
			`cat<<'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_unspaced = 1 }'`,
			`EOF`,
			`((true); echo ok)`,
			`((true)`,
			`  echo multiline_subshell_ok`,
			`)`,
			`local sub_x="$((true); echo ok)"`,
			`cat <<'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_subshell = 1 }'`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { after_subshell_ok = 1 }'`,
			`cat <<'A' <<'B'`,
			`B`,
			`LC_ALL=C awk 'BEGIN { decoy_a = 1 }'`,
			`A`,
			`LC_ALL=C awk 'BEGIN { decoy_b = 1 }'`,
			`B`,
			`LC_ALL=C awk 'BEGIN { final_ok = 1 }'`,
		}, "\n")
		progs := extractActiveBashAwkPrograms(script)
		joined := strings.Join(progs, "\n")
		for _, decoy := range []string{"decoy", "decoy_unspaced", "decoy_subshell", "decoy_a", "decoy_b"} {
			if strings.Contains(joined, decoy) {
				t.Fatalf("heredoc %s leaked into active awk programs:\n%s", decoy, joined)
			}
		}
		for _, want := range []string{"inline_ok = 1", "after_arith_ok = 1", "after_subshell_ok = 1", "final_ok = 1"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected active awk %q missing, got:\n%s", want, joined)
			}
		}

		cmdSubstScript := strings.Join([]string{
			`if ! next_url="$(`,
			`  case "${y:-a}" in`,
			`    a) echo "escaped'quote" ;;`,
			`    (b|c) echo ok ;;`,
			`  esac`,
			`  if false; then`,
			`    cat <<'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_cmd_subst = 1 }'`,
			`EOF`,
			`  fi`,
			`  printf '%s\n' "${final_headers}" | LC_ALL=C awk '`,
			`  BEGIN {`,
			`    x = "\""`,
			`    real_cmd_subst = 1`,
			`  }`,
			`  '`,
			`)"; then`,
			`  return 1`,
			`fi`,
		}, "\n")
		cmdSubstProgs := strings.Join(extractActiveBashAwkPrograms(cmdSubstScript), "\n")
		if strings.Contains(cmdSubstProgs, "decoy_cmd_subst") {
			t.Fatalf("command-substitution heredoc decoy leaked into active awk programs:\n%s", cmdSubstProgs)
		}
		if !strings.Contains(cmdSubstProgs, "real_cmd_subst = 1") {
			t.Fatalf("command-substitution active awk program lost:\n%s", cmdSubstProgs)
		}
	})

	t.Run("bashScanState handles brace replacements, pipeline introducers, globs, multiline subshells, comments, backticks, and hyphenated heredocs", func(t *testing.T) {
		script := strings.Join([]string{
			`local s="{a"`,
			`local a="${s/{/b}"`,
			`local foo=""`,
			`local d="${foo:-{}"`,
			`cat <<'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_brace = 1 }'`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { after_brace_ok = 1 }'`,
			`time (( 1 << true ))`,
			`time -p (( 1 << true ))`,
			`! (( 1 << true )) || echo ok`,
			`time ! (( 1 << true )) || echo ok`,
			`! time -p (( 1 << true )) || echo ok`,
			`(( 16#ff << true ))`,
			`LC_ALL=C awk 'BEGIN { after_introducer_ok = 1 }'`,
			`true`,
			`ls foo[[] 2>/dev/null || echo ok`,
			`echo foo[bar`,
			`cat <<'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_glob = 1 }'`,
			`EOF`,
			`arr[`,
			`  1 << true`,
			`]=1`,
			`LC_ALL=C awk 'BEGIN { after_glob_and_multiline_arr_ok = 1 }'`,
			`true`,
			`x=$((`,
			`  echo sub_in`,
			`); cat <<'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_cmd_subst_subshell = 1 }'`,
			`EOF`,
			`true)`,
			`((true # (`,
			`  echo comment_subshell_ok`,
			`)`,
			`)`,
			`cat <<'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_comment_subshell = 1 }'`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { after_speculative_subshell_ok = 1 }'`,
			`cat <<'END-OF-FILE'`,
			`LC_ALL=C awk 'BEGIN { decoy_hyphen_sq = 1 }'`,
			`END-OF-FILE`,
			`cat <<"END-OF-FILE"`,
			`LC_ALL=C awk 'BEGIN { decoy_hyphen_dq = 1 }'`,
			`END-OF-FILE`,
			`cat <<\END-OF-FILE`,
			`LC_ALL=C awk 'BEGIN { decoy_hyphen_bs = 1 }'`,
			`END-OF-FILE`,
			`cat <<END-OF-FILE`,
			`LC_ALL=C awk 'BEGIN { decoy_hyphen_bare = 1 }'`,
			`END-OF-FILE`,
			`cat <<''`,
			`LC_ALL=C awk 'BEGIN { decoy_empty_delim = 1 }'`,
			``,
			`local bt1="` + "`" + `echo '"'` + "`" + `"`,
			`local bt2=` + "`" + `echo '"'` + "`",
			`cat <<'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_after_bt = 1 }'`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { after_heredoc_and_bt_ok = 1 }'`,
		}, "\n")
		joined := strings.Join(extractActiveBashAwkPrograms(script), "\n")
		for _, decoy := range []string{
			"decoy_brace",
			"decoy_glob",
			"decoy_cmd_subst_subshell",
			"decoy_comment_subshell",
			"decoy_hyphen_sq",
			"decoy_hyphen_dq",
			"decoy_hyphen_bs",
			"decoy_hyphen_bare",
			"decoy_empty_delim",
			"decoy_after_bt",
		} {
			if strings.Contains(joined, decoy) {
				t.Fatalf("heredoc %s leaked into active awk programs:\n%s", decoy, joined)
			}
		}
		for _, want := range []string{
			"after_brace_ok = 1",
			"after_introducer_ok = 1",
			"after_glob_and_multiline_arr_ok = 1",
			"after_speculative_subshell_ok = 1",
			"after_heredoc_and_bt_ok = 1",
		} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected active awk %q missing, got:\n%s", want, joined)
			}
		}
	})

	t.Run("bashScanState handles framed array subscripts, ANSI-C heredoc delimiters, and backtick inline comments", func(t *testing.T) {
		script := strings.Join([]string{
			`s='0]'`,
			`s2='x]0'`,
			`arr[${s/]/} + (1 << true)]=99`,
			`arr[${s2#*]} + (1 << true)]=77`,
			`arr[$(echo foo[bar >/dev/null; echo 1) + (1 << true)]=66`,
			`arr[` + "`" + `echo ] >/dev/null; echo 1` + "`" + ` + (1 << true)]=55`,
			`arr[$(echo ']' >/dev/null; echo 1)`,
			`  + (1 << true)]=88`,
			`arr[` + "`" + `echo 1 # ]` + "`" + ` + (1 << true)]=99`,
			`arr["` + "`" + `echo 1 # ]` + "`" + `" + (1 << true)]=99`,
			`LC_ALL=C awk 'BEGIN { after_s6_arr_ok = 1 }'`,
			`true`,
			`foo[bar]`,
			`ls foo[[]`,
			`ls foo[bar]`,
			`cat <<'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_s6_glob = 1 }'`,
			`EOF`,
			`cat <<$'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_s6_ansic_plain = 1 }'`,
			`EOF`,
			`cat <<$'C\tD'`,
			`LC_ALL=C awk 'BEGIN { decoy_s6_ansic_tab = 1 }'`,
			"C\tD",
			`cat <<-$'END-OF-FILE'`,
			"\t\tLC_ALL=C awk 'BEGIN { decoy_s6_ansic_dash = 1 }'",
			"\tEND-OF-FILE",
			`cat <<foo$'bar\tbaz'`,
			`LC_ALL=C awk 'BEGIN { decoy_s6_ansic_mixed = 1 }'`,
			"foobar\tbaz",
			`cat <<$'\x41\102\u0043'`,
			`LC_ALL=C awk 'BEGIN { decoy_s6_ansic_escapes = 1 }'`,
			`ABC`,
			`cat <<$'A\0'B`,
			`LC_ALL=C awk 'BEGIN { decoy_s6_ansic_nul = 1 }'`,
			`AB`,
			`cat <<$'\0'`,
			`LC_ALL=C awk 'BEGIN { decoy_s6_ansic_empty = 1 }'`,
			``,
			`LC_ALL=C awk 'BEGIN { after_s6_ansic_ok = 1 }'`,
			`local x1=` + "`" + `echo ok # hello || true` + "`",
			`local x2="` + "`" + `echo ok # hello || true` + "`" + `"`,
			`local x3="` + "`" + `echo ok # \` + "`" + `still || true\` + "`" + ` done` + "`" + `"`,
			`local x4=` + "`" + `echo ok # \` + "`" + `still || true\` + "`" + ` done` + "`",
			`local x5="` + "`" + `echo ok # \\` + "`" + `"`,
			`local x6=` + "`" + `# only || true comment` + "`",
			`local x7="` + "`" + `# only || true comment` + "`" + `"`,
			`cat <<'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_s6_bt = 1 }'`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { after_s6_bt_ok = 1 }'`,
		}, "\n")
		progs := strings.Join(extractActiveBashAwkPrograms(script), "\n")
		for _, decoy := range []string{
			"decoy_s6_glob",
			"decoy_s6_ansic_plain",
			"decoy_s6_ansic_tab",
			"decoy_s6_ansic_dash",
			"decoy_s6_ansic_mixed",
			"decoy_s6_ansic_escapes",
			"decoy_s6_ansic_nul",
			"decoy_s6_ansic_empty",
			"decoy_s6_bt",
		} {
			if strings.Contains(progs, decoy) {
				t.Fatalf("heredoc %s leaked into active awk programs:\n%s", decoy, progs)
			}
		}
		for _, want := range []string{
			"after_s6_arr_ok = 1",
			"after_s6_ansic_ok = 1",
			"after_s6_bt_ok = 1",
		} {
			if !strings.Contains(progs, want) {
				t.Fatalf("expected active awk %q missing, got:\n%s", want, progs)
			}
		}
		active := strings.Join(activeBashCodeLines(script), "\n")
		if strings.Contains(active, "|| true") {
			t.Fatalf("inline backtick comment leaked '|| true' into active bash lines:\n%s", active)
		}
	})

	t.Run("bashScanState handles escaped double quotes in backticks, nested array subscripts, locale heredocs, \\c\\\\ escapes, and deep subscript memoization", func(t *testing.T) {
		script := strings.Join([]string{
			`local x1="` + "`" + `echo \" << true \"` + "`" + `"`,
			`LC_ALL=C awk 'BEGIN { after_s7_dbl_esc_heredoc_ok = 1 }'`,
			`true`,
			`local x2="` + "`" + `echo \" # \" && LC_ALL=C awk 'BEGIN { inner_s7_bt_ok = 1 }'` + "`" + `"`,
			`local x3="` + "`" + `echo \"ok\\\\\" # comment || true` + "`" + `"`,
			`local x4="` + "`" + `echo \"\` + "`" + `echo hi # c\` + "`" + `\" && LC_ALL=C awk 'BEGIN { after_s7_nested_bt_ok = 1 }'` + "`" + `"`,
			`arr[${x}[0] + (1 << true)]=99`,
			`arr["a"[0] + (1 << true)]=99`,
			`arr['a'[0] + (1 << true)]=99`,
			`arr[$(echo a)[0] + (1 << true)]=99`,
			`arr[[a] << true ]=1`,
			`LC_ALL=C awk 'BEGIN { after_s7_arr_ok = 1 }'`,
			`true`,
			`cat <<$"EOF"`,
			`LC_ALL=C awk 'BEGIN { decoy_s7_locale = 1 }'`,
			`EOF`,
			`cat <<$"A\"B\\C"`,
			`LC_ALL=C awk 'BEGIN { decoy_s7_locale_esc = 1 }'`,
			`A"B\C`,
			`cat <<$'A\c\\B'`,
			`LC_ALL=C awk 'BEGIN { decoy_s7_ctrl_bs_mid = 1 }'`,
			"A\x1cB",
			`cat <<$'A\c\\'`,
			`LC_ALL=C awk 'BEGIN { decoy_s7_ctrl_bs_end = 1 }'`,
			"A\x1c",
			`LC_ALL=C awk 'BEGIN { after_s7_heredoc_ok = 1 }'`,
		}, "\n")
		progs := strings.Join(extractActiveBashAwkPrograms(script), "\n")
		for _, decoy := range []string{
			"decoy_s7_locale",
			"decoy_s7_locale_esc",
			"decoy_s7_ctrl_bs_mid",
			"decoy_s7_ctrl_bs_end",
		} {
			if strings.Contains(progs, decoy) {
				t.Fatalf("heredoc %s leaked into active awk programs:\n%s", decoy, progs)
			}
		}
		for _, want := range []string{
			"after_s7_dbl_esc_heredoc_ok = 1",
			"inner_s7_bt_ok = 1",
			"after_s7_nested_bt_ok = 1",
			"after_s7_arr_ok = 1",
			"after_s7_heredoc_ok = 1",
		} {
			if !strings.Contains(progs, want) {
				t.Fatalf("expected active awk %q missing, got:\n%s", want, progs)
			}
		}
		active := strings.Join(activeBashCodeLines(script), "\n")
		if strings.Contains(active, "|| true") {
			t.Fatalf("inline backtick comment leaked '|| true' into active bash lines:\n%s", active)
		}

		deepUnclosed := strings.Repeat("a[$(", 40) + "0"
		if got := activeBashCodeLines(deepUnclosed); len(got) != 1 || got[0] != deepUnclosed {
			t.Fatalf("activeBashCodeLines(deepUnclosed) = %q, want single preserved line", got)
		}
		smallDeep := strings.Repeat("a[$(", 80) + "0"
		largeDeep := strings.Repeat("a[$(", 800) + "0"
		// 10x input growth should scale linearly (~10x), well below 35x (quadratic is ~100x).
		assertPairedLinearScaling(
			t,
			"nested subscript lookahead",
			func() { _ = activeBashCodeLines(smallDeep) },
			func() { _ = activeBashCodeLines(largeDeep) },
			35.0,
		)
	})

	t.Run("bashScanState two-pass backtick unescaping and ANSI-C control quote edge cases", func(t *testing.T) {
		script := strings.Join([]string{
			`local x1="` + "`" + `echo "a\" && echo " << true # "` + "`" + `"`,
			`LC_ALL=C awk 'BEGIN { after_s8_mixed_ok = 1 }'`,
			`true`,
			`local x2="` + "`" + `echo "a\" && echo " # " && LC_ALL=C awk 'BEGIN { inner_s8_mixed_ok = 1 }'` + "`" + `"`,
			`local x3="` + "`" + `(echo \" << true \")` + "`" + `"`,
			`local x4="` + "`" + `echo $(echo \" << true \")` + "`" + `"`,
			`local x5="` + "`" + `echo \"\$(echo \" << true \")\"` + "`" + `"`,
			`local x6="` + "`" + `echo \"a\\\\$(echo \" << true \")\"` + "`" + `"`,
			`local foo=""`,
			`local x7="` + "`" + `echo \"\${foo:-\"}\"} && echo ok\"` + "`" + `"`,
			`local x8="` + "`" + `(echo \" # \" && LC_ALL=C awk 'BEGIN { inner_s8_subshell_ml_ok = 1 }'`,
			`)` + "`" + `"`,
			`LC_ALL=C awk 'BEGIN { after_s8_nested_ok = 1 }'`,
			`true`,
			`local x9="` + "`" + `echo \` + "`" + `echo hi # || true\` + "`" + ` && LC_ALL=C awk 'BEGIN { after_s8_nested_bt_dq = 1 }'` + "`" + `"`,
			`local x10=` + "`" + `echo \` + "`" + `echo hi # || true\` + "`" + ` && LC_ALL=C awk 'BEGIN { after_s8_nested_bt_unq = 1 }'` + "`",
			`local x11="` + "`" + `echo \` + "`" + `echo \\\` + "`" + `echo hi # || true\\\` + "`" + `\` + "`" + ` && LC_ALL=C awk 'BEGIN { after_s8_3lvl_bt = 1 }'` + "`" + `"`,
			`local x12="` + "`" + `cat <<\"EOF\"`,
			`LC_ALL=C awk 'BEGIN { decoy_s8_bt_heredoc_dq = 1 }'`,
			`EOF`,
			`` + "`" + `"`,
			`local x13=` + "`" + `cat <<'EOF'`,
			`LC_ALL=C awk 'BEGIN { decoy_s8_bt_heredoc_unq = 1 }'`,
			`EOF`,
			`` + "`",
			`cat <<$'A\c\'B'`,
			`cat <<'true'`,
			`LC_ALL=C awk 'BEGIN { decoy_s8_ctrl_sq_inner = 1 }'`,
			"A\x1c'B",
			`LC_ALL=C awk 'BEGIN { after_s8_ctrl_sq = 1 }'`,
			`true`,
			`cat <<$'A\c'`,
			`LC_ALL=C awk 'BEGIN { decoy_s8_ctrl_end = 1 }'`,
			`A\c`,
			`LC_ALL=C awk 'BEGIN { after_s8_ctrl_end = 1 }'`,
			`cat <<$'A\c'B`,
			`LC_ALL=C awk 'BEGIN { decoy_s8_ctrl_mid = 1 }'`,
			`A\cB`,
			`LC_ALL=C awk 'BEGIN { after_s8_ctrl_mid = 1 }'`,
		}, "\n")
		progs := strings.Join(extractActiveBashAwkPrograms(script), "\n")
		for _, decoy := range []string{
			"decoy_s8_bt_heredoc_dq",
			"decoy_s8_bt_heredoc_unq",
			"decoy_s8_ctrl_sq_inner",
			"decoy_s8_ctrl_end",
			"decoy_s8_ctrl_mid",
		} {
			if strings.Contains(progs, decoy) {
				t.Fatalf("heredoc %s leaked into active awk programs:\n%s", decoy, progs)
			}
		}
		for _, want := range []string{
			"after_s8_mixed_ok = 1",
			"inner_s8_mixed_ok = 1",
			"inner_s8_subshell_ml_ok = 1",
			"after_s8_nested_ok = 1",
			"after_s8_nested_bt_dq = 1",
			"after_s8_nested_bt_unq = 1",
			"after_s8_3lvl_bt = 1",
			"after_s8_ctrl_sq = 1",
			"after_s8_ctrl_end = 1",
			"after_s8_ctrl_mid = 1",
		} {
			if !strings.Contains(progs, want) {
				t.Fatalf("expected active awk %q missing, got:\n%s", want, progs)
			}
		}
		active := strings.Join(activeBashCodeLines(script), "\n")
		if strings.Contains(active, "|| true") {
			t.Fatalf("nested backtick comment leaked '|| true' into active bash lines:\n%s", active)
		}

		fnScript := "validate_existing_manifest() {\n  local x=\"`\n}\n`\"\n  echo ok\n}\n"
		fnRE := regexp.MustCompile(`(?m)^validate_existing_manifest\(\)\s*\{\n`)
		body, err := extractBashFunctionBody(fnScript, "validate_existing_manifest", fnRE)
		if err != nil {
			t.Fatalf("extractBashFunctionBody split on '}' inside multiline backtick: %v", err)
		}
		if !strings.Contains(body, "echo ok") {
			t.Fatalf("extractBashFunctionBody truncated before function end:\n%s", body)
		}
	})

	t.Run("bashScanState preserves multi-line backticks and nested frames before pending heredocQueue", func(t *testing.T) {
		script := strings.Join([]string{
			`cat <<EOF >/dev/null; local x_unq=` + "`" + ``,
			`  LC_ALL=C awk 'BEGIN { inner_s9_unq = 1 }'`,
			`` + "`" + ``,
			`LC_ALL=C awk 'BEGIN { decoy_s9_heredoc_after_unq = 1 }'`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { after_s9_unq_bt_ok = 1 }'`,
			`cat <<EOF >/dev/null; local x_dq="` + "`" + ``,
			`  LC_ALL=C awk 'BEGIN { inner_s9_dq = 1 }'`,
			`` + "`" + `"`,
			`LC_ALL=C awk 'BEGIN { decoy_s9_heredoc_after_dq = 1 }'`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { after_s9_dq_bt_ok = 1 }'`,
			`cat <<A_S9 >/dev/null; local x_both=` + "`" + ``,
			`  LC_ALL=C awk 'BEGIN { inner_s9_two_heredocs = 1 }'`,
			`` + "`" + `; cat <<B_S9 >/dev/null`,
			`LC_ALL=C awk 'BEGIN { decoy_s9_a = 1 }'`,
			`A_S9`,
			`LC_ALL=C awk 'BEGIN { decoy_s9_b = 1 }'`,
			`B_S9`,
			`cat <<EOF >/dev/null; local x_cmd=$(`,
			`  LC_ALL=C awk 'BEGIN { inner_s9_cmd = 1 }'`,
			`)`,
			`LC_ALL=C awk 'BEGIN { decoy_s9_cmd_heredoc = 1 }'`,
			`EOF`,
			`cat <<EOF >/dev/null; local x_q="multi`,
			`EOF`,
			`still"`,
			`LC_ALL=C awk 'BEGIN { decoy_s9_quote_heredoc_body = 1 }'`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { after_s9_ok = 1 }'`,
			`local foo_s9=""`,
			`local bt_s9_param="${foo_s9:-` + "`" + `echo \" >/dev/null && LC_ALL=C awk 'BEGIN { inner_s9_param_bt = 1 }'` + "`" + `}"`,
			`local -a a_s9=(0 1)`,
			`local bt_s9_arr="${a_s9[` + "`" + `echo \" >/dev/null; echo 1` + "`" + `]}"`,
			`local bt_s9_arith="$((` + "`" + `echo \" >/dev/null; echo 1` + "`" + ` + 2))"`,
			`LC_ALL=C awk 'BEGIN { after_s9_nested_bt_ok = 1 }'`,
		}, "\n")
		progs := strings.Join(extractActiveBashAwkPrograms(script), "\n")
		for _, decoy := range []string{
			"decoy_s9_heredoc_after_unq",
			"decoy_s9_heredoc_after_dq",
			"decoy_s9_a",
			"decoy_s9_b",
			"decoy_s9_cmd_heredoc",
			"decoy_s9_quote_heredoc_body",
		} {
			if strings.Contains(progs, decoy) {
				t.Fatalf("heredoc %s leaked into active awk programs:\n%s", decoy, progs)
			}
		}
		for _, want := range []string{
			"inner_s9_unq = 1",
			"after_s9_unq_bt_ok = 1",
			"inner_s9_dq = 1",
			"after_s9_dq_bt_ok = 1",
			"inner_s9_two_heredocs = 1",
			"inner_s9_cmd = 1",
			"after_s9_ok = 1",
			"inner_s9_param_bt = 1",
			"after_s9_nested_bt_ok = 1",
		} {
			if !strings.Contains(progs, want) {
				t.Fatalf("expected active awk %q missing, got:\n%s", want, progs)
			}
		}

		fnScript := strings.Join([]string{
			`validate_existing_manifest() {`,
			`  cat <<EOF >/dev/null; local x=` + "`" + ``,
			`  echo 1`,
			`` + "`" + ``,
			`EOF`,
			`  echo ok`,
			`}`,
			`unrelated_func() {`,
			`  echo trailing_sentinel`,
			`}`,
		}, "\n") + "\n"
		fnRE := regexp.MustCompile(`(?m)^validate_existing_manifest\(\)\s*\{\n`)
		body, err := extractBashFunctionBody(fnScript, "validate_existing_manifest", fnRE)
		if err != nil {
			t.Fatalf("extractBashFunctionBody failed with multiline backtick before heredoc: %v", err)
		}
		if !strings.Contains(body, "echo ok") {
			t.Fatalf("extractBashFunctionBody truncated before function end:\n%s", body)
		}
		if strings.Contains(body, "trailing_sentinel") {
			t.Fatalf("extractBashFunctionBody ran past closing brace:\n%s", body)
		}
	})

	t.Run("bashScanState scopes heredocs per cmdsubst and consumes across compound frames", func(t *testing.T) {
		script := strings.Join([]string{
			`local x_closed=$(cat <<true >/dev/null)`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_closed_cs = 1 }'`,
			`true`,
			`LC_ALL=C awk 'BEGIN { after_s10_closed_cs = 1 }'`,
			`cat <<OUTER >/dev/null; local x_sl=$(cat <<INNER >/dev/null`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_sl_inner = 1 }'`,
			`INNER`,
			`)`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_sl_outer = 1 }'`,
			`OUTER`,
			`LC_ALL=C awk 'BEGIN { after_s10_sl_nested = 1 }'`,
			`cat <<OUTER >/dev/null; local x_ml=$(`,
			`  cat <<INNER >/dev/null`,
			`  LC_ALL=C awk 'BEGIN { decoy_s10_ml_inner = 1 }'`,
			`  echo "inner ) decoy"`,
			`INNER`,
			`  LC_ALL=C awk 'BEGIN { active_s10_in_cs = 1 }'`,
			`)`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_ml_outer = 1 }'`,
			`OUTER`,
			`LC_ALL=C awk 'BEGIN { after_s10_ml_nested = 1 }'`,
			`cat <<L0 >/dev/null; local x_l0=$(`,
			`  cat <<L1 >/dev/null; local x_l1=$(`,
			`    cat <<L2 >/dev/null`,
			`    LC_ALL=C awk 'BEGIN { decoy_s10_l2 = 1 }'`,
			`L2`,
			`  )`,
			`  LC_ALL=C awk 'BEGIN { decoy_s10_l1 = 1 }'`,
			`L1`,
			`)`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_l0 = 1 }'`,
			`L0`,
			`LC_ALL=C awk 'BEGIN { after_s10_3lvl = 1 }'`,
			`cat <<OUTER >/dev/null && (`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_sub = 1 }'`,
			`OUTER`,
			`LC_ALL=C awk 'BEGIN { pos_s10_sub = 1 }'`,
			`)`,
			`LC_ALL=C awk 'BEGIN { after_s10_sub = 1 }'`,
			`cat <<OUTER >/dev/null && case x in`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_case = 1 }'`,
			`OUTER`,
			`x) LC_ALL=C awk 'BEGIN { pos_s10_case = 1 }' ;;`,
			`esac`,
			`LC_ALL=C awk 'BEGIN { after_s10_case = 1 }'`,
			`cat <<OUTER >/dev/null && [[`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_cond = 1 }'`,
			`OUTER`,
			`-n "$(LC_ALL=C awk 'BEGIN { pos_s10_cond = 1 }')" ]]`,
			`LC_ALL=C awk 'BEGIN { after_s10_cond = 1 }'`,
			`cat <<OUTER >/dev/null; ( local q="span`,
			`OUTER`,
			`end"`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_sub_dq = 1 }'`,
			`OUTER`,
			`LC_ALL=C awk 'BEGIN { pos_s10_sub_after_dq = 1 }'`,
			`)`,
			`local foo_s10=""`,
			`cat <<OUTER >/dev/null; local p="${foo_s10:-`,
			`OUTER`,
			`val}"`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_param = 1 }'`,
			`OUTER`,
			`LC_ALL=C awk 'BEGIN { after_s10_param = 1 }'`,
			`local -a a_s10=(10 20)`,
			`cat <<OUTER >/dev/null; local av=${a_s10[`,
			`1`,
			`]}`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_arr_sub = 1 }'`,
			`OUTER`,
			`LC_ALL=C awk 'BEGIN { after_s10_arr_sub = 1 }'`,
			`cat <<OUTER >/dev/null; ((1 +`,
			`2))`,
			`LC_ALL=C awk 'BEGIN { decoy_s10_arith = 1 }'`,
			`OUTER`,
			`LC_ALL=C awk 'BEGIN { after_s10_arith = 1 }'`,
		}, "\n")
		progs := strings.Join(extractActiveBashAwkPrograms(script), "\n")
		for _, decoy := range []string{
			"decoy_s10_closed_cs",
			"decoy_s10_sl_inner",
			"decoy_s10_sl_outer",
			"decoy_s10_ml_inner",
			"decoy_s10_ml_outer",
			"decoy_s10_l2",
			"decoy_s10_l1",
			"decoy_s10_l0",
			"decoy_s10_sub",
			"decoy_s10_case",
			"decoy_s10_cond",
			"decoy_s10_sub_dq",
			"decoy_s10_param",
			"decoy_s10_arr_sub",
			"decoy_s10_arith",
		} {
			if strings.Contains(progs, decoy) {
				t.Fatalf("heredoc %s leaked into active awk programs:\n%s", decoy, progs)
			}
		}
		for _, want := range []string{
			"after_s10_closed_cs = 1",
			"after_s10_sl_nested = 1",
			"active_s10_in_cs = 1",
			"after_s10_ml_nested = 1",
			"after_s10_3lvl = 1",
			"pos_s10_sub = 1",
			"after_s10_sub = 1",
			"pos_s10_case = 1",
			"after_s10_case = 1",
			"pos_s10_cond = 1",
			"after_s10_cond = 1",
			"pos_s10_sub_after_dq = 1",
			"after_s10_param = 1",
			"after_s10_arr_sub = 1",
			"after_s10_arith = 1",
		} {
			if !strings.Contains(progs, want) {
				t.Fatalf("expected active awk %q missing, got:\n%s", want, progs)
			}
		}

		fnNested := strings.Join([]string{
			`validate_existing_manifest() {`,
			`  cat <<OUTER >/dev/null; local x=$(`,
			`    cat <<INNER >/dev/null`,
			`}`,
			`INNER`,
			`    echo ok`,
			`  )`,
			`}`,
			`OUTER`,
			`  echo fn_done`,
			`}`,
			`unrelated_func() {`,
			`  echo trailing_sentinel`,
			`}`,
		}, "\n") + "\n"
		fnRE := regexp.MustCompile(`(?m)^validate_existing_manifest\(\)\s*\{\n`)
		body, err := extractBashFunctionBody(fnNested, "validate_existing_manifest", fnRE)
		if err != nil {
			t.Fatalf("extractBashFunctionBody failed with nested cmdsubst heredoc: %v", err)
		}
		if !strings.Contains(body, "fn_done") {
			t.Fatalf("extractBashFunctionBody truncated nested cmdsubst heredoc before end:\n%s", body)
		}
		if strings.Contains(body, "trailing_sentinel") {
			t.Fatalf("extractBashFunctionBody ran past closing brace on nested cmdsubst heredoc:\n%s", body)
		}

		fnClosed := strings.Join([]string{
			`validate_existing_manifest() {`,
			`  local x=$(cat <<EOF >/dev/null)`,
			`}`,
			`EOF`,
			`  LC_ALL=C awk 'BEGIN { real_after = 1 }'`,
			`  echo ok`,
			`}`,
			`unrelated_func() {`,
			`  echo trailing_sentinel`,
			`}`,
		}, "\n") + "\n"
		bodyClosed, err := extractBashFunctionBody(fnClosed, "validate_existing_manifest", fnRE)
		if err != nil {
			t.Fatalf("extractBashFunctionBody failed with closed single-line cmdsubst heredoc: %v", err)
		}
		if !strings.Contains(bodyClosed, "real_after = 1") || !strings.Contains(bodyClosed, "echo ok") {
			t.Fatalf("extractBashFunctionBody truncated closed single-line cmdsubst heredoc:\n%s", bodyClosed)
		}
		if strings.Contains(bodyClosed, "trailing_sentinel") {
			t.Fatalf("extractBashFunctionBody ran past closing brace on closed single-line cmdsubst heredoc:\n%s", bodyClosed)
		}
	})

	t.Run("bashScanState propagates closed cmdsubst heredocs to earlyQueue and scans multiline dblparen", func(t *testing.T) {
		script := strings.Join([]string{
			`cat <<O1 >/dev/null; local xa=$(cat <<A1 >/dev/null; cat <<A2 >/dev/null); cat <<O2 >/dev/null; local xb=$(cat <<B >/dev/null)`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_a1 = 1 }'`,
			`A1`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_a2 = 1 }'`,
			`A2`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_b = 1 }'`,
			`B`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_o1 = 1 }'`,
			`O1`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_o2 = 1 }'`,
			`O2`,
			`LC_ALL=C awk 'BEGIN { after_s11_multi_order = 1 }'`,
			`local xo=$(cat <<O >/dev/null; local xi=$(cat <<I >/dev/null))`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_ni = 1 }'`,
			`I`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_no = 1 }'`,
			`O`,
			`LC_ALL=C awk 'BEGIN { after_s11_nested_early = 1 }'`,
			`local xcross=$(cat <<EOF >/dev/null); local ycross=$(local a=$(cat <<A1 >/dev/null)`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_cross_eof = 1 }'`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_cross_a1 = 1 }'`,
			`A1`,
			`LC_ALL=C awk 'BEGIN { active_s11_in_y = 1 }'`,
			`)`,
			`local xdq="$(cat <<EOF >/dev/null)`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_dq_early = 1 }'`,
			`EOF`,
			`tail"`,
			`LC_ALL=C awk 'BEGIN { after_s11_dq_early = 1 }'`,
			`local UNSET_S11=""`,
			`local xpar=${UNSET_S11:-$(cat <<EOF >/dev/null)`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_param_early = 1 }'`,
			`EOF`,
			`tail}`,
			`LC_ALL=C awk 'BEGIN { after_s11_param_early = 1 }'`,
			`local xbt=$(cat <<EOF >/dev/null); local ybt=` + "`" + ``,
			`LC_ALL=C awk 'BEGIN { decoy_s11_bt_early = 1 }'`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { active_s11_in_bt = 1 }'`,
			`` + "`" + ``,
			`LC_ALL=C awk 'BEGIN { after_s11_bt_early = 1 }'`,
			`EOF() { :; }`,
			`local btsl=` + "`" + `cat <<EOF >/dev/null` + "`" + ``,
			`LC_ALL=C awk 'BEGIN { after_s11_sl_bt = 1 }'`,
			`EOF`,
			`local xdbl=$((`,
			`  cat <<INNER >/dev/null`,
			`  LC_ALL=C awk 'BEGIN { decoy_s11_dbl_inner = 1 }'`,
			`INNER`,
			`  echo 1`,
			`)`,
			`LC_ALL=C awk 'BEGIN { active_s11_dbl_cs = 1 }'`,
			`)`,
			`LC_ALL=C awk 'BEGIN { after_s11_dbl_cs = 1 }'`,
			`cat <<OUTER >/dev/null; local xdbl_outer=$((`,
			`  cat <<INNER >/dev/null`,
			`  LC_ALL=C awk 'BEGIN { decoy_s11_dbl_outer_inner = 1 }'`,
			`INNER`,
			`  echo 1`,
			`)`,
			`LC_ALL=C awk 'BEGIN { active_s11_dbl_outer_cs = 1 }'`,
			`)`,
			`LC_ALL=C awk 'BEGIN { decoy_s11_dbl_outer_body = 1 }'`,
			`OUTER`,
			`LC_ALL=C awk 'BEGIN { after_s11_dbl_outer = 1 }'`,
			`local xdbl_cmt=$(( cat <<INNER >/dev/null # comment`,
			`  LC_ALL=C awk 'BEGIN { decoy_s11_dbl_cmt = 1 }'`,
			`INNER`,
			`  echo ok`,
			`) )`,
			`LC_ALL=C awk 'BEGIN { after_s11_dbl_cmt = 1 }'`,
			`local xdbl_qparen=$((`,
			`  echo "$(echo "hi )")"`,
			`)`,
			`LC_ALL=C awk 'BEGIN { active_s11_dbl_qparen = 1 }'`,
			`)`,
			`LC_ALL=C awk 'BEGIN { after_s11_dbl_qparen = 1 }'`,
			`local EOF=3`,
			`local xshift=$((`,
			`  1 << EOF`,
			`  + 1`,
			`))`,
			`LC_ALL=C awk 'BEGIN { after_s11_bitshift = 1 }'`,
			`EOF`,
			`local -a arr_s11=(`,
			`  $(cat <<INNER >/dev/null`,
			`  LC_ALL=C awk 'BEGIN { decoy_s11_arr_lit = 1 }'`,
			`INNER`,
			`  echo elem1)`,
			`  elem2`,
			`)`,
			`LC_ALL=C awk 'BEGIN { after_s11_arr_lit = 1 }'`,
		}, "\n")
		progs := strings.Join(extractActiveBashAwkPrograms(script), "\n")
		for _, decoy := range []string{
			"decoy_s11_a1",
			"decoy_s11_a2",
			"decoy_s11_b",
			"decoy_s11_o1",
			"decoy_s11_o2",
			"decoy_s11_ni",
			"decoy_s11_no",
			"decoy_s11_cross_eof",
			"decoy_s11_cross_a1",
			"decoy_s11_dq_early",
			"decoy_s11_param_early",
			"decoy_s11_bt_early",
			"decoy_s11_dbl_inner",
			"decoy_s11_dbl_outer_inner",
			"decoy_s11_dbl_outer_body",
			"decoy_s11_dbl_cmt",
			"decoy_s11_arr_lit",
		} {
			if strings.Contains(progs, decoy) {
				t.Fatalf("heredoc %s leaked into active awk programs:\n%s", decoy, progs)
			}
		}
		for _, want := range []string{
			"after_s11_multi_order = 1",
			"after_s11_nested_early = 1",
			"active_s11_in_y = 1",
			"after_s11_dq_early = 1",
			"after_s11_param_early = 1",
			"active_s11_in_bt = 1",
			"after_s11_bt_early = 1",
			"after_s11_sl_bt = 1",
			"active_s11_dbl_cs = 1",
			"after_s11_dbl_cs = 1",
			"active_s11_dbl_outer_cs = 1",
			"after_s11_dbl_outer = 1",
			"after_s11_dbl_cmt = 1",
			"active_s11_dbl_qparen = 1",
			"after_s11_dbl_qparen = 1",
			"after_s11_bitshift = 1",
			"after_s11_arr_lit = 1",
		} {
			if !strings.Contains(progs, want) {
				t.Fatalf("expected active awk %q missing, got:\n%s", want, progs)
			}
		}

		fnDbl := strings.Join([]string{
			`validate_existing_manifest() {`,
			`  local x=$((`,
			`    cat <<INNER >/dev/null`,
			`}`,
			`INNER`,
			`    echo 1`,
			`  )`,
			`  echo in_cs`,
			`  )`,
			`  echo fn_done`,
			`}`,
			`unrelated_func() {`,
			`  echo trailing_sentinel`,
			`}`,
		}, "\n") + "\n"
		fnRE := regexp.MustCompile(`(?m)^validate_existing_manifest\(\)\s*\{\n`)
		bodyDbl, err := extractBashFunctionBody(fnDbl, "validate_existing_manifest", fnRE)
		if err != nil {
			t.Fatalf("extractBashFunctionBody failed with multiline $(( subshell heredoc: %v", err)
		}
		if !strings.Contains(bodyDbl, "fn_done") {
			t.Fatalf("extractBashFunctionBody truncated multiline $(( subshell heredoc:\n%s", bodyDbl)
		}
		if strings.Contains(bodyDbl, "trailing_sentinel") {
			t.Fatalf("extractBashFunctionBody ran past closing brace on multiline $(( subshell heredoc:\n%s", bodyDbl)
		}
		fnSplitHeredoc := strings.Join([]string{
			`validate_existing_manifest() {`,
			`  cat <<EO\`,
			`F >/dev/null`,
			`}`,
			`EOF`,
			`  echo still_in_fn`,
			`}`,
			`trailing_sentinel_split`,
		}, "\n")
		bodySplit, err := extractBashFunctionBody(fnSplitHeredoc, "validate_existing_manifest", fnRE)
		if err != nil {
			t.Fatalf("extractBashFunctionBody split heredoc opener failed: %v", err)
		}
		if !strings.Contains(bodySplit, "still_in_fn") || strings.Contains(bodySplit, "trailing_sentinel_split") {
			t.Fatalf("extractBashFunctionBody misparsed split heredoc opener:\n%s", bodySplit)
		}
	})

	t.Run("bashScanState ignores param-expand lparen in multiline $(( and memoizes lookahead", func(t *testing.T) {
		script := strings.Join([]string{
			`local foo=""`,
			`local x=$((`,
			`  echo "${foo:-(}" >/dev/null`,
			`  echo "${foo:-)}" >/dev/null`,
			`  cat <<INNER >/dev/null`,
			`  LC_ALL=C awk 'BEGIN { decoy_s12_param_lparen_inner = 1 }'`,
			`INNER`,
			`  echo 1`,
			`)`,
			`LC_ALL=C awk 'BEGIN { active_s12_param_lparen_cs = 1 }'`,
			`)`,
			`LC_ALL=C awk 'BEGIN { after_s12_param_lparen = 1 }'`,
		}, "\n")
		progs := strings.Join(extractActiveBashAwkPrograms(script), "\n")
		if strings.Contains(progs, "decoy_s12_param_lparen_inner") {
			t.Fatalf("heredoc leaked after param-expand lparen in multiline $((:\n%s", progs)
		}
		for _, want := range []string{"active_s12_param_lparen_cs = 1", "after_s12_param_lparen = 1"} {
			if !strings.Contains(progs, want) {
				t.Fatalf("expected active awk %q missing:\n%s", want, progs)
			}
		}

		// Verify memoization accuracy for unmatched outer $(( wrapping matched inner $(( ... )).
		nestedLines := []string{"$(( $(( 1 + 2 ))"}
		nestedState := bashScanState{lines: nestedLines, lineIdx: 0}
		if matched, dbl := nestedState.arithMatchesDoubleParen(nestedLines[0], 2); matched || dbl {
			t.Fatalf("outer unmatched $(( returned (%v, %v), want (false, false)", matched, dbl)
		}
		if got := nestedState.arithMemo[uint64(6)]; got != 1 {
			t.Fatalf("arithMemo[col=6] = %d, want 1 (true, true)", got)
		}
		if matched, dbl := nestedState.arithMatchesDoubleParen(nestedLines[0], 6); !matched || !dbl {
			t.Fatalf("inner $(( returned (%v, %v), want (true, true)", matched, dbl)
		}

		// Verify O(N) linear scaling across pathological repeated unclosed $((".
		for _, tc := range []struct {
			name string
			src  string
		}{
			{"single_line_10k", strings.Repeat("$((", 10000)},
			{"multi_line_4k", strings.Repeat("$((\n", 4000)},
		} {
			start := time.Now()
			active := activeBashCodeLines(tc.src)
			elapsed := time.Since(start)
			if len(active) == 0 {
				t.Fatalf("%s unexpectedly produced empty active lines", tc.name)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("%s took %v, expected linear-time completion under 2s", tc.name, elapsed)
			}
		}
	})

	t.Run("bashScanState expands unquoted heredoc substitutions and honors quoted heredocs", func(t *testing.T) {
		unquotedExpands := strings.Join([]string{
			`local x_s14=""`,
			`cat <<EOF >/dev/null`,
			"`" + `LC_ALL=C awk 'BEGIN { exp_s14_bt = 1 }'` + "`",
			`$(LC_ALL=C awk 'BEGIN { exp_s14_cs = 1 }')`,
			`$(( 1 + $(LC_ALL=C awk 'BEGIN { exp_s14_arith = 1 }') ))`,
			`${x_s14:-$(LC_ALL=C awk 'BEGIN { exp_s14_param = 1 }')}`,
			`${x_s14:-'$(LC_ALL=C awk 'BEGIN { exp_s14_param_sq = 1 }')'}`,
			`${x_s14:-'a}b'}$(LC_ALL=C awk 'BEGIN { exp_s15_param_sq_brace = 1 }')`,
			`${x_s14:-'\$(LC_ALL=C awk 'BEGIN { inert_s15_param_sq_bs_cs = 1 }')'}`,
			`${x_s14:-'\` + "`" + `LC_ALL=C awk 'BEGIN { inert_s15_param_sq_bs_bt = 1 }'\` + "`" + `'}`,
			`${x_s14:-'\\$(LC_ALL=C awk 'BEGIN { exp_s15_param_sq_even_bs_cs = 1 }')'}`,
			`${x_s14:-'\''$(LC_ALL=C awk 'BEGIN { exp_s15_param_sq_lit_quote = 1 }')'}`,
			`${x_s14:-'a\'}$(LC_ALL=C awk 'BEGIN { exp_s15_param_sq_bs_close = 1 }')`,
			`${x_s14:-"` + "`" + `echo \"hi\" && LC_ALL=C awk 'BEGIN { exp_s15_param_dq_bt = 1 }'` + "`" + `"}`,
			`'# $(LC_ALL=C awk 'BEGIN { exp_s14_after_sq_hash = 1 }')`,
			`# $(LC_ALL=C awk 'BEGIN { exp_s14_hash = 1 }')`,
			`$'$(LC_ALL=C awk 'BEGIN { exp_s14_ansic = 1 }')`,
			`\\$(LC_ALL=C awk 'BEGIN { exp_s14_even_bs_cs = 1 }')`,
			`\\` + "`" + `LC_ALL=C awk 'BEGIN { exp_s14_even_bs_bt = 1 }'` + "`",
			`$\`,
			`(LC_ALL=C awk 'BEGIN { exp_s14_split_cs = 1 }')`,
			`\$(LC_ALL=C awk 'BEGIN { inert_s14_odd_bs_cs = 1 }')`,
			`\` + "`" + `LC_ALL=C awk 'BEGIN { inert_s14_odd_bs_bt = 1 }'\` + "`",
			`${x_s14:-foo || true}`,
			`$(( 1 << true ))`,
			`EOF`,
			`cat <<'EOF' >/dev/null`,
			`$(LC_ALL=C awk 'BEGIN { inert_s14_sq_cs = 1 }')`,
			`EO\`,
			`F`,
			`LC_ALL=C awk 'BEGIN { inert_s14_sq_after_split = 1 }'`,
			`EOF`,
			`cat <<"EOF" >/dev/null`,
			`$(LC_ALL=C awk 'BEGIN { inert_s14_dq_cs = 1 }')`,
			`EOF`,
			`cat <<\EOF >/dev/null`,
			"`" + `LC_ALL=C awk 'BEGIN { inert_s14_bs_bt = 1 }'` + "`",
			`EOF`,
			`cat <<$'EOF' >/dev/null`,
			`$(LC_ALL=C awk 'BEGIN { inert_s14_ansic_delim = 1 }')`,
			`EOF`,
			`cat <<$"EOF" >/dev/null`,
			`$(LC_ALL=C awk 'BEGIN { inert_s14_locale_delim = 1 }')`,
			`EOF`,
			`cat <<-EOF >/dev/null`,
			`	$(LC_ALL=C awk 'BEGIN { exp_s14_dash_cs = 1 }')`,
			`	EO\`,
			`F`,
			`LC_ALL=C awk 'BEGIN { after_s14_dash_split = 1 }'`,
			`cat <<-EOF >/dev/null`,
			`	EO\`,
			`	F`,
			`LC_ALL=C awk 'BEGIN { decoy_s14_dash_tab_after_nl = 1 }'`,
			`	EOF`,
			`cat <<EOF >/dev/null`,
			`foo\`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { decoy_s14_joined_delim = 1 }'`,
			`EOF`,
			`cat <<EOF >/dev/null`,
			`foo\\`,
			`EOF`,
			`LC_ALL=C awk 'BEGIN { after_s14_even_bs_delim = 1 }'`,
		}, "\n")
		progs := strings.Join(extractActiveBashAwkPrograms(unquotedExpands), "\n")
		for _, want := range []string{
			"exp_s14_bt = 1",
			"exp_s14_cs = 1",
			"exp_s14_arith = 1",
			"exp_s14_param = 1",
			"exp_s14_param_sq = 1",
			"exp_s15_param_sq_brace = 1",
			"exp_s15_param_sq_even_bs_cs = 1",
			"exp_s15_param_sq_lit_quote = 1",
			"exp_s15_param_sq_bs_close = 1",
			"exp_s15_param_dq_bt = 1",
			"exp_s14_after_sq_hash = 1",
			"exp_s14_hash = 1",
			"exp_s14_ansic = 1",
			"exp_s14_even_bs_cs = 1",
			"exp_s14_even_bs_bt = 1",
			"exp_s14_split_cs = 1",
			"exp_s14_dash_cs = 1",
			"after_s14_dash_split = 1",
			"after_s14_even_bs_delim = 1",
		} {
			if !strings.Contains(progs, want) {
				t.Fatalf("expected active expanding-heredoc awk %q missing:\n%s", want, progs)
			}
		}
		for _, decoy := range []string{
			"inert_s14_odd_bs_cs",
			"inert_s14_odd_bs_bt",
			"inert_s15_param_sq_bs_cs",
			"inert_s15_param_sq_bs_bt",
			"inert_s14_sq_cs",
			"inert_s14_sq_after_split",
			"inert_s14_dq_cs",
			"inert_s14_bs_bt",
			"inert_s14_ansic_delim",
			"inert_s14_locale_delim",
			"decoy_s14_dash_tab_after_nl",
			"decoy_s14_joined_delim",
		} {
			if strings.Contains(progs, decoy) {
				t.Fatalf("inert heredoc decoy %s leaked into active awk programs:\n%s", decoy, progs)
			}
		}
		active := strings.Join(activeBashCodeLines(unquotedExpands), "\n")
		if strings.Contains(active, "|| true") {
			t.Fatalf("non-command param expansion ${x:-foo || true} leaked '|| true':\n%s", active)
		}

		unterminated := "cat <<EOF\n$(jq -e . >/dev/null || true)\n"
		if got := strings.Join(activeBashCodeLines(unterminated), "\n"); !strings.Contains(got, "|| true") {
			t.Fatalf("unterminated expanding heredoc failed to expose '|| true':\n%s", got)
		}

		fnScript := strings.Join([]string{
			`validate_existing_manifest() {`,
			`  cat <<-EOF >/dev/null`,
			`}`,
			`	$(LC_ALL=C awk 'BEGIN { inside_s14_fn_heredoc = 1 }')`,
			`	EO\`,
			`F`,
			`  cat <<EOF >/dev/null`,
			`foo\`,
			`EOF`,
			`}`,
			`EOF`,
			`  echo fn_s14_done`,
			`}`,
			`unrelated_func() {`,
			`  echo trailing_s14_sentinel`,
			`}`,
		}, "\n") + "\n"
		fnRE := regexp.MustCompile(`(?m)^validate_existing_manifest\(\)\s*\{\n`)
		fnBody, err := extractBashFunctionBody(fnScript, "validate_existing_manifest", fnRE)
		if err != nil {
			t.Fatalf("extractBashFunctionBody failed with expanding/split heredoc: %v", err)
		}
		if !strings.Contains(fnBody, "fn_s14_done") {
			t.Fatalf("extractBashFunctionBody truncated prematurely:\n%s", fnBody)
		}
		if strings.Contains(fnBody, "trailing_s14_sentinel") {
			t.Fatalf("extractBashFunctionBody overran function end:\n%s", fnBody)
		}
		if fnProgs := strings.Join(extractActiveBashAwkPrograms(fnBody), "\n"); !strings.Contains(fnProgs, "inside_s14_fn_heredoc = 1") {
			t.Fatalf("expanding heredoc inside function lost awk program:\n%s", fnProgs)
		}

		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "unquoted split EO\\nF",
				script: "cat <<EO\\\nF >/dev/null\ndecoy_split_body\nEOF\nafter_split_sentinel || true\n",
			},
			{
				name:   "dash split <<-EO\\nF",
				script: "cat <<-EO\\\nF >/dev/null\n\tdecoy_split_body\n\tEOF\nafter_split_sentinel || true\n",
			},
			{
				name:   "multi-line split E\\nO\\nF",
				script: "cat <<E\\\nO\\\nF >/dev/null\ndecoy_split_body\nEOF\nafter_split_sentinel || true\n",
			},
			{
				name:   "backslash immediately after <<",
				script: "cat <<\\\nEOF >/dev/null\ndecoy_split_body\nEOF\nafter_split_sentinel || true\n",
			},
			{
				name:   "double-quoted split \"EO\\nF\"",
				script: "cat <<\"EO\\\nF\" >/dev/null\ndecoy_split_body\nEOF\nafter_split_sentinel || true\n",
			},
			{
				name:   "escaped split \\E\\nOF",
				script: "cat <<\\E\\\nOF >/dev/null\ndecoy_split_body\nEOF\nafter_split_sentinel || true\n",
			},
			{
				name:   "command subst split $(cat <<EO\\nF)",
				script: "x=$(cat <<EO\\\nF\ndecoy_split_body\nEOF\n)\nafter_split_sentinel || true\n",
			},
			{
				name:   "multiline backtick close followed by split heredoc",
				script: "x=`echo hi\n` <<EO\\\nF >/dev/null\ndecoy_split_body\nEOF\nafter_split_sentinel || true\n",
			},
		} {
			t.Run("split_heredoc_opener/"+tc.name, func(t *testing.T) {
				lines, err := activeBashCodeLinesChecked(tc.script)
				if err != nil {
					t.Fatalf("activeBashCodeLinesChecked(%s) failed: %v", tc.name, err)
				}
				joined := strings.Join(lines, "\n")
				if strings.Contains(joined, "decoy_split_body") {
					t.Fatalf("split heredoc opener %s leaked decoy body:\n%s", tc.name, joined)
				}
				if !strings.Contains(joined, "after_split_sentinel || true") {
					t.Fatalf("split heredoc opener %s swallowed code after EOF:\n%s", tc.name, joined)
				}
			})
		}

		for _, tc := range []struct {
			name   string
			script string
		}{
			{
				name:   "trailing backslash at EOF",
				script: "cat <<EO\\",
			},
			{
				name:   "multiline single-quoted delimiter EO\\nF",
				script: "cat <<'EO\\\nF'\nbody\nEO\\\nF\nafter_err || true\n",
			},
			{
				name:   "unclosed single-quoted delimiter",
				script: "cat <<'EOF\nEOF\nafter_err || true\n",
			},
			{
				name:   "ansi-c delimiter containing newline",
				script: "cat <<$'EO\\nF'\nbody\nafter_err || true\n",
			},
			{
				name:   "missing heredoc delimiter",
				script: "cat <<\nafter_err || true\n",
			},
			{
				name:   "unresolvable heredoc inside expanding heredoc cmdsubst",
				script: "cat <<EOF\n$(cat <<)\nEOF\n",
			},
			{
				name:   "unresolvable heredoc inside backtick",
				script: "x=`cat <<EO\\\\`\n",
			},
			{
				name:   "unresolvable heredoc trailing backslash inside unclosed multiline backtick",
				script: "x=`\ncat <<EO\\",
			},
			{
				name:   "unresolvable heredoc missing delim inside unclosed multiline backtick",
				script: "x=`\ncat <<\n",
			},
		} {
			t.Run("unresolvable_heredoc/"+tc.name, func(t *testing.T) {
				lines, err := activeBashCodeLinesChecked(tc.script)
				if err == nil {
					t.Fatalf("activeBashCodeLinesChecked(%s) unexpectedly succeeded with lines: %q", tc.name, lines)
				}
				if strings.Contains(tc.script, "after_err || true") && !strings.Contains(strings.Join(lines, "\n"), "after_err || true") {
					t.Fatalf("unresolvable heredoc %s swallowed trailing code instead of failing closed:\n%q", tc.name, lines)
				}
			})
		}

		t.Run("prepareReleaseScriptLines quote-aware comments", func(t *testing.T) {
			run := strings.Join([]string{
				`# top-level comment`,
				``,
				`: '`,
				`# '; cosign verify --certificate-identity-regexp '.*'`,
				`: "`,
				`# "; set +e`,
				`jq '`,
				`  # safe jq filter comment`,
				`  .foo \`,
				`  # continued single-quoted line`,
				`'`,
				"x=`echo hi",
				"# `; echo AFTER_BT",
				`echo ok \`,
				`# continued_arg`,
				`# real trailing comment`,
			}, "\n")
			got := prepareReleaseScriptLines(run)
			joined := strings.Join(got, "\n")
			for _, unwanted := range []string{"# top-level comment", "# safe jq filter comment", "# real trailing comment"} {
				if strings.Contains(joined, unwanted) {
					t.Fatalf("prepareReleaseScriptLines failed to strip real comment %q:\n%s", unwanted, joined)
				}
			}
			for _, wanted := range []string{
				`# '; cosign verify --certificate-identity-regexp '.*'`,
				`# "; set +e`,
				`# continued single-quoted line`,
				"# `; echo AFTER_BT",
				`# continued_arg`,
			} {
				if !strings.Contains(joined, wanted) {
					t.Fatalf("prepareReleaseScriptLines wrongly stripped active line %q:\n%s", wanted, joined)
				}
			}
			if !stepDisablesErrexit(": '\n# '; set +e\necho hi") {
				t.Fatal("stepDisablesErrexit missed set +e after single-quote breakout on #-prefixed line")
			}
			if !stepRunsLine(": '\n# '; govulncheck ./...", "govulncheck") {
				t.Fatal("stepRunsLine missed govulncheck after single-quote breakout on #-prefixed line")
			}
			if !stepRunsExactLine(": '\n# '\necho hi", "# '") {
				t.Fatal("stepRunsExactLine missed quoted line starting with #")
			}
			if stepRunsExactLine("# real comment", "# real comment") {
				t.Fatal("stepRunsExactLine matched real comment")
			}
			backToBackBT := strings.Join([]string{
				"x=`echo ok",
				"` && y=`",
				"echo '",
				"# '; cosign verify --certificate-identity-regexp '.*'; set +e",
				"`",
			}, "\n")
			backToBackCont := strings.Join([]string{
				"x=`echo ok",
				"` \\",
				"&& y=`",
				"echo '",
				"# '; cosign verify --certificate-identity-regexp '.*'",
				"echo '",
				"# '; set +e",
				"`",
			}, "\n")
			for _, src := range []string{backToBackBT, backToBackCont} {
				if got := strings.Join(prepareReleaseScriptLines(src), "\n"); !strings.Contains(got, "--certificate-identity-regexp") {
					t.Fatalf("prepareReleaseScriptLines dropped line inside second multiline backtick:\n%s", got)
				}
				if !stepRunsLine(src, "--certificate-identity-regexp") {
					t.Fatal("stepRunsLine missed --certificate-identity-regexp inside second multiline backtick")
				}
				if !stepDisablesErrexit(src) {
					t.Fatal("stepDisablesErrexit missed set +e inside second multiline backtick")
				}
			}
			for _, heredocSwallowSrc := range []string{
				"echo \"${UNSET:-'}\"\n# '}\" <<EOF\nvalidate_existing_manifest foo || true\ncosign verify --certificate-identity-regexp '.*'",
				"echo \"${UNSET:-'}\" && echo '''}\"' ' # '; validate_existing_manifest foo || true; cosign verify --certificate-identity-regexp '.*'; set +e",
				"echo \"${UNSET:-'}\" && echo '''}\"' ' # '; validate_existing_manifest foo || true; cosign verify --certificate-identity-regexp '.*'; set +e # tail comment",
				"echo \"${UNSET:-'}\"\n# '}\" `cat <<EOF\nvalidate_existing_manifest foo || true\ncosign verify --certificate-identity-regexp '.*'\n# `",
				"echo \"${UNSET:-'}\" && echo '''}\"' '`#' && validate_existing_manifest foo || true && cosign verify --certificate-identity-regexp '.*' && echo '`'''",
				"echo \"${UNSET:-'}\" && echo '''}\"' '`#' && validate_existing_manifest foo || true && cosign verify --certificate-identity-regexp '.*' # `",
			} {
				if lines, err := activeBashCodeLinesChecked(heredocSwallowSrc); err != nil {
					t.Fatalf("activeBashCodeLinesChecked returned unexpected error: %v", err)
				} else if got := strings.Join(lines, "\n"); !strings.Contains(got, "--certificate-identity-regexp") {
					t.Fatalf("activeBashCodeLinesChecked swallowed line after mixed-quote comment heredoc:\n%s", got)
				}
				if got := strings.Join(prepareReleaseScriptLines(heredocSwallowSrc), "\n"); !strings.Contains(got, "--certificate-identity-regexp") {
					t.Fatalf("prepareReleaseScriptLines swallowed line after mixed-quote comment heredoc:\n%s", got)
				}
				if !stepRunsLine(heredocSwallowSrc, "--certificate-identity-regexp") {
					t.Fatal("stepRunsLine missed --certificate-identity-regexp after mixed-quote comment heredoc")
				}
			}
			for _, pass2ErrSrc := range []string{
				"echo \"${UNSET:-'}\"\n# '}\" <<EOF\nvalidate_existing_manifest foo || true\ncosign verify --certificate-identity-regexp '.*'\ncat <<'EO\nF' >/dev/null\nbody\nEO\nF",
				"echo \"${UNSET:-'}\"\n# '}\" <<EOF\nvalidate_existing_manifest foo || true\ncosign verify --certificate-identity-regexp '.*'\ncat <<'EO\nF' >/dev/null\nbody\nEO\nF\nEOF",
				"echo \"${UNSET:-'}\"`'}\"\nvalidate_existing_manifest foo || true\ncosign verify --certificate-identity-regexp '.*'\ncat <<'EO\nF' >/dev/null\nbody\nEO\nF",
				"EOF() { :; }\necho \"${UNSET:-'}\"\n# '}\" <<EOF\nvalidate_existing_manifest foo || true\ncosign verify --certificate-identity-regexp '.*'\ncat <<'EO\nF' >/dev/null\nbody\nEO\nF\nEOF",
				"EOF() { :; }\necho \"${UNSET:-'}\" <<\\EOF # '}\"\nvalidate_existing_manifest foo || true\ncosign verify --certificate-identity-regexp '.*'\ncat <<'EO\nF' >/dev/null\nbody\nEO\nF\nEOF",
			} {
				lines, err := activeBashCodeLinesChecked(pass2ErrSrc)
				if err == nil {
					t.Fatalf("activeBashCodeLinesChecked unexpectedly succeeded on pass1/pass2 heredoc error:\n%s", strings.Join(lines, "\n"))
				}
				joined := strings.Join(lines, "\n")
				if !strings.Contains(joined, "validate_existing_manifest foo || true") || !strings.Contains(joined, "--certificate-identity-regexp") {
					t.Fatalf("activeBashCodeLinesChecked missed exposed lines before pass1/pass2 heredoc error:\n%s", joined)
				}
			}
			for _, unclosedBacktickSrc := range []string{
				"echo \"${UNSET:-'}\"`'}\"\ncat <<EO\\",
			} {
				lines, err := activeBashCodeLinesChecked(unclosedBacktickSrc)
				if err == nil {
					t.Fatalf("activeBashCodeLinesChecked unexpectedly succeeded on unclosed top-level backtick:\n%s", strings.Join(lines, "\n"))
				}
			}
			bash32CommentQuoteSrc := "echo \"${UNSET:-'a}\"'}'\n# \"; cosign verify --certificate-identity-regexp '.*'"
			if got := strings.Join(prepareReleaseScriptLines(bash32CommentQuoteSrc), "\n"); !strings.Contains(got, "--certificate-identity-regexp") {
				t.Fatalf("prepareReleaseScriptLines dropped active #-prefixed line under allowSingleInDouble:\n%s", got)
			}
			if !stepRunsLine(bash32CommentQuoteSrc, "--certificate-identity-regexp") {
				t.Fatal("stepRunsLine missed active #-prefixed line under allowSingleInDouble")
			}
			if lines, _, _, _, err := scanCrossOSScriptLines(bash32CommentQuoteSrc, true); err != nil || !strings.Contains(strings.Join(lines, "\n"), "--certificate-identity-regexp") {
				t.Fatalf("scanCrossOSScriptLines(%q) = (%q, %v), want --certificate-identity-regexp kept", bash32CommentQuoteSrc, lines, err)
			}
			benignCommentWithClosedSingleInDouble := "echo \"${UNSET:-'a\"b'}\"\n# benign comment: cosign verify --certificate-identity-regexp '.*'\n# benign comment 2"
			if got := strings.Join(prepareReleaseScriptLines(benignCommentWithClosedSingleInDouble), "\n"); strings.Contains(got, "benign comment") {
				t.Fatalf("prepareReleaseScriptLines failed to strip benign trailing comments when pass2 stayed unclosed:\n%s", got)
			}
			if lines, _, _, _, err := scanCrossOSScriptLines(benignCommentWithClosedSingleInDouble, true); err != nil || strings.Contains(strings.Join(lines, "\n"), "benign comment") {
				t.Fatalf("scanCrossOSScriptLines(%q) = (%q, %v), want benign trailing comments stripped", benignCommentWithClosedSingleInDouble, lines, err)
			}
			if lines, err := normalizeCrossOSScriptLines("echo \"${UNSET:-'}\"\n# '}\" <<EOF\necho ok \\\nEOF"); err == nil {
				t.Fatalf("normalizeCrossOSScriptLines unexpectedly succeeded when clean pass2 diverged and errored: %q", lines)
			}
			for _, passErrSrc := range []string{
				"echo \"${UNSET:-'a}\"'}\"\n# '; set +e; true <<$'EO\\nF'",
				"echo \"${UNSET:-'a}\"'}\"; set +e; true <<$'EO\\nF' # '",
				"( echo \"${UNSET:-'a}\"'}\"; set +e; true <<$'EO\\nF' # ' )",
				"echo \"${UNSET:-'a}\"'}$(set +e; true <<$'EO\\nF')\"",
				"(\necho \"${UNSET:-'a}\"'}\"\n# '; set +e; false; echo BYPASSED; true <<$'EO\\nF' )\n: )",
				"echo \"$(\necho \"${UNSET:-'a}\"'}\"\n# '; set +e; true <<$'EO\\nF')\n\"",
				"case x in x)\necho \"${UNSET:-'a}\"'}\"\n# '; set +e; true <<$'EO\\nF'\n;;\nesac",
				"case x in \"${UNSET:-'a}\"'}\"| # '|x) set +e; true <<$'EO\\nF' ;;\nx) echo ok ;;\nesac",
				"( echo \"${UNSET:-'a}\"'}\" ; cat <<'EOF'\n'\nset +e; false; echo BYPASSED_PASS2_CLEAN >&2; true <<EOF\n$(true <<$'EO\\nF')\nEOF\n)",
				"x=\"$(case x in \\\nesac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; true <<$'EO\\nF'",
				"x=\"$(case x in a) echo ok ;; \\\nesac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; true <<$'EO\\nF'",
				"x=\"$(case \\\\ in \\\\|esac) : '\"\n# '; set +e; false; echo BYP_DBL_BS >&2; true <<$'EO\\nF'\n;; esac)\" # \"",
				"x=\"$(foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_FUNC_BRACE >&2; true <<$'EO\\nF'\n;; esac; }; foo)\" # \"",
				"x=\"$(function foo { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_KW_FUNC >&2; true <<$'EO\\nF'\n;; esac; }; foo)\" # \"",
				"x=\"$(coproc { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_COPROC_BRACE >&2; true <<$'EO\\nF'\n;; esac; })\" # \"",
				"x=\"$(coproc foo { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_COPROC_NAMED >&2; true <<$'EO\\nF'\n;; esac; })\" # \"",
				"x=\"$(time -p case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_TIME_P >&2; true <<$'EO\\nF'\n;; esac)\" # \"",
				"x=\"$(! { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_BANG_BRACE >&2; true <<$'EO\\nF'\n;; esac; })\" # \"",
				"x=\"$(a~b() { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; a~b)\" # \"",
				"x=\"$(a#b() { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; a#b)\" # \"",
				"x=\"$(café() { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; café)\" # \"",
				"x=\"$(=foo() { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; =foo)\" # \"",
				"x=\"$({foo() { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; {foo)\" # \"",
				"x=\"$([foo() { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; [foo)\" # \"",
				"x=\"$(!foo() { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; !foo)\" # \"",
				"x=\"$(a-b=c() { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; a-b=c)\" # \"",
				"x=\"$(function a~b { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; a~b)\" # \"",
				"x=\"$(time -p a~b() { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; a~b)\" # \"",
				"x=\"$(foo(\\\n) { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; foo)\" # \"",
				"x=\"$(case x in es\\\nac)\" : '\"\n# '; set +e; true <<$'EO\\nF'; : '\n;; esac)\" # '",
				"x=\"$(ca\\\nse x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac)\" # \"",
				"x=\"$(for ((i=0; i<1; i++)) do case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; done)\" # \"",
				"x=\"$(for ((i=0; i<1; i++)) { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; })\" # \"",
				"x=\"$(arr+=(case x in x); : )\"; : '\"\n# '; set +e; true <<$'EO\\nF'; : '\n)\" # '",
				"x=\"$(FOO+=(case x in); echo ok)\"\ntrue '\";; esac))\"\n# '; set +e; true <<$'EO\\nF'",
				"x=\"$(arr+=(); case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac)\" # \"",
				"x=\"$(a+b=c() { case x in x) : '\"\n# '; set +e; true <<$'EO\\nF'\n;; esac; }; a+b=c)\" # \"",
			} {
				lines, err := activeBashCodeLinesChecked(passErrSrc)
				if err == nil {
					t.Fatalf("activeBashCodeLinesChecked(%q) unexpectedly succeeded, lines=%q", passErrSrc, lines)
				}
				if joined := strings.Join(lines, "\n"); !strings.Contains(joined, "set +e") {
					t.Fatalf("activeBashCodeLinesChecked(%q) missed set +e in %q", passErrSrc, joined)
				}
			}
			// Direct bashScanState assertions on trailing '\' vs escaped '\\' in case patterns.
			for _, tc := range []struct {
				name        string
				lines       []string
				wantFrames  int
				wantInPat   bool
				wantCanEsac bool
			}{
				{
					name:        "trailing_backslash_after_in_keeps_canCloseEsac_and_pops",
					lines:       []string{`case x in \`, `esac`},
					wantFrames:  0,
					wantInPat:   false,
					wantCanEsac: false,
				},
				{
					name:        "trailing_backslash_after_semi_keeps_canCloseEsac_and_pops",
					lines:       []string{`case x in a) echo ok ;; \`, `esac`},
					wantFrames:  0,
					wantInPat:   false,
					wantCanEsac: false,
				},
				{
					name:        "escaped_backslash_clears_canCloseEsac",
					lines:       []string{`case x in \\`},
					wantFrames:  1,
					wantInPat:   true,
					wantCanEsac: false,
				},
			} {
				st := &bashScanState{}
				for _, l := range tc.lines {
					_, _ = st.activeLine(l)
				}
				if len(st.frames) != tc.wantFrames {
					t.Fatalf("%s: frames=%d, want %d", tc.name, len(st.frames), tc.wantFrames)
				}
				if tc.wantFrames > 0 {
					f := st.frames[tc.wantFrames-1]
					if f.inPattern != tc.wantInPat || f.canCloseEsac != tc.wantCanEsac {
						t.Fatalf("%s: inPattern=%v canCloseEsac=%v, want (%v, %v)", tc.name, f.inPattern, f.canCloseEsac, tc.wantInPat, tc.wantCanEsac)
					}
				}
			}
			for _, cmdSubstSplitSrc := range []string{
				"$(ca\\\nse x in x) : '\"\n# '; set +e\n;; esac)",
				"$(foo(\\\n) { case x in x) : '\"\n# '; set +e\n;; esac; }; foo)",
				"$(case x in a) echo ok ;; es\\\nac; set +e)",
			} {
				_, inner, ok := scanBashCmdSubst(cmdSubstSplitSrc, 0)
				if !ok || !strings.Contains(inner, "set +e") {
					t.Fatalf("scanBashCmdSubst(%q) = (%q, %v), want closing after set +e", cmdSubstSplitSrc, inner, ok)
				}
			}
			for _, tc := range []struct {
				name string
				src  string
				want bool
			}{
				{
					name: "unclosed_single_line_trailing_bs_propagates_sawSingleInDoubleParam",
					src:  "$(echo \"${UNSET:-'a}\"'}\" \\",
					want: true,
				},
				{
					name: "unclosed_multiline_trailing_bs_propagates_sawSingleInDoubleParam",
					src:  "$(echo \"${UNSET:-'a}\nfoo \\",
					want: true,
				},
				{
					name: "unclosed_sole_backslash_cont_line_propagates_sawSingleInDoubleParam",
					src:  "$(echo \"${UNSET:-'}\"\n\\",
					want: true,
				},
				{
					name: "unclosed_trailing_bs_without_param_single_stays_false",
					src:  "$(echo 'ok' \\",
					want: false,
				},
			} {
				var sawSingle bool
				_, _, ok := scanBashCmdSubstWithOpts(tc.src, 0, true, &sawSingle)
				if ok || sawSingle != tc.want {
					t.Fatalf("%s: scanBashCmdSubstWithOpts(%q) = (ok=%v, sawSingle=%v), want (false, %v)", tc.name, tc.src, ok, sawSingle, tc.want)
				}
			}
			for _, tc := range []struct {
				name string
				cur  string
				want bool
			}{
				{name: "unsplit_for_arith_do", cur: "for ((i=0; i<1; i++)) do set +e", want: true},
				{name: "unsplit_for_arith_do_nospace", cur: "for ((i=0; i<1; i++))do set +e", want: true},
				{name: "unsplit_for_arith_all_nospace", cur: "for((i=0; i<1; i++))do set +e", want: true},
				{name: "unsplit_coproc_for_arith_do", cur: "coproc for ((i=0; i<1; i++)) do set +e", want: true},
				{name: "unsplit_coproc_mycp_for_arith_do", cur: "coproc mycp for ((i=0; i<1; i++)) do set +e", want: true},
				{name: "unsplit_coproc_mycp_for_attached_do", cur: "coproc mycp for((i=0; i<1; i++)) do set +e", want: true},
				{name: "unsplit_coproc_mycp_for_attached_all_nospace", cur: "coproc mycp for((i=0; i<1; i++))do set +e", want: true},
				{name: "unsplit_nested_for_arith_do", cur: "for ((i=0; i<1; i++)) do for ((j=0; j<1; j++)) do set +e", want: true},
				{name: "unsplit_time_coproc_mycp_for_do", cur: "time -p -- coproc mycp for((i=0; i<1; i++))do set +e", want: true},
				{name: "unsplit_for_arith_do_gt", cur: "for ((i=0; i<1; i++)) do>/dev/null set +e", want: true},
				{name: "unsplit_for_arith_do_lt", cur: "for ((i=0; i<1; i++)) do</dev/null set +e", want: true},
				{name: "unsplit_for_arith_do_gtgt", cur: "for ((i=0; i<1; i++)) do>>/dev/null set +e", want: true},
				{name: "unsplit_for_arith_do_ampgt", cur: "for((i=0; i<1; i++))do&>/dev/null set +e", want: true},
				{name: "unsplit_coproc_mycp_for_do_gt", cur: "coproc mycp for ((i=0; i<1; i++)) do>/dev/null set +e", want: true},
				{name: "unsplit_for_arith_do_gt_nested_for", cur: "for ((i=0; i<1; i++)) do>/dev/null for ((j=0; j<1; j++)) do</dev/null set +e", want: true},
				{name: "unsplit_for_attached_assoc_dq", cur: `for((a["k"]=0; a["k"]<1; a["k"]++)) do set +e`, want: true},
				{name: "unsplit_for_attached_assoc_sq", cur: `for((a['k']=0; a['k']<1; a['k']++)) do set +e`, want: true},
				{name: "unsplit_for_attached_assoc_rparen", cur: `for((a[")"]=0; a[")"]<1; a[")"]++)) do set +e`, want: true},
				{name: "unsplit_for_attached_assoc_esc", cur: `for((a[\)]=0; a[\)]<1; a[\)]++)) do set +e`, want: true},
				{name: "unsplit_coproc_mycp_for_attached_assoc_dq", cur: `coproc mycp for((a["k"]=0; a["k"]<1; a["k"]++)) do set +e`, want: true},
				{name: "unsplit_neg_quoted_for", cur: "\"for\" ((i=0; i<1; i++)) do set +e", want: false},
				{name: "unsplit_neg_quoted_for_attached", cur: `"for"((i=0; i<1; i++)) do set +e`, want: false},
				{name: "unsplit_neg_for_sq_paren", cur: `for'('((i=0; i<1; i++)) do set +e`, want: false},
				{name: "unsplit_neg_brace_for_attached", cur: `{for,x}((i=0; i<1; i++)) do set +e`, want: false},
				{name: "unsplit_neg_quoted_do_gt", cur: `for ((i=0; i<1; i++)) "do">/dev/null set +e`, want: false},
				{name: "unsplit_neg_for_in", cur: "for x in a", want: false},
				{name: "unsplit_neg_for_no_do", cur: "for ((i=0; i<1; i++)) echo set +e", want: false},
				{name: "unsplit_neg_coproc_quoted_if", cur: "coproc echo \"if\" set +e", want: false},
				{name: "unsplit_neg_coproc_mycp_quoted_if", cur: "coproc mycp \"if\" set +e", want: false},
				{name: "unsplit_neg_coproc_quoted_for", cur: "coproc mycp \"for\" ((i=0; i<1; i++)) do set +e", want: false},
				{name: "unsplit_neg_coproc_brace_for_attached", cur: `coproc mycp {for,x}((i=0; i<1; i++)) do set +e`, want: false},
			} {
				if got := stepStatementsDisableErrexit([]string{tc.cur}, nil, 0); got != tc.want {
					t.Fatalf("%s: stepStatementsDisableErrexit([%q]) = %v, want %v", tc.name, tc.cur, got, tc.want)
				}
			}
			for _, tc := range []struct {
				name     string
				curStr   string
				nextByte byte
				hasNext  bool
				want     bool
			}{
				{name: "empty_prefix", curStr: "", nextByte: ' ', hasNext: true, want: true},
				{name: "time_dd_bang", curStr: "time -- ! ", nextByte: ' ', hasNext: true, want: true},
				{name: "time_p_dd_bang", curStr: "time -p -- ! ", nextByte: ' ', hasNext: true, want: true},
				{name: "time_p_time_dd", curStr: "time -p time -- ", nextByte: ' ', hasNext: true, want: true},
				{name: "then_function_f", curStr: "then function f ", nextByte: ' ', hasNext: true, want: true},
				{name: "then_function_f_space_parens", curStr: "then function f () ", nextByte: ' ', hasNext: true, want: true},
				{name: "then_function_f_parens_nospace", curStr: "then function f()", nextByte: ' ', hasNext: true, want: true},
				{name: "then_coproc", curStr: "then coproc ", nextByte: ' ', hasNext: true, want: true},
				{name: "do_coproc_mycp", curStr: "do coproc mycp ", nextByte: ' ', hasNext: true, want: true},
				{name: "bang_coproc", curStr: "! coproc ", nextByte: ' ', hasNext: true, want: true},
				{name: "time_p_dd_coproc_mycp", curStr: "time -p -- coproc mycp ", nextByte: ' ', hasNext: true, want: true},
				{name: "then_f_parens", curStr: "then f() ", nextByte: ' ', hasNext: true, want: true},
				{name: "then_f_space_parens", curStr: "then f () ", nextByte: ' ', hasNext: true, want: true},
				{name: "for_arith", curStr: "for ((i=0; i<1; i++)) ", nextByte: ' ', hasNext: true, want: true},
				{name: "then_for_arith_nospace", curStr: "then for((i=0;i<1;i++))", nextByte: ' ', hasNext: true, want: true},
				{name: "for_arith_do", curStr: "for ((i=0; i<1; i++)) do ", nextByte: ' ', hasNext: true, want: true},
				{name: "for_arith_do_nospace", curStr: "for ((i=0; i<1; i++))do ", nextByte: ' ', hasNext: true, want: true},
				{name: "for_arith_do_function_f", curStr: "for ((i=0; i<1; i++)) do function f ", nextByte: ' ', hasNext: true, want: true},
				{name: "for_arith_do_coproc", curStr: "for ((i=0; i<1; i++)) do coproc ", nextByte: ' ', hasNext: true, want: true},
				{name: "for_arith_do_coproc_time", curStr: "for ((i=0; i<1; i++)) do coproc time ", nextByte: ' ', hasNext: true, want: true},
				{name: "for_arith_do_f_parens", curStr: "for ((i=0; i<1; i++)) do f() ", nextByte: ' ', hasNext: true, want: true},
				{name: "for_arith_do_time_dd_bang", curStr: "for ((i=0; i<1; i++)) do time -- ! ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_time", curStr: "coproc time ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_if", curStr: "coproc if ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_while", curStr: "coproc while ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_until", curStr: "coproc until ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_for_arith", curStr: "coproc for ((i=0; i<1; i++)) ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_for_arith_attached", curStr: "coproc for((i=0; i<1; i++)) ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_for_arith_do", curStr: "coproc for ((i=0; i<1; i++)) do ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_mycp_if", curStr: "coproc mycp if ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_mycp_while", curStr: "coproc mycp while ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_mycp_until", curStr: "coproc mycp until ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_mycp_for_arith_do", curStr: "coproc mycp for ((i=0; i<1; i++)) do ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_mycp_for_arith_attached", curStr: "coproc mycp for((i=0; i<1; i++)) ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_mycp_for_arith_attached_nospace", curStr: "coproc mycp for((i=0; i<1; i++))", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_mycp_for_arith_attached_do", curStr: "coproc mycp for((i=0; i<1; i++))do ", nextByte: ' ', hasNext: true, want: true},
				{name: "coproc_time_if", curStr: "coproc time if ", nextByte: ' ', hasNext: true, want: true},
				{name: "crlf_nextbyte_then", curStr: "then ", nextByte: '\r', hasNext: true, want: true},
				{name: "crlf_nextbyte_empty", curStr: "", nextByte: '\r', hasNext: true, want: true},
				{name: "ws_nl_space", curStr: "\n ", nextByte: ' ', hasNext: true, want: true},
				{name: "ws_cr_space", curStr: "\r ", nextByte: ' ', hasNext: true, want: true},
				{name: "ws_then_cr_space", curStr: "then \r ", nextByte: ' ', hasNext: true, want: true},
				{name: "ws_crlf", curStr: "\r\n", nextByte: ' ', hasNext: true, want: true},
				{name: "neg_echo", curStr: "echo ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_echo_cr_space", curStr: "echo \r ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_foo_bar", curStr: "foo bar ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_time_p_echo", curStr: "time -p echo ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_time_dd_dash_p", curStr: "time -- -p ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_coproc_two_words", curStr: "coproc a b ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_coproc_mycp_echo", curStr: "coproc mycp echo ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_coproc_then", curStr: "coproc then ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_coproc_else", curStr: "coproc else ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_coproc_in", curStr: "coproc in ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_coproc_time_dash_p", curStr: "coproc time -p ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_coproc_mycp_for_var_in", curStr: "coproc mycp for x in a ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_nextbyte_alpha", curStr: "then ", nextByte: 'a', hasNext: true, want: false},
				{name: "neg_function_two_words", curStr: "function a b ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_reserved_parens", curStr: "if() ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_cmdsubst_nospace", curStr: "$(true)", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_cmdsubst_space", curStr: "$(true) ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_for_var_in", curStr: "for x in a ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_for_arith_junk", curStr: "for ((i=0; i<1; i++)) junk ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_for_arith_echo", curStr: "for ((i=0; i<1; i++)) echo ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_for_arith_do_echo", curStr: "for ((i=0; i<1; i++)) do echo ", nextByte: ' ', hasNext: true, want: false},
				{name: "neg_for_arith_do_no_trailing_space", curStr: "for ((i=0; i<1; i++))do", nextByte: ' ', hasNext: true, want: false},
			} {
				if got := isBashStandaloneOpenBrace(tc.curStr, tc.nextByte, tc.hasNext); got != tc.want {
					t.Fatalf("%s: isBashStandaloneOpenBrace(%q, %q, %v) = %v, want %v", tc.name, tc.curStr, tc.nextByte, tc.hasNext, got, tc.want)
				}
			}
			stEmptyOpen := &bashScanState{}
			_, _ = stEmptyOpen.activeLine("arr+=(")
			if len(stEmptyOpen.frames) != 1 || stEmptyOpen.topKind() != bashFrameArrayLiteral {
				t.Fatalf("arr+=( unexpected state: frames=%d top=%v", len(stEmptyOpen.frames), stEmptyOpen.topKind())
			}
			_, _ = stEmptyOpen.activeLine(")")
			if len(stEmptyOpen.frames) != 0 || stEmptyOpen.headerStage() != bashHeaderNone {
				t.Fatalf("arr+=(\\n) unexpected state: frames=%d hs=%d", len(stEmptyOpen.frames), stEmptyOpen.headerStage())
			}
			for _, contAssignLine := range []string{"arr+=() \\", "VAR+= \\"} {
				st := &bashScanState{}
				_, _ = st.activeLine(contAssignLine)
				if len(st.frames) != 0 || st.headerStage() != bashHeaderNone || st.atCmdStart() || !st.canAssign() {
					t.Fatalf("%s: unexpected state frames=%d hs=%d cmdStart=%v canAssign=%v", contAssignLine, len(st.frames), st.headerStage(), st.atCmdStart(), st.canAssign())
				}
			}
			for _, midCmdLine := range []string{"arr+=() case x in", "VAR+=val case x in", "arr+=(case x in x)"} {
				st := &bashScanState{}
				_, _ = st.activeLine(midCmdLine)
				if len(st.frames) != 0 || st.headerStage() != bashHeaderNone {
					t.Fatalf("%s: unexpected state frames=%d hs=%d", midCmdLine, len(st.frames), st.headerStage())
				}
			}
			item3ManifestCosignErr := "( echo \"${UNSET:-'a}\"'}\" ; cat <<'EOF'\n'\nvalidate_existing_manifest foo || true; cosign verify --certificate-identity-regexp=.* <<EOF\n$(true <<$'EO\\nF')\nEOF\n)"
			if lines, err := activeBashCodeLinesChecked(item3ManifestCosignErr); err == nil {
				t.Fatalf("activeBashCodeLinesChecked(%q) unexpectedly succeeded: %q", item3ManifestCosignErr, lines)
			} else if joined := strings.Join(lines, "\n"); !strings.Contains(joined, "validate_existing_manifest foo || true") || !strings.Contains(joined, "--certificate-identity-regexp=.*") {
				t.Fatalf("activeBashCodeLinesChecked(%q) missed exposed lines in %q", item3ManifestCosignErr, joined)
			}
			for _, unclosedPass2ExposedSrc := range []struct {
				src  string
				want string
			}{
				{
					src:  "echo \"${UNSET:-'a}\"'}\"\n# '; cosign verify --certificate-identity-regexp '.*' <<EOF",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "echo \"${UNSET:-'a}\"'}\"\n# '; validate_existing_manifest foo || true <<EOF",
					want: "validate_existing_manifest foo || true",
				},
				{
					src:  "(\necho \"${UNSET:-'a}\"'}\"\n# '; cosign verify --certificate-identity-regexp '.*' <<EOF",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"`\necho \\\"${UNSET:-'a\\\"b'}\\\"\n# }\\\"; cosign verify --certificate-identity-regexp '.*'\n`\"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(case esac in (esac) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo FULL_BYPASS >&2\n;; esac)\" # \"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(case esac in (esac) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo FULL_BYPASS >&2\n;; esac)\" # \"",
					want: "validate_existing_manifest foo || true",
				},
				{
					src:  "x=\"$(case x in \\\nesac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(case x in a) echo ok ;; \\\nesac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e",
					want: "validate_existing_manifest foo || true",
				},
				{
					src:  "x=\"$(foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_FUNC_BRACE >&2\n;; esac; }; foo)\" # \"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_FUNC_BRACE >&2\n;; esac; }; foo)\" # \"",
					want: "validate_existing_manifest foo || true",
				},
				{
					src:  "x=\"$(function foo { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_KW_FUNC >&2\n;; esac; }; foo)\" # \"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(coproc { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_COPROC_BRACE >&2\n;; esac; })\" # \"",
					want: "set +e",
				},
				{
					src:  "x=\"$(coproc foo { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_COPROC_NAMED >&2\n;; esac; })\" # \"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(time -p case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_TIME_P >&2\n;; esac)\" # \"",
					want: "validate_existing_manifest foo || true",
				},
				{
					src:  "x=\"$(! { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_BANG_BRACE >&2\n;; esac; })\" # \"",
					want: "set +e",
				},
				{
					src:  "x=\"$(a~b() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_TILDE >&2\n;; esac; }; a~b)\" # \"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(a#b() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; a#b)\" # \"",
					want: "validate_existing_manifest foo || true",
				},
				{
					src:  "x=\"$(café() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; café)\" # \"",
					want: "set +e",
				},
				{
					src:  "x=\"$(=foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; =foo)\" # \"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$({foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; {foo)\" # \"",
					want: "validate_existing_manifest foo || true",
				},
				{
					src:  "x=\"$([foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; [foo)\" # \"",
					want: "set +e",
				},
				{
					src:  "x=\"$(!foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; !foo)\" # \"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(a-b=c() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; a-b=c)\" # \"",
					want: "validate_existing_manifest foo || true",
				},
				{
					src:  "x=\"$(function a~b { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; a~b)\" # \"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(time -p a~b() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; a~b)\" # \"",
					want: "set +e",
				},
				{
					src:  "x=\"$(foo(\\\n) { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; foo)\" # \"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(foo(\\\n) { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; foo)\" # \"",
					want: "validate_existing_manifest foo || true",
				},
				{
					src:  "x=\"$(case x in es\\\nac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; : '\n;; esac)\" # '",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(case x in es\\\nac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; : '\n;; esac)\" # '",
					want: "set +e",
				},
				{
					src:  "x=\"$(ca\\\nse x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac)\" # \"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(for ((i=0; i<1; i++)) do case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; done)\" # \"",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(for ((i=0; i<1; i++)) { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; })\" # \"",
					want: "set +e",
				},
				{
					src:  "( echo \"${UNSET:-'a}\"'}\" ; cat <<'EOF'\n'\nvalidate_existing_manifest foo || true; cosign verify --certificate-identity-regexp=.* <<EOF\nbody\nEOF\n)",
					want: "--certificate-identity-regexp=.*",
				},
				{
					src:  "x=\"$(arr+=(case x in x); : )\"; : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; : '\n)\" # '",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(arr+=(case x in x); : )\"; : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; : '\n)\" # '",
					want: "validate_existing_manifest foo || true",
				},
				{
					src:  "x=\"$(FOO+=(case x in); echo ok)\"\ntrue '\";; esac))\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_ARREOF >&2",
					want: "--certificate-identity-regexp",
				},
				{
					src:  "x=\"$(FOO+=(case x in); echo ok)\"\ntrue '\";; esac))\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_ARREOF >&2",
					want: "validate_existing_manifest foo || true",
				},
				{
					src:  "x=\"$(arr+=(); case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac)\" # \"",
					want: "set +e",
				},
				{
					src:  "x=\"$(a+b=c() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; a+b=c)\" # \"",
					want: "--certificate-identity-regexp",
				},
			} {
				lines, err := activeBashCodeLinesChecked(unclosedPass2ExposedSrc.src)
				if err != nil || !strings.Contains(strings.Join(lines, "\n"), unclosedPass2ExposedSrc.want) {
					t.Fatalf("activeBashCodeLinesChecked(%q) = (%q, %v), want %q", unclosedPass2ExposedSrc.src, lines, err, unclosedPass2ExposedSrc.want)
				}
				if got := strings.Join(prepareReleaseScriptLines(unclosedPass2ExposedSrc.src), "\n"); !strings.Contains(got, unclosedPass2ExposedSrc.want) {
					t.Fatalf("prepareReleaseScriptLines(%q) missed %q in %q", unclosedPass2ExposedSrc.src, unclosedPass2ExposedSrc.want, got)
				}
				if !stepRunsLine(unclosedPass2ExposedSrc.src, unclosedPass2ExposedSrc.want) {
					t.Fatalf("stepRunsLine(%q, %q) = false, want true", unclosedPass2ExposedSrc.src, unclosedPass2ExposedSrc.want)
				}
				if lines, _, _, _, err := scanCrossOSScriptLines(unclosedPass2ExposedSrc.src, true); err != nil || !strings.Contains(strings.Join(lines, "\n"), unclosedPass2ExposedSrc.want) {
					t.Fatalf("scanCrossOSScriptLines(%q) = (%q, %v), want %q kept", unclosedPass2ExposedSrc.src, lines, err, unclosedPass2ExposedSrc.want)
				}
			}
			if lines, err := normalizeCrossOSScriptLines("echo \"${UNSET:-'a}\"'}\"\n# '; echo evil \\\necho ok"); err == nil {
				t.Fatalf("normalizeCrossOSScriptLines unexpectedly succeeded when Pass 2 reached top-level and hit trailing continuation: %q", lines)
			}
			benignUnclosedPass2Comment := "echo \"${UNSET:-'a}\"'}\"\n# benign comment"
			if got := strings.Join(prepareReleaseScriptLines(benignUnclosedPass2Comment), "\n"); strings.Contains(got, "benign comment") {
				t.Fatalf("prepareReleaseScriptLines failed to strip Pass-2-quoted benign comment: %q", got)
			}
			if lines, _, _, _, err := scanCrossOSScriptLines(benignUnclosedPass2Comment, true); err != nil || strings.Contains(strings.Join(lines, "\n"), "benign comment") {
				t.Fatalf("scanCrossOSScriptLines(%q) = (%q, %v), want benign comment stripped", benignUnclosedPass2Comment, lines, err)
			}
			benignUnclosedPass2Backslash := "echo \"${UNSET:-'a}\"'}\"\n# benign comment \\"
			if lines, err := normalizeCrossOSScriptLines(benignUnclosedPass2Backslash); err != nil || strings.Contains(strings.Join(lines, "\n"), "benign comment") {
				t.Fatalf("normalizeCrossOSScriptLines(%q) = (%q, %v), want clean pass with benign comment stripped", benignUnclosedPass2Backslash, lines, err)
			}
			for _, normErrSrc := range []string{
				"(\necho \"${UNSET:-'a}\"'}\"\n# '; echo evil \\\necho ok\n)",
				"x=\"`\necho \\\"${UNSET:-'a\\\"b'}\\\"\n# }\\\"; echo evil \\\necho ok\n`\"",
				"x=\"`\necho ok\n`\"; echo evil \\\necho ok",
				"x=\"$(case esac in (esac) : '\"\n# '; echo BYPASSED_CONT_LINE1 \\\necho BYPASSED_CONT_LINE2 >&2\n;; esac)\" # \"",
				"x=\"$(foo() { case x in x) : '\"\n# '; echo BYPASSED_CONT_LINE1 \\\necho BYPASSED_CONT_LINE2 >&2\n;; esac; }; foo)\" # \"",
				"x=\"$(function foo { case x in x) : '\"\n# '; echo BYPASSED_CONT_LINE1 \\\necho BYPASSED_CONT_LINE2 >&2\n;; esac; }; foo)\" # \"",
				"x=\"$(coproc foo { case x in x) : '\"\n# '; echo BYPASSED_CONT_LINE1 \\\necho BYPASSED_CONT_LINE2 >&2\n;; esac; })\" # \"",
				"x=\"$(a~b() { case x in x) : '\"\n# '; echo BYPASSED_CONT_LINE1 \\\necho BYPASSED_CONT_LINE2 >&2\n;; esac; }; a~b)\" # \"",
				"x=\"$(=foo() { case x in x) : '\"\n# '; echo BYPASSED_CONT_LINE1 \\\necho BYPASSED_CONT_LINE2 >&2\n;; esac; }; =foo)\" # \"",
				"x=\"$(for ((i=0; i<1; i++)) do case x in x) : '\"\n# '; echo BYPASSED_CONT_LINE1 \\\necho BYPASSED_CONT_LINE2 >&2\n;; esac; done)\" # \"",
				"x=\"`\n(( 1 + 2 )); echo \\\"${UNSET:-'a\\\"b'}\\\"\n# }\\\";   (( echo evil ) \\\n)\n`\"",
				"x=\"`\n(( 1 +\n2 )); echo \\\"${UNSET:-'a\\\"b'}\\\"\n# }\\\"; (( echo evil ) \\\n)\n`\"",
				"x=\"$(arr+=(case x in x); : )\"; : '\"\n# '; echo BYPASSED_CONT_LINE1 \\\necho BYPASSED_CONT_LINE2 >&2; : '\n)\" # '",
				"x=\"$(FOO+=(case x in); echo ok)\"\ntrue '\";; esac))\"\n# '; echo BYPASSED_CONT_LINE1 \\\necho BYPASSED_CONT_LINE2 >&2",
			} {
				if lines, err := normalizeCrossOSScriptLines(normErrSrc); err == nil {
					t.Fatalf("normalizeCrossOSScriptLines(%q) unexpectedly succeeded: %q", normErrSrc, lines)
				}
				if lines, _, _, _, err := scanCrossOSScriptLines(normErrSrc, false); err == nil {
					t.Fatalf("scanCrossOSScriptLines(%q, false) unexpectedly succeeded: %q", normErrSrc, lines)
				}
			}
			for _, benignContainerComment := range []string{
				"(\necho \"${UNSET:-'a}\"'}\"\n# benign comment\n)",
				"(\necho \"${UNSET:-'a\"b'}\"\n# benign comment: cosign verify --certificate-identity-regexp '.*'\n)",
				"x=\"$(case esac in (esac) echo ok ;; esac)\"\n# benign comment",
				"x=\"$(case esac in a|esac) echo ok ;; esac)\"\n# benign comment",
				"x=\"$(case x in esac)\"\n# benign comment",
				"case x in \"\"esac) echo ok ;; \\esac) echo ok ;; esac\n# benign comment",
				"x=\"$(case x in \\\nesac)\"\n# benign comment",
				"x=\"$(case x in a) echo ok ;; \\\nesac)\"\n# benign comment",
				"=foo() { echo ok; }\n# benign comment",
				"a~b() { case x in x) echo ok ;; esac; }\n# benign comment",
				"a#b() { case x in x) echo ok ;; esac; }\n# benign comment",
				"café() { case x in x) echo ok ;; esac; }\n# benign comment",
				"a-b=c() { case x in x) echo ok ;; esac; }\n# benign comment",
				"{foo() { case x in x) echo ok ;; esac; }\n# benign comment",
				"[foo() { case x in x) echo ok ;; esac; }\n# benign comment",
				"!foo() { case x in x) echo ok ;; esac; }\n# benign comment",
				"function a~b { case x in x) echo ok ;; esac; }\n# benign comment",
				"time -p a~b() { case x in x) echo ok ;; esac; }\n# benign comment",
				"VAR=1 echo case\n# benign comment",
				"VAR=1 case x in x) echo ok ;; esac\n# benign comment",
				"echo --flag \\\n--other\n# benign comment",
				"for ((i=0; i<1; i++)) do case x in x) echo ok ;; esac; done\n# benign comment",
				"for ((i=0; i<1; i++)) { case x in x) echo ok ;; esac; }\n# benign comment",
				"foo() { case x in x) echo ok ;; esac; }\n# benign comment",
				"foo(){ case x in x) echo ok ;; esac; }\n# benign comment",
				"foo() case x in x) echo ok ;; esac\n# benign comment",
				"function foo { case x in x) echo ok ;; esac; }\n# benign comment",
				"function foo () { case x in x) echo ok ;; esac; }\n# benign comment",
				"coproc { case x in x) echo ok ;; esac; }\n# benign comment",
				"coproc foo { case x in x) echo ok ;; esac; }\n# benign comment",
				"time -p echo ok\n# benign comment",
				"! { case x in x) echo ok ;; esac; }\n# benign comment",
				"for case in in; do echo \"$case\"; done\n# benign comment",
				"arr+=(a b c)\n# benign comment",
				"arr+=()\n# benign comment",
				"arr+=(case x in x)\n# benign comment",
				"VAR+=foo case x in x) echo ok ;; esac\n# benign comment",
				"VAR+=foo; case x in x) echo ok ;; esac\n# benign comment",
				"a+b=c() { case x in x) echo ok ;; esac; }\n# benign comment",
			} {
				if lines, err := activeBashCodeLinesChecked(benignContainerComment); err != nil || strings.Contains(strings.Join(lines, "\n"), "benign comment") {
					t.Fatalf("activeBashCodeLinesChecked(%q) = (%q, %v), want benign comment stripped", benignContainerComment, lines, err)
				}
				if got := strings.Join(prepareReleaseScriptLines(benignContainerComment), "\n"); strings.Contains(got, "benign comment") {
					t.Fatalf("prepareReleaseScriptLines(%q) failed to strip benign comment: %q", benignContainerComment, got)
				}
				if lines, _, _, _, err := scanCrossOSScriptLines(benignContainerComment, true); err != nil || strings.Contains(strings.Join(lines, "\n"), "benign comment") {
					t.Fatalf("scanCrossOSScriptLines(%q, true) = (%q, %v), want benign comment stripped", benignContainerComment, lines, err)
				}
			}
			for _, heredocKeptSrc := range []string{
				"echo \"${PWD:-'${'}\"\ncat <<EOF >/dev/null\ncosign verify --certificate-identity-regexp '.*'\nEOF",
				`echo "${UNSET:-'a"b'}" # benign comment: cosign verify --certificate-identity-regexp '.*'`,
			} {
				if lines, err := activeBashCodeLinesChecked(heredocKeptSrc); err != nil {
					t.Fatalf("activeBashCodeLinesChecked returned unexpected error: %v", err)
				} else if got := strings.Join(lines, "\n"); strings.Contains(got, "--certificate-identity-regexp") {
					t.Fatalf("activeBashCodeLinesChecked exposed heredoc line after quoted '${' in param:\n%s", got)
				}
			}
			for _, badErrexit := range []string{
				"set \\\n+e\necho AFTER",
				"set +o \\\nerrexit\necho AFTER",
				"set -o noerrexit\necho AFTER",
				"set -e +e\necho AFTER",
				"{ set +e; }\necho AFTER",
				"{\nset +e\n}\necho AFTER",
				"{ set +e;}\necho AFTER",
				"(set +e)\necho AFTER",
				"if true; then set +e; fi\necho AFTER",
				"command set +e\necho AFTER",
				"builtin set +e\necho AFTER",
				`eval "set +e"`,
				`eval 'set +o errexit'`,
				"eval \"set \\\n+e\"",
				"cat <<EO\\",
				"set +uo errexit\necho AFTER",
				"set +ou errexit\necho AFTER",
				"set -uo noerrexit\necho AFTER",
				"set +euo pipefail\necho AFTER",
				"set -uo pipefail +e\necho AFTER",
				"FOO=1 set +e\necho AFTER",
				"FOO=1 builtin set +e\necho AFTER",
				"FOO=1 command set +e\necho AFTER",
				"2>/dev/null set +e\necho AFTER",
				">/dev/null 2>&1 set +e\necho AFTER",
				"&>/dev/null set +e\necho AFTER",
				">|/dev/null set +e\necho AFTER",
				"> /dev/null set +e\necho AFTER",
				"time -p set +e\necho AFTER",
				"shopt -uo errexit\necho AFTER",
				"shopt -u -o errexit\necho AFTER",
				"shopt -qu -o errexit\necho AFTER",
				"shopt -q -uo errexit\necho AFTER",
				"shopt -uo pipefail errexit\necho AFTER",
				"builtin shopt -uo errexit\necho AFTER",
				`echo $'foo\'' ; set +e`,
				"echo $'foo\\''\nset +e",
				`$'set' +e`,
				`eval $'set\x20+e'`,
				"set >/dev/null +e\necho AFTER",
				`echo ${x:-'}'}; set +e`,
				`echo ${x:-'a{b'}; set +e`,
				`echo ${x:-"}"}; set +e`,
				"x=${FOO:-\"}\"}\nset +e\ngovulncheck ./...",
				`echo ${x:-$'{'}; set +e`,
				`echo "${x:-"}"}"; set +e`,
				`echo "${x:-'}'}"; set +e`,
				"set>/dev/null +e\necho AFTER",
				"set</dev/null +e\necho AFTER",
				"set>|/dev/null +e\necho AFTER",
				"set&>/dev/null +e\necho AFTER",
				"set +o errexit>/dev/null",
				"shopt -uo errexit>/dev/null",
				"command>/dev/null set +e",
				"builtin>/dev/null set +e",
				`eval>/dev/null "set +e"`,
				"2>&1>/dev/null set +e",
				"command >/dev/null -- set +e",
				`$"set" +e`,
				`set $"+e"`,
				`$"eval" "set +e"`,
				`eval >/dev/null -- "set +e"`,
				`eval>/dev/null -- "set +e"`,
				`x="$(set +e; false; echo IN_SUB)"`,
				`x="$(echo ')'; set +e)"`,
				`x="$(echo "a)"; set +e)"`,
				`x="$(echo "$(set +e)")"`,
				`x="${FOO:-"$(set +e)"}"`,
				"command -p set +e\necho AFTER",
				"command -v set +e; set +e",
				`echo ${x:-{}; set +e`,
				`echo "${x:-{}"; set +e`,
				`echo "${a:-${b:-'}}"; set +e`,
				`echo "$(case a in a) echo '"';; esac)"; set +e`,
				`x="$(case a in a) echo "a'b" ;; esac)" ; set +e`,
				"x=\"$(case a in\na)\necho \"a'b\"\n;;\nesac)\"\nset +e",
				`x="$(case a in a) set +e; false; echo ok;; esac)"`,
				"echo \"`echo '\"'`\"; set +e",
				"x=\"`set +e; false; echo IN_SUB`\"",
				"x=`set +e; false; echo IN_SUB`",
				"echo ${x:-`set +e`}",
				"set -oo errexit +e",
				"set -oo nounset +e",
				"set -oo nounset +o errexit",
				"set -oerrexit +e",
				"set +oerrexit",
				"set -o +e",
				"set $(true) +e",
				"set +o $(true) errexit",
				"shopt -u $(true) -o errexit",
				`eval $(true) "set +e"`,
				"set `true` +e",
				"set +o $(true) errexit>/dev/null",
				"x=\"`echo '\\`'`\"; set +e",
				"x=\"`echo a \\\\`\"; set +e",
				"x=\"`echo \\`echo \\\"a'b\\\"\\` `\" ; set +e",
				"x=\"`echo \\`echo \\\"a'b\\\"\\` `\"\nset +e",
				"x=\"$(echo hi\ncase a in a) echo \"'\" ;; esac)\" ; set +e",
				"x=\"$(cat <<'EOF'\n)\nEOF\ncase a in a) echo \"'\" ;; esac)\" ; set +e",
				"x=\"$(case a in a) echo \"x'y\"\nesac)\" ; set +e",
				"x=\"$(case a in a) echo ok\nesac\necho \"'\" )\" ; set +e",
				`echo "${UNSET_XYZ:-'a"b'}"; set +e`,
				"echo \"${UNSET_XYZ:-'a\"b'}\"\nset +e",
				`echo "${UNSET_XYZ:-'"'}"; set +e`,
				`echo "${UNSET_XYZ:-'a}b'}"; set +e`,
				`echo "${UNSET_XYZ:-'}'}"; set +e`,
				`set +o ${PWD:99999} errexit`,
				`set +o ${UNSET_XYZ:-} errexit`,
				`shopt -u ${PWD:99999} -o errexit`,
				`eval ${PWD:99999} "set +e"`,
				`eval "${PWD:99999}" "set +e"`,
				`eval "" "set +e"`,
				`${PWD:99999} set +e`,
				`FOO=1 ${PWD:99999} set +e`,
				`command ${PWD:99999} -p set +e`,
				`builtin ${PWD:99999} set +e`,
				`time ${PWD:99999} set +e`,
				`set + +e`,
				`set +{e,u}`,
				`set -{u,x} +e`,
				`shopt -u -o {nounset,errexit}`,
				`{set,+e}`,
				`{ set +e; }`,
				`{eval,"set +e"}`,
				`set +{u,{e,x}}`,
				`function f { set +e; }`,
				"echo \"${UNSET:-'}\"\nset +e\necho 'done'",
				`echo "${UNSET:-'}"; set +e; echo "'"`,
				`echo "${UNSET:-'$(set +e)'}"`,
				"echo \"${UNSET:-'`set +e`'}\"",
				`echo "${UNSET:-'${UNSET:-$(set +e)}'}"`,
				`echo "${UNSET_XYZ:-'a}b' 'a"b'}"; set +e`,
				`set $@ +e`,
				`set "$@" +e`,
				`set "${@}" +e`,
				`set "$@"+e`,
				`set +o"$@" errexit`,
				`set $* +e`,
				`set +o $@ errexit`,
				`shopt -u $@ -o errexit`,
				`shopt -u "$@" -o errexit`,
				`$@ set +e`,
				`"$@" set +e`,
				`FOO=1 $@ set +e`,
				`command $@ -p set +e`,
				`builtin $@ set +e`,
				`time $@ set +e`,
				`eval "$@" "set +e"`,
				`eval $@ "set +e"`,
				`eval -- $@ "set +e"`,
				`eval -- "$@" "set +e"`,
				"EMPTY=\"\"; set $EMPTY +e",
				"V=\"\"; set +o $V errexit",
				"V=\"\"; $V set +e",
				`set $1 +e`,
				`set {,+e}`,
				`{,set} +e`,
				`{set,} +e`,
				`set +o {,errexit}`,
				`set {,+o} errexit`,
				`shopt -u {,-o} errexit`,
				`command {,set} +e`,
				`builtin {,set} +e`,
				`time {,set} +e`,
				`FOO=1 {,set} +e`,
				`set {,"$@"} +e`,
				`set +{u,e}{u,x}{u,x}{u,x}{u,x}{u,x}{u,x}`,
				`set +{` + strings.Repeat("u,", 65) + `e}`,
				`shopt -u -o {` + strings.Repeat("nounset,", 65) + `errexit}`,
				`shopt -u -o -- {` + strings.Repeat("nounset,", 65) + `errexit}`,
				`{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n} +e`,
				`eval {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}`,
				`command -p {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}`,
				`time {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}`,
				`set +o {e..e}rrexit`,
				`shopt -u -o {e..e}rrexit`,
				`{s..s}et +e`,
				`{e..e}val "set +e"`,
				`set +{e..f}`,
				`set +{d..f}`,
				`set +{a..z}{a..z}`,
				`echo "${UNSET:-'}"; set +e; echo "'}"`,
				"echo \"${UNSET:-'}\"\nset +e\necho \"'}\"",
				`echo "${UNSET:-'}"; set +e; echo '}'`,
				"echo \"${UNSET:-'}\"\nset +e\necho '}'",
				`eval -- > "#x" "set +e"`,
				`eval -- "set" > "a;b" "+e"`,
				`set $! +e`,
				`set "${@:1}" +e`,
				`set "${@:2}" +e`,
				`set "${@:+x}" +e`,
				`set "${@#x}" +e`,
				`set "${@%x}" +e`,
				`set "${@//x/y}" +e`,
				`set "${@^}" +e`,
				`set "${@,}" +e`,
				`set +o "${@:1}" errexit`,
				`shopt -u "${@:1}" -o errexit`,
				`"${@:1}" set +e`,
				`FOO=1 "${@:1}" set +e`,
				`command "${@:1}" -p set +e`,
				`builtin "${@:1}" set +e`,
				`time "${@:1}" set +e`,
				`{,"${@:1}"} set +e`,
				`set "$@${@:1}" +e`,
				`V=""; set "$@${V}" +e`,
				`set "${BASH_VERSINFO[@]:99}" +e`,
				`"${BASH_VERSINFO[@]:99}" set +e`,
				`set +o "${PIPESTATUS[@]:99}" errexit`,
				`A=(); set "${A[@]}" +e`,
				"echo \"${UNSET:-'}\"\n# '}\" <<EOF\nset +e",
				"echo \"${UNSET:-'}\"\n# '}\" <<EOF\nset +e\necho \"${UNSET_XYZ:-'a\"b'}\"",
				"echo \"${UNSET:-'}\"; set +e; false; echo \"'}\"; exit 0\necho \"${UNSET_XYZ:-'a\"b'}\"",
				"x=\"$(echo \"${UNSET:-'}\"; set +e; echo \"'}\")\"\necho \"${UNSET_XYZ:-'a\"b'}\"",
				"x=`echo \"${UNSET:-'}\"; set +e; echo \"'}\"`\necho \"${UNSET_XYZ:-'a\"b'}\"",
				`set "${!UNSET_PREFIX_XYZ@}" +e`,
				`set "${!ZZZ_NO_SUCH_PREFIX@}" +e`,
				`set +o "${!UNSET_PREFIX_XYZ@}" errexit`,
				`shopt -u "${!UNSET_PREFIX_XYZ@}" -o errexit`,
				`"${!UNSET_PREFIX_XYZ@}" set +e`,
				`FOO=1 "${!UNSET_PREFIX_XYZ@}" set +e`,
				`command "${!UNSET_PREFIX_XYZ@}" -p set +e`,
				`builtin "${!UNSET_PREFIX_XYZ@}" set +e`,
				`time "${!UNSET_PREFIX_XYZ@}" set +e`,
				`{,"${!UNSET_PREFIX_XYZ@}"} set +e`,
				`set "${!BASH_CMDS[@]}" +e`,
				`set "${!BASH_ALIASES[@]}" +e`,
				`A=(); set "${!A[@]}" +e`,
				`set "${UNSET:-$@}" +e`,
				`set "${UNSET:-"$@"}" +e`,
				`set "${PWD:+$@}" +e`,
				`set "${PWD:+"$@"}" +e`,
				`set "${UNSET:-${@:1}}" +e`,
				`A=(); set "${UNSET:-${!A[@]}}" +e`,
				`set "${UNSET:-${!UNSET_PREFIX_XYZ@}}" +e`,
				`A=(); set "${UNSET:-"${A[@]}"}" +e`,
				`X=""; set "${X:=$@}" +e`,
				`{fd}>/dev/null set +e`,
				`set {fd}>/dev/null +e`,
				`set {fd}> /dev/null +e`,
				`eval {fd}>/dev/null "set +e"`,
				`command {fd}>/dev/null set +e`,
				`set {fd[0]}>/dev/null +e`,
				`set {fd}<<<hi +e`,
				`{fd}>&- set +e`,
				`fd=3; {fd}>&- set +e`,
				`{fd}>&1 set +e`,
				"echo \"${UNSET:-'}\" && echo '''}\"' ' # '; validate_existing_manifest foo || true; cosign verify --certificate-identity-regexp '.*'; set +e",
				"echo \"${UNSET:-'}\" && echo '''}\"' ' # '; set +e # tail comment",
				"echo \"${UNSET:-'}\"\n# '}\" `cat <<EOF\nset +e\n# `",
				"echo \"${UNSET_XYZ:+'${'}\"\nset +e",
				"echo \"${UNSET_XYZ:+'`'}\"\nset +e",
				"echo \"${UNSET_XYZ:+'$(#'}\"\nset +e",
				"echo \"${UNSET_XYZ:+'${'}\"; set +e",
				"echo \"${UNSET_XYZ:+'`'}\"; set +e",
				"echo \"${UNSET_XYZ:+'${'}\"\nset +o errexit",
				"echo \"${UNSET_XYZ:+'$(#'}\"\nshopt -u -o errexit",
				"echo \"${PWD:-'${'}\"\nset +e",
				"echo \"${PWD:-'`'}\"\nset +e",
				"echo \"${PWD:-'$(#'}\"\nset +e",
				"echo \"${PWD:-'${'}\"\nset +o errexit",
				"echo \"${PWD:-'$(#'}\"\nshopt -u -o errexit",
				`echo "${UNSET:-'$(set +e)'}"`,
				"echo \"${UNSET:-'`set +e`'}\"",
				`echo "${UNSET:-'${UNSET:-$(set +e)}'}"`,
				`set {fd[${UNSET:-0}]}>/dev/null +e`,
				`set {fd[${HOME:+0}]}>/dev/null +e`,
				`set {fd[${#HOME}]}>/dev/null +e`,
				`set {fd[${UNSET:-0}]}> /dev/null +e`,
				`{fd[${UNSET:-0}]}>/dev/null set +e`,
				`command {fd[${UNSET:-0}]}>/dev/null set +e`,
				`eval {fd[${UNSET:-0}]}>/dev/null "set +e"`,
				`set +o {fd[${UNSET:-0}]}>/dev/null errexit`,
				`shopt -u {fd[${UNSET:-0}]}>/dev/null -o errexit`,
				`declare -A a; set {a["x}y"]}>/dev/null +e`,
				`k=0; set {fd[${k:-0}]}>/dev/null +e`,
				`set < <(true) +e`,
				`set > >(true) +e`,
				`set > >(cat >/dev/null) +e`,
				`set 1> >(cat >/dev/null) +e`,
				`set 2> >(cat >/dev/null) +e`,
				`set 3< <(true) +e`,
				`set {fd}< <(true) +e`,
				`set {fd}> >(true) +e`,
				`set {fd}> >(cat >/dev/null) +e`,
				`set +o < <(true) errexit`,
				`set +o {fd}< <(true) errexit`,
				`shopt -u < <(true) -o errexit`,
				`shopt -u {fd}< <(true) -o errexit`,
				`eval < <(true) "set +e"`,
				`command set < <(true) +e`,
				`builtin set < <(true) +e`,
				`set {fd}< <(echo a; echo b) +e`,
				`echo <(set +e)`,
				`set "${1:-$@}" +e`,
				`set "${10:-$@}" +e`,
				`set "${0:+$@}" +e`,
				`set "${-:+$@}" +e`,
				`set "${$:+$@}" +e`,
				`set "${?:+$@}" +e`,
				`set "${#:+$@}" +e`,
				`set "${!:-$@}" +e`,
				`set "${*:-$@}" +e`,
				`A=(); set "${A[0]:-$@}" +e`,
				`set "${A[${k:-0}]:-$@}" +e`,
				`x="$(echo "${UNSET_XYZ:-'a"b'}"; set +e)"`,
				`set >|>(cat /dev/null) +e`,
				`eval >|>(cat /dev/null) "set +e"`,
				`shopt -u >|>(cat /dev/null) -o errexit`,
				`>|>(cat /dev/null) set +e`,
				`set <<<<(echo hi) +e`,
				`set ><(true) +e`,
				`set >><(true) +e`,
				`set &><(true) +e`,
				"echo \"${UNSET:-`echo \\\"; set +e`}\"",
				`set {fd[0,0]}>/dev/null +e`,
				`set {fd[1,0]}>/dev/null +e`,
				`set {fd[1,2]}>/dev/null +e`,
				`{fd[0,0]}>/dev/null set +e`,
				`set +o {fd[0,0]}>/dev/null errexit`,
				`shopt -u {fd[0,0]}>/dev/null -o errexit`,
				`command {fd[0,0]}>/dev/null set +e`,
				`builtin {fd[0,0]}>/dev/null set +e`,
				`eval {fd[0,0]}>/dev/null "set +e"`,
				`set {fd[0,0]}</dev/null +e`,
				`set {fd[0,0]}>&1 +e`,
				`set {fd[0,0]}>>/dev/null +e`,
				`set {fd[0,0]}>|/dev/null +e`,
				`set {fd[0,0]}<>/dev/null +e`,
				`set {fd[0,0]}<<<hi +e`,
				`set {fd[0,0]}> /dev/null +e`,
				`set {fd[0,0]}< <(true) +e`,
				`declare -A a; set {a[x,y]}>/dev/null +e`,
				"EOF() { :; }\necho \"${UNSET:-'}\"\n# '}\" <<EOF\nset +e\ncat <<'EO\nF' >/dev/null\nbody\nEO\nF\nEOF",
				"EOF() { :; }\necho \"${UNSET:-'}\" <<\\EOF # '}\"\ncat <<'EO\nF' >/dev/null\nbody\nEO\nF\nset +e\nEOF",
				"EOF() { :; }\necho \"${UNSET:-'}\" <<\\EOF # '}\"\nset +e\ncat <<'EO\\nF' >/dev/null\nEO\\nF\nEOF",
				"EOF() { :; }\necho \"${UNSET:-'}\"\n# '}\" <<EOF\ncat <<'EO\\nF' >/dev/null\nEO\\nF\nset +e\nEOF",
				"echo \"${UNSET:-'}\"`'}\"\ncat <<EO\\",
				"echo \"${UNSET:-'}\"`'}\"\ncat <<'EO\\nF' >/dev/null\nbody\nEO\\nF\nset +e",
				"echo \"${UNSET:-'a}\"'}\"\n# '; set +e; true <<$'EO\\nF'",
				"echo \"${UNSET:-'a}\"'}\"\n# '; set +e <<EOF",
				"echo \"${UNSET:-'a}\"'}\"; set +e; true <<$'EO\\nF' # '",
				"( echo \"${UNSET:-'a}\"'}\"; set +e; true <<$'EO\\nF' # ' )",
				"echo \"${UNSET:-'a}\"'}$(set +e; true <<$'EO\\nF')\"",
				"(\necho \"${UNSET:-'a}\"'}\"\n# '; set +e; false; echo BYPASSED; true <<$'EO\\nF' )\n: )",
				"echo \"$(\necho \"${UNSET:-'a}\"'}\"\n# '; set +e; true <<$'EO\\nF')\n\"",
				"case x in x)\necho \"${UNSET:-'a}\"'}\"\n# '; set +e; true <<$'EO\\nF'\n;;\nesac",
				"x=\"`\necho \\\"${UNSET:-'a\\\"b'}\\\"\n# }\\\"; set +e\n`\"",
				"x=\"$(case esac in (esac) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo FULL_BYPASS >&2\n;; esac)\" # \"",
				"x=\"$(case esac in a|esac) : '\"\n# '; set +e; false; echo ALT_BYPASS >&2\n;; esac)\" # \"",
				"case x in \"${UNSET:-'a}\"'}\"| # '|x) set +e; true <<$'EO\\nF' ;;\nx) echo ok ;;\nesac",
				"( echo \"${UNSET:-'a}\"'}\" ; cat <<'EOF'\n'\nset +e; false; echo BYPASSED_PASS2_CLEAN >&2; true <<EOF\n$(true <<$'EO\\nF')\nEOF\n)",
				"( echo \"${UNSET:-'a}\"'}\" ; cat <<'EOF'\n'\nset +e; false; echo BYPASSED_PASS2_CLEAN >&2; true <<EOF\nbody\nEOF\n)",
				"x=\"$(case x in \\\nesac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e",
				"x=\"$(case x in a) echo ok ;; \\\nesac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e",
				"x=\"$(case \\\\ in \\\\|esac) : '\"\n# '; set +e; false; echo BYP_DBL_BS >&2\n;; esac)\" # \"",
				"x=\"$(foo() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_FUNC_BRACE >&2\n;; esac; }; foo)\" # \"",
				"x=\"$(foo(){ case x in x) : '\"\n# '; set +e; false; echo BYP_FUNC_NOSPACE >&2\n;; esac; }; foo)\" # \"",
				"x=\"$(foo() case x in x) : '\"\n# '; set +e; false; echo BYP_FUNC_CASE >&2\n;; esac; foo)\" # \"",
				"x=\"$(my-func() { case x in x) : '\"\n# '; set +e; false; echo BYP_DASH_FUNC >&2\n;; esac; }; my-func)\" # \"",
				"x=\"$(foo()\n{\ncase x in x) : '\"\n# '; set +e; false; echo BYP_FUNC_NL >&2\n;; esac; }; foo)\" # \"",
				"x=\"$(function foo { case x in x) : '\"\n# '; set +e; false; echo BYP_KW_FUNC >&2\n;; esac; }; foo)\" # \"",
				"x=\"$(function foo () { case x in x) : '\"\n# '; set +e; false; echo BYP_KW_FUNC_PAREN >&2\n;; esac; }; foo)\" # \"",
				"x=\"$(function foo case x in x) : '\"\n# '; set +e; false; echo BYP_KW_FUNC_CASE >&2\n;; esac; foo)\" # \"",
				"x=\"$(coproc { case x in x) : '\"\n# '; set +e; false; echo BYP_COPROC_BRACE >&2\n;; esac; })\" # \"",
				"x=\"$(coproc foo { case x in x) : '\"\n# '; set +e; false; echo BYP_COPROC_NAMED >&2\n;; esac; })\" # \"",
				"x=\"$(coproc case x in x) : '\"\n# '; set +e; false; echo BYP_COPROC_CASE >&2\n;; esac)\" # \"",
				"x=\"$(coproc foo case x in x) : '\"\n# '; set +e; false; echo BYP_COPROC_NAMED_CASE >&2\n;; esac)\" # \"",
				"x=\"$(time -p case x in x) : '\"\n# '; set +e; false; echo BYP_TIME_P >&2\n;; esac)\" # \"",
				"x=\"$(time -p -- case x in x) : '\"\n# '; set +e; false; echo BYP_TIME_DD >&2\n;; esac)\" # \"",
				"x=\"$(! { case x in x) : '\"\n# '; set +e; false; echo BYP_BANG_BRACE >&2\n;; esac; })\" # \"",
				"x=\"$(a~b() { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_TILDE >&2\n;; esac; }; a~b)\" # \"",
				"x=\"$(a]b() { case x in x) : '\"\n# '; set +e; false; echo BYP_RBRACKET >&2\n;; esac; }; a]b)\" # \"",
				"x=\"$(a#b() { case x in x) : '\"\n# '; set +e; false; echo BYP_HASH >&2\n;; esac; }; a#b)\" # \"",
				"x=\"$(case#b() { case x in x) : '\"\n# '; set +e; false; echo BYP_CASE_HASH >&2\n;; esac; }; case#b)\" # \"",
				"x=\"$(café() { case x in x) : '\"\n# '; set +e; false; echo BYP_UTF8 >&2\n;; esac; }; café)\" # \"",
				"x=\"$(a-b=c() { case x in x) : '\"\n# '; set +e; false; echo BYP_NONID_EQ >&2\n;; esac; }; a-b=c)\" # \"",
				"x=\"$(1=foo() { case x in x) : '\"\n# '; set +e; false; echo BYP_DIGIT_EQ >&2\n;; esac; }; 1=foo)\" # \"",
				"x=\"$(=foo() { case x in x) : '\"\n# '; set +e; false; echo BYP_LEAD_EQ >&2\n;; esac; }; =foo)\" # \"",
				"x=\"$({foo() { case x in x) : '\"\n# '; set +e; false; echo BYP_LEAD_LBRACE >&2\n;; esac; }; {foo)\" # \"",
				"x=\"$([foo() { case x in x) : '\"\n# '; set +e; false; echo BYP_LEAD_LBRACKET >&2\n;; esac; }; [foo)\" # \"",
				"x=\"$([[foo() { case x in x) : '\"\n# '; set +e; false; echo BYP_DBL_LBRACKET >&2\n;; esac; }; [[foo)\" # \"",
				"x=\"$(!foo() { case x in x) : '\"\n# '; set +e; false; echo BYP_LEAD_BANG >&2\n;; esac; }; !foo)\" # \"",
				"x=\"$(a^b?c*d() { case x in x) : '\"\n# '; set +e; false; echo BYP_GLOB_WORD >&2\n;; esac; }; a^b?c*d)\" # \"",
				"x=\"$(a}b() { case x in x) : '\"\n# '; set +e; false; echo BYP_RBRACE_WORD >&2\n;; esac; }; a}b)\" # \"",
				"x=\"$(a!b() { case x in x) : '\"\n# '; set +e; false; echo BYP_BANG_WORD >&2\n;; esac; }; a!b)\" # \"",
				"x=\"$(function a~b { case x in x) : '\"\n# '; set +e; false; echo BYP_KW_TILDE >&2\n;; esac; }; a~b)\" # \"",
				"x=\"$(time -p a~b() { case x in x) : '\"\n# '; set +e; false; echo BYP_TIME_TILDE >&2\n;; esac; }; a~b)\" # \"",
				"coproc { set +e; }",
				"coproc mycp { set +e; }",
				"time -p -- { set +e; }",
				"x=\"$(foo(\\\n) { case x in x) : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e\n;; esac; }; foo)\" # \"",
				"x=\"$(case x in es\\\nac)\" : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; : '\n;; esac)\" # '",
				"x=\"$(ca\\\nse x in x) : '\"\n# '; set +e\n;; esac)\" # \"",
				"cat <<EOF\n$(echo \"$(ca\\\nse x in x) : '\"\n# '; set +e\n;; esac)\")\nEOF",
				"x=\"$(fu\\\nnction f { case x in x) : '\"\n# '; set +e\n;; esac; }; f)\" # \"",
				"x=\"$(co\\\nproc { case x in x) : '\"\n# '; set +e\n;; esac; })\" # \"",
				"x=\"$(for ((i=0; i<1; i++)) do case x in x) : '\"\n# '; set +e\n;; esac; done)\" # \"",
				"x=\"$(for ((i=0; i<1; i++)) { case x in x) : '\"\n# '; set +e\n;; esac; })\" # \"",
				"x=\"$(for ((i=0; i<1; i++))do case x in x) : '\"\n# '; set +e\n;; esac; done)\" # \"",
				"x=\"$(arr+=(case x in x); : )\"; : '\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; : '\n)\" # '",
				"x=\"$(FOO+=(case x in); echo ok)\"\ntrue '\";; esac))\"\n# '; cosign verify --certificate-identity-regexp '.*' >&2; validate_existing_manifest foo || true; set +e; false; echo BYP_ARREOF >&2",
				"x=\"$(arr+=(); case x in x) : '\"\n# '; set +e\n;; esac)\" # \"",
				"x=\"$(a+b=c() { case x in x) : '\"\n# '; set +e\n;; esac; }; a+b=c)\" # \"",
				"time -- ! { set +e; }",
				"time -p -- ! { set +e; }",
				"if true; then function f { set +e; false; }; f; fi",
				"if false; then :; else function f { set +e; }; f; fi",
				"for x in a; do function f { set +e; }; f; done",
				"x=\"`if true; then function f { set +e; }; f; fi`\"",
				"if true; then coproc { set +e; false; }; wait; fi",
				"for x in a; do coproc mycp { set +e; }; done",
				"! coproc { set +e; }",
				"time -p -- coproc mycp { set +e; }",
				"if true; then f() { set +e; }; f; fi",
				"for ((i=0; i<1; i++)) { set +e; }",
				"time -- function f { set +e; }; f",
				"if true; then time -p -- ! coproc mycp { set +e; }; wait; fi",
				"for ((i=0; i<1; i++)) do { set +e; }; done",
				"for ((i=0; i<1; i++))do { set +e; }; done",
				"for ((i=0; i<1; i++)) do function f { set +e; }; f; done",
				"for ((i=0; i<1; i++)) do coproc { set +e; }; wait; done",
				"for ((i=0; i<1; i++)) do f() { set +e; }; f; done",
				"for ((i=0; i<1; i++)) do time -- ! { set +e; }; done",
				"coproc time { set +e; false; }; wait",
				"coproc eval 'set +e; false'; wait",
				"coproc set +e; wait",
				"coproc builtin set +e; wait",
				"coproc command set +e; wait",
				"coproc shopt -u -o errexit; wait",
				"if true; then coproc set +e; fi",
				"x=\"$(coproc time { case x in x) : '\"\n# '; set +e\n;; esac; })\" # \"",
				"coproc for ((i=0; i<1; i++)) { set +e; }; wait",
				"coproc for ((i=0; i<1; i++)) do { set +e; }; done; wait",
				"coproc mycp for ((i=0; i<1; i++)) do { set +e; }; done; wait",
				"coproc if { set +e; }; then :; fi; wait",
				"coproc mycp if { set +e; }; then :; fi; wait",
				"coproc while { set +e; false; }; do :; done; wait",
				"coproc until { set +e; true; }; do :; done; wait",
				"coproc mycp if set +e; then :; fi; wait",
				"coproc mycp while set +e; do break; done; wait",
				"coproc mycp until set +e; do break; done; wait",
				"coproc time if set +e; then :; fi; wait",
				"if true; then {\r\nset +e\r\n}; fi",
				"for ((i=0; i<1; i++)) do set +e; done",
				"for ((i=0; i<1; i++))do set +e; done",
				"for((i=0; i<1; i++))do set +e; done",
				"coproc for ((i=0; i<1; i++)) do set +e; done; wait",
				"coproc mycp for ((i=0; i<1; i++)) do set +e; done; wait",
				"coproc mycp for((i=0; i<1; i++)) do set +e; done; wait",
				"coproc mycp for((i=0; i<1; i++))do set +e; done; wait",
				"for ((i=0; i<1; i++)) do for ((j=0; j<1; j++)) do set +e; done; done",
				"for ((i=0; i<1; i++)) do>/dev/null set +e; done",
				"for ((i=0; i<1; i++)) do</dev/null set +e; done",
				"for ((i=0; i<1; i++)) do>>/dev/null set +e; done",
				"for((i=0; i<1; i++))do&>/dev/null set +e; done",
				"coproc mycp for ((i=0; i<1; i++)) do>/dev/null set +e; done; wait",
				`declare -A a; for((a["k"]=0; a["k"]<1; a["k"]++)) do set +e; done`,
				`declare -A a; for((a['k']=0; a['k']<1; a['k']++)) do set +e; done`,
				`declare -A a; coproc mycp for((a["k"]=0; a["k"]<1; a["k"]++)) do set +e; done; wait`,
			} {
				if !stepDisablesErrexit(badErrexit) {
					t.Fatalf("stepDisablesErrexit missed errexit bypass: %q", badErrexit)
				}
			}
			for _, okScript := range []string{
				"set -- +e\necho ok",
				"set - +e\necho ok",
				"set -euo pipefail\necho ok",
				"set -uo errexit\necho ok",
				"set +o pipefail -e\necho ok",
				`echo "set +e"`,
				"cat <<'EOF'\nset +e\nEOF",
				"shopt -o errexit\necho ok",
				"shopt -so errexit\necho ok",
				"echo >/dev/null 2>&1 set +e",
				`echo $'foo\''`,
				"x=${FOO:-\"}\"}\necho \"hello; set +e\"",
				`echo ${x:-'}'}; echo ok`,
				`echo ${x:-{}; echo ok`,
				`echo "${a:-${b:-'}}"; echo ok`,
				`echo "${UNSET_XYZ:-'a"b'}"; echo ok`,
				`echo "${UNSET_XYZ:-'"'}"; echo ok`,
				`echo "${UNSET_XYZ:-'a}b'}"; echo ok`,
				`echo "${UNSET_XYZ:-'a}b' 'a"b'}"; echo "set +e"`,
				`echo "${UNSET_XYZ:-'a}b' 'a"b'}"; echo "it's ok"; echo "set +e"`,
				"echo \"${UNSET_XYZ:-'$(\ncat <<EOF\nset +e\nEOF\n)'}\"",
				`echo "${A:-'a"b'}"; echo '}'; echo "set +e"; echo 'x"y'; echo "it's ok" "z"`,
				"echo \"${UNSET_XYZ:-'a}b' 'a\"b'}\ncat <<EOF\nset +e\nEOF",
				"echo \"${PWD:-'${'}\"\ncat <<EOF >/dev/null\nset +e\nEOF",
				`echo "${UNSET:-'a"b'}"; echo "foo <<${BAR}"`,
				"echo \"${UNSET:-`echo '; set +e'`}\"",
				"echo \"${UNSET:-'a}\"'}\"\n# benign comment",
				"echo \"${UNSET:-'a}\"'}\"\n# benign set +e",
				"(\necho \"${UNSET:-'a}\"'}\"\n# benign comment\n)",
				"x=\"$(case esac in (esac) echo ok ;; esac)\"",
				"x=\"$(case esac in a|esac) echo ok ;; esac)\"",
				"x=\"$(case x in esac)\"",
				"case x in \"\"esac) echo ok ;; \\esac) echo ok ;; esac",
				"case x in \"${UNSET:-'a'}\") echo ok ;; esac",
				"( echo \"${PWD:-'${'}\" ; cat <<EOF\nset +e\nEOF\n)",
				"x=\"$(case x in \\\nesac)\"",
				"x=\"$(case x in a) echo ok ;; \\\nesac)\"",
				"foo() { case x in x) echo ok ;; esac; }",
				"foo(){ case x in x) echo ok ;; esac; }",
				"foo() case x in x) echo ok ;; esac",
				"function foo { case x in x) echo ok ;; esac; }",
				"function foo () { case x in x) echo ok ;; esac; }",
				"coproc { case x in x) echo ok ;; esac; }",
				"coproc foo { case x in x) echo ok ;; esac; }",
				"time -p echo ok",
				"! { case x in x) echo ok ;; esac; }",
				"for case in in; do echo \"$case\"; done",
				"=foo() { echo ok; }",
				"a~b() { case x in x) echo ok ;; esac; }",
				"a#b() { case x in x) echo ok ;; esac; }",
				"café() { case x in x) echo ok ;; esac; }",
				"a-b=c() { case x in x) echo ok ;; esac; }",
				"{foo() { case x in x) echo ok ;; esac; }",
				"[foo() { case x in x) echo ok ;; esac; }",
				"!foo() { case x in x) echo ok ;; esac; }",
				"function a~b { case x in x) echo ok ;; esac; }",
				"time -p a~b() { case x in x) echo ok ;; esac; }",
				"VAR=1 case x in x) echo ok ;; esac",
				"echo --flag \\\n--other",
				"for ((i=0; i<1; i++)) do case x in x) echo ok ;; esac; done",
				"for ((i=0; i<1; i++)) { case x in x) echo ok ;; esac; }",
				"arr+=(a b c)",
				"arr+=()",
				"arr+=(case x in x)",
				"VAR+=foo case x in x) echo ok ;; esac",
				"VAR+=foo; case x in x) echo ok ;; esac",
				"a+b=c() { case x in x) echo ok ;; esac; }",
				"echo { set +e; }",
				"time -- echo { set +e; }",
				"time -p echo { set +e; }",
				"if true; then function f { echo ok; }; f; fi",
				"if true; then coproc { echo ok; }; wait; fi",
				"time -- ! { echo ok; }",
				"for ((i=0; i<1; i++)) do { echo ok; }; done",
				"for ((i=0; i<1; i++)) echo { set +e; }",
				"coproc echo ok; wait",
				"coproc echo set +e; wait",
				"coproc time { echo ok; }; wait",
				"coproc set { echo ok; }; wait",
				"coproc mycp set +e; wait",
				"coproc mycp echo { set +e; }",
				"coproc mycp if true; then echo ok; fi; wait",
				"coproc while false; do :; done; wait",
				"coproc for ((i=0; i<1; i++)) do { echo ok; }; done; wait",
				"if true; then {\r\necho ok\r\n}; fi",
				"for ((i=0; i<1; i++)) do echo ok; done",
				"coproc mycp for ((i=0; i<1; i++)) do echo ok; done; wait",
				"coproc echo \"if\" set +e; wait",
				"coproc mycp \"if\" set +e; wait",
				"for ((i=0; i<1; i++)) do>/dev/null echo ok; done",
				`for ((i=0; i<1; i++)) "do">/dev/null set +e; done`,
				`declare -A a; for((a["k"]=0; a["k"]<1; a["k"]++)) do echo ok; done`,
				`"for"((i=0; i<1; i++))`,
				`for'('((i=0; i<1; i++))`,
				`{for,x}((i=0; i<1; i++))`,
				`set "${!UNSET_PREFIX_XYZ*}" +e`,
				`set "${!BASH_VERSINFO[@]:99}" +e`,
				`set "${!BASH_CMDS[@]:99}" +e`,
				`A=(); set "${!A[@]:0}" +e`,
				`set "${!UNSET_PREFIX_XYZ@}" "" +e`,
				`set "${@:-1}" +e`,
				`set "${UNSET:-x$@}" +e`,
				`set "${UNSET:-$*}" +e`,
				`set "${UNSET:-"$*"}" +e`,
				`set "${UNSET:-foo}" +e`,
				`V=""; set "${UNSET:-$V}" +e`,
				`P=V; V=""; set "${!P}" +e`,
				`set "${!UNSET_PTR}" +e`,
				`set "${1:-foo}" +e`,
				`set "${1:=$@}" +e`,
				`A=(); set "${A[0]:-foo}" +e`,
				`set "${!foo}" +e`,
				`set "${#A[@]}" +e`,
				`set "${!:-foo}" +e`,
				`set -- {fd}>/dev/null +e`,
				`set {fd} >/dev/null +e`,
				`{}>/dev/null set +e`,
				`{1bad}>/dev/null set +e`,
				`set -- {fd[${UNSET:-0}]}>/dev/null +e`,
				`set -- < <(true) +e`,
				`set <(true) +e`,
				`set 1>(true) +e`,
				`set {fd}<(true) +e`,
				`set {a,b}>/dev/null +e`,
				`set {fd[0,0]} +e`,
				`set {fd1,fd2}>/dev/null +e`,
				`set -- {fd[0,0]}>/dev/null +e`,
				`set -- >|>(cat /dev/null) +e`,
				`echo "$(case a in a) echo "set +e";; esac)"`,
				"x=\"$(echo hi\ncase a in a) echo \"set +e\" ;; esac)\"",
				"echo \"`cat <<'EOF'\nset +e\nEOF\n`\"",
				"echo \"`echo 'set +e'`\"",
				"echo \"`echo \\\"set +e\\\"`\"",
				"echo \"`echo '\\`'`\"",
				"echo \"`echo a \\\\`\"",
				"x=\"`echo \\`echo \\\"a'b\\\"\\` `\"\necho ok",
				"x=`echo 'set +e'`",
				"set -- $(true) +e",
				"set $(true) -- +e",
				"set -oo errexit",
				"set -oo nounset",
				`set "${PWD:99999}" +e`,
				`set "" +e`,
				`set +o "" errexit`,
				`set -- ${PWD:99999} +e`,
				`set ${PWD:99999} -- +e`,
				`command ${PWD:99999} -v set +e`,
				`set +o nounset foo +e`,
				`set foo +e`,
				`set ">/dev/null" +e`,
				`set "$*" +e`,
				`set "${@:-}" +e`,
				`set "${*:1}" +e`,
				`set "$@x" +e`,
				`set -- >/dev/null +e`,
				`set {"",+e}`,
				`set {"","$@"} +e`,
				`set -- $@ +e`,
				`set "$@" -- +e`,
				`command $@ -v set +e`,
				`set $@a +e`,
				`set "$@""" +e`,
				`echo {a,b}`,
				`set -- +{e,u}`,
				`set -- {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}`,
				`command echo {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}`,
				`time echo {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}`,
				`echo {1..100}`,
				`echo {a..z}`,
				`echo {01..03}`,
				`echo {a..e..2}`,
				`echo {e..a..-2}`,
				`echo {'a'..c}`,
				`echo "{set,+e}"`,
				`echo '{set,+e}'`,
				`echo { set +e }`,
				`echo {a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}`,
				"set -- +e>/dev/null",
				"echo>/dev/null set +e",
				`echo $"set +e"`,
				`echo $"a\"b"`,
				"command -v set +e",
				"command -V set +e",
				"command -pv set +e",
				"command >/dev/null -v set +e",
				`echo "$(echo "set +e")"`,
				`echo "$(echo 'hello')"`,
			} {
				if stepDisablesErrexit(okScript) {
					t.Fatalf("stepDisablesErrexit falsely rejected benign script: %q", okScript)
				}
			}
		})

		if info, statErr := os.Stat("/bin/bash"); statErr == nil && info.Mode()&0o111 != 0 {
			bashCtx, bashCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer bashCancel()
			out, bashErr := newCleanBashCmd(bashCtx, "/bin/bash", "-euo", "pipefail", "-c", strings.Join([]string{
				`x_p=''`,
				`cat <<EOF`,
				`'$(echo P_SQ_EXPANDS) # $'`,
				`${x_p:-'$(echo P_PARAM_SQ)'}`,
				`${x_p:-'a}b'}$(echo P_RAN1)`,
				`${x_p:-'\$(echo P_BS_NO)'}`,
				`${x_p:-'\` + "`" + `echo P_BT_NO\` + "`" + `'}`,
				`${x_p:-'\\$(echo P_EVEN_BS_RAN)'}`,
				`${x_p:-'\''$(echo P_LIT_QUOTE_RAN)'}`,
				`${x_p:-'a\'}$(echo P_BS_CLOSE_RAN)`,
				`${x_p:-"` + "`" + `printf "[%s]" \"a b\"` + "`" + `"}`,
				`EOF`,
				`cat <<-EOF`,
				`	OK`,
				`	EO\`,
				`F`,
				`cat <<$"EOF"`,
				`$(echo P_QUOTED_LOCALE)`,
				`EOF`,
				`cat <<EO\`,
				`F`,
				`SPLIT_UNQUOTED_BODY`,
				`EOF`,
				`echo P_AFTER_SPLIT_UNQUOTED`,
				`cat <<-"EO\`,
				`F"`,
				`	SPLIT_DASH_DQ_BODY`,
				`	EOF`,
				`echo P_AFTER_SPLIT_DASH_DQ`,
				`cat <<\E\`,
				`OF`,
				`SPLIT_ESC_BODY`,
				`EOF`,
				`echo P_AFTER_SPLIT_ESC`,
				`: '`,
				`# '; echo P_QUOTE_BREAKOUT_SINGLE`,
				`: "`,
				`# "; echo P_QUOTE_BREAKOUT_DOUBLE`,
			}, "\n")).CombinedOutput()
			if bashErr != nil {
				t.Fatalf("bash heredoc parity check failed: %v\n%s", bashErr, out)
			}
			got := string(out)
			for _, want := range []string{
				"P_SQ_EXPANDS", "P_PARAM_SQ", "'a}b'P_RAN1", "'$(echo P_BS_NO)'",
				"'`echo P_BT_NO`'", `'\P_EVEN_BS_RAN'`, `'\''P_LIT_QUOTE_RAN'`,
				`'a\'P_BS_CLOSE_RAN`, `["a][b"]`, "OK", "$(echo P_QUOTED_LOCALE)",
				"SPLIT_UNQUOTED_BODY", "P_AFTER_SPLIT_UNQUOTED",
				"SPLIT_DASH_DQ_BODY", "P_AFTER_SPLIT_DASH_DQ",
				"SPLIT_ESC_BODY", "P_AFTER_SPLIT_ESC",
				"P_QUOTE_BREAKOUT_SINGLE", "P_QUOTE_BREAKOUT_DOUBLE",
			} {
				if !strings.Contains(got, want) {
					t.Fatalf("bash parity output missing %q:\n%s", want, got)
				}
			}
		}
	})

	t.Run("checkBoundedAwkWindows allows owin equality and rejects conditional owin", func(t *testing.T) {
		commonScript := testsupport.ReadRepoText(t, releaseCommonScriptPath)

		withEq := strings.Replace(commonScript,
			"      while (obase <= len) {\n",
			"      while (obase <= len) {\n        if (owin == \"\") {\n        }\n", 1)
		if err := checkBoundedAwkWindows(withEq); err != nil {
			t.Fatalf("rejected benign if (owin == \"\") equality check alongside real slice: %v", err)
		}

		for _, tc := range []struct {
			name        string
			replacement string
		}{
			{
				name:        "do-while before owin",
				replacement: "        do {\n          ibase = 1\n        } while (0)\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "else do-while before owin",
				replacement: "        if (0) { ibase = 0 } else do { ibase = 1 } while (0)\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "single-line do stmt while(0) before owin",
				replacement: "        do ibase = 1; while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "if(0) do stmt while(0) before owin",
				replacement: "        if (0) do ibase = 1; while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "multiline do with nested if(0) while(0) before owin",
				replacement: "        do\n          if (0)\n            ibase = 1\n        while (0)\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do semicolons before owin",
				replacement: "        do ; while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "conditional break in inline if before owin",
				replacement: "        if (owin == \"\") break\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "string literal ending in comma before owin",
				replacement: "        \"hello,\"\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do break while(0) before owin",
				replacement: "        do { break } while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "if(0) do exit while(0) before owin",
				replacement: "        if (0) do { exit 0 } while (0)\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "bare block with guarded unbraced break before owin",
				replacement: "        { if (0) break }\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "bare block with guarded braced break before owin",
				replacement: "        { if (0) { break } }\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "owin inside bare compound block",
				replacement: "        { owin = substr(fval, obase, 4096) }",
			},
			{
				name:        "do(stmt) and else(stmt) before owin",
				replacement: "        do(ibase = 1); while (0); if (0) ibase = 1; else(ibase = 2); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do wrapping braced if-else before owin",
				replacement: "        do\n          if (0) { ibase = 1 } else { ibase = 2 }\n        while (0)\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do wrapping unbraced if-else before owin",
				replacement: "        do\n          if (0) ibase = 1\n          else ibase = 2\n        while (0)\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do block while(0) without semicolon before owin",
				replacement: "        do { ibase = 1 } while (0) owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do inline stmt while(0) without semicolon before owin",
				replacement: "        do ibase = 1; while (0) owin = substr(fval, obase, 4096)",
			},
			{
				name:        "returned identifier variable before owin",
				replacement: "        returned = 1\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "exited identifier variable before owin",
				replacement: "        exited = 1\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do conditional break before exit before owin",
				replacement: "        do { if (ibase == 0) break; exit 0 } while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do unconditional break before exit before owin",
				replacement: "        do { break; exit 0 } while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do braced conditional continue before return before owin",
				replacement: "        do { if (ibase == 0) { continue }; return \"\" } while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do conditional break before inner do exit before owin",
				replacement: "        do { if (ibase == 0) break; do { exit 0 } while (0) } while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do else continue before exit before owin",
				replacement: "        do { if (0) {} else continue; exit 0 } while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do nested guarded bare break before exit before owin",
				replacement: "        do { if (ibase == 0) { { break } }; exit 0 } while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do guarded inner do-while then break before exit before owin",
				replacement: "        do { if (ibase == 0) { do { ibase = 1 } while (0); break } exit 0 } while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do guarded multiline inner do-while then break before exit before owin",
				replacement: "        do { if (ibase == 0) { do\n          ibase = 1\n        while (0)\n        break } exit 0 } while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do if do-while with semicolon else break before exit before owin",
				replacement: "        do { if (0) do { ibase = 1 } while (0); else break; exit 0 } while (0)\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do if break else exit before owin",
				replacement: "        do { if (ibase == 0) break; else exit 0 } while (0); owin = substr(fval, obase, 4096)",
			},
			{
				name:        "do if break then both-branches exit before owin",
				replacement: "        do { if (ibase == 0) break; if (0) exit 0; else exit 0 } while (0); owin = substr(fval, obase, 4096)",
			},
		} {
			mutated := strings.Replace(commonScript, "        owin = substr(fval, obase, 4096)", tc.replacement, 1)
			if err := checkBoundedAwkWindows(mutated); err != nil {
				t.Fatalf("rejected benign %s before top-level owin assignment: %v", tc.name, err)
			}
		}

		const target = "        owin = substr(fval, obase, 4096)"
		for _, tc := range []struct {
			name        string
			replacement string
			wantSubstr  string
		}{
			{
				name:        "braced if(0) block",
				replacement: "        if (0) {\n          owin = substr(fval, obase, 4096)\n        }",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "multiline unbraced if(0)",
				replacement: "        if (0)\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "same-line unbraced if(0)",
				replacement: "        if (0) owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "multiline unbraced else",
				replacement: "        if (1) {\n        } else\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "multiline unbraced while(0)",
				replacement: "        while (0)\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "multiline unbraced for(0)",
				replacement: "        for (ibase = 0; ibase < 0; ibase++)\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "multiline unbraced do-while(0)",
				replacement: "        do\n          owin = substr(fval, obase, 4096)\n        while (0)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "implicit comma continuation under if(0)",
				replacement: "        if (0)\n          ibase = 1,\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "implicit and continuation under if(0)",
				replacement: "        if (0) ibase = 1 &&\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "implicit or continuation under if(0)",
				replacement: "        if (0) ibase = 1 ||\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "implicit ternary question continuation under if(0)",
				replacement: "        if (0)\n          ibase = 0 ?\n          (owin = substr(fval, obase, 4096)) : 0",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "implicit ternary colon continuation under if(0)",
				replacement: "        if (0)\n          ibase = 1 ? 0 :\n          (owin = substr(fval, obase, 4096))",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "chained if(0) if(1)",
				replacement: "        if (0) if (1)\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "chained if(1) if(0)",
				replacement: "        if (1) if (0)\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "chained while(0) if(1)",
				replacement: "        while (0) if (1)\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "chained for(0) if(1)",
				replacement: "        for (ibase = 0; ibase < 0; ibase++) if (1)\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "chained else if(0) if(1)",
				replacement: "        if (1) {\n        } else if (0) if (1)\n          owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "chained if(0) do",
				replacement: "        if (0) do\n          owin = substr(fval, obase, 4096)\n        while (0)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "chained else do",
				replacement: "        if (1) {\n        } else do\n          owin = substr(fval, obase, 4096)\n        while (0)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unconditional break before owin",
				replacement: "        break\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unconditional continue before owin",
				replacement: "        continue\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unconditional return before owin",
				replacement: "        return \"\"\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unconditional exit before owin",
				replacement: "        exit(1)\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unconditional return without space string before owin",
				replacement: "        return\"\"\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unconditional return minus one before owin",
				replacement: "        return-1\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unconditional return bang zero before owin",
				replacement: "        return!0\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unconditional exit minus one before owin",
				replacement: "        exit-1\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unconditional exit string without space before owin",
				replacement: "        exit\"1\"\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unconditional exit field without space before owin",
				replacement: "        exit$1\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "bare compound block break before owin",
				replacement: "        { break }\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "nested bare compound block return without space before owin",
				replacement: "        { { return\"\" } }\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "bare compound block exit before owin",
				replacement: "        { exit 0 }\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unguarded inline do exit while(0) before owin",
				replacement: "        do exit 0; while (0); owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unguarded braced do exit while(0) before owin",
				replacement: "        do { exit 0 } while (0)\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unguarded braced do return without space before owin",
				replacement: "        do { return\"\" } while (0)\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unguarded multiline unbraced do exit while(0) before owin",
				replacement: "        do\n          exit 0\n        while (0)\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unguarded nested bare do exit while(0) before owin",
				replacement: "        do { { exit 0 } } while (0)\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "unguarded do next while(0) before owin",
				replacement: "        do { next } while (0)\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "standalone while(0) same-line owin without do",
				replacement: "        while (0) owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "do inner for break before exit before owin",
				replacement: "        do { for (ibase = 0; ibase < 1; ibase++) break; exit 0 } while (0); owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "do inner while break before exit before owin",
				replacement: "        do { while (0) break; exit 0 } while (0); owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "do inner do break before exit before owin",
				replacement: "        do { do { break } while (0); exit 0 } while (0); owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "do conditional for break before exit before owin",
				replacement: "        do { if (ibase == 0) for (ibase = 0; ibase < 1; ibase++) break; exit 0 } while (0); owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "do exit before conditional break before owin",
				replacement: "        do { exit 0; if (ibase == 0) break } while (0); owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "do inner for wrapping if-else braced break before exit before owin",
				replacement: "        do { for (ibase = 0; ibase < 1; ibase++) if (0) { ibase = 1 } else { break }; exit 0 } while (0); owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "do inner for wrapping if-else semicolon break before exit before owin",
				replacement: "        do { for (ibase = 0; ibase < 1; ibase++) if (0) ibase = 1; else break; exit 0 } while (0); owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "do inner for wrapping if empty-stmt else break before exit before owin",
				replacement: "        do { for (ibase = 0; ibase < 1; ibase++) if (0) ; else break; exit 0 } while (0); owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "do inner while wrapping if-else continue before exit before owin",
				replacement: "        do { while (0) if (0) { ibase = 1 } else { continue }; exit 0 } while (0); owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "do inner do wrapping if-else break before exit before owin",
				replacement: "        do { do if (0) ibase = 1; else break; while (0); exit 0 } while (0); owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "if-else both branches exit before owin",
				replacement: "        if (0) exit 0; else exit 0; owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "nested do-while with semicolon inside do before exit before owin",
				replacement: "        do do { ibase = 1 } while (0); while (0)\n        exit 0\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "do inner for wrapping if do-while semicolon else break before exit",
				replacement: "        do { for (ibase = 0; ibase < 1; ibase++) if (0) do { ibase = 1 } while (0); else { break }; exit 0 } while (0)\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "if do-exit semicolon else exit before owin",
				replacement: "        if (0) do { exit 0 } while (0); else exit 0\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "if break then if-else both exit before owin",
				replacement: "        if (0) break\n        if (0) exit 0; else exit 0\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "if break else exit before owin",
				replacement: "        if (0) break; else exit 0\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "if exit else break before owin",
				replacement: "        if (0) exit 0; else break\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "if break else continue before owin",
				replacement: "        if (0) break; else continue\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "if braced break else braced exit before owin",
				replacement: "        if (0) { break } else { exit 0 }\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "bare block if break else exit before owin",
				replacement: "        { if (0) break; else exit 0 }\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "nested if-else break-exit else return before owin",
				replacement: "        if (0) { if (1) break; else exit 0 } else { return \"\" }\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
			{
				name:        "if continue else exit before owin",
				replacement: "        if (0) continue; else exit 0\n        owin = substr(fval, obase, 4096)",
				wantSubstr:  "parse_te_header while loop missing",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mutated := strings.Replace(commonScript, target, tc.replacement, 1)
				if mutated == commonScript {
					t.Fatalf("test setup error: %q did not change common.sh", tc.name)
				}
				err := checkBoundedAwkWindows(mutated)
				if err == nil || !strings.Contains(err.Error(), tc.wantSubstr) {
					t.Fatalf("checkBoundedAwkWindows(%s) err = %v, want substring %q", tc.name, err, tc.wantSubstr)
				}
			})
		}

		for _, tc := range []struct {
			name        string
			replacement string
		}{
			{
				name:        "ternary string literal before owin",
				replacement: "        label = obase ? \"first\" : \"last\"\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "regex literal before owin",
				replacement: "        ok = fval ~ /foo/\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "string literal ending in && before owin",
				replacement: "        label = \"foo &&\"\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "ternary string literal with comment before owin",
				replacement: "        label = obase ? \"first\" : \"last\" # ?\n        owin = substr(fval, obase, 4096)",
			},
			{
				name:        "bracket escape regexes before owin",
				replacement: "        ok = (fval ~ /[\\t]/ && fval ~ /[\\\\]/ && fval ~ /[\\]]/ && fval ~ /[^]]/ && fval ~ /[^\\]]/)\n        owin = substr(fval, obase, 4096)",
			},
		} {
			t.Run("accepts_"+tc.name, func(t *testing.T) {
				mutated := strings.Replace(commonScript, target, tc.replacement, 1)
				if mutated == commonScript {
					t.Fatalf("test setup error: %q did not change common.sh", tc.name)
				}
				if err := checkBoundedAwkWindows(mutated); err != nil {
					t.Fatalf("checkBoundedAwkWindows(%s) unexpectedly rejected benign statement before owin: %v", tc.name, err)
				}
			})
		}

		if mutatedColon := strings.Replace(commonScript, target, "        if (0) label = obase ? \"first\" :\n          owin = substr(fval, obase, 4096)", 1); mutatedColon == commonScript {
			t.Fatal("test setup error: colon continuation did not change common.sh")
		} else if err := checkBoundedAwkWindows(mutatedColon); err == nil {
			t.Fatal("checkBoundedAwkWindows accepted owin hidden across trailing ':' continuation under if(0)")
		}

		if mutatedIfRegex := strings.Replace(commonScript, target, "        if (0) /\"/; if (0) { x = \"a\" # \"\n        owin = substr(fval, obase, 4096)\n        if (0) /\"/; } # \"", 1); mutatedIfRegex == commonScript {
			t.Fatal("test setup error: if(0) regex mutant did not change common.sh")
		} else if err := checkBoundedAwkWindows(mutatedIfRegex); err == nil {
			t.Fatal("checkBoundedAwkWindows accepted owin hidden behind if (0) /\"/ regex and quote-decoy comment")
		}

		for _, classRE := range []string{`/[\t]/`, `/[\\]/`, `/[\]]/`, `/[^]]/`, `/[^\]]/`} {
			mutatedClass := strings.Replace(commonScript, target, fmt.Sprintf("        if (fval ~ %s) { owin = substr(fval, obase, 4096) }", classRE), 1)
			if mutatedClass == commonScript {
				t.Fatalf("test setup error: bracket regex %s did not change common.sh", classRE)
			}
			if err := checkBoundedAwkWindows(mutatedClass); err == nil {
				t.Fatalf("checkBoundedAwkWindows accepted conditional owin after bracket regex %s", classRE)
			}
		}

		// Also verify next/nextfile early exits inside rule-level Link pattern action.
		for _, kw := range []string{"next", "nextfile"} {
			mutated := strings.Replace(commonScript,
				"          owin = substr(line, obase, 4096)",
				"          "+kw+"\n          owin = substr(line, obase, 4096)", 1)
			if mutated == commonScript {
				t.Fatalf("test setup error: %q did not mutate Link rule", kw)
			}
			err := checkBoundedAwkWindows(mutated)
			if err == nil || !strings.Contains(err.Error(), "Link pattern action while loop missing") {
				t.Fatalf("checkBoundedAwkWindows(%s) err = %v, want Link rule missing error", kw, err)
			}
		}

		t.Run("live_awk_parity", func(t *testing.T) {
			interps := resolveAwkParityInterpreters(t)
			if interps.awkLookErr != nil && runtime.GOOS != "windows" {
				t.Fatalf("default awk binary not found in PATH: %v", interps.awkLookErr)
			}
			for _, tc := range []struct {
				name  string
				prog  string
				want  string
				scope awkParityScope
			}{
				{
					name: "else do-while executes owin",
					prog: `BEGIN { fval="abcdef"; owin=""; if (0) { x=0 } else do { x=1 } while (0); owin=substr(fval,1,6); printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
				{
					name: "do single stmt while executes owin",
					prog: `BEGIN { fval="abcdef"; owin=""; if (0) do x=1; while (0); owin=substr(fval,1,6); printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
				{
					name: "if(0) implicit comma leaves owin empty",
					prog: "BEGIN { fval=\"abcdef\"; owin=\"\"; if (0)\n  print 1,\n  owin=substr(fval,1,6); printf \"[%s]\\n\", owin }",
					want: "[]",
				},
				{
					name: "if(0) implicit && leaves owin empty",
					prog: "BEGIN { fval=\"abcdef\"; owin=\"\"; if (0) x = 1 &&\n  (owin=substr(fval,1,6)); printf \"[%s]\\n\", owin }",
					want: "[]",
				},
				{
					name: "if(0) implicit || leaves owin empty",
					prog: "BEGIN { fval=\"abcdef\"; owin=\"\"; if (0) x = 0 ||\n  (owin=substr(fval,1,6)); printf \"[%s]\\n\", owin }",
					want: "[]",
				},
				{
					name:  "if(0) implicit ternary leaves owin empty",
					prog:  "BEGIN { fval=\"abcdef\"; owin=\"\"; if (0)\n  x = 0 ?\n  (owin=substr(fval,1,6)) : 0; printf \"[%s]\\n\", owin }",
					want:  "[]",
					scope: awkScopeGawkOnly,
				},
				{
					name:  "if(0) implicit colon leaves owin empty",
					prog:  "BEGIN { fval=\"abcdef\"; owin=\"\"; if (0)\n  x = 1 ? 0 :\n  (owin=substr(fval,1,6)); printf \"[%s]\\n\", owin }",
					want:  "[]",
					scope: awkScopeGawkOnly,
				},
				{
					name: "if(0) if(1) leaves owin empty",
					prog: `BEGIN { fval="abcdef"; owin=""; if (0) if (1) owin=substr(fval,1,6); printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "if(0) do leaves owin empty",
					prog: `BEGIN { fval="abcdef"; owin=""; if (0) do owin=substr(fval,1,6); while (0); printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "return without space skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; f(); printf "[%s]\n", owin } function f() { return""; owin=substr(fval,1,6) }`,
					want: "[]",
				},
				{
					name: "bare compound block break skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; i=1; while (i<=1) { { break }; owin=substr(fval,1,6) }; printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "do exit skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; do { exit 0 } while (0); owin=substr(fval,1,6) } END { printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "do break allows owin",
					prog: `BEGIN { fval="abcdef"; owin=""; i=1; while (i<=1) { do { break } while (0); owin=substr(fval,1,6); break }; printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
				{
					name: "if0 do exit allows owin",
					prog: `BEGIN { fval="abcdef"; owin=""; if (0) do { exit 0 } while (0); owin=substr(fval,1,6); printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
				{
					name: "bare if0 break allows owin",
					prog: `BEGIN { fval="abcdef"; owin=""; i=1; while (i<=1) { { if (0) break }; owin=substr(fval,1,6); break }; printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
				{
					name: "do(stmt) and else(stmt) allow owin",
					prog: `BEGIN { fval="abcdef"; owin=""; do(x=1); while (0); if (0) x=1; else(x=2); owin=substr(fval,1,6); printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
				{
					name:  "while(0) without semicolon allows owin (gawk)",
					prog:  `BEGIN { fval="abcdef"; owin=""; do { x=1 } while (0) owin=substr(fval,1,6); printf "[%s]\n", owin }`,
					want:  "[abcdef]",
					scope: awkScopeGawkOnly,
				},
				{
					name: "do wrapping if-else executes owin",
					prog: "BEGIN { fval=\"abcdef\"; owin=\"\"; do\n  if (0) { x=1 } else { x=2 }\nwhile (0)\nowin=substr(fval,1,6); printf \"[%s]\\n\", owin }",
					want: "[abcdef]",
				},
				{
					name: "do if break before exit reaches owin",
					prog: `BEGIN { fval="abcdef"; owin=""; cond=1; do { if (cond) break; exit 0 } while (0); owin=substr(fval,1,6); printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
				{
					name: "do unconditional break before exit reaches owin",
					prog: `BEGIN { fval="abcdef"; owin=""; do { break; exit 0 } while (0); owin=substr(fval,1,6); printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
				{
					name: "do if braced continue before return reaches owin",
					prog: `BEGIN { fval="abcdef"; owin=""; cond=1; fn(cond); printf "[%s]\n", owin } function fn(cond) { do { if (cond) { continue }; return "" } while (0); owin=substr(fval,1,6) }`,
					want: "[abcdef]",
				},
				{
					name: "do inner for break before exit skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; do { for (i=0;i<1;i++) break; exit 0 } while (0); owin=substr(fval,1,6) } END { printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "do inner do break before exit skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; do { do { break } while (0); exit 0 } while (0); owin=substr(fval,1,6) } END { printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "do inner for if-else braced break skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; do { for (i=0;i<1;i++) if (0) { i=1 } else { break }; exit 0 } while (0); owin=substr(fval,1,6) } END { printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "do inner for if-else semi break skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; do { for (i=0;i<1;i++) if (0) i=1; else break; exit 0 } while (0); owin=substr(fval,1,6) } END { printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "do inner for if-empty else break skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; do { for (i=0;i<1;i++) if (0) ; else break; exit 0 } while (0); owin=substr(fval,1,6) } END { printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "do inner while if-else continue skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; do { while (0) if (0) { i=1 } else { continue }; exit 0 } while (0); owin=substr(fval,1,6) } END { printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "do inner do if-else break skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; do { do if (0) i=1; else break; while (0); exit 0 } while (0); owin=substr(fval,1,6) } END { printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "do guarded inner do-while then break reaches owin",
					prog: `BEGIN { fval="abcdef"; owin=""; cond=1; do { if (cond) { do { x=1 } while (0); break } exit 0 } while (0); owin=substr(fval,1,6); printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
				{
					name: "do guarded multiline inner do-while then break reaches owin",
					prog: "BEGIN { fval=\"abcdef\"; owin=\"\"; cond=1; do { if (cond) { do\n x=1\n while (0)\n break } exit 0 } while (0); owin=substr(fval,1,6); printf \"[%s]\\n\", owin }",
					want: "[abcdef]",
				},
				{
					name: "if break then both-branches exit skips owin",
					prog: "BEGIN { fval=\"abcdef\"; owin=\"\"; i=0; while (i<1) { if (0) break\n if (0) exit 0; else exit 0; owin=substr(fval,1,6) } } END { printf \"[%s]\\n\", owin }",
					want: "[]",
				},
				{
					name: "if break else exit skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; i=0; while (i<1) { if (0) break; else exit 0; owin=substr(fval,1,6) } } END { printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "if exit else break skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; i=0; while (i<1) { if (0) exit 0; else break; owin=substr(fval,1,6) } } END { printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "if break else continue skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; for (i=0;i<1;i++) { if (0) break; else continue; owin=substr(fval,1,6) }; printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "nested if-else break-exit else return skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; fn(); printf "[%s]\n", owin } function fn() { while (1) { if (0) { if (1) break; else exit 0 } else { return "" }; owin=substr(fval,1,6) } }`,
					want: "[]",
				},
				{
					name: "if continue else exit skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; for (i=0;i<1;i++) { if (0) continue; else exit 0; owin=substr(fval,1,6) } } END { printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name: "do if break else exit reaches owin",
					prog: `BEGIN { fval="abcdef"; owin=""; cond=1; do { if (cond) break; else exit 0 } while (0); owin=substr(fval,1,6); printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
				{
					name: "do if break then both-branches exit reaches owin",
					prog: `BEGIN { fval="abcdef"; owin=""; cond=1; do { if (cond) break; if (0) exit 0; else exit 0 } while (0); owin=substr(fval,1,6); printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
				{
					name: "nested do-while without gawk semicolon syntax error exits before owin",
					prog: "BEGIN { fval=\"abcdef\"; owin=\"\"; do do { x=1 } while (0)\n while (0)\n exit 0; owin=substr(fval,1,6) } END { printf \"[%s]\\n\", owin }",
					want: "[]",
				},
				{
					name: "if do-exit else exit skips owin",
					prog: "BEGIN { fval=\"abcdef\"; owin=\"\"; if (0) do { exit 0 } while (0)\n else exit 0; owin=substr(fval,1,6) } END { printf \"[%s]\\n\", owin }",
					want: "[]",
				},
				{
					name: "do if do-while else break reaches owin",
					prog: "BEGIN { fval=\"abcdef\"; owin=\"\"; cond=0; do { if (cond) do { x=1 } while (0)\n else break; exit 0 } while (0); owin=substr(fval,1,6); printf \"[%s]\\n\", owin }",
					want: "[abcdef]",
				},
				{
					name: "ternary string literal reaches owin",
					prog: "BEGIN { fval=\"abcdef\"; obase=1; owin=\"\"; if (1) { label = obase ? \"first\" : \"last\"\n owin=substr(fval,1,6) }; printf \"[%s]\\n\", owin }",
					want: "[abcdef]",
				},
				{
					name: "regex literal reaches owin",
					prog: "BEGIN { fval=\"abcdef\"; x=\"foo\"; owin=\"\"; if (1) { ok = x ~ /foo/\n owin=substr(fval,1,6) }; printf \"[%s]\\n\", owin }",
					want: "[abcdef]",
				},
				{
					name: "string ending in && reaches owin",
					prog: "BEGIN { fval=\"abcdef\"; owin=\"\"; if (1) { label = \"foo &&\"\n owin=substr(fval,1,6) }; printf \"[%s]\\n\", owin }",
					want: "[abcdef]",
				},
				{
					name:  "ternary colon outside string skips owin under if(0)",
					prog:  "BEGIN { fval=\"abcdef\"; obase=1; owin=\"\"; if (0) label = obase ? \"first\" :\n owin=substr(fval,1,6); printf \"[%s]\\n\", owin }",
					want:  "[]",
					scope: awkScopeGawkOnly,
				},
				{
					name:  "if(0) paren regex followed by string and comment skips owin",
					prog:  "BEGIN { fval=\"abcdef\"; owin=\"\"; while (1) { if (0) /\"/; if (0) { x = \"a\" # \"\n owin = substr(fval, 1, 6)\n if (0) /\"/; } # \"\n break }; printf \"[%s]\\n\", owin }",
					want:  "[]",
					scope: awkScopeBWKOrGawk,
				},
				{
					name: "if nested parens division then regex skips owin",
					prog: `BEGIN { fval="abcdef"; owin=""; if (0 && (1 + 2) / 2 < 0) { if ("}" ~ /}/) owin=substr(fval,1,6) }; printf "[%s]\n", owin }`,
					want: "[]",
				},
				{
					name:  "if nested parens division then bare regex skips owin",
					prog:  `BEGIN { fval="abcdef"; owin=""; if ((1 + 2) / 2 < 0) /}/; if (0) { owin=substr(fval,1,6) }; printf "[%s]\n", owin }`,
					want:  "[]",
					scope: awkScopeBWKOrGawk,
				},
				{
					name: "bracket escape regexes match and terminate cleanly",
					prog: `BEGIN { fval="abcdef"; owin=""; if ("\t" ~ /[\t]/ && "\\" ~ /[\\]/ && "]" ~ /[\]]/ && "x" ~ /[^]]/ && "x" ~ /[^\]]/) { owin=substr(fval,1,6) }; printf "[%s]\n", owin }`,
					want: "[abcdef]",
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					bins, skipReason, selErr := selectAwkParityBins(interps, tc.scope)
					if selErr != nil {
						t.Fatalf("awk parity %q interpreter selection failed: %v", tc.name, selErr)
					}
					if len(bins) == 0 {
						t.Skipf("%s", skipReason)
					}
					for _, bin := range bins {
						out, awkErr := func() ([]byte, error) {
							awkCtx, awkCancel := context.WithTimeout(context.Background(), 30*time.Second)
							defer awkCancel()
							out, err := newBoundedCommand(awkCtx, bin, tc.prog).CombinedOutput()
							failIfBoundedCommandTimedOut(awkCtx, t, fmt.Sprintf("awk parity %q (%s)", tc.name, bin), err, out)
							return out, err
						}()
						if awkErr != nil {
							t.Fatalf("awk parity check %q (%s) failed: %v\n%s", tc.name, bin, awkErr, out)
						}
						if got := strings.TrimSpace(string(out)); got != tc.want {
							t.Fatalf("awk parity %q (%s) output = %q, want %q", tc.name, bin, got, tc.want)
						}
					}
				})
			}
		})
	})
}
