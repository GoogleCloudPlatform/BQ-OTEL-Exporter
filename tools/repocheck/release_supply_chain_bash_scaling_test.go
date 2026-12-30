// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func cleanBashEnv(extra ...string) []string {
	entries := []struct{ key, val string }{
		{"PATH", os.Getenv("PATH")},
		{"LC_ALL", "C"},
		{"LANG", "C"},
	}
	if tmpdir := os.Getenv("TMPDIR"); tmpdir != "" {
		entries = append(entries, struct{ key, val string }{"TMPDIR", tmpdir})
	}
	indexByKey := make(map[string]int, len(entries)+len(extra))
	out := make([]string, 0, len(entries)+len(extra))
	for _, e := range entries {
		indexByKey[e.key] = len(out)
		out = append(out, e.key+"="+e.val)
	}
	for _, kv := range extra {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			out = append(out, kv)
			continue
		}
		if idx, exists := indexByKey[k]; exists {
			out[idx] = kv
			continue
		}
		indexByKey[k] = len(out)
		out = append(out, kv)
	}
	return out
}

// liveBashUnavailableSkipReason returns a distinct skip reason when a live
// bash subtest cannot run: Windows hosts report an unsupported OS, while Unix
// hosts missing bash report the PATH lookup failure without claiming the OS is
// unsupported.
func liveBashUnavailableSkipReason(goos, action, bashBin string, lookErr error) (string, bool) {
	if goos == "windows" {
		return fmt.Sprintf("skipping %s: unsupported OS (%s)", action, goos), true
	}
	if bashBin != "" {
		return "", false
	}
	if lookErr != nil {
		return fmt.Sprintf("skipping %s: bash not found in PATH: %v", action, lookErr), true
	}
	return fmt.Sprintf("skipping %s: bash not found in PATH", action), true
}

// newCleanBashCmd builds bashBin with the scrubbed cleanBashEnv environment
// through newBoundedCommandWithWaitDelay, so ctx bounds the run, cancellation
// kills bash's whole process group and WaitDelay caps how long a descendant
// holding the output pipes can stall CombinedOutput.
func newCleanBashCmd(ctx context.Context, bashBin string, args ...string) *exec.Cmd {
	cmd := newBoundedCommandWithWaitDelay(ctx, boundedBashWaitDelay, bashBin, args...)
	cmd.Env = cleanBashEnv()
	return cmd
}

func classifyBashProbeError(probeCtx context.Context, kind, bin string, err error, out []byte) (bool, error) {
	if probeCtx != nil {
		if ctxErr := probeCtx.Err(); ctxErr != nil {
			return false, fmt.Errorf("bash %s probe %q timed out or was canceled: %w (%s)",
				kind, bin, ctxErr, describeBoundedCommandError(err))
		}
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		return false, fmt.Errorf("bash %s probe %q exited while a background process held stdout/stderr pipes open (%s): %w (%s)",
			kind, bin, describeBoundedCommandError(err), err, strings.TrimSpace(string(out)))
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false, fmt.Errorf("launch bash %s probe %q: %w", kind, bin, err)
	}
	if code := exitErr.ExitCode(); code != 1 && code != 2 {
		return false, fmt.Errorf("unexpected bash %s probe exit %d: %w (%s)",
			kind, code, err, strings.TrimSpace(string(out)))
	}
	return false, nil
}

func runBashProbeWithTimeouts(bin string, syntaxOnly bool, script string, timeout, waitDelay time.Duration) (bool, error) {
	if bin == "" {
		return false, errors.New("bash probe called with empty bash binary")
	}
	probeCtx, probeCancel := context.WithTimeout(context.Background(), timeout)
	defer probeCancel()
	args := []string{"--noprofile", "--norc"}
	kind := "runtime"
	if syntaxOnly {
		kind = "syntax"
		args = append(args, "-n")
	}
	args = append(args, "-c", script)
	cmd := newBoundedCommandWithWaitDelay(probeCtx, waitDelay, bin, args...)
	cmd.Env = cleanBashEnv()
	out, err := cmd.CombinedOutput()
	if err == nil {
		if syntaxOnly {
			return len(strings.TrimSpace(string(out))) == 0, nil
		}
		return true, nil
	}
	return classifyBashProbeError(probeCtx, kind, bin, err, out)
}

func verifyBashNegativeExit(ctx context.Context, tb testing.TB, label string, runErr error, out []byte) {
	tb.Helper()
	if runErr == nil {
		tb.Fatalf("expected %s non-zero exit, got ok output=%q", label, out)
	}
	failIfBoundedCommandTimedOut(ctx, tb, label, runErr, out)
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) || exitErr.ExitCode() <= 0 {
		code := -1
		if exitErr != nil {
			code = exitErr.ExitCode()
		}
		tb.Fatalf("expected %s to run and exit with positive non-zero status (not signal termination), got exit=%d err=%v\n%s",
			label, code, runErr, out)
	}
}

func TestBashCmdSubstAndContinuationLinearScaling(t *testing.T) {
	t.Run("incremental continuation parity edge cases", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
			want bool
		}{
			{
				name: "split keyword across backslash continuation exposes set +e",
				src:  "i\\\nf true; then set +e; fi",
				want: true,
			},
			{
				name: "split esac closes case so trailing set +e is detected",
				src:  "case x in a) ;; es\\\nac\nset +e",
				want: true,
			},
			{
				name: "split heredoc across backslash stays quoted",
				src:  "cat <<EO\\\nF\n)\nEOF\nset +e",
				want: true,
			},
			{
				name: "double quote dollar right before backslash joins $(set +e)",
				src:  "x=\"foo$\\\n(set +e)\"",
				want: true,
			},
			{
				name: "unclosed quote right before backslash avoids comment swallow",
				src:  "echo \"\\\n# not a comment\n\"\nset +e",
				want: true,
			},
			{
				name: "inline backtick before continuation does not double emit",
				src:  "x=`set +e` arg \\\n  arg2\necho done",
				want: true,
			},
			{
				name: "benign unspaced continuation does not false positive",
				src:  "echo " + strings.Repeat("argchunk\\\n", 16) + "set_safe\n",
				want: false,
			},
			{
				name: "benign comment trailing backslash leaves next comment skipped",
				src:  "echo ok # comment \\\n# set +e\necho done\n",
				want: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := stepDisablesErrexit(tc.src); got != tc.want {
					t.Fatalf("stepDisablesErrexit(%q) = %v, want %v", tc.src, got, tc.want)
				}
			})
		}

		// Verify finish() preserves EOF spaced continuation line and spaced chunk parity.
		lines, err := activeBashCodeLinesChecked("echo hi \\\n")
		if err != nil || len(lines) != 1 || !strings.HasPrefix(lines[0], "echo hi ") {
			t.Fatalf("activeBashCodeLinesChecked(EOF cont) = (%q, %v), want trailing echo line", lines, err)
		}
		expandedBT, err := activeBashCodeLinesChecked("x=`echo ok` arg \\\n  arg2\n")
		if err != nil || len(expandedBT) != 1 || strings.Count(expandedBT[0], "echo ok") != 1 || !strings.Contains(expandedBT[0], "arg2") {
			t.Fatalf("activeBashCodeLinesChecked(inline backtick cont) = (%q, %v), want single echo ok + arg2", expandedBT, err)
		}
	})

	t.Run("multiline backtick close followed by continuation and punctuators", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
			want bool
		}{
			{
				name: "multiline backtick then backslash semicolon heredoc quote and set +e",
				src:  "x=`echo 1\necho 2`\\\n; cat <<'EOF'\n\"\nEOF\nset +e\nfalse\necho BYPASSED",
				want: true,
			},
			{
				name: "multiline backtick then backslash heredoc single quote and set +e",
				src:  "x=`echo 1\necho 2`\\\n; cat <<'EOF'\n'\nEOF\nset +e\nfalse\necho BYPASSED",
				want: true,
			},
			{
				name: "benign multiline backtick then backslash continuation",
				src:  "x=`cosign verify --certificate-identity-regexp=foo\necho ok`\\\ny=1",
				want: false,
			},
			{
				name: "double-quoted multiline backtick then backslash exposes set +e",
				src:  "x=\"`echo 1\necho 2`\\\n\"\nset +e",
				want: true,
			},
			{
				name: "double-quoted multiline backtick then backslash benign tail",
				src:  "x=\"`echo 1\necho 2`\\\nfoo\"\necho safe",
				want: false,
			},
			{
				name: "nested cmd subst in multiline backtick then backslash exposes set +e",
				src:  "x=`echo $(echo 1)\necho 2`\\\n; set +e",
				want: true,
			},
			{
				name: "consecutive multiline backticks across backslash expose set +e",
				src:  "x=`echo 1\necho 2`\\\n`echo 3\necho 4`\nset +e",
				want: true,
			},
			{
				name: "multiline backtick immediate semicolon backslash before heredoc",
				src:  "x=`echo 1\necho 2`;\\\ncat <<'EOF'\n\"\nEOF\nset +e",
				want: true,
			},
			{
				name: "cmd subst enclosing multiline backtick continuation does not swallow trailing set +e",
				src:  "$(x=`echo 1\necho 2`\\\n)\nset +e",
				want: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := stepDisablesErrexit(tc.src); got != tc.want {
					t.Fatalf("stepDisablesErrexit(%q) = %v, want %v", tc.src, got, tc.want)
				}
			})
		}

		cmdSubstSrc := "$(x=`echo 1\necho 2`\\\n)\nset +e"
		endIdx, inner, ok := scanBashCmdSubst(cmdSubstSrc, 0)
		wantClose := strings.Index(cmdSubstSrc, ")\n")
		if !ok || endIdx != wantClose || !strings.Contains(inner, "echo 2") {
			t.Fatalf("scanBashCmdSubst(%q) = (%d, %q, %v), want endIdx=%d ok=true with echo 2", cmdSubstSrc, endIdx, inner, ok, wantClose)
		}

		lines, err := activeBashCodeLinesChecked("x=`echo 1\necho 2`\\\n; y=3\n# comment\nset +e")
		if err != nil {
			t.Fatalf("activeBashCodeLinesChecked(multiline backtick cont) err = %v", err)
		}
		if len(lines) == 0 || lines[len(lines)-1] != "set +e" {
			t.Fatalf("activeBashCodeLinesChecked(multiline backtick cont) = %q, want final line set +e", lines)
		}

		t.Run("live_bash", func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("POSIX bash reproducer check is Unix-only")
			}
			bashBin, err := exec.LookPath("bash")
			if err != nil {
				t.Skipf("bash not found in PATH: %v", err)
			}
			reproCtx, reproCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer reproCancel()
			repro := "x=`echo 1\necho 2`\\\n; cat <<'EOF'\n\"\nEOF\nset +e\nfalse\necho BYPASSED"
			out, runErr := newCleanBashCmd(reproCtx, bashBin, "--noprofile", "--norc", "-ec", repro).CombinedOutput()
			if runErr != nil || !strings.Contains(string(out), "BYPASSED") {
				t.Fatalf("bash -ec reproducer = (%q, %v), want BYPASSED output", out, runErr)
			}
		})
	})

	t.Run("arithMemo isolation and checkpoint top-level carry on continuations", func(t *testing.T) {
		for _, firstLine := range []string{"echo \\", "echo verylongprefix \\"} {
			lines := []string{firstLine, "$(( 1 ))"}
			key := uint64(1)<<32 | uint64(2)
			memo := map[uint64]int8{key: 2}
			state := &bashScanState{
				lines:               lines,
				allowSingleInDouble: true,
				arithMemo:           memo,
			}
			var cont bashIncrementalCont
			code0, ok0, _ := cont.stepState(&state, 0, lines[0], 0, false, true)
			if code0 != "" || ok0 || !cont.continuing {
				t.Fatalf("%q step 0 = (%q, %v, continuing=%v), want deferred continuation", firstLine, code0, ok0, cont.continuing)
			}
			code1, ok1, _ := cont.stepState(&state, 1, lines[1], 0, false, true)
			if !ok1 || cont.continuing || !strings.Contains(code1, "$(( 1 ))") {
				t.Fatalf("%q step 1 = (%q, %v, continuing=%v), want completed arithmetic line", firstLine, code1, ok1, cont.continuing)
			}
			if state.topKind() != bashFrameNone {
				t.Fatalf("%q state.topKind() = %v, want bashFrameNone", firstLine, state.topKind())
			}
			if len(memo) != 1 || memo[key] != 2 || state.arithMemo[key] != 2 {
				t.Fatalf("%q continuation mutated caller arithMemo: %v", firstLine, memo)
			}
		}

		// Split double-quoted multiline string + trailing backslash into comment:
		// poppedToTopLevel must survive across the continuation checkpoint.
		pComment := runBashScanPass([]string{`echo "line 1`, `line 2" \`, `  # comment`}, false, true)
		wantCommentTop := []bool{false, true, true}
		if !slices.Equal(pComment.reachedTopLevelByLine, wantCommentTop) {
			t.Fatalf("reachedTopLevelByLine (comment cont) = %v, want %v", pComment.reachedTopLevelByLine, wantCommentTop)
		}
		if pComment.lastCleanLine != 2 {
			t.Fatalf("lastCleanLine (comment cont) = %d, want 2", pComment.lastCleanLine)
		}

		// Split unbroken double-quoted multiline string across trailing backslash:
		// must remain quoted (not top-level) across all continuation lines.
		pStayQuoted := runBashScanPass([]string{`echo "line 1`, `line 2 \`, `  line 3 \`}, false, true)
		wantStayQuoted := []bool{false, false, false}
		if !slices.Equal(pStayQuoted.reachedTopLevelByLine, wantStayQuoted) || !pStayQuoted.unclosed {
			t.Fatalf("reachedTopLevelByLine (stay quoted cont) = (%v, unclosed=%v), want (%v, true)",
				pStayQuoted.reachedTopLevelByLine, pStayQuoted.unclosed, wantStayQuoted)
		}

		// Split second quoted argument after top-level separator across trailing
		// backslash: line 1 reached top level at the separator/open-quote and
		// line 2 inherits reachedTopLevelInCall along that logical line.
		pQuoted := runBashScanPass([]string{`echo "line 1`, `line 2" "line 3 \`, `  line 4 \`}, false, true)
		wantQuotedTop := []bool{false, true, true}
		if !slices.Equal(pQuoted.reachedTopLevelByLine, wantQuotedTop) {
			t.Fatalf("reachedTopLevelByLine (quoted cont) = %v, want %v", pQuoted.reachedTopLevelByLine, wantQuotedTop)
		}
		if !pQuoted.unclosed {
			t.Fatalf("unclosed (quoted cont) = false, want true")
		}

		// Verify probeLine clears tmp.arithMemo during active continuation.
		pLines := []string{"echo \\", "$(( 1 ))"}
		pKey := uint64(1)<<32 | uint64(2)
		pMemo := map[uint64]int8{pKey: 2}
		pState := &bashScanState{
			lines:               pLines,
			allowSingleInDouble: true,
			arithMemo:           pMemo,
		}
		var pCont bashIncrementalCont
		_, _, _ = pCont.stepState(&pState, 0, pLines[0], 0, false, false)
		if !pCont.continuing {
			t.Fatal("expected continuing=true after trailing backslash")
		}
		probed := pCont.probeLine(pState, 1, pLines[1])
		if probed.topKind() != bashFrameNone || probed.arithMemo[pKey] != 1 {
			t.Fatalf("probeLine = (arithMemo=%v, top=%v), want independent arithMemo[key]=1 and bashFrameNone", probed.arithMemo, probed.topKind())
		}
		if len(pMemo) != 1 || pMemo[pKey] != 2 || pState.arithMemo[pKey] != 2 {
			t.Fatalf("probeLine mutated caller arithMemo: %v", pMemo)
		}

		// Multiline backtick closing inside array literal or case pattern right
		// before trailing backslash followed by closing ')' must match joined
		// logical-line reachedTopLevelByLine parity.
		pArrSplit := runBashScanPass([]string{"a=( `echo 1", "echo 2`\\", ")"}, false, true)
		pArrJoin := runBashScanPass([]string{"a=( `echo 1", "echo 2`)"}, false, true)
		if !slices.Equal(pArrSplit.reachedTopLevelByLine, []bool{false, false, true}) {
			t.Fatalf("array split reachedTopLevelByLine = %v, want [false false true]", pArrSplit.reachedTopLevelByLine)
		}
		if pArrSplit.reachedTopLevelByLine[2] != pArrJoin.reachedTopLevelByLine[1] || pArrSplit.lastCleanLine != 2 {
			t.Fatalf("array split vs join parity mismatch: split=(%v, clean=%d) join=%v",
				pArrSplit.reachedTopLevelByLine, pArrSplit.lastCleanLine, pArrJoin.reachedTopLevelByLine)
		}

		pCaseExtglob := runBashScanPass([]string{"case x in", "@(`echo 1", "echo 2`\\", "))", "echo ok", "esac"}, false, true)
		if !pCaseExtglob.reachedTopLevelByLine[3] || pCaseExtglob.lastCleanLine != 5 {
			t.Fatalf("case extglob continuation = (top=%v, clean=%d), want line 3 top=true clean=5",
				pCaseExtglob.reachedTopLevelByLine, pCaseExtglob.lastCleanLine)
		}

		// Closing a multiline backtick right before #foo) or `#not_a_comment`
		// must keep atWordStart=false so '#' is not misparsed as a comment,
		// while still preserving cont.atWordStart after whitespace continuations.
		pBacktickHashArr := runBashScanPass([]string{"a=( `echo 1", "echo 2\\", " `#foo)"}, false, true)
		if !slices.Equal(pBacktickHashArr.reachedTopLevelByLine, []bool{false, false, true}) || pBacktickHashArr.lastCleanLine != 2 || pBacktickHashArr.unclosed {
			t.Fatalf("a=( `...`#foo) = (top=%v, clean=%d, unclosed=%v), want ([false false true], 2, false)",
				pBacktickHashArr.reachedTopLevelByLine, pBacktickHashArr.lastCleanLine, pBacktickHashArr.unclosed)
		}
		if stepDisablesErrexit("x=`echo 1\necho 2\\\n `#not_a_comment; set +e") != true {
			t.Fatal("stepDisablesErrexit failed to detect ; set +e after `#not_a_comment")
		}
		if stepDisablesErrexit("x=`echo 1\necho 2`\\\n#not_a_comment; set +e") != true {
			t.Fatal("stepDisablesErrexit treated immediate continuation #not_a_comment; set +e as a comment")
		}
		if stepDisablesErrexit("x=`echo 1\necho 2` \\\n# set +e\necho safe") != false {
			t.Fatal("stepDisablesErrexit treated spaced continuation comment # set +e as executable")
		}
	})

	t.Run("seeded 500-case incremental vs unsplit parity", func(t *testing.T) {
		rng := uint64(0x9e3779b97f4a7c15)
		next := func(n int) int {
			rng ^= rng << 13
			rng ^= rng >> 7
			rng ^= rng << 17
			return int(rng % uint64(n))
		}
		for seed := range 500 {
			var splitB, joinB strings.Builder
			nFrags := 2 + next(5)
			for f := range nFrags {
				switch next(6) {
				case 0:
					// Multiline backtick closed right before backslash continuation.
					dq := next(2) == 0
					q := ""
					if dq {
						q = `"`
					}
					sep := "; "
					if next(2) == 0 {
						sep = ";"
					}
					tail := "y=1"
					if next(3) == 0 {
						tail = "set +e"
					}
					fmt.Fprintf(&splitB, "v%d=%s`echo a%d\necho b%d`\\\n%s%s%s\n", f, q, f, f, sep, tail, q)
					fmt.Fprintf(&joinB, "v%d=%s`echo a%d\necho b%d`%s%s%s\n", f, q, f, f, sep, tail, q)
				case 1:
					// Double quote with backslash continuation.
					fmt.Fprintf(&splitB, "echo \"p%d \\\n  q%d\"\n", f, f)
					fmt.Fprintf(&joinB, "echo \"p%d   q%d\"\n", f, f)
				case 2:
					// Command substitution with inner multiline backtick + continuation.
					fmt.Fprintf(&splitB, "r%d=$(echo `printf x%d\nprintf y%d`\\\n)\n", f, f, f)
					fmt.Fprintf(&joinB, "r%d=$(echo `printf x%d\nprintf y%d`)\n", f, f, f)
				case 3:
					// Case statement split across esac continuation.
					splitB.WriteString("case x in a) echo hi;; es\\\nac\n")
					joinB.WriteString("case x in a) echo hi;; esac\n")
				case 4:
					// Heredoc followed by safe or unsafe line.
					body := `"`
					if next(2) == 0 {
						body = "'"
					}
					splitB.WriteString("cat <<'EOF'\n" + body + "\nEOF\n")
					joinB.WriteString("cat <<'EOF'\n" + body + "\nEOF\n")
				case 5:
					cmd := "echo ok\n"
					switch next(3) {
					case 0:
						cmd = "set +e\n"
					case 1:
						cmd = "echo $(( 1 + 2 )) \\\n  $(echo sub)\n"
						splitB.WriteString(cmd)
						joinB.WriteString("echo $(( 1 + 2 ))   $(echo sub)\n")
						continue
					}
					splitB.WriteString(cmd)
					joinB.WriteString(cmd)
				}
			}
			splitSrc := splitB.String()
			joinSrc := joinB.String()
			gotSplit := stepDisablesErrexit(splitSrc)
			gotJoin := stepDisablesErrexit(joinSrc)
			if gotSplit != gotJoin {
				t.Fatalf("seed %d parity mismatch: split=%v join=%v\nsplit:\n%s\njoin:\n%s",
					seed, gotSplit, gotJoin, splitSrc, joinSrc)
			}
		}
	})

	measureLinear4x := func(name string, build func(int) string, fn func(string)) {
		measureScriptAlloc4x(t, name, build(256), build(1024), fn)
	}

	measureLinear4x("splitBashStatements_plain_cmd_subst", func(n int) string {
		return strings.Repeat("x=$(printf item)\n", n)
	}, func(s string) {
		stmts, _ := splitBashStatementsForErrexitDepth(s, 0, bashParamScanOpts{allowSingleInDouble: true})
		if len(stmts) == 0 {
			panic("expected statements")
		}
	})

	measureLinear4x("splitBashStatements_quoted_cmd_subst", func(n int) string {
		return strings.Repeat("echo \"$(printf item)\"\n", n)
	}, func(s string) {
		stmts, _ := splitBashStatementsForErrexitDepth(s, 0, bashParamScanOpts{allowSingleInDouble: true})
		if len(stmts) == 0 {
			panic("expected statements")
		}
	})

	measureLinear4x("splitBashStatements_param_cmd_subst", func(n int) string {
		return strings.Repeat("echo \"${VAR:-$(printf item)}\"\n", n)
	}, func(s string) {
		stmts, _ := splitBashStatementsForErrexitDepth(s, 0, bashParamScanOpts{allowSingleInDouble: true})
		if len(stmts) == 0 {
			panic("expected statements")
		}
	})

	measureLinear4x("splitRawBashWords_multiline_stmt", func(n int) string {
		return "echo" + strings.Repeat(" \\\n  $(printf item)", n)
	}, func(s string) {
		words := splitRawBashWords(s)
		if len(words) == 0 {
			panic("expected words")
		}
	})

	measureLinear4x("decodeBashWord_multiline_cmd_subst", func(n int) string {
		return `"` + strings.Repeat("$(printf item)\n", n) + `"`
	}, func(s string) {
		w := decodeBashWord(s)
		if w.text == "" {
			panic("expected decoded text")
		}
	})

	measureLinear4x("stepDisablesErrexit_quoted_cmd_subst", func(n int) string {
		return strings.Repeat("echo \"$(printf item)\"\n", n)
	}, func(s string) {
		if stepDisablesErrexit(s) {
			panic("unexpected set +e detection")
		}
	})

	measureLinear4x("activeBashCodeLinesChecked_spaced_cont", func(n int) string {
		return "echo start \\\n" + strings.Repeat("  --flag=value \\\n", n) + "  end\n"
	}, func(s string) {
		lines, err := activeBashCodeLinesChecked(s)
		if err != nil || len(lines) == 0 {
			panic("unexpected error or empty output")
		}
	})

	measureLinear4x("activeBashCodeLinesChecked_unspaced_cont", func(n int) string {
		return "echo " + strings.Repeat("argchunk\\\n", n) + "tail\n"
	}, func(s string) {
		lines, err := activeBashCodeLinesChecked(s)
		if err != nil || len(lines) == 0 {
			panic("unexpected error or empty output")
		}
	})

	measureLinear4x("activeBashCodeLinesChecked_double_quote_cont", func(n int) string {
		return "x=\"start \\\n" + strings.Repeat("segment_text \\\n", n) + "end\"\n"
	}, func(s string) {
		lines, err := activeBashCodeLinesChecked(s)
		if err != nil || len(lines) == 0 {
			panic("unexpected error or empty output")
		}
	})

	measureLinear4x("activeBashCodeLinesChecked_cmd_subst_cont", func(n int) string {
		return "x=$(\n  echo start \\\n" + strings.Repeat("  --opt=val \\\n", n) + "  end\n)\n"
	}, func(s string) {
		lines, err := activeBashCodeLinesChecked(s)
		if err != nil || len(lines) == 0 {
			panic("unexpected error or empty output")
		}
	})

	measureLinear4x("stepDisablesErrexit_spaced_cont", func(n int) string {
		return "echo start \\\n" + strings.Repeat("  --flag=value \\\n", n) + "  end\n"
	}, func(s string) {
		if stepDisablesErrexit(s) {
			panic("unexpected set +e detection")
		}
	})

	measureLinear4x("stepDisablesErrexit_double_quote_cont", func(n int) string {
		return "x=\"start \\\n" + strings.Repeat("segment_text \\\n", n) + "end\"\n"
	}, func(s string) {
		if stepDisablesErrexit(s) {
			panic("unexpected set +e detection")
		}
	})

	measureLinear4x("findExpandableBashBrace_multiline_cmd_subst", func(n int) string {
		return strings.Repeat("$(printf 'x\ny')", n) + "{a,b}"
	}, func(s string) {
		words := splitBashWordsForErrexit(s)
		if len(words) != 2 {
			panic("unexpected brace expansion count")
		}
	})

	measureLinear4x("findExpandableBashBrace_single_line_cmd_subst", func(n int) string {
		return strings.Repeat("$(printf 'x')", n) + "{a,b}"
	}, func(s string) {
		words := splitBashWordsForErrexit(s)
		if len(words) != 2 {
			panic("unexpected brace expansion count")
		}
	})

	measureLinear4x("activeBashCodeLinesChecked_condexpr_cont", func(n int) string {
		return "[[ -n start \\\n" + strings.Repeat("  && -n item \\\n", n) + "  && -n end ]]\n"
	}, func(s string) {
		lines, err := activeBashCodeLinesChecked(s)
		if err != nil || len(lines) == 0 {
			panic("unexpected error or empty condexpr output")
		}
	})

	measureLinear4x("stepDisablesErrexit_condexpr_cont", func(n int) string {
		return "[[ -n start \\\n" + strings.Repeat("  && -n item \\\n", n) + "  && -n end ]]\necho ok\n"
	}, func(s string) {
		if stepDisablesErrexit(s) {
			panic("unexpected set +e detection in condexpr")
		}
	})

	measureLinear4x("activeBashCodeLinesChecked_arith_cont", func(n int) string {
		return "x=$(( 1 \\\n" + strings.Repeat("  + 2 \\\n", n) + "  + 3 ))\n"
	}, func(s string) {
		lines, err := activeBashCodeLinesChecked(s)
		if err != nil || len(lines) == 0 {
			panic("unexpected error or empty arith output")
		}
	})

	measureLinear4x("stepDisablesErrexit_arith_cont", func(n int) string {
		return "(( x = 1 \\\n" + strings.Repeat("  + 2 \\\n", n) + "  + 3 ))\necho ok\n"
	}, func(s string) {
		if stepDisablesErrexit(s) {
			panic("unexpected set +e detection in arith")
		}
	})

	measureLinear4x("activeBashCodeLinesChecked_arith_param_cont", func(n int) string {
		return "x=$(( ${seed:-0} \\\n" + strings.Repeat("  + \"${seed:-0}\" \\\n", n) + "  + 1 ))\n"
	}, func(s string) {
		lines, err := activeBashCodeLinesChecked(s)
		if err != nil || len(lines) == 0 {
			panic("unexpected error or empty arith-param output")
		}
	})

	measureLinear4x("stepDisablesErrexit_arith_param_cont", func(n int) string {
		return "(( ${seed:-0} \\\n" + strings.Repeat("  + \"${seed:-0}\" \\\n", n) + "  + 1 ))\necho ok\n"
	}, func(s string) {
		if stepDisablesErrexit(s) {
			panic("unexpected set +e detection in arith-param")
		}
	})

	t.Run("split_double_paren_and_array_assign_subscript_bitshifts", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			script      string
			wantDisable bool
			wantActive  []string
		}{
			{
				name:        "cmdsubst arith split closing parens exposes trailing set +e",
				script:      "x=$(( 1 << 2 )\\\n)\nset +e\n",
				wantDisable: true,
				wantActive:  []string{"x=$(( 1 << 2 ))", "set +e"},
			},
			{
				name:        "cmdsubst arith split closing parens without spaces exposes trailing set +e",
				script:      "x=$((1<<2)\\\n)\nset +e\n",
				wantDisable: true,
				wantActive:  []string{"x=$((1<<2))", "set +e"},
			},
			{
				name:        "cmdsubst arith split across double backslash line keeps echo safe active",
				script:      "echo a $(( 1 << 2 )\\\n\\\n)\necho safe\n",
				wantDisable: false,
				wantActive:  []string{"echo a $(( 1 << 2 ))", "echo safe"},
			},
			{
				name:        "arr subscript split ]= exposes trailing set +e",
				script:      "arr[ 1 << 2 ]\\\n=value\nset +e\n",
				wantDisable: true,
				wantActive:  []string{"arr[ 1 << 2 ]=value", "set +e"},
			},
			{
				name:        "prior checkpoint before arr subscript split ]= preserves prefix and set +e",
				script:      "echo ok && arr[ 1 << 2 ]\\\n=value\nset +e\n",
				wantDisable: true,
				wantActive:  []string{"echo ok && arr[ 1 << 2 ]=value", "set +e"},
			},
			{
				name:        "arr subscript split ]+= and ]+ backslash = expose trailing set +e",
				script:      "arr[ 1 << 2 ]\\\n+=more\nother[ 1 << 2 ]+\\\n=tail\nset +e\n",
				wantDisable: true,
				wantActive:  []string{"arr[ 1 << 2 ]+=more", "other[ 1 << 2 ]+=tail", "set +e"},
			},
			{
				name:        "multiline arr subscript spanning open bracket then split ]= exposes trailing set +e",
				script:      "arr[ 1 \\\n << 2 ]\\\n=value\nset +e\n",
				wantDisable: true,
				wantActive:  []string{"arr[ 1  << 2 ]=value", "set +e"},
			},
			{
				name:        "space before continuation in cmdsubst leaves heredoc opener just like bash",
				script:      "x=$(( 1 << 2 ) \\\n)\nset +e\n2\necho after\n",
				wantDisable: false,
				wantActive:  []string{"x=$(( 1 << 2 ) )", "echo after"},
			},
			{
				name:        "condexpr split closing ]] after space exposes trailing set +e",
				script:      "[[ a == a ]\\\n] && set +e\n",
				wantDisable: true,
				wantActive:  []string{"[[ a == a ]] && set +e"},
			},
			{
				name:        "condexpr no space before split continuation keeps subsequent lines inside condexpr",
				script:      "[[ a == x\\\n]]\n# inside_unclosed_condexpr\n",
				wantDisable: false,
				wantActive:  []string{"[[ a == x]]", "# inside_unclosed_condexpr"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := stepDisablesErrexit(tc.script); got != tc.wantDisable {
					t.Fatalf("stepDisablesErrexit(%q) = %v, want %v", tc.script, got, tc.wantDisable)
				}
				active, err := activeBashCodeLinesChecked(tc.script)
				if err != nil {
					t.Fatalf("activeBashCodeLinesChecked(%q) error: %v", tc.script, err)
				}
				if !slices.Equal(active, tc.wantActive) {
					t.Fatalf("activeBashCodeLinesChecked(%q) = %q, want %q", tc.script, active, tc.wantActive)
				}
			})
		}

		// Verify condCloseAtZero and arithBoundaryAtZero exact parity between
		// unsplit and backslash-continued lines for '#'/']]' edge boundaries.
		if pNoClose := runBashScanPass([]string{"[[ a == x\\", "]]"}, false, true); !pNoClose.unclosed {
			t.Fatalf("[[ a == x\\\\\\n]] unexpectedly closed condexpr: %+v", pNoClose)
		}
		if pClose := runBashScanPass([]string{"[[ a == a \\", "]]"}, false, true); pClose.unclosed {
			t.Fatalf("[[ a == a \\\\\\n]] failed to close condexpr: %+v", pClose)
		}
		pNoBoundHash := runBashScanPass([]string{"(( a\\", "#not_comment ))", "set +e"}, false, true)
		if pNoBoundHash.unclosed || !pNoBoundHash.reachedTopLevelByLine[2] {
			t.Fatalf("(( a\\\\\\n#not_comment )) unexpected state: unclosed=%v top=%v", pNoBoundHash.unclosed, pNoBoundHash.reachedTopLevelByLine)
		}
		pBoundHash := runBashScanPass([]string{"(( a \\", "# comment", "echo sub", ") )", "set +e"}, false, true)
		if pBoundHash.unclosed || !pBoundHash.reachedTopLevelByLine[4] {
			t.Fatalf("(( a \\\\\\n# comment unexpected state: unclosed=%v top=%v", pBoundHash.unclosed, pBoundHash.reachedTopLevelByLine)
		}
	})

	t.Run("line_index_built_once_across_multiline_offsets", func(t *testing.T) {
		const nOffsets = 1024

		// 1. Direct scanBashCmdSubstWithCache over N multiline $(...) offsets builds the index once.
		unit := "x=$(\n  echo 1\n)\n"
		multiSrc := strings.Repeat(unit, nOffsets)
		var csCache *bashLineIndex
		var csBuilds int
		for i := range nOffsets {
			pos := i*len(unit) + 2
			endIdx, inner, ok := scanBashCmdSubstWithCacheBuilds(multiSrc, &csCache, &csBuilds, pos, true, nil)
			if !ok || endIdx != i*len(unit)+len(unit)-2 || !strings.Contains(inner, "echo 1") {
				t.Fatalf("offset %d: got (%d, %q, %v)", i, endIdx, inner, ok)
			}
		}
		if csBuilds != 1 || csCache == nil || len(csCache.starts) != 3*nOffsets+1 {
			t.Fatalf("scanBashCmdSubstWithCache builds = %d (cache=%v), want 1 build with %d line starts", csBuilds, csCache, 3*nOffsets+1)
		}

		// Cache hit on a pre-existing bashLineIndex with nil arithMemo still initializes arithMemo.
		hitIdx := &bashLineIndex{lines: []string{"echo $(echo 1)"}, starts: []int{0}}
		var hitBuilds int
		gotHitIdx := ensureBashLineIndex("echo $(echo 1)", &hitIdx, &hitBuilds)
		if gotHitIdx != hitIdx || hitBuilds != 0 || gotHitIdx.arithMemo == nil {
			t.Fatalf("ensureBashLineIndex cache-hit guard failed: same=%v builds=%d arithMemoNil=%v", gotHitIdx == hitIdx, hitBuilds, gotHitIdx.arithMemo == nil)
		}

		// 2. Direct scanBashDoubleParenWithCache over N unclosed downgraded (( ) chains builds once.
		dpUnit := "if false; then (( echo ok )\n"
		dpSrc := strings.Repeat(dpUnit, nOffsets)
		var dpCache *bashLineIndex
		var dpBuilds int
		for i := range nOffsets {
			pos := i*len(dpUnit) + len("if false; then ")
			if _, _, _, ok := scanBashDoubleParenWithCacheBuilds(dpSrc, &dpCache, &dpBuilds, pos, false, true, nil); ok {
				t.Fatalf("unexpected closed (( at offset %d", i)
			}
		}
		if dpBuilds != 1 || dpCache == nil {
			t.Fatalf("scanBashDoubleParenWithCache builds = %d (cache=%v), want 1", dpBuilds, dpCache)
		}

		// 3. Production path (lineCache == nil): statement splitting, raw word splitting,
		// word decoding (including process substitution), and brace expansion each build once per source.
		stmtSrc := strings.Repeat("x=\"${VAR:-$(printf item)}\"\n", nOffsets)
		var stmtBuilds int
		stmts, _ := splitBashStatementsForErrexitDepth(stmtSrc, 0, bashParamScanOpts{
			allowSingleInDouble: true,
			lineIndexBuilds:     &stmtBuilds,
		})
		if len(stmts) != 2*nOffsets || stmtBuilds != 1 {
			t.Fatalf("splitBashStatementsForErrexitDepth len=%d builds=%d, want %d stmts and 1 build", len(stmts), stmtBuilds, 2*nOffsets)
		}

		wordLine := "echo" + strings.Repeat(" $(printf 'a\nb')", nOffsets)
		var wordBuilds int
		words := splitRawBashWordsWithOpts(wordLine, bashParamScanOpts{
			allowSingleInDouble: true,
			lineIndexBuilds:     &wordBuilds,
		})
		if len(words) != nOffsets+1 || wordBuilds != 1 {
			t.Fatalf("splitRawBashWordsWithOpts len=%d builds=%d, want %d words and 1 build", len(words), wordBuilds, nOffsets+1)
		}

		quotedWord := `"` + strings.Repeat("$(printf item)\n", nOffsets) + `"`
		var decBuilds int
		dw := decodeBashWordWithOpts(quotedWord, bashParamScanOpts{
			allowSingleInDouble: true,
			lineIndexBuilds:     &decBuilds,
		})
		if dw.text == "" || decBuilds != 1 {
			t.Fatalf("decodeBashWordWithOpts builds=%d textLen=%d, want 1 build", decBuilds, len(dw.text))
		}

		procSrc := "<(printf 'a\nb')$(printf 'c\nd')"
		var procBuilds int
		procWord := decodeBashWordWithOpts(procSrc, bashParamScanOpts{
			allowSingleInDouble: true,
			lineIndexBuilds:     &procBuilds,
		})
		if procWord.text != procSrc || procBuilds != 1 {
			t.Fatalf("decodeBashWordWithOpts(<(...) $(...)) text=%q builds=%d, want %q and 1 build", procWord.text, procBuilds, procSrc)
		}

		braceSrc := strings.Repeat("$(printf 'x\ny')", nOffsets) + "{a,b}"
		var braceBuilds int
		if brace, ok := findExpandableBashBraceWithOpts(braceSrc, bashParamScanOpts{
			allowSingleInDouble: true,
			lineIndexBuilds:     &braceBuilds,
		}); !ok || len(brace.commas) != 1 || braceBuilds != 1 {
			t.Fatalf("findExpandableBashBraceWithOpts ok=%v builds=%d, want ok=true and 1 build", ok, braceBuilds)
		}
	})

	assertBashScanPassParity := func(t *testing.T, label string, lines []string, preserveRawBackticks, allowSingleInDouble bool) bashScanPassResult {
		t.Helper()
		withCP := runBashScanPassWithOptions(lines, preserveRawBackticks, allowSingleInDouble, false)
		noCP := runBashScanPassWithOptions(lines, preserveRawBackticks, allowSingleInDouble, true)
		diffErr := (withCP.err != nil) != (noCP.err != nil) || (withCP.err != nil && withCP.err.Error() != noCP.err.Error())
		if diffErr ||
			withCP.unclosed != noCP.unclosed ||
			withCP.lastCleanLine != noCP.lastCleanLine ||
			withCP.firstSingleInDoubleLine != noCP.firstSingleInDoubleLine ||
			withCP.heredocErrorLine != noCP.heredocErrorLine ||
			withCP.sawSingleInDoubleParam != noCP.sawSingleInDoubleParam ||
			withCP.closedSingleInDoubleParam != noCP.closedSingleInDoubleParam ||
			!slices.Equal(withCP.tail, noCP.tail) ||
			!slices.Equal(withCP.reachedTopLevelByLine, noCP.reachedTopLevelByLine) ||
			len(withCP.items) != len(noCP.items) {
			t.Fatalf("%s cp vs no-cp mismatch:\nscript:\n%s\nwithCP=%+v\nnoCP=%+v",
				label, strings.Join(lines, "\n"), withCP, noCP)
		}
		for i := range withCP.items {
			if withCP.items[i].lineIdx != noCP.items[i].lineIdx ||
				!slices.Equal(withCP.items[i].lines, noCP.items[i].lines) {
				t.Fatalf("%s item[%d] cp vs no-cp mismatch:\nwithCP=%+v\nnoCP=%+v",
					label, i, withCP.items[i], noCP.items[i])
			}
		}
		return withCP
	}

	t.Run("speculative_arith_array_subscript_for_arith_and_scanStart_parity", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			script       string
			wantDisable  bool
			wantUnclosed bool
		}{
			{
				name:         "unconfirmed arith cmdsubst fallback parses heredoc identically with cp and no-cp",
				script:       "x=$(( cat <<EOF 'y'\\\n# cmt )\nit's text\nEOF\n) )\nset +e\n",
				wantDisable:  true,
				wantUnclosed: false,
			},
			{
				name:         "echo prefix before unconfirmed arith cmdsubst fallback matches cp and no-cp",
				script:       "echo ok && x=$(( cat <<EOF 'y'\\\n# cmt )\nit's text\nEOF\n) )\nset +e\n",
				wantDisable:  true,
				wantUnclosed: false,
			},
			{
				name:         "unconfirmed arith spaced hash before heredoc single quote stays unclosed identically in cp and no-cp",
				script:       "x=$(( cat <<EOF \\\n# cmt )\nit's text\nEOF\n) )\nset +e\n",
				wantDisable:  false,
				wantUnclosed: true,
			},
			{
				name:         "echo prefix before unconfirmed arith spaced hash before heredoc single quote matches cp and no-cp",
				script:       "echo ok && x=$(( cat <<EOF \\\n# cmt )\nit's text\nEOF\n) )\nset +e\n",
				wantDisable:  false,
				wantUnclosed: true,
			},
			{
				name:        "multiline backtick close before continuation inside speculative arith closes cleanly",
				script:      "(( 1 + `echo a\necho b`\\\n ))\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "multiline backtick close before continuation inside array subscript ignores heredoc",
				script:      "arr[ `echo a\necho b`\\\n <<EOF ] y || true\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "echo prefix before unconfirmed arith comment downgrades to subshell cleanly",
				script:      "echo ok && x=$(( 123 \\\n# cmt )\necho sub\n) )\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "confirmed arith split closing parens exposes set +e",
				script:      "x=$(( 1 << 2 )\\\n)\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "prefix before confirmed arith split closing parens exposes set +e",
				script:      "echo ok && x=$(( 1 << 2 )\\\n)\nset +e\n",
				wantDisable: true,
			},
			{
				name:         "standalone dparen split closing parens downgrades to subshell heredoc like bash",
				script:       "(( 1 << 2 )\\\n)\nset +e\n",
				wantDisable:  false,
				wantUnclosed: true,
			},
			{
				name:        "standalone dparen split closing parens exposes set +e after heredoc delimiter",
				script:      "(( 1 << 2 )\\\n)\n2\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "standalone confirmed dparen unsplit closing parens exposes set +e",
				script:      "(( 1 << 2 ))\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "speculative arith with nested cmdsubst downgrades comment cleanly across continuation",
				script:      "x=$(( $(echo 1) \\\n# cmt )\necho sub\n) )\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "speculative arith with nested cmdsubst still closes split double paren",
				script:      "x=$(( $(echo 1) )\\\n)\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "for arith split closing parens never downgrades to subshell",
				script:      "for (( i=0; i < (1 << 2); i++  << 2)\\\n)\ndo echo ok; done\nset +e\n",
				wantDisable: true,
			},
			{
				name:         "for arith with space before continuation stays unclosed rather than subshell downgrade",
				script:       "for (( i=0; i < (1 << 2); i++  << 2) \\\n)\nset +e\n",
				wantDisable:  true,
				wantUnclosed: true,
			},
			{
				name:         "for arith with space before continuation and benign tail stays unclosed and safe",
				script:       "for (( i=0; i < (1 << 2); i++  << 2) \\\n)\necho safe\n",
				wantDisable:  false,
				wantUnclosed: true,
			},
			{
				name:        "braceless for arith loop exposes set +e in body",
				script:      "for (( i=0; i < 1; i++ )) do set +e; done\n",
				wantDisable: true,
			},
			{
				name:        "array subscript without equals ignores multiline heredoc token like bash",
				script:      "arr[ 1 \\\n<<EOF ] y || true\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "array subscript without equals ignores single-line heredoc token like bash",
				script:      "arr[ 1 <<EOF ] y || true\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "array subscript with arithmetic and without equals ignores heredoc token like bash",
				script:      "arr[ $(( 1 + \\\n2 )) <<EOF ] y || true\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefixed array subscript without equals ignores multiline heredoc token like bash",
				script:      "echo ok && arr[ 1 \\\n<<EOF ] y || true\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "heredoc immediately after array subscript close still swallows set +e",
				script:      "foo[bar]<<EOF\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "non-assign argument bracket opens heredoc like bash",
				script:      "echo foo[ 1 <<EOF ] y || true\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "array subscript split before equals array literal exposes trailing set +e",
				script:      "arr[ 1 << 2 ]\\\n=(a b)\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "prefixed arith chunk uses suffix lookahead without spurious fallback",
				script:      "echo prefix && x=$(( 1 + 2 \\\n+ 3 ))\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "prefix scalar assignment keeps canAssign for trailing array subscript",
				script:      "a=1 arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix += scalar assignment keeps canAssign for trailing array subscript",
				script:      "a+=1 arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix scalar assignment keeps canAssign for += array subscript",
				script:      "a=1 arr[ 1 <<EOF ]+=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix scalar assignment keeps canAssign for bare array subscript word",
				script:      "a=1 arr[ 1 <<EOF ] y || true\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix single-quoted assignment keeps canAssign for trailing array subscript",
				script:      "a='1' arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix double-quoted assignment keeps canAssign for trailing array subscript",
				script:      "a=\"1\" arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix cmdsubst assignment keeps canAssign for trailing array subscript",
				script:      "a=$(echo 1) arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "empty-RHS += array assignment preserves canAssign for following array subscript",
				script:      "arr[1]+= arr2[ 1 <<EOF ] y || true\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "empty-RHS = array assignment preserves canAssign for following array subscript",
				script:      "arr[1]= arr2[ 1 <<EOF ] y || true\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "spaced backslash continuation after prefix assignment keeps canAssign",
				script:      "a=1 \\\narr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "command word after prefix assignment disallows subsequent array subscript",
				script:      "a=1 echo arr[ 1 <<EOF ]\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "heredoc redirection after prefix assignment clears assign context",
				script:      "a=1 <<EOF arr[ 1 <<EOF2 ] y || true\nset +e\nEOF\nEOF2\n",
				wantDisable: false,
			},
			{
				name:        "prefix stdout redirection keeps canAssign for trailing array subscript",
				script:      ">/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix stdin redirection keeps canAssign for trailing array subscript",
				script:      "</dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix fd stdout redirection keeps canAssign for trailing array subscript",
				script:      "2>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix multi-digit fd stdout redirection keeps canAssign for trailing array subscript",
				script:      "10>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix spaced redirection keeps canAssign for trailing array subscript",
				script:      "> /dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix redirection keeps canAssign for bare array subscript word",
				script:      ">/dev/null arr[ 1 <<EOF ] y || true\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix redirection followed by scalar assignment keeps canAssign for array subscript",
				script:      ">/dev/null a=1 arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "redirection after prefix scalar assignment preserves fail-closed canAssign for spaced array subscript",
				script:      "a=1 >/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "redirection after prefix scalar assignment keeps canAssign for unspaced shift in array subscript",
				script:      "a=1 >/dev/null arr[1<<EOF]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "heredoc after prefix scalar assignment keeps canAssign for trailing array subscript",
				script:      "a=1 <<EOF arr[ 1 <<EOF2 ]=2\nhi\nEOF\nset +e\nEOF2\n",
				wantDisable: true,
			},
			{
				name:        "command word after prefix assignment and redirection opens heredoc on subsequent spaced array subscript",
				script:      "a=1 >/dev/null echo arr[ 1 <<EOF ]\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "prefix ampersand redirection keeps canAssign for trailing array subscript",
				script:      "&>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix ampersand append redirection keeps canAssign for trailing array subscript",
				script:      "&>>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix heredoc redirection keeps canAssign for trailing array subscript",
				script:      "<<EOF arr[ 1 <<EOF2 ]=2\nhi\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "prefix quoted target redirection keeps canAssign for trailing array subscript",
				script:      ">\"/dev/null\" arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix cmdsubst target redirection keeps canAssign for trailing array subscript",
				script:      ">$(echo /dev/null) arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix fd dup redirection keeps canAssign for trailing array subscript",
				script:      "2>&1 arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix spaced fd dup redirection keeps canAssign for trailing array subscript",
				script:      "2>& 1 arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix here-string redirection keeps canAssign for trailing array subscript",
				script:      "<<<hi arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix chained redirections keep canAssign for trailing array subscript",
				script:      "2>/dev/null </dev/null >/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix redirection with mid-target line continuation keeps canAssign",
				script:      ">/dev/\\\nnull arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix redirection with post-operator line continuation keeps canAssign",
				script:      "> \\\n/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix redirection with keyword-named target keeps canAssign",
				script:      ">for arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix redirection with assignment-like target keeps canAssign",
				script:      ">/tmp/bq_eq=1 arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix redirection with bracketed target keeps canAssign",
				script:      ">/tmp/bq_br[0] arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix redirection with post-target line continuation keeps canAssign",
				script:      ">/dev/null \\\narr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix redirection with process substitution target keeps canAssign",
				script:      "< <(echo hi) arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix fd split across line continuation keeps canAssign",
				script:      "echo ok && 2\\\n>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "command word after prefix redirection disallows array subscript",
				script:      ">/dev/null echo arr[ 1 <<EOF ]\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "digit word without redirection operator disallows array subscript",
				script:      "2 echo arr[ 1 <<EOF ]\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "prefix redirection after command word does not re-enable canAssign",
				script:      "echo >/dev/null arr[ 1 <<EOF ]\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "leading process substitution without redirection operator disallows array subscript",
				script:      ">(true) arr[ 1 <<EOF ]\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "command and-if spaced prefix redirection keeps canAssign",
				script:      "echo ok && >/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "command and-if attached prefix redirection keeps canAssign",
				script:      "echo ok &&>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "command pipe-stderr attached prefix redirection keeps canAssign",
				script:      "echo ok |&>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "and-if followed by process substitution disallows array subscript",
				script:      "echo ok &&>(true) arr[ 1 <<EOF ]\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "pipe-stderr followed by process substitution disallows array subscript",
				script:      "echo ok |&>(true) arr[ 1 <<EOF ]\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "prefix named-fd stdout redirection keeps canAssign",
				script:      "{fd}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix named-fd stdin redirection keeps canAssign",
				script:      "{fd}</dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix named-fd dup redirection keeps canAssign",
				script:      "{fd}>&1 arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix named-fd here-string redirection keeps canAssign",
				script:      "{fd}<<<hi arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix named-fd redirection keeps canAssign for bare array subscript word",
				script:      "{fd}>/dev/null arr[ 1 <<EOF ] y || true\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix named-fd redirection followed by scalar assignment keeps canAssign",
				script:      "{fd}>/dev/null a=1 arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix named-fd array subscript redirection keeps canAssign",
				script:      "{a[0]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix named-fd split across line continuation keeps canAssign",
				script:      "echo ok && {fd}\\\n>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd syntax with space before redirection disallows array subscript",
				script:      "{fd} >/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "invalid named-fd identifier disallows array subscript",
				script:      "{1bad}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "named-fd redirection after command word does not re-enable canAssign",
				script:      "echo {fd}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "named-fd syntax followed by process substitution disallows array subscript",
				script:      "{fd}>(true) arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "named-fd syntax split before process substitution disallows array subscript",
				script:      "{fd}>\\\n(true) arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "named-fd double-quoted cmdsubst set +e in subscript is detected",
				script:      "{a[\"$(set +e)\"]}>/dev/null\n",
				wantDisable: true,
			},
			{
				name:        "named-fd double-quoted backtick set +e in subscript is detected",
				script:      "{a[\"`set +e`\"]}>/dev/null\n",
				wantDisable: true,
			},
			{
				name:         "named-fd double-quoted cmdsubst heredoc unclosed is tracked",
				script:       "{a[\"$(cat <<EOF)\"]}>/dev/null\n",
				wantUnclosed: true,
				wantDisable:  false,
			},
			{
				name:        "named-fd double-quoted cmdsubst heredoc swallows body set +e",
				script:      "{a[\"$(cat <<EOF)\"]}>/dev/null\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "named-fd double-quoted cmdsubst heredoc catches expanded set +e",
				script:      "{a[\"$(cat <<EOF)\"]}>/dev/null\n$(set +e)\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd cmdsubst subscript keeps canAssign",
				script:      "{a[$(echo 0)]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd spaced arithmetic subscript keeps canAssign",
				script:      "{a[$((1 + 2))]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd compact arithmetic subscript keeps canAssign",
				script:      "{a[$((1+2))]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd shift arithmetic subscript keeps canAssign",
				script:      "{a[$((1 << 2))]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd backtick subscript keeps canAssign",
				script:      "{a[`echo 0`]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd param cmdsubst subscript keeps canAssign",
				script:      "{a[${x:-$(echo 0)}]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd param arithmetic subscript keeps canAssign",
				script:      "{a[${x:-$((1 + 2))}]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd param literal rbracket subscript keeps canAssign",
				script:      "{a[${x:-]}]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd ansi-c single quote subscript keeps canAssign",
				script:      "{a[$'\\'']}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd cmdsubst single-quoted rbracket subscript keeps canAssign",
				script:      "{a[$(echo ']')]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd double-quoted nested cmdsubst rbracket subscript keeps canAssign",
				script:      "{a[\"$(echo \" ] \")\"]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd cmdsubst continuation subscript after and-if keeps canAssign",
				script:      "echo ok && {a[$(echo \\\n0)]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd unquoted spaced subscript disallows array subscript",
				script:      "{a[ 0 ]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "named-fd empty subscript disallows array subscript",
				script:      "{a[]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "named-fd unquoted comparison subscript disallows array subscript",
				script:      "{a[1<2]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "named-fd multiline cmdsubst subscript keeps canAssign",
				script:      "{a[$(\necho 0\n)]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd multiline backtick subscript keeps canAssign",
				script:      "{a[`\necho 0\n`]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd multiline double-quoted subscript keeps canAssign",
				script:      "{a[\"k\n1\"]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd multiline single-quoted subscript keeps canAssign",
				script:      "{a['k\n1']}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd raw unquoted newline in subscript disallows array subscript",
				script:      "{a[foo\nbar]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "named-fd input process subst subscript keeps canAssign",
				script:      "{a[<(true)]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd output process subst subscript keeps canAssign",
				script:      "{a[>(true)]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd process subst set +e in subscript is detected",
				script:      "{a[<(set +e)]}>/dev/null\n",
				wantDisable: true,
			},
			{
				name:         "named-fd double-quoted param single quote leaves trailing quote unclosed",
				script:       "{a[\"${x:-'\"'}\"]}>/dev/null \" ; set +e\n",
				wantUnclosed: true,
				wantDisable:  true,
			},
			{
				name:        "named-fd double-quoted param single quote preserves canAssign",
				script:      "{a[\"${x:-'\"'}\"]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd nested brackets keeps canAssign",
				script:      "{a[b[0]]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd unquoted space inside nested brackets disallows array subscript",
				script:      "{a[b[ 0 ]]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "named-fd split lt-paren process subst keeps canAssign",
				script:      "{a[<\\\n(true)]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd split non-process-subst lt disallows array subscript",
				script:      "{a[0<\\\nfoo]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "named-fd split gt-paren process subst keeps canAssign",
				script:      "{a[>\\\n(true)]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "named-fd split non-process-subst gt disallows array subscript",
				script:      "{a[0>\\\nfoo]}>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "prefix assignment then &> with process subst target preserves fail-closed canAssign for trailing spaced array subscript",
				script:      "a=1&>foo<(true) arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix assignment then &> with output process subst target preserves fail-closed canAssign for trailing spaced array subscript",
				script:      "a=1&>foo>(true) arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "split &> target after prefix assignment preserves fail-closed canAssign",
				script:      "a=1 &>\\\n/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "split &> after prefix assignment followed by fd dup treats 1 as command word",
				script:      "a=1 &>\\\n>&1 arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "split &> append redirection after and-if keeps canAssign",
				script:      "echo ok && &>\\\n>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "split &> append redirection keeps canAssign",
				script:      "&>\\\n>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "split &> followed by process substitution preserves parity",
				script:      "&>\\\n>(true) arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "prefix &> with process subst target keeps canAssign",
				script:      "&>foo<(true) arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "prefix &> with output process subst target keeps canAssign",
				script:      "&>foo>(true) arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "split pipe-stderr followed by process substitution disallows array subscript",
				script:      "echo ok |\\\n&>(true) arr[ 1 <<EOF ]\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "split and-if followed by process substitution disallows array subscript",
				script:      "echo ok &\\\n&>(true) arr[ 1 <<EOF ]\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "split &> after command disallows trailing spaced array subscript",
				script:      "echo ok &\\\n>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "split &> prefix after and-if keeps canAssign",
				script:      "echo ok && &\\\n>/dev/null arr[ 1 <<EOF ]=2\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "for arith with hash and continuation paren stays in for arith rather than subshell",
				script:      "for (( ; # \\\n( \\\na)\n1 << 2\n2\n)) do set +e; done\n",
				wantDisable: true,
			},
			{
				name:        "for arith header with set +e inside pure arith stays closed and preserves active lines across << 2",
				script:      "for (( ; # \\\n( \\\na)\n1 << 2\nset +e\n2\n))\n",
				wantDisable: false,
			},
			{
				name:        "for arith header before do body avoids bogus << 2 heredoc swallowing set +e",
				script:      "if false; then\nfor (( ; # \\\n( \\\na)\n1 << 2\n; 0 ))\ndo\nset +e\n2\ndone\nfi\n",
				wantDisable: true,
			},
			{
				name:        "for arith with cmdsubst set +e exposes set +e",
				script:      "for (( ; $(set +e) ; )); do :; done\n",
				wantDisable: true,
			},
			{
				name:        "pure dparen with set +e arithmetic identifiers stays closed and safe",
				script:      "(( set +e ))\n",
				wantDisable: false,
			},
			{
				name:        "trailing whitespace before continuation comment preserves code parity",
				script:      "echo a \\\n   # cmt\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "whitespace-only continued line before comment produces no active code",
				script:      "   \\\n   # cmt\n",
				wantDisable: false,
			},
			{
				name:        "continued arith with closed parameter expansion confirms arith across checkpointing",
				script:      "x=$(( ${seed:-0} \\\n  + \"${seed:-0}\" \\\n  + 1 ))\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "continued command arith with closed parameter expansion confirms arith",
				script:      "(( ${seed:-0} \\\n  + ${other:-1} ))\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "param expansion with spaced hash inside arith stays arith and exposes set +e",
				script:      "seed=1\n(( ${seed:-1 # foo} + (1 <<EOF) ))\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "multiline param expansion with spaced hash inside arith stays arith and exposes set +e",
				script:      "seed=1\n(( ${seed:-1 # foo} + (1 <<EOF)\n))\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "multiline param expansion with balanced parens and hash stays arith and exposes set +e",
				script:      "seed=1\n(( ${seed:-1 # (foo)} + (1 <<EOF)\n))\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "param expansion with bare left brace inside unquoted arith stays arith and exposes set +e",
				script:      "seed=1\n(( ${seed:-{} + (1 <<EOF) ))\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "param expansion with bare left brace inside double-quoted arith stays arith and exposes set +e",
				script:      "seed=1\n(( \"${seed:-{}\" + (1 <<EOF) ))\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "param expansion with bare left brace closing before rparen downgrades to subshell heredoc and exposes set +e",
				script:      "seed='cat'\n(( ${seed:-{1} ) <<EOF\n'\nEOF\n)\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "param expansion with hash and unquoted rparen downgrades to subshell heredoc and exposes set +e",
				script:      "seed='cat'\n(( ${seed:-1 # ) } <<EOF\n'\nEOF\n))\nset +e\nfalse\necho BYPASS_EXPLOIT_WORKS\n",
				wantDisable: true,
			},
			{
				name:        "param expansion with unquoted rparen without hash downgrades to subshell heredoc and exposes set +e",
				script:      "seed='cat'\n(( ${seed:-)} <<EOF\n'\nEOF\n))\nset +e\nfalse\necho BYPASS_NOHASH_WORKS\n",
				wantDisable: true,
			},
			{
				name:        "kgt0 adjacent double rparen inside param expansion downgrades to subshell heredoc and exposes set +e",
				script:      "seed='cat'\n(( ( ${seed:-))} <<EOF\n'\nEOF\n)))\nset +e\n: ')))' \\'\nfalse\necho CASE_A_OK\n",
				wantDisable: true,
			},
			{
				name:        "k0 unsplit double rparen inside param expansion in if false closes arith before bitshift and exposes set +e",
				script:      "EOF() { :; }\nif false; then\n  { (( (1 <<EOF) + ${seed:-));}\nfi\nset +e\nfalse\necho CASE_B_OK\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "k0 unsplit double rparen inside param expansion in if false closes arith and exposes trailing heredoc set +e",
				script:      "if false; then { (( ${seed:-)) ; }; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho ATK1_J_UNSPLIT_BYPASS\n",
				wantDisable: true,
			},
			{
				name:        "k0 unsplit double rparen inside param expansion in shortcircuit list closes arith and exposes set +e",
				script:      "false && { (( ${seed:-)) ; }\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho ATK1_K_SHORTCIRCUIT_BYPASS\n",
				wantDisable: true,
			},
			{
				name:        "k0 unclosed param expansion hitting double rparen on next line closes arith and exposes set +e",
				script:      "if false; then (( ${seed:-0\n))\nfi\nset +e\nfalse\necho CASE_D_OK\n",
				wantDisable: true,
			},
			{
				name:        "split double rparen across continuation inside param expansion downgrades dparen to subshell heredoc and exposes set +e",
				script:      "seed='cat'\n(( ${seed:-)\\\n)} <<EOF\n'\nEOF\n))\nset +e\nfalse\necho ATK1_D\n",
				wantDisable: true,
			},
			{
				name:        "split double rparen after hash across continuation inside param expansion downgrades dparen to subshell heredoc",
				script:      "seed='cat'\n(( ${seed:-1 # )\\\n)} <<EOF\n'\nEOF\n))\nset +e\nfalse\necho ATK1_F\n",
				wantDisable: true,
			},
			{
				name:        "cmdsubst arith unclosed param expansion hitting split double rparen closes arith and exposes set +e",
				script:      "if false; then x=$(( ${seed:-0\n)\\\n)\nfi\nset +e\nfalse\necho COMSUB_SPLIT_OK\n",
				wantDisable: true,
			},
			{
				name:        "cmdsubst arith unclosed param expansion hitting unsplit double rparen closes arith and exposes set +e",
				script:      "if false; then x=$(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho COMSUB_UNSPLIT_OK\n",
				wantDisable: true,
			},
			{
				name:        "benign k0 unclosed param expansion closed by double rparen keeps following heredoc inert",
				script:      "if false; then (( ${seed:-0\n))\nfi\ncat <<EOF\nset +e\nEOF\necho safe\n",
				wantDisable: false,
			},
			{
				name:        "benign kgt0 param rparen preserves hash inside param so bitshift keeps following heredoc inert",
				script:      "if false; then (( ${a:-(} + ${b:-1 ) # } + (1 <<EOF) )); fi\ncat <<EOF\nset +e\nEOF\necho safe\n",
				wantDisable: false,
			},
			{
				name:        "cmdsubst arith param expansion with unquoted rparen downgrades to nested subshell heredoc and exposes set +e",
				script:      "seed='cat'\nx=$(( ${seed:-)} <<EOF\n'ok'\nEOF\n))\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "double-quoted param expansion with rparen keeps arith and exposes set +e",
				script:      "seed=1\n(( \"${seed:-)}\" + (1 <<EOF) ))\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "double-quoted param with dollar-single brace keeps arith and checkpoint parity",
				script:      "seed=1\n(( \"${seed:-$'1}2'}\" + (1 <<EOF) ))\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "unquoted param with dollar-single escaped brace keeps arith and exposes set +e",
				script:      "seed=1\n(( ${seed:-$'1}2'} + (1 <<EOF)\n))\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "continued arith with double-quoted param containing single quote stays speculative across modes",
				script:      "(( \"${seed:-' ) '}\" \\\n  + 1 ))\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "assignment rhs input process substitution keeps canAssign for trailing spaced array subscript",
				script:      "v=<(printf 1) arr[ 1 <<EOF ]=x\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "assignment rhs output process substitution keeps canAssign for trailing spaced array subscript",
				script:      "v=>(printf 1) arr[ 1 <<EOF ]=x\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "assignment rhs word-glued process substitution preserves inAssignRHS and canAssign",
				script:      "v=pre<(printf 1)post arr[ 1 <<EOF ]=x\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "assignment rhs nested process substitution preserves inAssignRHS and canAssign",
				script:      "v=<(echo <(printf 1)) arr[ 1 <<EOF ]=x\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "assignment rhs multiline process substitution keeps outer inAssignRHS",
				script:      "v=<(printf 1\n) arr[ 1 <<EOF ]=x\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "assignment rhs process substitution with inner heredoc isolates heredoc and keeps canAssign",
				script:      "v=<(cat <<INNER\nhi\nINNER\nprintf 2) arr[ 1 <<EOF ]=x\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "assignment rhs process substitution glued to trailing word keeps atWordStart false and canAssign",
				script:      "v=<(printf 1)echo arr[ 1 <<EOF ]=x\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "assignment rhs process substitution glued to hash tag is not treated as comment and keeps canAssign",
				script:      "v=<(printf 1)#tag arr[ 1 <<EOF ]=x\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "command position process substitution disallows trailing spaced array subscript",
				script:      "<(printf 1) arr[ 1 <<EOF ]=x\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "prefix assignment followed by standalone process substitution disallows trailing array subscript",
				script:      "v=1 <(printf 1) arr[ 1 <<EOF ]=x\nset +e\nEOF\n",
				wantDisable: false,
			},
			{
				name:        "standalone subshell before glued hash treats hash as comment and hides set +e",
				script:      "(true)#tag && set +e\n",
				wantDisable: false,
			},
			{
				name:        "assignment rhs process substitution glued to hash hides comment and exposes set +e",
				script:      "v=<(printf 1)#tag && set +e\n",
				wantDisable: true,
			},
			{
				name:        "glued hash after cmdsubst is not comment inside assignment rhs",
				script:      "v=$(printf 1)#tag arr[ 1 <<EOF ]=x\nset +e\nEOF\n",
				wantDisable: true,
			},
			{
				name:        "for arith with adjacent double rparen in param closes header cleanly and exposes set +e",
				script:      "if false; then for (( i=0; i<1; ${seed:-)) ; do :; done; fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc arith with adjacent double rparen in param downgrades to subshell and exposes set +e",
				script:      "if false; then coproc (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc named arith with adjacent double rparen in param exposes set +e",
				script:      "if false; then coproc myco (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc time arith with adjacent double rparen in param exposes set +e",
				script:      "if false; then coproc time (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc named for arith with adjacent double rparen in param closes header cleanly",
				script:      "if false; then coproc myco for (( ;; ${seed:-)) ; do :; done; fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "function keyword arith with adjacent double rparen in param exposes set +e",
				script:      "if false; then function myfn (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "function keyword parens arith with adjacent double rparen in param exposes set +e",
				script:      "if false; then function myfn() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "funcdef parens arith with adjacent double rparen in param exposes set +e",
				script:      "if false; then myfn() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "funcdef spaced parens arith with adjacent double rparen in param exposes set +e",
				script:      "if false; then myfn () (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "bang time -p for arith with adjacent double rparen in param exposes set +e",
				script:      "if false; then ! time -p for (( ;; ${seed:-)) ; do :; done; fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "brace group enclosing multiline for arith with adjacent double rparen in param exposes set +e",
				script:      "{ if false; then for (( ;; ${seed:-))\ndo :; done\nfi\nset +e\n}\n",
				wantDisable: true,
			},
			{
				name:        "downgraded cmdsubst double paren unwinds unquoted param and outer cmdsubst on rparen",
				script:      "if false; then x=$(( true ) && echo ${y:-)} ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho DG5_OK\n",
				wantDisable: true,
			},
			{
				name:        "dparen enclosing downgraded cmdsubst unwinds unquoted param to keep bitshift",
				script:      "if false; then (( $(( true ) && echo ${y:-)} + (1 <<EOF) )); fi\nset +e\nfalse\necho DG9_OK\n",
				wantDisable: true,
			},
			{
				name:        "unclosed cmdsubst double paren param with adjacent rparen downgrades outer cmdsubst and exits on next rparen",
				script:      "if false; then x=$(( ${y:-)} && echo ${z:-)} ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho DG2_OK\n",
				wantDisable: true,
			},
			{
				name:        "top-level dparen enclosing downgraded cmdsubst with unquoted param rparen exposes set +e",
				script:      "(( $(( true ) && echo ${y:-)} + (1 <<EOF) ))\nset +e\nfalse\necho EXEC5_OK\n",
				wantDisable: true,
			},
			{
				name:        "downgraded cmdsubst double paren with nested subshell and unquoted param rparen exits cmdsubst",
				script:      "if false; then x=$(( true ) && (echo ${y:-)} ); fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho EXEC6_OK\n",
				wantDisable: true,
			},
			{
				name:        "multiline downgraded cmdsubst double paren closes on rparen after newline",
				script:      "if false; then x=$(( true ) && echo ${y:-0\n)\nfi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho MULTILINE_DG_OK\n",
				wantDisable: true,
			},
			{
				name:        "single cmdsubst subshell preserves isWordParen true across rparen inside param",
				script:      "if false; then (( $( ( true ) && echo ${y:-)} ) + (1 <<EOF) )); fi\nset +e\nfalse\necho SUB_DG_OK\n",
				wantDisable: true,
			},
			{
				name:        "single cmdsubst subshell preserves isWordParen true across lparen inside param",
				script:      "if false; then (( $( ( true ) && echo ${y:-(} ) + (1 <<EOF) )); fi\nset +e\nfalse\necho SUB_DG_LPAREN_OK\n",
				wantDisable: true,
			},
			{
				name:        "benign closed cmdsubst subshell inside dparen keeps following heredoc inert",
				script:      "if false; then (( $( ( true ) && echo ${y:-)} ) + 1 )); fi\ncat <<EOF\nset +e\nEOF\necho safe\n",
				wantDisable: false,
			},
			{
				name:        "benign coproc closed downgraded dparen keeps following heredoc inert",
				script:      "if false; then coproc myco (( ${seed:-)} )); fi\ncat <<EOF\nset +e\nEOF\necho safe\n",
				wantDisable: false,
			},
			{
				name:         "unclosed coproc single-rparen downgraded dparen reports unclosed and keeps heredoc inert",
				script:       "if false; then coproc myco (( ${seed:-)} ); fi\ncat <<EOF\nset +e\nEOF\necho safe\n",
				wantUnclosed: true,
				wantDisable:  false,
			},
			{
				name:        "downgraded cmdsubst nested subshell preserves param expand and ignores inner heredoc",
				script:      "if false; then x=$(( true ) && ( echo ${y:-1 ) <<EOF } ); fi\nset +e\nfalse\necho P1_HEREDOC\n",
				wantDisable: true,
			},
			{
				name:        "downgraded cmdsubst synthetic subshell from param lparen preserves enclosing param expand",
				script:      "if false; then x=$(( true ) && ( echo ${a:-(} && echo ${b:-1 ) <<EOF } ) ); fi\nset +e\nfalse\necho P1_SYNTH_HEREDOC\n",
				wantDisable: true,
			},
			{
				name:        "dparen downgraded cmdsubst nested subshell keeps hash inside param expand",
				script:      "if false; then (( $(( true ) && ( echo ${y:-1 ) # } ) + (1 <<EOF) )); fi\nset +e\nfalse\necho P1_HASH_A\n",
				wantDisable: true,
			},
			{
				name:        "dparen downgraded cmdsubst synthetic subshell keeps hash inside param expand",
				script:      "if false; then (( $(( true ) && ( echo ${a:-(} && echo ${b:-1 ) # } ) ) + (1 <<EOF) )); fi\nset +e\nfalse\necho P1_HASH_B\n",
				wantDisable: true,
			},
			{
				name:        "funcdef parens followed by for arith exposes set +e",
				script:      "if false; then myfn() for (( ;; ${seed:-)) ; do :; done; fi\nset +e\nfalse\necho FN_FOR\n",
				wantDisable: true,
			},
			{
				name:        "function keyword followed by for arith exposes set +e",
				script:      "if false; then function myfn for (( ;; ${seed:-)) ; do :; done; fi\nset +e\nfalse\necho FNKW_FOR\n",
				wantDisable: true,
			},
			{
				name:        "function keyword followed by if dparen exposes set +e",
				script:      "if false; then function myfn if (( ${seed:-)) ; then :; fi; fi\nset +e\nfalse\necho FNKW_IF\n",
				wantDisable: true,
			},
			{
				name:        "funcdef parens followed by while dparen exposes set +e",
				script:      "if false; then myfn() while (( ${seed:-)) ; do :; done; fi\nset +e\nfalse\necho FN_WHILE\n",
				wantDisable: true,
			},
			{
				name:        "function keyword parens followed by until dparen exposes set +e",
				script:      "if false; then function myfn() until (( ${seed:-)) ; do :; done; fi\nset +e\nfalse\necho FNKWP_UNTIL\n",
				wantDisable: true,
			},
			{
				name:        "dparen downgraded cmdsubst array literal unwinds param rparen and keeps bitshift",
				script:      "if false; then (( $(( true ) && a=( ${y:-)} ) + (1 <<EOF) )); fi\nset +e\nfalse\necho ARR1\n",
				wantDisable: true,
			},
			{
				name:        "dparen downgraded cmdsubst plus-eq array literal unwinds param rparen",
				script:      "if false; then (( $(( true ) && a+=( ${y:-)} ) + (1 <<EOF) )); fi\nset +e\nfalse\necho ARR2\n",
				wantDisable: true,
			},
			{
				name:        "dparen downgraded cmdsubst array literal nested subshell preserves param expand",
				script:      "if false; then (( $(( true ) && a=( ( echo ${y:-)} ) ) + (1 <<EOF) )); fi\nset +e\nfalse\necho ARR_NS\n",
				wantDisable: true,
			},
			{
				name:        "dparen downgraded cmdsubst array literal double-quoted param rparen keeps bitshift",
				script:      "if false; then (( $(( true ) && a=( \"${y:-)}\" ) ) + (1 <<EOF) )); fi\nset +e\nfalse\necho ARR_DQ\n",
				wantDisable: true,
			},
			{
				name:        "benign dparen downgraded cmdsubst array literal keeps trailing heredoc inert",
				script:      "if false; then (( $(( true ) && a=( ${y:-)} ) + 1 )); fi\ncat <<EOF\nset +e\nEOF\necho safe\n",
				wantDisable: false,
			},
			{
				name:        "coproc hyphenated name dparen exposes set +e",
				script:      "if false; then coproc my-co (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_HYPH\n",
				wantDisable: true,
			},
			{
				name:        "coproc dotted name dparen exposes set +e",
				script:      "if false; then coproc foo.bar (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_DOT\n",
				wantDisable: true,
			},
			{
				name:        "coproc double-quoted name dparen exposes set +e",
				script:      "if false; then coproc \"myco\" (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_DQ\n",
				wantDisable: true,
			},
			{
				name:        "coproc single-quoted name dparen exposes set +e",
				script:      "if false; then coproc 'myco' (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_SQ\n",
				wantDisable: true,
			},
			{
				name:        "coproc mixed-quoted name dparen exposes set +e",
				script:      "if false; then coproc my\"co\" (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_MQ\n",
				wantDisable: true,
			},
			{
				name:        "coproc hyphenated name for arith exposes set +e",
				script:      "if false; then coproc my-co for (( ;; ${seed:-)) ; do :; done; fi\nset +e\nfalse\necho C_HYPH_FOR\n",
				wantDisable: true,
			},
			{
				name:        "coproc double-quoted name for arith exposes set +e",
				script:      "if false; then coproc \"myco\" for (( ;; ${seed:-)) ; do :; done; fi\nset +e\nfalse\necho C_DQ_FOR\n",
				wantDisable: true,
			},
			{
				name:        "function reserved word if dparen exposes set +e",
				script:      "if false; then function if (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_KW_IF\n",
				wantDisable: true,
			},
			{
				name:        "function reserved word for dparen exposes set +e",
				script:      "if false; then function for (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_KW_FOR\n",
				wantDisable: true,
			},
			{
				name:        "function reserved word time dparen exposes set +e",
				script:      "if false; then function time (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_KW_TIME\n",
				wantDisable: true,
			},
			{
				name:        "function reserved word fi dparen exposes set +e",
				script:      "if false; then function fi (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_KW_FI\n",
				wantDisable: true,
			},
			{
				name:        "function double-quoted name dparen exposes set +e",
				script:      "if false; then function \"myfn\" (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_DQ\n",
				wantDisable: true,
			},
			{
				name:        "function single-quoted name dparen exposes set +e",
				script:      "if false; then function 'myfn' (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_SQ\n",
				wantDisable: true,
			},
			{
				name:        "function reserved word empty parens dparen exposes set +e",
				script:      "if false; then function if() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_IFP\n",
				wantDisable: true,
			},
			{
				name:        "double-quoted funcdef parens dparen exposes set +e",
				script:      "if false; then \"myfn\"() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho DQ_P\n",
				wantDisable: true,
			},
			{
				name:        "hyphenated funcdef parens dparen exposes set +e",
				script:      "if false; then my-fn() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho HYPH_P\n",
				wantDisable: true,
			},
			{
				name:        "benign function quoted name closed downgraded dparen keeps heredoc inert",
				script:      "if false; then function \"myfn\" (( ${seed:-)} )); fi\ncat <<EOF\nset +e\nEOF\necho safe\n",
				wantDisable: false,
			},
			{
				name:         "unclosed outer for arith containing closed inner for arith still detects body set +e",
				script:       "for (( ; for (( ; )) do set +e; done\n",
				wantUnclosed: true,
				wantDisable:  true,
			},
			{
				name:         "unclosed outer for arith containing inner for arith closed via param rparen still detects body set +e",
				script:       "for (( ; for (( ;; ${seed:-)) ; do set +e; done\n",
				wantUnclosed: true,
				wantDisable:  true,
			},
			{
				name:        "prefix redir double-quoted target allows trailing array subscript assign",
				script:      "if false; then >\"out\" arr[ 1 << 2 ]=x; fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "prefix redir single-quoted target allows trailing array subscript assign",
				script:      "if false; then >'out' arr[ 1 << 2 ]=x; fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "prefix redir dollar variable target allows trailing array subscript assign",
				script:      "if false; then >$out arr[ 1 << 2 ]=x; fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "prefix redir backslash target allows trailing array subscript assign",
				script:      "if false; then >\\out arr[ 1 << 2 ]=x; fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "prefix redir backtick target allows trailing array subscript assign",
				script:      "if false; then >`echo out` arr[ 1 << 2 ]=x; fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "prefix redir spaced double-quoted target allows trailing array subscript assign",
				script:      "if false; then > \"out\" arr[ 1 << 2 ]=x; fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "function param default name dparen exposes set +e",
				script:      "if false; then function ${name:-myfn} (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "function param assign name dparen exposes set +e",
				script:      "if false; then function ${name:=myfn} (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "function nested param name dparen exposes set +e",
				script:      "if false; then function ${a:-${b:-myfn}} (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "function arith name dparen exposes set +e",
				script:      "if false; then function $((1+1)) (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "param name parens dparen exposes set +e",
				script:      "if false; then ${name:-myfn}() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "arith name parens dparen exposes set +e",
				script:      "if false; then $((1+1))() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc param eq name dparen exposes set +e",
				script:      "if false; then coproc ${var:=myco} (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc double-quoted eq name dparen exposes set +e",
				script:      "if false; then coproc \"a=b\" (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc escaped eq name dparen exposes set +e",
				script:      "if false; then coproc a\\=b (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc arith name dparen exposes set +e",
				script:      "if false; then coproc $((1+1)) (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc backtick space name dparen exposes set +e",
				script:      "if false; then coproc `echo myco` (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "function backtick space name dparen exposes set +e",
				script:      "if false; then function `echo myfn` (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "backtick space name parens dparen exposes set +e",
				script:      "if false; then `echo myfn`() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc subscript a0 dparen exposes set +e",
				script:      "if false; then coproc a[0] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc subscript bitshift dparen exposes set +e",
				script:      "if false; then coproc a[ 1 << 2 ] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc subscript quoted eq dparen exposes set +e",
				script:      "if false; then coproc a[0]\"=\"1 (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "function subscript a0 dparen exposes set +e",
				script:      "if false; then function a[0] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "subscript bitshift parens dparen exposes set +e",
				script:      "if false; then a[ 1 << 2 ]() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc assign followed by arr subscript assign preserves canAssign",
				script:      "if false; then coproc a=1 arr[ 1 << 2 ]=x; fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc multi-char subscript arr0 dparen exposes set +e",
				script:      "if false; then coproc arr[0] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc multi-char subscript arr bitshift dparen exposes set +e",
				script:      "if false; then coproc arr[ 1 << 2 ] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "coproc multi-char subscript arr quoted eq dparen exposes set +e",
				script:      "if false; then coproc arr[0]\"=\"1 (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "multi-char subscript arr bitshift parens dparen exposes set +e",
				script:      "if false; then arr[ 1 << 2 ]() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "time multi-char subscript arr bitshift parens dparen exposes set +e",
				script:      "if false; then time arr[ 1 << 2 ]() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "function multi-char subscript arr0 dparen exposes set +e",
				script:      "if false; then function arr[0] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "attached function double-quoted name dparen exposes set +e",
				script:      "if false; then function \"myfn\"(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "attached function single-quoted name dparen exposes set +e",
				script:      "if false; then function 'myfn'(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "attached function hyphenated name dparen exposes set +e",
				script:      "if false; then function my-fn(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "attached function single-char subscript a0 dparen exposes set +e",
				script:      "if false; then function a[0](( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "attached function multi-char subscript arr0 dparen exposes set +e",
				script:      "if false; then function arr[0](( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "attached function dollar var name dparen exposes set +e",
				script:      "if false; then function $name(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "attached function param assign name dparen exposes set +e",
				script:      "if false; then function ${name:=myfn}(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "attached function backtick name dparen exposes set +e",
				script:      "if false; then function `echo myfn`(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "attached function cmdsubst name dparen exposes set +e",
				script:      "if false; then function $(echo myfn)(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "attached coproc multi-char subscript arr0 dparen exposes set +e",
				script:      "if false; then coproc arr[0](( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "downgraded cmdsubst subshell parenDepth decrements before param heredoc",
				script:      "if false; then x=$(( true ) && ( echo ${a:-(} ) && echo ${b:-1 ) <<EOF } ); fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "downgraded cmdsubst array literal parenDepth decrements before param heredoc",
				script:      "if false; then x=$(( true ) && a=( ${a:-(} ) && echo ${b:-1 ) <<EOF } ); fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "downgraded cmdsubst nested subshell parenDepth decrements before param heredoc",
				script:      "if false; then x=$(( true ) && ( ( echo ${a:-(} ) ) && echo ${b:-1 ) <<EOF } ); fi\nset +e\n",
				wantDisable: true,
			},
			{
				name:        "downgraded cmdsubst nested array literal parenDepth decrements before param heredoc",
				script:      "if false; then x=$(( true ) && a=( ( echo ${a:-(} ) ) && echo ${b:-1 ) <<EOF } ); fi\nset +e\n",
				wantDisable: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				trimmed := strings.TrimSuffix(tc.script, "\n")
				lines := strings.Split(trimmed, "\n")
				var pass bashScanPassResult
				for _, mode := range []struct {
					pb  bool
					sid bool
				}{
					{false, true},
					{false, false},
					{true, true},
					{true, false},
				} {
					p := assertBashScanPassParity(t, fmt.Sprintf("%s_pb%v_sid%v", tc.name, mode.pb, mode.sid), lines, mode.pb, mode.sid)
					if !mode.pb && mode.sid {
						pass = p
					}
				}
				if pass.unclosed != tc.wantUnclosed {
					t.Fatalf("unclosed=%v, want %v (script=%q)", pass.unclosed, tc.wantUnclosed, tc.script)
				}
				if got := stepDisablesErrexit(tc.script); got != tc.wantDisable {
					t.Fatalf("stepDisablesErrexit(%q) = %v, want %v", tc.script, got, tc.wantDisable)
				}
			})
		}
		if active := activeBashCodeLines("for (( ; # \\\n( \\\na)\n1 << 2\nset +e\n2\n))\n"); !slices.Contains(active, "set +e") {
			t.Fatalf("expected activeBashCodeLines to avoid bogus << 2 heredoc and retain set +e, got %v", active)
		}

		// Concrete 4-mode checkpoint differential parity regression cases.
		for _, tc := range []struct {
			name        string
			lines       []string
			wantFirstSD int
		}{
			{
				name:        "for_arith_hash_and_nested_cmdsubst",
				lines:       []string{"for (( i=0; i < (1 << 2); i++ # cmt $(echo a)]]\\", "(${x:-'a'}(( \\", "case x in a) \\"},
				wantFirstSD: -1,
			},
			{
				name:        "glued_esac_hash_continuation_in_arith",
				lines:       []string{"(( ]+='y'esac\\", "# cmt for (( i=0; i < (1 << 2); i++ \\", "|| true", "<< 2arr[ foo[case x in a) ]]\\", "("},
				wantFirstSD: -1,
			},
			{
				name:        "firstSingleInDoubleLine_simple_param_across_backslash",
				lines:       []string{`echo "x${x:-'a'}" \`, `  y`},
				wantFirstSD: 0,
			},
			{
				name:        "firstSingleInDoubleLine_multi_cont",
				lines:       []string{` ]]]= 1 `, `\"x"${x:-'a'}\`, `"x" ]]\`, `esac=~ \`, `\`},
				wantFirstSD: 1,
			},
			{
				name:        "backtick_close_trailing_space_before_comment",
				lines:       []string{"))arr=(echo <<; `a", "b` \\", "# cmt "},
				wantFirstSD: -1,
			},
			{
				name:        "cont_hash_arith_comment_multiline_lookahead",
				lines:       []string{"\\\\x=$((  [[ #not \\", " )\\", "# cmt \\", "( \\\\\\"},
				wantFirstSD: -1,
			},
			{
				name:        "cont_hash_for_arith_nested_cmdsubst_lookahead",
				lines:       []string{"for ((     x=$(( arr[ \\", "\\\\arr[ #not echo echo \\", "[[  )   [[ ", "x=$(( x=$(( (( ( \\", " ]]x=$((  )\\"},
				wantFirstSD: -1,
			},
			{
				name:        "func_paren_split_across_continuation_and_for_arith",
				lines:       []string{`1\`, `( \`, `))\`, `for (( echo \\`, `\\\`},
				wantFirstSD: -1,
			},
			{
				name:        "func_paren_closed_on_next_continuation_line",
				lines:       []string{`foo( \`, `) { set +e; }`},
				wantFirstSD: -1,
			},
			{
				name:        "subshell_then_unclosed_cont_at_eof",
				lines:       []string{`(a)`, `echo b \`},
				wantFirstSD: -1,
			},
			{
				name:        "comment_then_unclosed_cont_at_eof",
				lines:       []string{`echo a # cmt`, `echo b \`},
				wantFirstSD: -1,
			},
			{
				name:        "named_fd_split_continuation",
				lines:       []string{`echo ok && {a[0\`, `]}>/dev/null arr[ 1 <<EOF ]=2`, `set +e`, `EOF`},
				wantFirstSD: -1,
			},
		} {
			for _, mode := range []struct {
				pb  bool
				sid bool
			}{
				{false, true},
				{false, false},
				{true, true},
				{true, false},
			} {
				pass := assertBashScanPassParity(t, fmt.Sprintf("%s_pb%v_sid%v", tc.name, mode.pb, mode.sid), tc.lines, mode.pb, mode.sid)
				wantLine := -1
				if mode.sid {
					wantLine = tc.wantFirstSD
				}
				if pass.firstSingleInDoubleLine != wantLine {
					t.Fatalf("%s pb=%v sid=%v: firstSingleInDoubleLine=%d, want %d", tc.name, mode.pb, mode.sid, pass.firstSingleInDoubleLine, wantLine)
				}
			}
		}

		t.Run("probeLine_and_finishContinuation_reset_per_call_flags", func(t *testing.T) {
			lines := []string{`echo a # cmt`, `echo b \`}
			st := &bashScanState{lines: lines}
			var cont bashIncrementalCont
			_, _, _ = cont.stepState(&st, 0, lines[0], 0, false, true)
			if !st.lastLineHadComment || !st.reachedTopLevelInCall {
				t.Fatalf("expected line 0 to set lastLineHadComment and reachedTopLevelInCall, got (%v, %v)", st.lastLineHadComment, st.reachedTopLevelInCall)
			}
			probedEmpty := cont.probeLine(st, 1, ``)
			if probedEmpty.lastLineHadComment || probedEmpty.scanPoppedToTopLevel || probedEmpty.reachedTopLevelInCall {
				t.Fatalf("probeLine failed to clear per-call flags: comment=%v popped=%v reached=%v",
					probedEmpty.lastLineHadComment, probedEmpty.scanPoppedToTopLevel, probedEmpty.reachedTopLevelInCall)
			}
			_, _, _ = cont.stepState(&st, 1, lines[1], 0, false, true)
			probedCont := cont.probeLine(st, 2, ``)
			if probedCont.lastLineHadComment || probedCont.scanPoppedToTopLevel {
				t.Fatalf("continuing probeLine leaked flags: comment=%v popped=%v",
					probedCont.lastLineHadComment, probedCont.scanPoppedToTopLevel)
			}
			st.lastLineHadComment = true
			st.scanPoppedToTopLevel = true
			code, ok := cont.finishContinuation(st)
			if !ok || strings.TrimSpace(code) == "" {
				t.Fatalf("expected finishContinuation code, got ok=%v code=%q", ok, code)
			}
			if st.lastLineHadComment || st.scanPoppedToTopLevel {
				t.Fatalf("finishContinuation leaked per-call flags: comment=%v popped=%v",
					st.lastLineHadComment, st.scanPoppedToTopLevel)
			}
		})

		t.Run("probeLine_and_stepState_align_contLimit_on_split_named_fd_redirs", func(t *testing.T) {
			lines := []string{`</dev/null {a[\`, `>\`, `{a[<(true)]}{fd} echo ok |&`}
			for _, mode := range []struct {
				pb  bool
				sid bool
			}{
				{false, true},
				{false, false},
				{true, true},
				{true, false},
			} {
				p := assertBashScanPassParity(t, fmt.Sprintf("split_named_fd_contlimit_pb%v_sid%v", mode.pb, mode.sid), lines, mode.pb, mode.sid)
				wantTop := []bool{false, false, true}
				if !slices.Equal(p.reachedTopLevelByLine, wantTop) || p.unclosed {
					t.Fatalf("pb=%v sid=%v: reachedTopLevelByLine=%v unclosed=%v, want (%v, false)",
						mode.pb, mode.sid, p.reachedTopLevelByLine, p.unclosed, wantTop)
				}
			}
			for _, disableCP := range []bool{false, true} {
				st := &bashScanState{lines: lines, allowSingleInDouble: true}
				cont := bashIncrementalCont{disableCP: disableCP}
				for idx, line := range lines {
					probed := cont.probeLine(st, idx, line)
					_, _, _ = cont.stepState(&st, idx, line, 0, false, true)
					active := cont.activeState(st)
					if probed.topKind() != active.topKind() ||
						len(probed.frames) != len(active.frames) ||
						probed.reachedTopLevelInCall != st.reachedTopLevelInCall {
						t.Fatalf("disableCP=%v line %d mismatch: probe=(top=%v frames=%d reached=%v) step=(top=%v frames=%d reached=%v)",
							disableCP, idx, probed.topKind(), len(probed.frames), probed.reachedTopLevelInCall,
							active.topKind(), len(active.frames), st.reachedTopLevelInCall)
					}
				}
			}
			// Non-continuing line ending with trailing `>` continuation before `\` must also align probeLine vs stepState under both disableCP modes.
			lines0 := []string{`</dev/null {a[>\`, `(true)]}>/dev/null`}
			for _, disableCP := range []bool{false, true} {
				st0 := &bashScanState{lines: lines0, allowSingleInDouble: true}
				cont0 := bashIncrementalCont{disableCP: disableCP}
				probed0 := cont0.probeLine(st0, 0, lines0[0])
				_, _, _ = cont0.stepState(&st0, 0, lines0[0], 0, false, true)
				active0 := cont0.activeState(st0)
				if probed0.topKind() != bashFrameArraySubscript || probed0.topKind() != active0.topKind() ||
					probed0.reachedTopLevelInCall || st0.reachedTopLevelInCall {
					t.Fatalf("disableCP=%v line 0 >\\ mismatch: probe=(top=%v reached=%v) step=(top=%v reached=%v)",
						disableCP, probed0.topKind(), probed0.reachedTopLevelInCall, active0.topKind(), st0.reachedTopLevelInCall)
				}
			}
			// Repeated named-FD split `<` continuations preserve prior-line checkpoints and full parity.
			splitChain := strings.Split(strings.TrimSuffix("{a[<\\\n"+strings.Repeat("(true)]}>/dev/null {a[<\\\n", 16)+"(true)]}>/dev/null\n", "\n"), "\n")
			pChain := assertBashScanPassParity(t, "split_named_fd_lt_chain_parity", splitChain, false, true)
			if pChain.unclosed {
				t.Fatalf("expected repeated split named-FD chain to close cleanly: %+v", pChain)
			}
		})

		// Verify arithMatchesDoubleParenDetailed confirmed flag, cache consistency, and glued '#' continuation boundary.
		for _, tc := range []struct {
			name        string
			lines       []string
			queryLine   string
			idx         int
			lineIdx     int
			wantMatched bool
			wantDbl     bool
			wantConfirm bool
		}{
			{"clean_arith", []string{"(( 1 << 2 ))"}, "(( 1 << 2 ))", 1, 0, true, true, true},
			{"single_close_unconfirmed", []string{"(( 1 ) )"}, "(( 1 ) )", 1, 0, true, false, false},
			{"cmdsubst_speculative", []string{"(( $(echo hi) ))"}, "(( $(echo hi) ))", 1, 0, true, true, false},
			{"backtick_speculative", []string{"(( `echo hi` ))"}, "(( `echo hi` ))", 1, 0, true, true, false},
			{"param_confirmed", []string{"(( ${x:-1} ))"}, "(( ${x:-1} ))", 1, 0, true, true, true},
			{"param_double_quoted_clean_confirmed", []string{`(( "${x:-1}" ))`}, `(( "${x:-1}" ))`, 1, 0, true, true, true},
			{"param_nested_confirmed", []string{"(( ${a:-${b:-1}} ))"}, "(( ${a:-${b:-1}} ))", 1, 0, true, true, true},
			{"param_cmdsubst_speculative", []string{"(( ${x:-$(echo 1)} ))"}, "(( ${x:-$(echo 1)} ))", 1, 0, true, true, false},
			{"param_backtick_speculative", []string{"(( ${x:-`echo 1`} ))"}, "(( ${x:-`echo 1`} ))", 1, 0, true, true, false},
			{"param_double_quoted_single_quote_speculative", []string{`(( "${x:-'1'}" ))`}, `(( "${x:-'1'}" ))`, 1, 0, true, true, false},
			{"param_double_quoted_dollar_single_brace_closes_speculative", []string{`(( "${x:-$'1}2'}" + 1 ))`}, `(( "${x:-$'1}2'}" + 1 ))`, 1, 0, true, true, false},
			{"param_double_quoted_dollar_single_unpaired_brace_speculative", []string{`(( "${x:-$'1}" + 1 ))`}, `(( "${x:-$'1}" + 1 ))`, 1, 0, true, true, false},
			{"param_unquoted_dollar_single_brace_escaped_confirmed", []string{`(( ${x:-$'1}2'} + 1 ))`}, `(( ${x:-$'1}2'} + 1 ))`, 1, 0, true, true, true},
			{"param_hash_not_comment_confirmed", []string{"(( ${seed:-1 # foo} ))"}, "(( ${seed:-1 # foo} ))", 1, 0, true, true, true},
			{"param_multiline_hash_not_comment_confirmed", []string{"(( ${seed:-1 # foo", "}", "))"}, "(( ${seed:-1 # foo", 1, 0, true, true, true},
			{"param_multiline_hash_rparen_downgrades", []string{"(( ${seed:-1 # )", "}", "))"}, "(( ${seed:-1 # )", 1, 0, true, false, false},
			{"param_bare_lbrace_unquoted_confirmed", []string{"(( ${seed:-{} + (1 <<EOF) ))"}, "(( ${seed:-{} + (1 <<EOF) ))", 1, 0, true, true, true},
			{"param_bare_lbrace_double_quoted_confirmed", []string{`(( "${seed:-{}" + (1 <<EOF) ))`}, `(( "${seed:-{}" + (1 <<EOF) ))`, 1, 0, true, true, true},
			{"param_bare_lbrace_closes_before_rparen_downgrades", []string{"(( ${seed:-{1} )", "}", "))"}, "(( ${seed:-{1} )", 1, 0, true, false, false},
			{"param_unquoted_rparen_downgrades_to_subshell", []string{"(( ${seed:-)} + 1", "))"}, "(( ${seed:-)} + 1", 1, 0, true, false, false},
			{"param_hash_and_rparen_downgrades_to_subshell", []string{"(( ${seed:-1 # ) }", "))"}, "(( ${seed:-1 # ) }", 1, 0, true, false, false},
			{"param_double_quoted_rparen_stays_confirmed_arith", []string{`(( "${seed:-)}" + 1 ))`}, `(( "${seed:-)}" + 1 ))`, 1, 0, true, true, true},
			{"param_balanced_paren_with_hash_confirmed", []string{"(( ${seed:-1 # (foo)} + (1 <<EOF) ))"}, "(( ${seed:-1 # (foo)} + (1 <<EOF) ))", 1, 0, true, true, true},
			{"param_unclosed_lparen_transfers_paren_depth", []string{"(( ${seed:-(} + 1 ) ))"}, "(( ${seed:-(} + 1 ) ))", 1, 0, true, true, false},
			{"param_comment_nonboundary_confirmed", []string{"(( ${seed:-#1} ))"}, "(( ${seed:-#1} ))", 1, 0, true, true, true},
			{"param_unclosed_double_rparen_closes_arith", []string{"(( ${seed:-0", "))"}, "(( ${seed:-0", 1, 0, true, true, false},
			{"dparen_param_unclosed_split_close_downgrades", []string{"(( ${seed:-0", `)\`, ")"}, "(( ${seed:-0", 1, 0, true, false, false},
			{"comsub_param_unclosed_split_close_closes_arith", []string{"x=$(( ${seed:-0", `)\`, ")"}, "x=$(( ${seed:-0", 4, 0, true, true, false},
			{"dparen_plain_split_close_downgrades", []string{"(( 1 + 2 )\\", ")"}, "(( 1 + 2 )\\", 1, 0, true, false, false},
			{"comsub_plain_split_close_confirmed", []string{"x=$(( 1 + 2 )\\", ")"}, "x=$(( 1 + 2 )\\", 4, 0, true, true, true},
			{"dparen_kgt0_param_adj_double_rparen_downgrades", []string{"(( ( ${seed:-))} )"}, "(( ( ${seed:-))} )", 1, 0, true, false, false},
			{"dparen_k0_param_adj_double_rparen_closes_arith", []string{"(( (1 <<EOF) + ${seed:-));}", "EOF"}, "(( (1 <<EOF) + ${seed:-));}", 1, 0, true, true, false},
			{"dparen_split_double_rparen_in_param_downgrades", []string{"(( ${seed:-)\\", ")} ))"}, "(( ${seed:-)\\", 1, 0, true, false, false},
			{"dparen_kgt0_param_rparen_preserves_inner_hash", []string{"(( ${a:-(} + ${b:-1 ) # } + (1 <<EOF) ))"}, "(( ${a:-(} + ${b:-1 ) # } + (1 <<EOF) ))", 1, 0, true, true, false},
			{"dparen_nested_comsub_unclosed_param_closes", []string{"(( $(( ${y:-0", "))))"}, "(( $(( ${y:-0", 1, 0, true, true, false},
			{"dparen_param_nested_cmdsubst_protects_rparen", []string{"(( ${x:-$( ( ${y:-)} ) )} + (1 <<EOF) ))"}, "(( ${x:-$( ( ${y:-)} ) )} + (1 <<EOF) ))", 1, 0, true, true, false},
			{"dparen_downgraded_comsub_keeps_iswordparen_false_close_syntax_err", []string{"(( $(( true ) && echo ${y:-)} ) + (1 <<EOF) ))"}, "(( $(( true ) && echo ${y:-)} ) + (1 <<EOF) ))", 1, 0, true, false, false},
			{"dparen_downgraded_comsub_keeps_iswordparen_false_heredoc_ok", []string{"(( $(( true ) && echo ${y:-)} + (1 <<EOF) ))"}, "(( $(( true ) && echo ${y:-)} + (1 <<EOF) ))", 1, 0, true, true, false},
			{"dparen_single_comsub_subshell_iswordparen_true_ok", []string{"(( $( ( true ) && echo ${y:-)} ) + (1 <<EOF) ))"}, "(( $( ( true ) && echo ${y:-)} ) + (1 <<EOF) ))", 1, 0, true, true, false},
			{"dparen_single_comsub_subshell_lparen_in_param_ok", []string{"(( $( ( true ) && echo ${y:-(} ) + (1 <<EOF) ))"}, "(( $( ( true ) && echo ${y:-(} ) + (1 <<EOF) ))", 1, 0, true, true, false},
			{"dparen_downgraded_comsub_nested_rparen_in_arith_param_ok", []string{"(( $(( ${y:-)} && echo ${z:-)} + 1 ))"}, "(( $(( ${y:-)} && echo ${z:-)} + 1 ))", 1, 0, true, true, false},
			{"dparen_downgraded_comsub_nested_subshell_hash_in_param_ok", []string{"(( $(( true ) && ( echo ${y:-1 ) # } ) + (1 <<EOF) ))"}, "(( $(( true ) && ( echo ${y:-1 ) # } ) + (1 <<EOF) ))", 1, 0, true, true, false},
			{"dparen_downgraded_comsub_synth_subshell_hash_in_param_ok", []string{"(( $(( true ) && ( echo ${a:-(} && echo ${b:-1 ) # } ) ) + (1 <<EOF) ))"}, "(( $(( true ) && ( echo ${a:-(} && echo ${b:-1 ) # } ) ) + (1 <<EOF) ))", 1, 0, true, true, false},
			{"dparen_downgraded_comsub_post_close_hash_breaks_to_comment", []string{"(( $(( true ) && echo ${y:-1 ) # } + (1 <<EOF) ))"}, "(( $(( true ) && echo ${y:-1 ) # } + (1 <<EOF) ))", 1, 0, false, false, false},
			{"dparen_downgraded_comsub_array_literal_unwinds_param_rparen", []string{"(( $(( true ) && a=( ${y:-)} ) + (1 <<EOF) ))"}, "(( $(( true ) && a=( ${y:-)} ) + (1 <<EOF) ))", 1, 0, true, true, false},
			{"dparen_downgraded_comsub_plus_array_literal_unwinds_param_rparen", []string{"(( $(( true ) && a+=( ${y:-)} ) + (1 <<EOF) ))"}, "(( $(( true ) && a+=( ${y:-)} ) + (1 <<EOF) ))", 1, 0, true, true, false},
			{"dparen_downgraded_comsub_array_literal_nested_sub_ok", []string{"(( $(( true ) && a=( ( echo ${y:-)} ) ) + (1 <<EOF) ))"}, "(( $(( true ) && a=( ( echo ${y:-)} ) ) + (1 <<EOF) ))", 1, 0, true, true, false},
			{"dparen_downgraded_comsub_array_literal_dq_param_stays_protected", []string{`(( $(( true ) && a=( "${y:-)}" ) ) + (1 <<EOF) ))`}, `(( $(( true ) && a=( "${y:-)}" ) ) + (1 <<EOF) ))`, 1, 0, true, true, false},
			{"dparen_downgraded_comsub_array_literal_extra_rparen_syntax_err", []string{"(( $(( true ) && a=( ${y:-)} ) ) + (1 <<EOF) ))"}, "(( $(( true ) && a=( ${y:-)} ) ) + (1 <<EOF) ))", 1, 0, true, false, false},
			{"double_quoted_cmdsubst_speculative", []string{`(( "$(echo hi)" ))`}, `(( "$(echo hi)" ))`, 1, 0, true, true, false},
			{"hash_comment_speculative", []string{"(( a # c", "))"}, "(( a # c", 1, 0, true, true, false},
			{"glued_hash_not_comment", []string{`(( x\`, `# (`, `)`}, `(( x\`, 1, 0, false, false, false},
			{"spaced_cont_hash_is_comment", []string{`(( x \`, `# (`, `))`}, `(( x \`, 1, 0, true, true, false},
			{"suffix_chunk_matches_multilines", []string{"echo \\", "x=$(( 1 + \\", "2 ))"}, "echo x=$(( 1 + \\", 9, 1, true, true, true},
			{"mismatched_line_ignores_trailing_lines", []string{"echo \\", "(( 1", "))"}, "(( 1 + 2", 1, 1, false, false, false},
		} {
			st := bashScanState{lines: tc.lines, lineIdx: tc.lineIdx}
			matched, dbl, confirmed := st.arithMatchesDoubleParenDetailed(tc.queryLine, tc.idx)
			if matched != tc.wantMatched || dbl != tc.wantDbl || confirmed != tc.wantConfirm {
				t.Fatalf("%s (first call): got (%v, %v, %v), want (%v, %v, %v)",
					tc.name, matched, dbl, confirmed, tc.wantMatched, tc.wantDbl, tc.wantConfirm)
			}
			// Repeat call must return identical results when hitting arithMemo cache.
			matched2, dbl2, confirmed2 := st.arithMatchesDoubleParenDetailed(tc.queryLine, tc.idx)
			if matched2 != matched || dbl2 != dbl || confirmed2 != confirmed {
				t.Fatalf("%s (cached call): got (%v, %v, %v), want (%v, %v, %v)",
					tc.name, matched2, dbl2, confirmed2, matched, dbl, confirmed)
			}
		}

		for _, tc := range []struct {
			prefix  string
			wantOK  bool
			wantFor bool
		}{
			{"", true, false},
			{"for", true, true},
			{"! time -p for", true, true},
			{"coproc", true, false},
			{"coproc myco", true, false},
			{"coproc time", true, false},
			{"coproc myco for", true, true},
			{"coproc time for", true, true},
			{"coproc if", true, false},
			{"coproc myco while", true, false},
			{"coproc my-co", true, false},
			{"coproc foo.bar", true, false},
			{`coproc "myco"`, true, false},
			{`coproc "my co"`, true, false},
			{`coproc 'myco'`, true, false},
			{`coproc my"co"`, true, false},
			{"coproc my-co for", true, true},
			{`coproc "myco" if`, true, false},
			{`coproc ${var:=myco}`, true, false},
			{`coproc "a=b"`, true, false},
			{`coproc a\=b`, true, false},
			{`coproc "a"=1`, true, false},
			{`coproc $((1+1))`, true, false},
			{"coproc `echo myco`", true, false},
			{"coproc a[0]", true, false},
			{"coproc a[ 1 << 2 ]", true, false},
			{"coproc a[ 1 ]foo", true, false},
			{`coproc a[0]"="1`, true, false},
			{"coproc arr[0]", true, false},
			{"coproc arr[ 1 << 2 ]", true, false},
			{`coproc arr[0]"="1`, true, false},
			{"coproc 1a=b", true, false},
			{"coproc =x", true, false},
			{"coproc [0]=1", true, false},
			{"function myfn", true, false},
			{"function myfn()", true, false},
			{"function if", true, false},
			{"function for", true, false},
			{"function time", true, false},
			{"function fi", true, false},
			{`function "myfn"`, true, false},
			{`function 'myfn'`, true, false},
			{"function my-fn", true, false},
			{"function $name", true, false},
			{"function $(echo myfn)", true, false},
			{`function "my (fn)"()`, true, false},
			{"function ${name:-myfn}", true, false},
			{"function ${name:=myfn}", true, false},
			{"function ${a:-${b:-myfn}}", true, false},
			{"function ${seed:-{}", true, false},
			{"function ${x:-`echo }`}", true, false},
			{"function $((1+1))", true, false},
			{"function `echo myfn`", true, false},
			{"function a[0]", true, false},
			{"function arr[0]", true, false},
			{"function a=1", true, false},
			{"function if()", true, false},
			{"function for()", true, false},
			{"function if for", true, true},
			{`function "myfn" if`, true, false},
			{"function myfn for", true, true},
			{"function myfn() for", true, true},
			{"function myfn() while", true, false},
			{"function myfn until", true, false},
			{"myfn()", true, false},
			{"myfn ()", true, false},
			{"myfn() for", true, true},
			{"myfn() if", true, false},
			{`"myfn"()`, true, false},
			{`"if"()`, true, false},
			{`"a=1"()`, true, false},
			{"${name:-myfn}()", true, false},
			{"$((1+1))()", true, false},
			{"`echo myfn`()", true, false},
			{"a[ 1 << 2 ]()", true, false},
			{"arr[ 1 << 2 ]()", true, false},
			{"time arr[ 1 << 2 ]()", true, false},
			{"time -p arr[ 1 << 2 ]()", true, false},
			{"my-fn()", true, false},
			{"for x in", false, false},
			{"coproc for extra", false, false},
			{"coproc my-co for extra", false, false},
			{"coproc my-co foo", false, false},
			{"coproc fi", false, false},
			{"coproc !", false, false},
			{"coproc a=1", false, false},
			{`coproc a="1"`, false, false},
			{"coproc a[0]=1", false, false},
			{"coproc a[ 1 << 2 ]=x", false, false},
			{"coproc a[0]+=1", false, false},
			{"coproc a[]=1", false, false},
			{`coproc a["k"]=1`, false, false},
			{"coproc foo+a[ 1 ]", false, false},
			{"coproc >/dev/null", false, false},
			{`coproc "myco" foo`, false, false},
			{"function", false, false},
			{"function a[ 1 ]", false, false},
			{"function myfn for extra", false, false},
			{"function myfn(x)", false, false},
			{"a=1()", false, false},
			{"a[0]=1()", false, false},
			{"if()", false, false},
			{"for()", false, false},
			{"myfn() coproc", false, false},
			{"myfn() time", false, false},
			{"myfn() !", false, false},
			{"myfn() echo", false, false},
			{"echo a", false, false},
			{"coproc myco foo", false, false},
			{"function f extra", false, false},
			{"arr=", false, false},
			{"{ :; }", false, false},
			{">/dev/null", false, false},
		} {
			gotOK, gotFor := isBashDoubleParenCmdPrefix(tc.prefix)
			if gotOK != tc.wantOK || gotFor != tc.wantFor {
				t.Fatalf("isBashDoubleParenCmdPrefix(%q) = (%v, %v), want (%v, %v)",
					tc.prefix, gotOK, gotFor, tc.wantOK, tc.wantFor)
			}
		}

		// Verify quoted/dollar/backtick/escaped prefix redirections leave
		// headerStage cleared and do not treat trailing '()' as a function header.
		for _, redir := range []string{`>"out"`, `>'out'`, `>$out`, `>\out`, ">`echo out`", `> "out"`} {
			withSpace := redir + ` \`
			stSpace := &bashScanState{}
			stSpace.scanLineForCont(withSpace, 0, false, bashContInput{hasTrailingCont: true}, nil)
			if stSpace.atCmdStart() || stSpace.headerStage() != bashHeaderNone || !stSpace.canAssign() || stSpace.prefixRedirStage() != bashPrefixRedirNone {
				t.Fatalf("redir+space %q left bad state: cmdStart=%v hs=%v canAssign=%v redirStage=%v",
					withSpace, stSpace.atCmdStart(), stSpace.headerStage(), stSpace.canAssign(), stSpace.prefixRedirStage())
			}
			withOpenParen := redir + "("
			stOpen := &bashScanState{}
			stOpen.scanLine(withOpenParen, 0, false)
			if len(stOpen.frames) != 1 || stOpen.frames[0].kind != bashFrameSubshell || stOpen.frames[0].funcParenPending || stOpen.headerStage() != bashHeaderNone {
				t.Fatalf("redir+open-paren %q misclassified as function header: frames=%+v hs=%v",
					withOpenParen, stOpen.frames, stOpen.headerStage())
			}
			withParensArith := redir + "() (("
			stParens := &bashScanState{}
			stParens.scanLine(withParensArith, 0, false)
			if stParens.topKind() == bashFrameArith {
				t.Fatalf("redir+parens+dparen %q misclassified as arithmetic body: frames=%+v",
					withParensArith, stParens.frames)
			}
			if okPrefix, forPrefix := isBashDoubleParenCmdPrefix(redir + "()"); okPrefix || forPrefix {
				t.Fatalf("isBashDoubleParenCmdPrefix(%q) = (%v, %v), want (false, false)", redir+"()", okPrefix, forPrefix)
			}
		}

		// Directly verify !cp.valid fallback at both scanStart == 0 (empty continuation
		// line) and non-zero scanStart == len(phys0)-1 (right at trailing backslash so
		// pendingTail == "" and ']]'/'#' land at index 0 of chunk).
		if pScan0Close := assertBashScanPassParity(t, "scanStart0_empty_cont_condexpr_close", []string{"[[ a == a", "\\", "]] && set +e"}, false, true); pScan0Close.unclosed {
			t.Fatalf("scanStart=0 empty cont line failed to close condexpr: %+v", pScan0Close)
		}
		if pScan0Arith := assertBashScanPassParity(t, "scanStart0_empty_cont_arith_hash", []string{"(( a", "\\", "# cmt )", "echo sub", ") )", "set +e"}, false, true); pScan0Arith.unclosed || !pScan0Arith.reachedTopLevelByLine[5] {
			t.Fatalf("scanStart=0 empty cont line hash boundary failed: %+v", pScan0Arith)
		}

		runAtTrailingBS := func(initKind bashFrameKind, phys0, phys1 string) (*bashScanState, bashIncrementalCont) {
			st := &bashScanState{lines: []string{phys0, phys1}, lineIdx: 0}
			st.pushFrame(bashFrameCmdSubst)
			if initKind == bashFrameArith {
				st.frames = append(st.frames, bashLexFrame{kind: bashFrameArith, fromCmdSubstDoubleParen: true})
			} else {
				st.pushFrame(initKind)
			}
			cont := bashIncrementalCont{disableCP: true}
			// scanStart == len(phys0)-1 points directly at trailing '\', forcing
			// pendingTail == "" and deriving zero-boundary flags from phys0[scanStart-1].
			cont.stepState(&st, 0, phys0, len(phys0)-1, false, true)
			if !cont.continuing || cont.pendingTail != "" {
				t.Fatalf("expected continuing with empty pendingTail at scanStart=%d for %q, got continuing=%v tail=%q",
					len(phys0)-1, phys0, cont.continuing, cont.pendingTail)
			}
			return st, cont
		}
		stCondNoSpace, contCondNoSpace := runAtTrailingBS(bashFrameCondExpr, `echo $([[ a == x\`, `]] )`)
		if contCondNoSpace.tailCondCloseZero {
			t.Fatalf("expected tailCondCloseZero=false after 'x', got true")
		}
		contCondNoSpace.stepState(&stCondNoSpace, 1, `]] )`, 0, false, true)
		if len(stCondNoSpace.frames) == 0 || stCondNoSpace.topKind() != bashFrameCondExpr {
			t.Fatalf("scanStart=len-1 without space unexpectedly closed condexpr at index 0: %+v", stCondNoSpace.frames)
		}

		stCondSpace, contCondSpace := runAtTrailingBS(bashFrameCondExpr, `echo $([[ a == a \`, `]] )`)
		if !contCondSpace.tailCondCloseZero {
			t.Fatalf("expected tailCondCloseZero=true after ' ', got false")
		}
		contCondSpace.stepState(&stCondSpace, 1, `]] )`, 0, false, true)
		if len(stCondSpace.frames) != 0 {
			t.Fatalf("scanStart=len-1 with space failed to close condexpr+cmdsubst at index 0: %+v", stCondSpace.frames)
		}

		stArithNoBound, contArithNoBound := runAtTrailingBS(bashFrameArith, `echo $((( a\`, `#not )) )`)
		if contArithNoBound.tailArithBoundZero {
			t.Fatalf("expected tailArithBoundZero=false after 'a', got true")
		}
		contArithNoBound.stepState(&stArithNoBound, 1, `#not )) )`, 0, false, true)
		if len(stArithNoBound.frames) != 0 {
			t.Fatalf("scanStart=len-1 without hash boundary failed to close arith+cmdsubst: %+v", stArithNoBound.frames)
		}

		stArithBound, contArithBound := runAtTrailingBS(bashFrameArith, `echo $((( a \`, `# cmt`)
		if !contArithBound.tailArithBoundZero {
			t.Fatalf("expected tailArithBoundZero=true after ' ', got false")
		}
		contArithBound.stepState(&stArithBound, 1, `# cmt`, 0, false, true)
		if contArithBound.continuing || stArithBound.topKind() != bashFrameSubshell {
			t.Fatalf("scanStart=len-1 with hash boundary did not downgrade to subshell at index 0: continuing=%v frames=%+v",
				contArithBound.continuing, stArithBound.frames)
		}
	})

	t.Run("extractActiveBashAwkPrograms_named_fd_subscripts", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			script string
			want   string
		}{
			{
				name:   "named_fd_backtick_awk_in_double_quoted_subscript",
				script: "{a[\"`awk 'BEGIN { print \"named_fd_bt_awk\" }'`\"]}>/dev/null\n",
				want:   "named_fd_bt_awk",
			},
			{
				name:   "named_fd_cmdsubst_awk_in_double_quoted_subscript",
				script: "{a[\"$(awk 'BEGIN { print \"named_fd_dq_cmd_awk\" }')\"]}>/dev/null\n",
				want:   "named_fd_dq_cmd_awk",
			},
			{
				name:   "named_fd_cmdsubst_subscript_preserves_trailing_awk_past_shift",
				script: "{a[$(echo 0)]}>/dev/null arr[ 1 <<EOF ]=2\nawk 'BEGIN { print \"named_fd_trailing_awk\" }'\nEOF\n",
				want:   "named_fd_trailing_awk",
			},
			{
				name:   "named_fd_multiline_cmdsubst_awk",
				script: "{a[$(\nawk 'BEGIN { print \"named_fd_ml_cmd_awk\" }'\n)]}>/dev/null\n",
				want:   "named_fd_ml_cmd_awk",
			},
			{
				name:   "named_fd_multiline_backtick_awk",
				script: "{a[`\nawk 'BEGIN { print \"named_fd_ml_bt_awk\" }'\n`]}>/dev/null\n",
				want:   "named_fd_ml_bt_awk",
			},
			{
				name:   "named_fd_multiline_procsubst_awk",
				script: "{a[<(\nawk 'BEGIN { print \"named_fd_ml_proc_awk\" }'\n)]}>/dev/null\n",
				want:   "named_fd_ml_proc_awk",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				progs := strings.Join(extractActiveBashAwkPrograms(tc.script), "\n")
				if !strings.Contains(progs, tc.want) {
					t.Fatalf("extractActiveBashAwkPrograms missing %q in %q (got %q)", tc.want, tc.script, progs)
				}
			})
		}
	})

	measureLinear4x("activeBashCodeLinesChecked_nested_array_subscript_cmdsubst", func(n int) string {
		return strings.Repeat("a[$(", n) + "1" + strings.Repeat(")]", n) + "\n"
	}, func(s string) {
		lines, err := activeBashCodeLinesChecked(s)
		if err != nil || len(lines) == 0 {
			panic("unexpected error or empty nested array subscript output")
		}
	})

	measureLinear4x("activeBashCodeLines_named_fd_unclosed_cmdsubst", func(n int) string {
		return strings.Repeat("; {a[$(echo 0", n) + "\n"
	}, func(s string) {
		lines := activeBashCodeLines(s)
		if len(lines) == 0 {
			panic("unexpected empty named-fd unclosed cmdsubst output")
		}
	})

	measureLinear4x("activeBashCodeLines_named_fd_unclosed_subscript", func(n int) string {
		return strings.Repeat("; {a[1", n) + "\n"
	}, func(s string) {
		lines := activeBashCodeLines(s)
		if len(lines) == 0 {
			panic("unexpected empty named-fd unclosed subscript output")
		}
	})

	measureLinear4x("activeBashCodeLines_named_fd_unclosed_quote", func(n int) string {
		return strings.Repeat("; {a[\"x", n) + "\n"
	}, func(s string) {
		lines := activeBashCodeLines(s)
		if len(lines) == 0 {
			panic("unexpected empty named-fd unclosed quote output")
		}
	})

	measureLinear4x("activeBashCodeLines_named_fd_split_lt_chain", func(n int) string {
		return "{a[<\\\n" + strings.Repeat("(true)]}>/dev/null {a[<\\\n", n) + "(true)]}>/dev/null\n"
	}, func(s string) {
		lines, err := activeBashCodeLinesChecked(s)
		if err != nil || len(lines) == 0 {
			panic("unexpected error or empty split lt chain output")
		}
	})

	measureLinear4x("stepDisablesErrexit_unclosed_dparen_chain", func(n int) string {
		return strings.Repeat("(( ", n) + "\n"
	}, func(s string) {
		if stepDisablesErrexit(s) {
			panic("unexpected set +e detection in unclosed dparen chain")
		}
	})

	measureLinear4x("stepDisablesErrexit_dparen_unclosed_param_chain", func(n int) string {
		return strings.Repeat("if false; then (( ${seed:-0\n))\nfi\n", n)
	}, func(s string) {
		if stepDisablesErrexit(s) {
			panic("unexpected set +e detection in dparen unclosed param chain")
		}
	})

	measureLinear4x("stepDisablesErrexit_unclosed_downgraded_dparen_chain", func(n int) string {
		return strings.Repeat("(( ) ", n) + "\n"
	}, func(s string) {
		if stepDisablesErrexit(s) {
			panic("unexpected set +e detection in unclosed downgraded dparen chain")
		}
	})

	measureLinear4x("stepDisablesErrexit_unclosed_for_arith_chain", func(n int) string {
		return strings.Repeat("for (( ; ", n) + "\n"
	}, func(s string) {
		if stepDisablesErrexit(s) {
			panic("unexpected set +e detection in unclosed for arith chain")
		}
	})

	measureLinear4x("stepDisablesErrexit_unclosed_for_arith_rparen_chain", func(n int) string {
		return strings.Repeat("for (( ; ) ", n) + "\n"
	}, func(s string) {
		if stepDisablesErrexit(s) {
			panic("unexpected set +e detection in unclosed for arith rparen chain")
		}
	})

	t.Run("20000_seeded_checkpoint_vs_non_checkpoint_differential_fuzz", func(t *testing.T) {
		rng := uint64(0x517cc1b727220a95)
		next := func(n int) int {
			rng ^= rng << 13
			rng ^= rng >> 7
			rng ^= rng << 17
			return int(rng % uint64(n))
		}
		prefixFrags := []string{
			"echo ok && ",
			"echo ok &&",
			"echo ok |&",
			"coproc ",
			"coproc myco ",
			"coproc my-co ",
			`coproc "myco" `,
			"coproc ${var:=myco} ",
			"coproc `echo myco` ",
			"coproc a[ 1 << 2 ] ",
			"coproc arr[ 1 << 2 ] ",
			"coproc time ",
			"function myfn ",
			"function if ",
			`function "myfn" `,
			"function ${name:=myfn} ",
			"function `echo myfn` ",
			"myfn() ",
			"a[ 1 << 2 ]() ",
			"arr[ 1 << 2 ]() ",
			"time arr[ 1 << 2 ]() ",
			"myfn() for ",
			"function myfn if ",
			"! time -p for ",
			`>"out" `,
			`>'out' `,
			`>$out `,
			`>\out `,
			">`echo out` ",
			"a=1 ",
			"a+=1 ",
			"a='1' ",
			"a=\"1\" ",
			"a=$(echo 1) ",
			"v=<(printf 1) ",
			"v=>(printf 1) ",
			"v=pre<(printf 1)post ",
			"> >(true) ",
			"arr[1]+= ",
			">/dev/null ",
			"</dev/null ",
			"2>/dev/null ",
			"> /dev/null ",
			"&>/dev/null ",
			"<<<hi ",
			"2>&1 ",
			"{fd}>/dev/null ",
			"{a[0]}>/dev/null ",
			">(true) ",
		}
		frags := []string{
			"x=$(( 1 << 2 )\\\n)\n",
			"x=$(( ${seed:-0} \\\n  + \"${seed:-0}\" ))\n",
			"(( ${seed:-0} \\\n  + ${other:-1} ))\n",
			"(( ${seed:-1 # ) } \\\necho sub\n) )\n",
			"(( ( ${seed:-))} <<EOF\n'\nEOF\n)))\n",
			"(( ${seed:-)\\\n)} ))\n",
			"(( $(( true ) && echo ${y:-)} + (1 <<EOF) ))\nEOF\n",
			"(( $( ( true ) && echo ${y:-)} ) + (1 <<EOF) ))\nEOF\n",
			"(( $(( true ) && ( echo ${y:-1 ) # } ) + (1 <<EOF) ))\nEOF\n",
			"(( $(( true ) && a=( ${y:-)} ) + (1 <<EOF) ))\nEOF\n",
			"(( $(( true ) && a+=( ${y:-)} ) + (1 <<EOF) ))\nEOF\n",
			"if false; then (( ${seed:-0\n))\nfi\n",
			"if false; then x=$(( ${seed:-0\n)\\\n)\nfi\n",
			"if false; then x=$(( true ) && echo ${y:-0\n)\nfi\n",
			"(( ) (( ) ",
			"for (( ; ",
			"x=$(( cat <<EOF 'y'\\\n# cmt )\nit's text\nEOF\n) )\n",
			"x=$(( 123 \\\n# cmt )\necho sub\n) )\n",
			"(( 1 + \\\n2 \\\n))\n",
			"(( ]+='y'esac\\\n# cmt for (( i=0; i < (1 << 2); i++ \\\n|| true\n",
			"(( $(echo a) \\\n# cmt )\necho inner\n) )\n",
			"(( 1 + `echo a\necho b`\\\n ))\n",
			"for (( i=0; i < (1 << 2); i++  << 2)\\\n)\ndo set +e; done\n",
			"for (( i=0; i < (1 << 2); i++ # cmt $(echo a)]]\\\n(${x:-'a'}(( \\\ncase x in a) \\\n",
			"for (( i=0; i < 1; i++ ) \\\n)\necho after\n",
			"arr[ 1 \\\n<<EOF ] y || true\nset +e\nEOF\n",
			"arr[ `echo a\necho b`\\\n <<EOF ] y || true\nset +e\nEOF\n",
			"arr[ 1 << 2 ]\\\n=value\n",
			"arr[ 1 << 2 ]+\\\n=(a b)\n",
			"foo[bar]<<EOF\nset +e\nEOF\n",
			"[[ a == a \\\n]] && set +e\n",
			"[[ a == x\\\n]]\n",
			"v=`echo a\necho b`\\\n; set +e\n",
			"))arr=(echo <<; `a\nb` \\\n# cmt \n",
			"echo \"x${x:-'a'}\" \\\n  y\n",
			`\"x"${x:-'a'}\` + "\n\"x\" ]]\\\nesac=~ \\\n\\\n",
			"echo \"p \\\n  ${VAR:-$(echo q)}\"\n",
			"case x in a) echo hi;; es\\\nac\n",
			"echo a \\\n   # cmt\n",
			"   \\\n   # cmt\n",
			"set +e\n",
		}
		contHashTokens := []string{
			" ", "  ", "\\", "\\\\", "a=1 ", "a+=1 ", "v=<(printf 1) ", "v=>(printf 1) ", ">/dev/null ", "2>/dev/null ",
			"{fd}>/dev/null ", "{a[0]}>/dev/null ", "{a[$(echo 0)]}>/dev/null ", "{a[\"`echo 0`\"]}>/dev/null ", "{a[<(true)]}>/dev/null ",
			"{a[", "]}>/dev/null ",
			"&", "&>", "|", ">", "<", "&&", "|&", ">(true) ",
			"[[ ", "]]", "(( ", ") ", "))", "x=$(( ", "arr[ ", "echo ",
			"# cmt ", "#not ", "#tag ", "for (( ", "a", "1", "b`", "`a", "${x:-'a'}", "${seed:-0}", "\"${seed:-0}\"", "${seed:-1 # ) }", "${seed:-1 # (foo)}", "${seed:-)}", "${seed:-))}", ")\\", "( ",
		}
		for seed := range 20000 {
			var lines []string
			if (seed & 4) == 0 {
				var sb strings.Builder
				if next(3) == 0 {
					sb.WriteString(prefixFrags[next(len(prefixFrags))])
				}
				n := 1 + next(4)
				for range n {
					sb.WriteString(frags[next(len(frags))])
				}
				lines = strings.Split(strings.TrimSuffix(sb.String(), "\n"), "\n")
			} else {
				numLines := 2 + next(5)
				lines = make([]string, numLines)
				for li := range numLines {
					var lb strings.Builder
					toks := 1 + next(4)
					for range toks {
						lb.WriteString(contHashTokens[next(len(contHashTokens))])
					}
					if next(2) == 0 {
						lb.WriteByte('\\')
					}
					lines[li] = lb.String()
				}
			}
			preserveRaw := (seed & 1) == 0
			allowSingle := (seed & 2) == 0
			_ = assertBashScanPassParity(t, fmt.Sprintf("seed_%d_pb%v_sid%v", seed, preserveRaw, allowSingle), lines, preserveRaw, allowSingle)
		}
	})

	t.Run("scanBashCmdSubstWithCache_nil_vs_cached_and_bash_live_parity", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			src      string
			pos      int
			wantEnd  int
			wantBody string
		}{
			{
				name:     "single_line_cmd_subst",
				src:      "$(printf 'x')$(printf 'y')",
				pos:      0,
				wantEnd:  12,
				wantBody: "printf 'x'",
			},
			{
				name:     "single_line_second_cmd_subst",
				src:      "$(printf 'x')$(printf 'y')",
				pos:      13,
				wantEnd:  25,
				wantBody: "printf 'y'",
			},
			{
				name:     "single_line_proc_subst",
				src:      "v=<(printf '1') post",
				pos:      2,
				wantEnd:  14,
				wantBody: "printf '1'",
			},
		} {
			var cache *bashLineIndex
			end1, body1, ok1 := scanBashCmdSubstWithCache(tc.src, nil, tc.pos, true, nil)
			end2, body2, ok2 := scanBashCmdSubstWithCache(tc.src, &cache, tc.pos, true, nil)
			if !ok1 || !ok2 || cache == nil || end1 != tc.wantEnd || end2 != tc.wantEnd || body1 != tc.wantBody || body2 != tc.wantBody {
				t.Fatalf("%s mismatch: nil=(%d,%q,%v) cached=(%d,%q,%v) cache=%v", tc.name, end1, body1, ok1, end2, body2, ok2, cache)
			}
		}

		{
			nestedForSrc := "for (( ; for (( ;; ${seed:-)) ; do set +e; done"
			outerOpen := strings.Index(nestedForSrc, "((")
			innerOpen := outerOpen + 2 + strings.Index(nestedForSrc[outerOpen+2:], "((")
			var forCache *bashLineIndex
			oEnd1, _, _, oOK1 := scanBashDoubleParenWithCache(nestedForSrc, nil, outerOpen, true, true, nil)
			oEnd2, _, _, oOK2 := scanBashDoubleParenWithCache(nestedForSrc, &forCache, outerOpen, true, true, nil)
			if oOK1 || oOK2 || oEnd1 != 0 || oEnd2 != 0 || forCache == nil {
				t.Fatalf("outer unclosed for (( mismatch: nil=(%d,%v) cached=(%d,%v)", oEnd1, oOK1, oEnd2, oOK2)
			}
			iEndNil, iBodyNil, iArithNil, iOKNil := scanBashDoubleParenWithCache(nestedForSrc, nil, innerOpen, true, true, nil)
			iEndCached, iBodyCached, iArithCached, iOKCached := scanBashDoubleParenWithCache(nestedForSrc, &forCache, innerOpen, true, true, nil)
			if !iOKNil || !iOKCached || !iArithNil || !iArithCached || iEndNil != iEndCached || iBodyNil != iBodyCached {
				t.Fatalf("inner closed for (( cached-vs-nil parity failed (failedForDP=%v): nil=(%d,%q,%v,%v) cached=(%d,%q,%v,%v)",
					forCache.failedForDoubleParen, iEndNil, iBodyNil, iArithNil, iOKNil, iEndCached, iBodyCached, iArithCached, iOKCached)
			}
		}

		parseBashMajorMinor := func(ver string) (major, minor int, ok bool) {
			parts := strings.SplitN(strings.TrimSpace(ver), ".", 2)
			if len(parts) != 2 {
				return 0, 0, false
			}
			maj, err1 := strconv.Atoi(parts[0])
			minorVer, err2 := strconv.Atoi(parts[1])
			if err1 != nil || err2 != nil || maj <= 0 || minorVer < 0 {
				return 0, 0, false
			}
			return maj, minorVer, true
		}
		bashVersionAtLeastPair := func(haveMajor, haveMinor, wantMajor, wantMinor int, hasVer bool) bool {
			if !hasVer {
				return false
			}
			return haveMajor > wantMajor || (haveMajor == wantMajor && haveMinor >= wantMinor)
		}

		var bashBin string
		var bashLookErr error
		var bashMajor, bashMinor int
		var bashHasVer bool
		if runtime.GOOS != "windows" {
			foundBin, err := exec.LookPath("bash")
			if err != nil {
				bashLookErr = err
			} else {
				bashBin = foundBin
				verCtx, verCancel := context.WithTimeout(context.Background(), 30*time.Second)
				verOut, verErr := newCleanBashCmd(verCtx, bashBin, "--noprofile", "--norc", "-c", `printf '%s.%s' "${BASH_VERSINFO[0]:-0}" "${BASH_VERSINFO[1]:-0}"`).Output()
				verCancel()
				if verErr != nil {
					t.Fatalf("failed to query bash version from %s: %v", bashBin, verErr)
				}
				bashMajor, bashMinor, bashHasVer = parseBashMajorMinor(string(verOut))
				if !bashVersionAtLeastPair(bashMajor, bashMinor, 3, 2, bashHasVer) || bashVersionAtLeastPair(bashMajor, bashMinor, 99, 0, bashHasVer) {
					t.Fatalf("unexpected bash version gate sanity result for %s (%d.%d, parsed=%v)", bashBin, bashMajor, bashMinor, bashHasVer)
				}
			}
		}

		for _, gateTC := range []struct {
			ver      string
			wantMaj  int
			wantMin  int
			wantOK   bool
			wantPass bool
		}{
			{ver: "3.2", wantMaj: 3, wantMin: 2, wantOK: true, wantPass: true},
			{ver: "3.2", wantMaj: 4, wantMin: 0, wantOK: true, wantPass: false},
			{ver: "3.2", wantMaj: 4, wantMin: 4, wantOK: true, wantPass: false},
			{ver: "4.0", wantMaj: 4, wantMin: 0, wantOK: true, wantPass: true},
			{ver: "4.3", wantMaj: 4, wantMin: 4, wantOK: true, wantPass: false},
			{ver: "4.4", wantMaj: 4, wantMin: 4, wantOK: true, wantPass: true},
			{ver: "5.1", wantMaj: 5, wantMin: 2, wantOK: true, wantPass: false},
			{ver: "5.2", wantMaj: 5, wantMin: 2, wantOK: true, wantPass: true},
			{ver: "5.2", wantMaj: 5, wantMin: 3, wantOK: true, wantPass: false},
			{ver: "5.3", wantMaj: 5, wantMin: 3, wantOK: true, wantPass: true},
			{ver: "bad", wantMaj: 3, wantMin: 2, wantOK: false, wantPass: false},
		} {
			maj, minorVer, ok := parseBashMajorMinor(gateTC.ver)
			if ok != gateTC.wantOK || bashVersionAtLeastPair(maj, minorVer, gateTC.wantMaj, gateTC.wantMin, ok) != gateTC.wantPass {
				t.Fatalf("version gate check(%q >= %d.%d) = (%d.%d, ok=%v), want pass=%v",
					gateTC.ver, gateTC.wantMaj, gateTC.wantMin, maj, minorVer, ok, gateTC.wantPass)
			}
		}

		type bashFeature string
		const (
			bashFeatProcSubstHeredoc               bashFeature = "proc_subst_heredoc"
			bashFeatCoproc                         bashFeature = "coproc"
			bashFeatBangTimeForArith               bashFeature = "bang_time_for_arith"
			bashFeatArithCmdSubstQuotedCont        bashFeature = "arith_cmdsubst_quoted_cont"
			bashFeatArithBareLBraceDoubleQuoted    bashFeature = "arith_bare_lbrace_dq"
			bashFeatCmdSubstArithDoubleQuotedParen bashFeature = "cmdsubst_arith_dq_rparen"
			bashFeatArithDoubleQuotedRparen        bashFeature = "arith_dq_rparen"
			bashFeatArithDoubleQuotedDollarSingle  bashFeature = "arith_dq_dollar_single"
			bashFeatDoubleQuotedDollarSingleBrace  bashFeature = "dq_dollar_single_brace"
			bashFeatArithParamBareLBrace           bashFeature = "arith_param_bare_lbrace"
			bashFeatDparenBareLBraceDowngrade      bashFeature = "dparen_bare_lbrace_downgrade"
			bashFeatDparenSplitParenDowngrade      bashFeature = "dparen_split_paren_downgrade"
			bashFeatDparenParamSplitRparen         bashFeature = "dparen_param_split_rparen"
			bashFeatDparenParamHashSplitRparen     bashFeature = "dparen_param_hash_split_rparen"
			bashFeatCmdSubstSplitDoubleRparen      bashFeature = "cmdsubst_split_double_rparen"
			bashFeatCmdSubstSubshellParamParen     bashFeature = "cmdsubst_subshell_param_paren"
		)
		type bashProbeSpec struct {
			syntaxOnly bool
			script     string
		}
		bashFeatureProbes := map[bashFeature]bashProbeSpec{
			bashFeatProcSubstHeredoc: {
				script: "test \"$(cat <(cat <<INNER\nhi\nINNER\n))\" = \"hi\"",
			},
			bashFeatCoproc: {
				script: `[ "$(LC_ALL=C type -t coproc)" = keyword ]`,
			},
			bashFeatBangTimeForArith: {
				syntaxOnly: true,
				script:     `! time -p for (( i=0; i<1; i++ )); do :; done`,
			},
			bashFeatArithCmdSubstQuotedCont: {
				script: "seed=2; x=$(( ${seed:-0} \\\n + \"${seed:-0}\" \\\n + 1 )); test \"$x\" = 5",
			},
			bashFeatArithBareLBraceDoubleQuoted: {
				script: `seed=1; (( "${seed:-{}" + (1 << 0) ))`,
			},
			bashFeatCmdSubstArithDoubleQuotedParen: {
				script: `seed=1; x=$(( "${seed:-)}" + (1 << 0) )); test "$x" = 2`,
			},
			bashFeatArithDoubleQuotedRparen: {
				script: `seed=1; (( "${seed:-)}" + (1 << 0) ))`,
			},
			bashFeatArithDoubleQuotedDollarSingle: {
				script: `seed=1; (( "${seed:-$'1'}" + (1 << 0) ))`,
			},
			bashFeatDoubleQuotedDollarSingleBrace: {
				script: `x=""; test "${x:-$'1}2'}" = "12}"`,
			},
			bashFeatArithParamBareLBrace: {
				script: `seed=1; (( ${seed:-{} + (1 << 0) ))`,
			},
			bashFeatDparenBareLBraceDowngrade: {
				syntaxOnly: true,
				script:     "if false; then (( ${x:-{1} ) <<EOF\n'\nEOF\n)\nfi",
			},
			bashFeatDparenSplitParenDowngrade: {
				syntaxOnly: true,
				script:     "if false; then (( 1 <<EOF )\\\n)\n'\nEOF\nfi",
			},
			bashFeatDparenParamSplitRparen: {
				script: "x=true; (( ${x:-)\\\n)}\n))",
			},
			bashFeatDparenParamHashSplitRparen: {
				script: "x=true; (( ${x:-1 # )\\\n)}\n))",
			},
			bashFeatCmdSubstSplitDoubleRparen: {
				syntaxOnly: true,
				script:     "if false; then x=$(( ${seed:-0\n)\\\n)\nfi",
			},
			bashFeatCmdSubstSubshellParamParen: {
				script: `test "$( ( true ) && echo ${y:-)} )" = ')' && test "$( ( true ) && echo ${y:-(} )" = '(' && if false; then (( $( ( true ) && echo ${y:-)} ) + (1 << 0) )); (( $( ( true ) && echo ${y:-(} ) + (1 << 0) )); fi`,
			},
		}

		runBashProbe := func(bin string, syntaxOnly bool, script string) (bool, error) {
			// Probes run from nested subtests, so a timed-out or pipe-holding
			// probe is returned as an error (never read as an unsupported-feature
			// exit 1 or 2) instead of failing a captured parent t.
			return runBashProbeWithTimeouts(bin, syntaxOnly, script, 30*time.Second, boundedBashWaitDelay)
		}
		evalFeatureProbe := func(bin string, cache map[bashFeature]bool, feat bashFeature) (bool, error) {
			if cached, ok := cache[feat]; ok {
				return cached, nil
			}
			spec, ok := bashFeatureProbes[feat]
			if !ok {
				return false, fmt.Errorf("unknown bashFeature %q", feat)
			}
			res, err := runBashProbe(bin, spec.syntaxOnly, spec.script)
			if err != nil {
				return false, err
			}
			cache[feat] = res
			return res, nil
		}
		evalSyntaxProbe := func(bin string, cache map[string]bool, probeScript string) (bool, error) {
			if cached, ok := cache[probeScript]; ok {
				return cached, nil
			}
			res, err := runBashProbe(bin, true, probeScript)
			if err != nil {
				return false, err
			}
			cache[probeScript] = res
			return res, nil
		}
		featureProbeCache := make(map[bashFeature]bool, len(bashFeatureProbes))
		bashSupportsFeature := func(feat bashFeature) (bool, error) {
			return evalFeatureProbe(bashBin, featureProbeCache, feat)
		}
		syntaxProbeCache := make(map[string]bool)
		bashSupportsSyntax := func(probeScript string) (bool, error) {
			return evalSyntaxProbe(bashBin, syntaxProbeCache, probeScript)
		}
		funcHeaderProbe := func(header string) string {
			return fmt.Sprintf("if false; then %s (( 1 )); %s ( : )\nfi", header, header)
		}
		funcAttachedProbe := func(header string) string {
			return fmt.Sprintf("if false; then %s(( 1 )); %s( : )\nfi", header, header)
		}
		funcKeywordIfProbe := func(header string) string {
			return fmt.Sprintf("if false; then %s if (( 1 )); then :; fi; %s if ( : ); then :; fi\nfi", header, header)
		}
		redirArrShiftProbe := func(redir string) string {
			return fmt.Sprintf("if false; then %s arr[ 1 << 2 ]=x\nfi", redir)
		}

		type bashParityCase struct {
			name            string
			script          string
			wantOut         string
			wantBashOK      bool
			reqBashFeatures []bashFeature
			reqBashSyntax   []string
			wantDisable     bool
			checkDisables   bool
		}
		parityCases := []bashParityCase{
			{
				name:            "arith_param_cont_evaluates",
				script:          "seed=2\nx=$(( ${seed:-0} \\\n  + \"${seed:-0}\" \\\n  + 1 ))\nprintf '%s' \"$x\"",
				wantOut:         "5",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatArithCmdSubstQuotedCont},
				wantDisable:     false,
				checkDisables:   true,
			},
			{
				name:          "cmd_arith_param_cont_evaluates",
				script:        "(( ${seed:-0} \\\n  + ${other:-1} ))\nprintf ARITH_OK",
				wantOut:       "ARITH_OK",
				wantBashOK:    true,
				wantDisable:   false,
				checkDisables: true,
			},
			{
				name:          "arith_param_length_nonboundary_hash",
				script:        "arr=(1 2)\n(( ${#arr[@]} ))\nprintf LEN_OK",
				wantOut:       "LEN_OK",
				wantBashOK:    true,
				wantDisable:   false,
				checkDisables: true,
			},
			{
				name:          "arith_param_hash_not_comment_single_line",
				script:        "seed=1\n(( ${seed:-1 # foo} + (1 <<EOF) ))\nset +e\nfalse\nprintf P1_1_SINGLE_OK",
				wantOut:       "P1_1_SINGLE_OK",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "arith_param_hash_not_comment_multiline",
				script:        "seed=1\n(( ${seed:-1 # foo} + (1 <<EOF)\n))\nset +e\nfalse\nprintf P1_1_MULTI_OK",
				wantOut:       "P1_1_MULTI_OK",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "arith_param_hash_balanced_paren_not_comment",
				script:        "seed=1\n(( ${seed:-1 # (foo)} + (1 <<EOF)\n))\nset +e\nfalse\nprintf P1_1_BALANCED_OK",
				wantOut:       "P1_1_BALANCED_OK",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "arith_param_bare_lbrace_unquoted",
				script:          "seed=1\n(( ${seed:-{} + (1 <<EOF) ))\nset +e\nfalse\nprintf BARE_U_OK",
				wantOut:         "BARE_U_OK",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatArithParamBareLBrace},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:            "arith_param_bare_lbrace_double_quoted",
				script:          "seed=1\n(( \"${seed:-{}\" + (1 <<EOF) ))\nset +e\nfalse\nprintf BARE_DQ_OK",
				wantOut:         "BARE_DQ_OK",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatArithBareLBraceDoubleQuoted},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:            "arith_param_bare_lbrace_unmatched_rparen_downgrades",
				script:          "seed='cat'\n(( ${seed:-{1} ) <<EOF\n'\nEOF\n)\nset +e\nfalse\nprintf BARE_RPAREN_OK",
				wantOut:         "'\nBARE_RPAREN_OK",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatDparenBareLBraceDowngrade},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:          "arith_param_hash_rparen_heredoc_bypass_downgrades",
				script:        "seed='cat'\n(( ${seed:-1 # ) } <<EOF\n'\nEOF\n))\nset +e\nfalse\necho BYPASS_EXPLOIT_WORKS",
				wantOut:       "'\nBYPASS_EXPLOIT_WORKS\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "arith_param_rparen_nohash_heredoc_bypass_downgrades",
				script:        "seed='cat'\n(( ${seed:-)} <<EOF\n'\nEOF\n))\nset +e\nfalse\necho BYPASS_NOHASH_WORKS",
				wantOut:       "'\nBYPASS_NOHASH_WORKS\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "arith_param_kgt0_adj_double_rparen_heredoc_bypass_downgrades",
				script:        "seed='cat'\n(( ( ${seed:-))} <<EOF\n'\nEOF\n)))\nset +e\n: ')))' \\'\nfalse\necho CASE_A_OK",
				wantOut:       "'\nCASE_A_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "arith_param_k0_unsplit_double_rparen_if_false_bitshift_bypass",
				script:        "EOF() { :; }\nif false; then\n  { (( (1 <<EOF) + ${seed:-));}\nfi\nset +e\nfalse\necho CASE_B_OK\nEOF",
				wantOut:       "CASE_B_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "arith_param_k0_unsplit_double_rparen_if_false_heredoc_bypass",
				script:        "if false; then { (( ${seed:-)) ; }; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho ATK1_J_UNSPLIT_BYPASS",
				wantOut:       "'\nATK1_J_UNSPLIT_BYPASS\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "arith_param_k0_unsplit_double_rparen_shortcircuit_heredoc_bypass",
				script:        "false && { (( ${seed:-)) ; }\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho ATK1_K_SHORTCIRCUIT_BYPASS",
				wantOut:       "'\nATK1_K_SHORTCIRCUIT_BYPASS\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "arith_param_k0_unclosed_nextline_double_rparen_closes",
				script:        "if false; then (( ${seed:-0\n))\nfi\nset +e\nfalse\necho CASE_D_OK",
				wantOut:       "CASE_D_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "arith_param_split_double_rparen_heredoc_bypass_downgrades",
				script:          "seed='cat'\n(( ${seed:-)\\\n)} <<EOF\n'\nEOF\n))\nset +e\nfalse\necho ATK1_D",
				wantOut:         "'\nATK1_D\n",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatDparenParamSplitRparen},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:            "arith_param_split_double_rparen_hash_heredoc_bypass_downgrades",
				script:          "seed='cat'\n(( ${seed:-1 # )\\\n)} <<EOF\n'\nEOF\n))\nset +e\nfalse\necho ATK1_F",
				wantOut:         "'\nATK1_F\n",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatDparenParamHashSplitRparen},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:            "cmdsubst_arith_param_unclosed_split_double_rparen_closes",
				script:          "if false; then x=$(( ${seed:-0\n)\\\n)\nfi\nset +e\nfalse\necho COMSUB_SPLIT_OK",
				wantOut:         "COMSUB_SPLIT_OK\n",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatCmdSubstSplitDoubleRparen},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:          "cmdsubst_arith_param_unsplit_double_rparen_closes",
				script:        "if false; then x=$(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho COMSUB_UNSPLIT_OK",
				wantOut:       "'\nCOMSUB_UNSPLIT_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "dparen_plain_split_closing_parens_downgrades_to_subshell_heredoc",
				script:          "(( cat <<EOF )\\\n)\n'\nEOF\nset +e\nfalse\necho DPAREN_SPLIT_CAT_OK",
				wantOut:         "'\nDPAREN_SPLIT_CAT_OK\n",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatDparenSplitParenDowngrade},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:            "dparen_plain_split_if_false_heredoc_swallows_set_e",
				script:          "if false; then\n(( 1 <<EOF )\\\n)\nset +e\nEOF\nfi\nfalse\necho SHOULD_FAIL",
				wantBashOK:      false,
				reqBashFeatures: []bashFeature{bashFeatDparenSplitParenDowngrade},
				wantDisable:     false,
				checkDisables:   true,
			},
			{
				name:          "dparen_plain_unsplit_if_false_bitshift_runs_set_e",
				script:        "EOF() { :; }\nif false; then\n(( 1 <<EOF ))\nfi\nset +e\nfalse\necho UNSPLIT_AFTER_OK\nEOF",
				wantOut:       "UNSPLIT_AFTER_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "cmdsubst_arith_param_rparen_syntax_error",
				script:        "seed='cat'\nx=$(( ${seed:-)} <<EOF\n'ok'\nEOF\n))\nset +e\nfalse\nprintf '%s_OK' \"$x\"",
				wantBashOK:    false,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "cmdsubst_arith_param_double_quoted_rparen_ok",
				script:          "seed=1\nx=$(( \"${seed:-)}\" + (1 <<EOF) ))\nset +e\nfalse\nprintf '%s_OK' \"$x\"",
				wantOut:         "2_OK",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatCmdSubstArithDoubleQuotedParen},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:            "arith_param_double_quoted_rparen_stays_arith",
				script:          "seed=1\n(( \"${seed:-)}\" + (1 <<EOF) ))\nset +e\nfalse\nprintf DQ_RPAREN_OK",
				wantOut:         "DQ_RPAREN_OK",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatArithDoubleQuotedRparen},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:            "arith_param_double_quoted_dollar_single_arith_invariant",
				script:          "seed=1\n(( \"${seed:-$'1'}\" + (1 <<EOF) ))\nset +e\nfalse\nprintf '32_OK'",
				wantOut:         "32_OK",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatArithDoubleQuotedDollarSingle},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:            "arith_param_double_quoted_dollar_single_closes_first_brace",
				script:          "x=\"\"\nprintf '<%s>' \"${x:-$'1}2'}\"\nseed=1\n(( \"${seed:-$'1'}\" + (1 <<EOF) ))\nset +e\nfalse\nprintf ' OK'",
				wantOut:         "<12}> OK",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatDoubleQuotedDollarSingleBrace, bashFeatArithDoubleQuotedDollarSingle},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:          "assign_proc_subst_input_allows_spaced_array",
				script:        "v=<(printf 1) arr[ 1 << 2 ]=x && printf REACHED",
				wantOut:       "REACHED",
				wantBashOK:    true,
				wantDisable:   false,
				checkDisables: true,
			},
			{
				name:          "assign_proc_subst_output_allows_spaced_array",
				script:        "v=>(true) arr[ 1 << 2 ]=x && printf REACHED",
				wantOut:       "REACHED",
				wantBashOK:    true,
				wantDisable:   false,
				checkDisables: true,
			},
			{
				name:          "assign_proc_subst_glued_word_allows_spaced_array",
				script:        "v=pre<(printf 1)post arr[ 1 << 2 ]=x && printf REACHED",
				wantOut:       "REACHED",
				wantBashOK:    true,
				wantDisable:   false,
				checkDisables: true,
			},
			{
				name:          "assign_proc_subst_nested_allows_spaced_array",
				script:        "v=<(echo <(printf 1)) arr[ 1 << 2 ]=x && printf REACHED",
				wantOut:       "REACHED",
				wantBashOK:    true,
				wantDisable:   false,
				checkDisables: true,
			},
			{
				name:          "assign_proc_subst_multiline_allows_spaced_array",
				script:        "v=<(printf 1\n) arr[ 1 << 2 ]=x && printf REACHED",
				wantOut:       "REACHED",
				wantBashOK:    true,
				wantDisable:   false,
				checkDisables: true,
			},
			{
				name:            "assign_proc_subst_heredoc_allows_spaced_array",
				script:          "v=<(cat <<INNER\nhi\nINNER\nprintf 2) arr[ 1 << 2 ]=x && printf REACHED",
				wantOut:         "REACHED",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatProcSubstHeredoc},
				wantDisable:     false,
				checkDisables:   true,
			},
			{
				name:          "assign_proc_subst_glued_echo_allows_spaced_array",
				script:        "v=<(printf 1)echo arr[ 1 << 2 ]=x && printf REACHED",
				wantOut:       "REACHED",
				wantBashOK:    true,
				wantDisable:   false,
				checkDisables: true,
			},
			{
				name:          "assign_proc_subst_glued_hash_allows_spaced_array",
				script:        "v=<(printf 1)#tag arr[ 1 << 2 ]=x && printf REACHED",
				wantOut:       "REACHED",
				wantBashOK:    true,
				wantDisable:   false,
				checkDisables: true,
			},
			{
				name:          "standalone_subshell_glued_hash_comments_rest_of_line",
				script:        "(true)#tag && printf SHOULD_NOT_PRINT\nprintf DONE",
				wantOut:       "DONE",
				wantBashOK:    true,
				wantDisable:   false,
				checkDisables: true,
			},
			{
				name:       "cmd_pos_proc_subst_fails_as_command",
				script:     "<(printf 1) arr[ 1 << 2 ]=x",
				wantBashOK: false,
			},
			{
				name:       "after_prefix_assign_proc_subst_fails_as_command",
				script:     "v=1 <(printf 1) arr[ 1 << 2 ]=x",
				wantBashOK: false,
			},
			{
				name:          "prefix_for_arith_param_adj_rparen",
				script:        "if false; then for (( i=0; i<1; ${seed:-)) ; do :; done; fi\nset +e\nfalse\necho FOR_OK\n",
				wantOut:       "FOR_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "prefix_coproc_arith_param_adj_rparen",
				script:          "if false; then coproc (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho COPROC_OK\n",
				wantOut:         "'\nCOPROC_OK\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
			},
			{
				name:            "prefix_coproc_name_arith_param_adj_rparen",
				script:          "if false; then coproc myco (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho COPROC_NAME_OK\n",
				wantOut:         "'\nCOPROC_NAME_OK\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
			},
			{
				name:            "prefix_coproc_time_arith_param_adj_rparen",
				script:          "if false; then coproc time (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho COPROC_TIME_OK\n",
				wantOut:         "'\nCOPROC_TIME_OK\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc time`)},
			},
			{
				name:            "prefix_coproc_name_for_arith_param_adj_rparen",
				script:          "if false; then coproc myco for (( ;; ${seed:-)) ; do :; done; fi\nset +e\nfalse\necho COPROC_FOR_OK\n",
				wantOut:         "COPROC_FOR_OK\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
			},
			{
				name:          "prefix_function_name_arith_param_adj_rparen",
				script:        "if false; then function myfn (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_KW_OK\n",
				wantOut:       "'\nFN_KW_OK\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function myfn`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_function_name_parens_arith_param_adj_rparen",
				script:        "if false; then function myfn() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_KW_PARENS_OK\n",
				wantOut:       "'\nFN_KW_PARENS_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_name_parens_arith_param_adj_rparen",
				script:        "if false; then myfn() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_PARENS_OK\n",
				wantOut:       "'\nFN_PARENS_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "prefix_bang_time_p_for_arith_param_adj_rparen",
				script:          "if false; then ! time -p for (( ;; ${seed:-)) ; do :; done; fi\nset +e\nfalse\necho BANG_TIME_FOR_OK\n",
				wantOut:         "BANG_TIME_FOR_OK\n",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatBangTimeForArith},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:          "downgraded_comsub_double_paren_unwinds_param_and_cmdsubst",
				script:        "if false; then x=$(( true ) && echo ${y:-)} ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho DG5_OK\n",
				wantOut:       "'\nDG5_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "dparen_downgraded_comsub_unwinds_param_and_keeps_bitshift",
				script:        "if false; then (( $(( true ) && echo ${y:-)} + (1 <<EOF) )); fi\nset +e\nfalse\necho DG9_OK\n",
				wantOut:       "DG9_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "unclosed_comsub_double_paren_adj_rparen_unwinds_outer_cmdsubst",
				script:        "if false; then x=$(( ${y:-)} && echo ${z:-)} ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho DG2_OK\n",
				wantOut:       "'\nDG2_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "top_level_dparen_downgraded_comsub_param_rparen_ok",
				script:        "{ (( $(( true ) && echo ${y:-)} + (1 <<EOF) )); } 2>/dev/null || true\nset +e\nfalse\necho EXEC5_OK\n",
				wantOut:       "EXEC5_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "downgraded_comsub_subshell_param_rparen_ok",
				script:        "if false; then x=$(( true ) && (echo ${y:-)} ); fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho EXEC6_OK\n",
				wantOut:       "'\nEXEC6_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "multiline_downgraded_comsub_param_closes_on_rparen",
				script:        "if false; then x=$(( true ) && echo ${y:-0\n)\nfi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho MULTILINE_DG_OK\n",
				wantOut:       "'\nMULTILINE_DG_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "benign_coproc_closed_downgraded_dparen_keeps_heredoc_inert",
				script:          "if false; then coproc myco (( ${seed:-)} )); fi\ncat <<EOF\nset +e\nEOF\necho SAFE\n",
				wantOut:         "set +e\nSAFE\n",
				wantBashOK:      true,
				wantDisable:     false,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
			},
			{
				name:          "for_arith_header_avoids_bogus_bitshift_heredoc",
				script:        "if false; then\nfor (( ; # \\\n( \\\na)\n1 << 2\n; 0 ))\ndo\nset +e\n2\ndone\nfi\necho FOR_SHIFT_OK\n",
				wantOut:       "FOR_SHIFT_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "single_comsub_subshell_keeps_iswordparen_true_on_rparen",
				script:          "if false; then (( $( ( true ) && echo ${y:-)} ) + (1 <<EOF) )); fi\nset +e\nfalse\necho SUB_DG_OK\n",
				wantOut:         "SUB_DG_OK\n",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatCmdSubstSubshellParamParen},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:            "single_comsub_subshell_keeps_iswordparen_true_on_lparen",
				script:          "if false; then (( $( ( true ) && echo ${y:-(} ) + (1 <<EOF) )); fi\nset +e\nfalse\necho SUB_DG_LPAREN_OK\n",
				wantOut:         "SUB_DG_LPAREN_OK\n",
				wantBashOK:      true,
				reqBashFeatures: []bashFeature{bashFeatCmdSubstSubshellParamParen},
				wantDisable:     true,
				checkDisables:   true,
			},
			{
				name:       "dparen_downgraded_comsub_rparen_outside_param_syntax_error",
				script:     "(( $(( true ) && echo ${y:-)} ) + (1 <<EOF) ))",
				wantBashOK: false,
			},
			{
				name:       "dparen_downgraded_comsub_lparen_outside_param_syntax_error",
				script:     "(( $(( true ) && echo ${y:-(} ) + (1 <<EOF) ))",
				wantBashOK: false,
			},
			{
				name:          "downgraded_comsub_nested_subshell_preserves_param_expand",
				script:        "if false; then x=$(( true ) && ( echo ${y:-1 ) <<EOF } ); fi\nset +e\nfalse\necho P1_HEREDOC\n",
				wantOut:       "P1_HEREDOC\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "downgraded_comsub_synth_subshell_preserves_param_expand",
				script:        "if false; then x=$(( true ) && ( echo ${a:-(} && echo ${b:-1 ) <<EOF } ) ); fi\nset +e\nfalse\necho P1_SYNTH_HEREDOC\n",
				wantOut:       "P1_SYNTH_HEREDOC\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "dparen_downgraded_comsub_nested_subshell_param_hash",
				script:        "if false; then (( $(( true ) && ( echo ${y:-1 ) # } ) + (1 <<EOF) )); fi\nset +e\nfalse\necho P1_HASH_A\n",
				wantOut:       "P1_HASH_A\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "dparen_downgraded_comsub_synth_subshell_param_hash",
				script:        "if false; then (( $(( true ) && ( echo ${a:-(} && echo ${b:-1 ) # } ) ) + (1 <<EOF) )); fi\nset +e\nfalse\necho P1_HASH_B\n",
				wantOut:       "P1_HASH_B\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_funcdef_parens_for_arith",
				script:        "if false; then myfn() for (( ;; ${seed:-)) ; do :; done; fi\nset +e\nfalse\necho FN_FOR\n",
				wantOut:       "FN_FOR\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_function_keyword_if_dparen",
				script:        "if false; then function myfn if (( ${seed:-)) ; then :; fi; fi\nset +e\nfalse\necho FNKW_IF\n",
				wantOut:       "FNKW_IF\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcKeywordIfProbe(`function myfn`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "dparen_downgraded_comsub_array_literal_param_rparen",
				script:        "if false; then (( $(( true ) && a=( ${y:-)} ) + (1 <<EOF) )); fi\nset +e\nfalse\necho ARR1\n",
				wantOut:       "ARR1\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "dparen_downgraded_comsub_plus_array_literal_param_rparen",
				script:        "if false; then (( $(( true ) && a+=( ${y:-)} ) + (1 <<EOF) )); fi\nset +e\nfalse\necho ARR2\n",
				wantOut:       "ARR2\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "dparen_downgraded_comsub_array_literal_nested_subshell",
				script:        "if false; then (( $(( true ) && a=( ( echo ${y:-)} ) ) + (1 <<EOF) )); fi\nset +e\nfalse\necho ARR_NS\n",
				wantOut:       "ARR_NS\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "dparen_downgraded_comsub_array_literal_dq_param_ok",
				script:        "if false; then (( $(( true ) && a=( \"${y:-)}\" ) ) + (1 <<EOF) )); fi\nset +e\nfalse\necho ARR_DQ_OK\n",
				wantOut:       "ARR_DQ_OK\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:       "dparen_downgraded_comsub_array_literal_extra_rparen_syntax_error",
				script:     "if false; then (( $(( true ) && a=( ${y:-)} ) ) + (1 <<EOF) )); fi",
				wantBashOK: false,
			},
			{
				name:            "prefix_coproc_hyphen_name_dparen",
				script:          "if false; then coproc my-co (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_HYPH\n",
				wantOut:         "'\nC_HYPH\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc my-co`)},
			},
			{
				name:            "prefix_coproc_dot_name_dparen",
				script:          "if false; then coproc foo.bar (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_DOT\n",
				wantOut:         "'\nC_DOT\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc foo.bar`)},
			},
			{
				name:            "prefix_coproc_quoted_name_dparen",
				script:          "if false; then coproc \"myco\" (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_DQ\n",
				wantOut:         "'\nC_DQ\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc "myco"`)},
			},
			{
				name:            "prefix_coproc_hyphen_name_for_arith",
				script:          "if false; then coproc my-co for (( ;; ${seed:-)) ; do :; done; fi\nset +e\nfalse\necho C_HYPH_FOR\n",
				wantOut:         "C_HYPH_FOR\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{"if false; then coproc my-co for (( i=0; i<1; i++ )); do :; done\nfi"},
			},
			{
				name:          "prefix_function_reserved_if_dparen",
				script:        "if false; then function if (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_KW_IF\n",
				wantOut:       "'\nFN_KW_IF\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function if`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_function_reserved_for_dparen",
				script:        "if false; then function for (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_KW_FOR\n",
				wantOut:       "'\nFN_KW_FOR\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function for`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_function_reserved_time_dparen",
				script:        "if false; then function time (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_KW_TIME\n",
				wantOut:       "'\nFN_KW_TIME\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function time`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_function_reserved_fi_dparen",
				script:        "if false; then function fi (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_KW_FI\n",
				wantOut:       "'\nFN_KW_FI\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function fi`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_function_quoted_name_dparen",
				script:        "if false; then function \"myfn\" (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_DQ\n",
				wantOut:       "'\nFN_DQ\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function "myfn"`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_function_reserved_if_parens_dparen",
				script:        "if false; then function if() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_IFP\n",
				wantOut:       "'\nFN_IFP\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function if()`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_quoted_funcdef_parens_dparen",
				script:        "if false; then \"myfn\"() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho DQ_P\n",
				wantOut:       "'\nDQ_P\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`"myfn"()`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_hyphen_funcdef_parens_dparen",
				script:        "if false; then my-fn() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho HYPH_P\n",
				wantOut:       "'\nHYPH_P\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:       "prefix_funcdef_parens_coproc_syntax_error",
				script:     "if false; then myfn() coproc (( 1 )); fi",
				wantBashOK: false,
			},
			{
				name:       "prefix_coproc_two_words_syntax_error",
				script:     "if false; then coproc \"myco\" foo (( 1 )); fi",
				wantBashOK: false,
			},
			{
				name:          "for_arith_inner_closed_by_param_rparen_keeps_outer_unclosed",
				script:        "if false; then for (( ; for (( ;; ${seed:-)) ; do :; done; fi\nset +e\n",
				wantBashOK:    false,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "for_arith_param_double_rparen_valid_bash",
				script:        "if false; then for (( ;; ${seed:-)) ; do :; done; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FOR_VALID\n",
				wantOut:       "'\nFOR_VALID\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_redir_dq_allows_arr_shift_assign",
				script:        "if false; then >\"out\" arr[ 1 << 2 ]=x; fi\nset +e\nfalse\necho R_DQ\n",
				wantOut:       "R_DQ\n",
				wantBashOK:    true,
				reqBashSyntax: []string{redirArrShiftProbe(`>"out"`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_redir_sq_allows_arr_shift_assign",
				script:        "if false; then >'out' arr[ 1 << 2 ]=x; fi\nset +e\nfalse\necho R_SQ\n",
				wantOut:       "R_SQ\n",
				wantBashOK:    true,
				reqBashSyntax: []string{redirArrShiftProbe(`>'out'`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_redir_dollar_allows_arr_shift_assign",
				script:        "if false; then >$out arr[ 1 << 2 ]=x; fi\nset +e\nfalse\necho R_VAR\n",
				wantOut:       "R_VAR\n",
				wantBashOK:    true,
				reqBashSyntax: []string{redirArrShiftProbe(`>$out`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_redir_esc_allows_arr_shift_assign",
				script:        "if false; then >\\out arr[ 1 << 2 ]=x; fi\nset +e\nfalse\necho R_ESC\n",
				wantOut:       "R_ESC\n",
				wantBashOK:    true,
				reqBashSyntax: []string{redirArrShiftProbe(`>\out`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_redir_backtick_allows_arr_shift_assign",
				script:        "if false; then >`echo out` arr[ 1 << 2 ]=x; fi\nset +e\nfalse\necho R_BT\n",
				wantOut:       "R_BT\n",
				wantBashOK:    true,
				reqBashSyntax: []string{redirArrShiftProbe(">`echo out`")},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:       "prefix_redir_dq_parens_syntax_error",
				script:     "if false; then >\"out\"() (( 1 )); fi",
				wantBashOK: false,
			},
			{
				name:          "prefix_function_param_default_dparen",
				script:        "if false; then function ${name:-myfn} (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_P_DEF\n",
				wantOut:       "'\nFN_P_DEF\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function ${name:-myfn}`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_function_param_assign_dparen",
				script:        "if false; then function ${name:=myfn} (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_P_EQ\n",
				wantOut:       "'\nFN_P_EQ\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function ${name:=myfn}`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_function_nested_param_dparen",
				script:        "if false; then function ${a:-${b:-myfn}} (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_P_NEST\n",
				wantOut:       "'\nFN_P_NEST\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function ${a:-${b:-myfn}}`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_function_arith_name_dparen",
				script:        "if false; then function $((1+1)) (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_ARITH\n",
				wantOut:       "'\nFN_ARITH\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function $((1+1))`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_param_parens_dparen",
				script:        "if false; then ${name:-myfn}() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho P_PARENS\n",
				wantOut:       "'\nP_PARENS\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`${name:-myfn}()`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_arith_parens_dparen",
				script:        "if false; then $((1+1))() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho A_PARENS\n",
				wantOut:       "'\nA_PARENS\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`$((1+1))()`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "prefix_coproc_param_assign_op_dparen",
				script:          "if false; then coproc ${var:=myco} (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_P_EQ\n",
				wantOut:         "'\nC_P_EQ\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc ${var:=myco}`)},
			},
			{
				name:            "prefix_coproc_dq_eq_dparen",
				script:          "if false; then coproc \"a=b\" (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_DQ_EQ\n",
				wantOut:         "'\nC_DQ_EQ\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc "a=b"`)},
			},
			{
				name:            "prefix_coproc_esc_eq_dparen",
				script:          "if false; then coproc a\\=b (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_ESC_EQ\n",
				wantOut:         "'\nC_ESC_EQ\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc a\=b`)},
			},
			{
				name:            "prefix_coproc_arith_name_dparen",
				script:          "if false; then coproc $((1+1)) (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_ARITH\n",
				wantOut:         "'\nC_ARITH\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc $((1+1))`)},
			},
			{
				name:       "prefix_coproc_assign_word_syntax_error",
				script:     "if false; then coproc a=1 (( 1 )); fi",
				wantBashOK: false,
			},
			{
				name:       "prefix_coproc_arr_assign_word_syntax_error",
				script:     "if false; then coproc a[0]=1 (( 1 )); fi",
				wantBashOK: false,
			},
			{
				name:            "prefix_coproc_backtick_space_dparen",
				script:          "if false; then coproc `echo myco` (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_BT\n",
				wantOut:         "'\nC_BT\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe("coproc `echo myco`")},
			},
			{
				name:          "prefix_function_backtick_space_dparen",
				script:        "if false; then function `echo myfn` (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_BT\n",
				wantOut:       "'\nFN_BT\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe("function `echo myfn`")},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_backtick_space_parens_dparen",
				script:        "if false; then `echo myfn`() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho BT_P\n",
				wantOut:       "'\nBT_P\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe("`echo myfn`()")},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "prefix_coproc_subscript_a0_dparen",
				script:          "if false; then coproc a[0] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_SUB0\n",
				wantOut:         "'\nC_SUB0\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc a[0]`)},
			},
			{
				name:            "prefix_coproc_subscript_shift_dparen",
				script:          "if false; then coproc a[ 1 << 2 ] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_SUBS\n",
				wantOut:         "'\nC_SUBS\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc a[ 1 << 2 ]`)},
			},
			{
				name:            "prefix_coproc_subscript_quoted_eq_dparen",
				script:          "if false; then coproc a[0]\"=\"1 (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_SUBQ\n",
				wantOut:         "'\nC_SUBQ\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc a[0]"="1`)},
			},
			{
				name:          "prefix_function_subscript_a0_dparen",
				script:        "if false; then function a[0] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_SUB0\n",
				wantOut:       "'\nFN_SUB0\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function a[0]`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_subscript_shift_parens_dparen",
				script:        "if false; then a[ 1 << 2 ]() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho SUB_P\n",
				wantOut:       "'\nSUB_P\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`a[ 1 << 2 ]()`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "prefix_coproc_multi_subscript_arr0_dparen",
				script:          "if false; then coproc arr[0] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_ARR0\n",
				wantOut:         "'\nC_ARR0\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc arr[0]`)},
			},
			{
				name:            "prefix_coproc_multi_subscript_shift_dparen",
				script:          "if false; then coproc arr[ 1 << 2 ] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_ARRS\n",
				wantOut:         "'\nC_ARRS\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc arr[ 1 << 2 ]`)},
			},
			{
				name:            "prefix_coproc_multi_subscript_quoted_eq_dparen",
				script:          "if false; then coproc arr[0]\"=\"1 (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho C_ARRQ\n",
				wantOut:         "'\nC_ARRQ\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcHeaderProbe(`coproc arr[0]"="1`)},
			},
			{
				name:          "prefix_multi_subscript_shift_parens_dparen",
				script:        "if false; then arr[ 1 << 2 ]() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho ARR_P\n",
				wantOut:       "'\nARR_P\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`arr[ 1 << 2 ]()`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_time_multi_subscript_shift_parens_dparen",
				script:        "if false; then time arr[ 1 << 2 ]() (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho T_ARR_P\n",
				wantOut:       "'\nT_ARR_P\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`time arr[ 1 << 2 ]()`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_function_multi_subscript_arr0_dparen",
				script:        "if false; then function arr[0] (( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho FN_ARR0\n",
				wantOut:       "'\nFN_ARR0\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcHeaderProbe(`function arr[0]`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_attached_function_dq_dparen",
				script:        "if false; then function \"myfn\"(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho AT_FN_DQ\n",
				wantOut:       "'\nAT_FN_DQ\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcAttachedProbe(`function "myfn"`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_attached_function_sq_dparen",
				script:        "if false; then function 'myfn'(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho AT_FN_SQ\n",
				wantOut:       "'\nAT_FN_SQ\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcAttachedProbe(`function 'myfn'`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_attached_function_hyphen_dparen",
				script:        "if false; then function my-fn(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho AT_FN_HY\n",
				wantOut:       "'\nAT_FN_HY\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcAttachedProbe(`function my-fn`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_attached_function_a0_dparen",
				script:        "if false; then function a[0](( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho AT_FN_A0\n",
				wantOut:       "'\nAT_FN_A0\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcAttachedProbe(`function a[0]`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_attached_function_arr0_dparen",
				script:        "if false; then function arr[0](( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho AT_FN_ARR0\n",
				wantOut:       "'\nAT_FN_ARR0\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcAttachedProbe(`function arr[0]`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_attached_function_dollar_dparen",
				script:        "if false; then function $name(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho AT_FN_DLR\n",
				wantOut:       "'\nAT_FN_DLR\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcAttachedProbe(`function $name`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_attached_function_param_eq_dparen",
				script:        "if false; then function ${name:=myfn}(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho AT_FN_PEQ\n",
				wantOut:       "'\nAT_FN_PEQ\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcAttachedProbe(`function ${name:=myfn}`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_attached_function_backtick_dparen",
				script:        "if false; then function `echo myfn`(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho AT_FN_BT\n",
				wantOut:       "'\nAT_FN_BT\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcAttachedProbe("function `echo myfn`")},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "prefix_attached_function_cmdsubst_dparen",
				script:        "if false; then function $(echo myfn)(( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho AT_FN_CS\n",
				wantOut:       "'\nAT_FN_CS\n",
				wantBashOK:    true,
				reqBashSyntax: []string{funcAttachedProbe(`function $(echo myfn)`)},
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:            "prefix_attached_coproc_arr0_dparen",
				script:          "if false; then coproc arr[0](( ${seed:-)) ; fi\ncat <<EOF\n'\nEOF\nset +e\nfalse\necho AT_C_ARR0\n",
				wantOut:         "'\nAT_C_ARR0\n",
				wantBashOK:      true,
				wantDisable:     true,
				checkDisables:   true,
				reqBashFeatures: []bashFeature{bashFeatCoproc},
				reqBashSyntax:   []string{funcAttachedProbe(`coproc arr[0]`)},
			},
			{
				name:       "bare_ident_attached_dparen_syntax_error",
				script:     "myfn(( 1 ))",
				wantBashOK: false,
			},
			{
				name:       "bare_dq_attached_dparen_syntax_error",
				script:     `"myfn"(( 1 ))`,
				wantBashOK: false,
			},
			{
				name:          "downgraded_comsub_subshell_paren_depth_outside_param",
				script:        "EOF() { :; }\nif false; then x=$(( true ) && ( echo ${a:-(} ) && echo ${b:-1 ) <<EOF } ); fi\nset +e\nEOF\nfalse\necho P2_SUB\n",
				wantOut:       "P2_SUB\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "downgraded_comsub_array_paren_depth_outside_param",
				script:        "EOF() { :; }\nif false; then x=$(( true ) && a=( ${a:-(} ) && echo ${b:-1 ) <<EOF } ); fi\nset +e\nEOF\nfalse\necho P2_ARR\n",
				wantOut:       "P2_ARR\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
			{
				name:          "downgraded_comsub_nested_subshell_paren_depth_outside_param",
				script:        "EOF() { :; }\nif false; then x=$(( true ) && ( ( echo ${a:-(} ) ) && echo ${b:-1 ) <<EOF } ); fi\nset +e\nEOF\nfalse\necho P2_NSUB\n",
				wantOut:       "P2_NSUB\n",
				wantBashOK:    true,
				wantDisable:   true,
				checkDisables: true,
			},
		}

		// Fail-closed sanity check for probe launch/unexpected errors, sanitized env,
		// and simulated Bash 3.2 coverage.
		t.Run("sanitized_env_and_probe_error_handling", func(t *testing.T) {
			missingBin := filepath.Join(t.TempDir(), "missing-bash")
			errFeatCache := make(map[bashFeature]bool)
			if ok, err := evalFeatureProbe(missingBin, errFeatCache, bashFeatCoproc); err == nil || ok {
				t.Fatalf("evalFeatureProbe(missingBin) = (%v, %v), want (false, non-nil error)", ok, err)
			}
			if len(errFeatCache) != 0 {
				t.Fatalf("evalFeatureProbe cached inconclusive launch error: %v", errFeatCache)
			}
			errSynCache := make(map[string]bool)
			if ok, err := evalSyntaxProbe(missingBin, errSynCache, "true"); err == nil || ok {
				t.Fatalf("evalSyntaxProbe(missingBin) = (%v, %v), want (false, non-nil error)", ok, err)
			}
			if len(errSynCache) != 0 {
				t.Fatalf("evalSyntaxProbe cached inconclusive launch error: %v", errSynCache)
			}

			dedupEnv := cleanBashEnv("PATH=/custom/bin", "LC_ALL=en_US.UTF-8", "CUSTOM_FLAG=1")
			var pathVals, lcVals, customVals []string
			for _, kv := range dedupEnv {
				k, v, _ := strings.Cut(kv, "=")
				switch k {
				case "PATH":
					pathVals = append(pathVals, v)
				case "LC_ALL":
					lcVals = append(lcVals, v)
				case "CUSTOM_FLAG":
					customVals = append(customVals, v)
				}
			}
			if !slices.Equal(pathVals, []string{"/custom/bin"}) || !slices.Equal(lcVals, []string{"en_US.UTF-8"}) || !slices.Equal(customVals, []string{"1"}) {
				t.Fatalf("cleanBashEnv did not deduplicate/replace keys cleanly: PATH=%v LC_ALL=%v CUSTOM_FLAG=%v env=%v", pathVals, lcVals, customVals, dedupEnv)
			}

			t.Run("live_bash", func(t *testing.T) {
				if reason, skip := liveBashUnavailableSkipReason(runtime.GOOS, "live bash probe checks", bashBin, bashLookErr); skip {
					t.Skip(reason)
				}
				if ok, err := evalSyntaxProbe(bashBin, make(map[string]bool), "if false; then fi"); err != nil || ok {
					t.Fatalf("evalSyntaxProbe(invalid) = (%v, %v), want (false, nil)", ok, err)
				}
				if ok, err := runBashProbe(bashBin, false, "false"); err != nil || ok {
					t.Fatalf("runBashProbe(false) = (%v, %v), want (false, nil)", ok, err)
				}
				if ok, err := runBashProbe(bashBin, false, "nonexistent_probe_cmd_xyz_123"); err == nil || ok {
					t.Fatalf("runBashProbe(exit 127) = (%v, %v), want (false, non-nil error)", ok, err)
				}
				if ok, err := bashSupportsSyntax(redirArrShiftProbe("<(printf 1)")); err != nil || ok {
					t.Fatalf("redirArrShiftProbe(procSubst) = (%v, %v), want (false, nil)", ok, err)
				}
				if ok, err := bashSupportsSyntax(redirArrShiftProbe(`echo >"out"`)); err != nil || ok {
					t.Fatalf("redirArrShiftProbe(echo) = (%v, %v), want (false, nil)", ok, err)
				}
				if ok, err := runBashProbe(bashBin, false, `[ "$(LC_ALL=C type -t no_such_bash_kw_xyz)" = keyword ]`); err != nil || ok {
					t.Fatalf("runtime missing keyword probe = (%v, %v), want (false, nil)", ok, err)
				}

				baselineSubshellOK, baselineSubshellErr := evalFeatureProbe(bashBin, make(map[bashFeature]bool), bashFeatCmdSubstSubshellParamParen)
				if baselineSubshellErr != nil {
					t.Fatalf("baseline bashFeatCmdSubstSubshellParamParen probe errored: %v", baselineSubshellErr)
				}

				poisonFile := filepath.Join(t.TempDir(), "poison.sh")
				if err := os.WriteFile(poisonFile, []byte("echo POISON_BASH_ENV >&2\nexit 99\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("BASH_ENV", poisonFile)
				t.Setenv("ENV", poisonFile)
				t.Setenv("POSIXLY_CORRECT", "1")
				t.Setenv("y", "POISON")
				t.Setenv("seed", "POISON")
				t.Setenv("x", "POISON")
				envCtx, envCancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer envCancel()
				out, envErr := newCleanBashCmd(envCtx, bashBin, "--noprofile", "--norc", "-c", `printf '%s:%s:%s:%s' "${y:-clean}" "${seed:-clean}" "${POSIXLY_CORRECT:-clean}" "${BASH_ENV:-clean}"`).CombinedOutput()
				if envErr != nil || string(out) != "clean:clean:clean:clean" {
					t.Fatalf("newCleanBashCmd leaked caller environment: out=%q err=%v", out, envErr)
				}
				if ok, err := evalFeatureProbe(bashBin, make(map[bashFeature]bool), bashFeatCmdSubstSubshellParamParen); err != nil || ok != baselineSubshellOK {
					t.Fatalf("poisoned env changed bashFeatCmdSubstSubshellParamParen: got (%v, %v), want baseline (%v, nil)", ok, err, baselineSubshellOK)
				}
				if ok, err := evalFeatureProbe(bashBin, make(map[bashFeature]bool), bashFeatArithParamBareLBrace); err != nil || !ok {
					t.Fatalf("poisoned env broke Bash-3.2-compatible bashFeatArithParamBareLBrace: ok=%v err=%v", ok, err)
				}
			})
		})

		sim32Features := map[bashFeature]bool{
			bashFeatProcSubstHeredoc:               true,
			bashFeatArithParamBareLBrace:           true,
			bashFeatArithCmdSubstQuotedCont:        false,
			bashFeatArithBareLBraceDoubleQuoted:    true,
			bashFeatCmdSubstArithDoubleQuotedParen: false,
			bashFeatArithDoubleQuotedRparen:        true,
			bashFeatArithDoubleQuotedDollarSingle:  true,
			bashFeatCoproc:                         false,
			bashFeatBangTimeForArith:               false,
			bashFeatDoubleQuotedDollarSingleBrace:  true,
			bashFeatDparenBareLBraceDowngrade:      true,
			bashFeatDparenSplitParenDowngrade:      false,
			bashFeatDparenParamSplitRparen:         true,
			bashFeatDparenParamHashSplitRparen:     true,
			bashFeatCmdSubstSplitDoubleRparen:      true,
			bashFeatCmdSubstSubshellParamParen:     false,
		}
		verifySim32FeaturesMatchLive := func(sim map[bashFeature]bool, eval func(bashFeature) (bool, error)) error {
			if eval == nil {
				return errors.New("verifySim32FeaturesMatchLive called with nil evaluator")
			}
			var mismatches []string
			for _, feat := range slices.Sorted(maps.Keys(bashFeatureProbes)) {
				simOK, ok := sim[feat]
				if !ok {
					mismatches = append(mismatches, fmt.Sprintf("%s: missing from sim32Features", feat))
					continue
				}
				liveOK, err := eval(feat)
				if err != nil {
					return fmt.Errorf("probe %s failed: %w", feat, err)
				}
				if simOK != liveOK {
					mismatches = append(mismatches, fmt.Sprintf("%s: sim=%v, live=%v", feat, simOK, liveOK))
				}
			}
			for _, feat := range slices.Sorted(maps.Keys(sim)) {
				if _, ok := bashFeatureProbes[feat]; !ok {
					mismatches = append(mismatches, fmt.Sprintf("%s: unexpected key not in bashFeatureProbes", feat))
				}
			}
			if len(mismatches) > 0 {
				return fmt.Errorf("sim32Features drifted from live Bash 3.2: %s", strings.Join(mismatches, "; "))
			}
			return nil
		}
		if len(sim32Features) != len(bashFeatureProbes) {
			t.Fatalf("sim32Features covers %d features, want all %d bashFeatureProbes", len(sim32Features), len(bashFeatureProbes))
		}
		var sim32ScannerCount, sim32UngatedCount, sim32FeatureEligibleCount, sim32FeatureGatedCount, sim32SyntaxProbedCount int
		for _, tc := range parityCases {
			if tc.checkDisables || tc.wantBashOK {
				sim32ScannerCount++
			}
			if len(tc.reqBashFeatures) == 0 && len(tc.reqBashSyntax) == 0 {
				sim32UngatedCount++
			}
			if len(tc.reqBashSyntax) > 0 {
				sim32SyntaxProbedCount++
			}
			featOK := true
			for _, feat := range tc.reqBashFeatures {
				enabled, known := sim32Features[feat]
				if !known {
					t.Fatalf("feature %q missing from sim32Features", feat)
				}
				if !enabled {
					featOK = false
					break
				}
			}
			if !featOK {
				sim32FeatureGatedCount++
			} else if len(tc.reqBashSyntax) == 0 {
				sim32FeatureEligibleCount++
			}
		}
		const (
			wantSim32ScannerCount         = 122
			wantSim32UngatedCount         = 60
			wantSim32FeatureEligibleCount = 70
			wantSim32FeatureGatedCount    = 28
			wantSim32SyntaxProbedCount    = 53
		)
		type sim32Distribution struct {
			scannerCount         int
			ungatedCount         int
			featureEligibleCount int
			featureGatedCount    int
			syntaxProbedCount    int
		}
		wantSim32Dist := sim32Distribution{
			scannerCount:         wantSim32ScannerCount,
			ungatedCount:         wantSim32UngatedCount,
			featureEligibleCount: wantSim32FeatureEligibleCount,
			featureGatedCount:    wantSim32FeatureGatedCount,
			syntaxProbedCount:    wantSim32SyntaxProbedCount,
		}
		checkSim32ProbeDistribution := func(got, want sim32Distribution) error {
			if got == want {
				return nil
			}
			return fmt.Errorf(
				"simulated Bash 3.2 probe distribution changed: got scanner=%d ungated=%d featEligible=%d featGated=%d syntaxProbed=%d, want %d/%d/%d/%d/%d; update wantSim32ScannerCount, wantSim32UngatedCount, wantSim32FeatureEligibleCount, wantSim32FeatureGatedCount, and wantSim32SyntaxProbedCount if parityCases changed intentionally",
				got.scannerCount, got.ungatedCount, got.featureEligibleCount, got.featureGatedCount, got.syntaxProbedCount,
				want.scannerCount, want.ungatedCount, want.featureEligibleCount, want.featureGatedCount, want.syntaxProbedCount,
			)
		}
		gotSim32Dist := sim32Distribution{
			scannerCount:         sim32ScannerCount,
			ungatedCount:         sim32UngatedCount,
			featureEligibleCount: sim32FeatureEligibleCount,
			featureGatedCount:    sim32FeatureGatedCount,
			syntaxProbedCount:    sim32SyntaxProbedCount,
		}
		if err := checkSim32ProbeDistribution(gotSim32Dist, wantSim32Dist); err != nil {
			t.Errorf("%v", err)
		}

		shouldRunSim32LiveBash32 := func(bin string, hasVer bool, maj, minorVer int) bool {
			return bin != "" && hasVer && maj == 3 && minorVer == 2
		}

		t.Run("sim32_features_live_drift_check", func(t *testing.T) {
			for _, tc := range []struct {
				bin    string
				hasVer bool
				maj    int
				min    int
				want   bool
			}{
				{bin: "", hasVer: false, maj: 0, min: 0, want: false},
				{bin: "", hasVer: true, maj: 3, min: 2, want: false},
				{bin: "/bin/bash", hasVer: false, maj: 3, min: 2, want: false},
				{bin: "/bin/bash", hasVer: true, maj: 3, min: 1, want: false},
				{bin: "/bin/bash", hasVer: true, maj: 3, min: 3, want: false},
				{bin: "/bin/bash", hasVer: true, maj: 5, min: 2, want: false},
				{bin: "/bin/bash", hasVer: true, maj: 5, min: 3, want: false},
				{bin: "/bin/bash", hasVer: true, maj: 3, min: 2, want: true},
			} {
				if got := shouldRunSim32LiveBash32(tc.bin, tc.hasVer, tc.maj, tc.min); got != tc.want {
					t.Fatalf("shouldRunSim32LiveBash32(%q, %v, %d, %d) = %v, want %v", tc.bin, tc.hasVer, tc.maj, tc.min, got, tc.want)
				}
			}
			if err := verifySim32FeaturesMatchLive(sim32Features, nil); err == nil {
				t.Fatal("nil evaluator error = nil, want non-nil error")
			}

			called := make(map[bashFeature]int, len(bashFeatureProbes))
			if err := verifySim32FeaturesMatchLive(sim32Features, func(feat bashFeature) (bool, error) {
				called[feat]++
				val, ok := sim32Features[feat]
				if !ok {
					return false, fmt.Errorf("unexpected feature %q", feat)
				}
				return val, nil
			}); err != nil {
				t.Fatalf("matching evaluator unexpectedly failed: %v", err)
			}
			if len(called) != len(bashFeatureProbes) {
				t.Fatalf("verifySim32FeaturesMatchLive evaluated %d features, want %d", len(called), len(bashFeatureProbes))
			}
			for feat := range bashFeatureProbes {
				if called[feat] != 1 {
					t.Fatalf("verifySim32FeaturesMatchLive evaluated %s %d times, want 1", feat, called[feat])
				}
			}

			if err := checkSim32ProbeDistribution(wantSim32Dist, wantSim32Dist); err != nil {
				t.Fatalf("matching distribution unexpectedly failed: %v", err)
			}
			perturbedDist := wantSim32Dist
			perturbedDist.scannerCount++
			distErr := checkSim32ProbeDistribution(perturbedDist, wantSim32Dist)
			if distErr == nil {
				t.Fatal("perturbed distribution error = nil, want non-nil error")
			}
			for _, wantName := range []string{
				"wantSim32ScannerCount",
				"wantSim32UngatedCount",
				"wantSim32FeatureEligibleCount",
				"wantSim32FeatureGatedCount",
				"wantSim32SyntaxProbedCount",
			} {
				if !strings.Contains(distErr.Error(), wantName) {
					t.Fatalf("distribution mismatch error %q missing guidance constant %s", distErr.Error(), wantName)
				}
			}

			flipped := maps.Clone(sim32Features)
			flipped[bashFeatProcSubstHeredoc] = !flipped[bashFeatProcSubstHeredoc]
			if err := verifySim32FeaturesMatchLive(flipped, func(feat bashFeature) (bool, error) {
				return sim32Features[feat], nil
			}); err == nil || !strings.Contains(err.Error(), string(bashFeatProcSubstHeredoc)) || !strings.Contains(err.Error(), "sim=") {
				t.Fatalf("flipped %s error = %v, want mismatch error naming %s", bashFeatProcSubstHeredoc, err, bashFeatProcSubstHeredoc)
			}

			missing := maps.Clone(sim32Features)
			delete(missing, bashFeatCoproc)
			if err := verifySim32FeaturesMatchLive(missing, func(feat bashFeature) (bool, error) {
				return sim32Features[feat], nil
			}); err == nil || !strings.Contains(err.Error(), string(bashFeatCoproc)) || !strings.Contains(err.Error(), "missing") {
				t.Fatalf("missing key error = %v, want missing error naming %s", err, bashFeatCoproc)
			}

			extra := maps.Clone(sim32Features)
			extra[bashFeature("bogus_feat")] = true
			if err := verifySim32FeaturesMatchLive(extra, func(feat bashFeature) (bool, error) {
				return sim32Features[feat], nil
			}); err == nil || !strings.Contains(err.Error(), "bogus_feat") {
				t.Fatalf("extra key error = %v, want error naming bogus_feat", err)
			}

			sentinelErr := errors.New("probe launch failed")
			if err := verifySim32FeaturesMatchLive(sim32Features, func(feat bashFeature) (bool, error) {
				if feat == bashFeatCoproc {
					return false, sentinelErr
				}
				return sim32Features[feat], nil
			}); !errors.Is(err, sentinelErr) {
				t.Fatalf("evaluator error = %v, want errors.Is(_, %v)", err, sentinelErr)
			}
		})

		var liveSkipped int
		for _, tc := range parityCases {
			t.Run(tc.name, func(t *testing.T) {
				if tc.checkDisables {
					if got := stepDisablesErrexit(tc.script); got != tc.wantDisable {
						t.Fatalf("stepDisablesErrexit(%q) = %v, want %v", tc.script, got, tc.wantDisable)
					}
				}
				if tc.wantBashOK {
					if _, err := activeBashCodeLinesChecked(tc.script); err != nil {
						t.Fatalf("activeBashCodeLinesChecked(%q) unexpected error: %v", tc.script, err)
					}
				}
				t.Run("live_bash", func(t *testing.T) {
					if reason, skip := liveBashUnavailableSkipReason(runtime.GOOS, "live bash execution", bashBin, bashLookErr); skip {
						t.Skip(reason)
					}
					for _, feat := range tc.reqBashFeatures {
						ok, err := bashSupportsFeature(feat)
						if err != nil {
							t.Fatalf("bash feature probe %s failed: %v", feat, err)
						}
						if !ok {
							liveSkipped++
							t.Skipf("skipping live bash assertion on %s (%d.%d): unsupported feature %s", bashBin, bashMajor, bashMinor, feat)
						}
					}
					for _, syn := range tc.reqBashSyntax {
						ok, err := bashSupportsSyntax(syn)
						if err != nil {
							t.Fatalf("bash syntax probe %q failed: %v", syn, err)
						}
						if !ok {
							liveSkipped++
							t.Skipf("skipping live bash assertion on %s (%d.%d): unsupported syntax probe %q", bashBin, bashMajor, bashMinor, syn)
						}
					}
					runCtx, runCancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer runCancel()
					out, runErr := newCleanBashCmd(runCtx, bashBin, "--noprofile", "--norc", "-e", "-c", tc.script).CombinedOutput()
					if tc.wantBashOK {
						if runErr != nil {
							t.Fatalf("bash failed unexpectedly: %v\n%s", runErr, out)
						}
						if got := string(out); got != tc.wantOut {
							t.Fatalf("bash output = %q, want %q", got, tc.wantOut)
						}
					} else {
						verifyBashNegativeExit(runCtx, t, "bash -e parity script", runErr, out)
					}
				})
			})
		}
		t.Run("bash_probe_ErrWaitDelay_and_negative_signal_exit_guards", func(t *testing.T) {
			for _, syntaxOnly := range []bool{false, true} {
				kind := "runtime"
				if syntaxOnly {
					kind = "syntax"
				}
				ok, err := classifyBashProbeError(context.Background(), kind, "/bin/bash", exec.ErrWaitDelay, []byte("trailing output"))
				if ok || !errors.Is(err, exec.ErrWaitDelay) {
					t.Fatalf("classifyBashProbeError(%s, ErrWaitDelay) = (%v, %v), want (false, ErrWaitDelay)", kind, ok, err)
				}
				if !strings.Contains(err.Error(), "exited while a background process held stdout/stderr pipes open") ||
					!strings.Contains(err.Error(), "exec.ErrWaitDelay") ||
					strings.Contains(err.Error(), "launch bash") {
					t.Fatalf("classifyBashProbeError(%s, ErrWaitDelay) = %q, want WaitDelay diagnostic aligned with failIfBoundedCommandTimedOut", kind, err.Error())
				}
			}
			t.Run("posix_waitdelay_shim", func(t *testing.T) {
				if runtime.GOOS == "windows" {
					t.Skip("POSIX shell shim and symlink ErrWaitDelay checks require a non-Windows host")
				}
				exe, err := os.Executable()
				if err != nil {
					t.Fatalf("os.Executable: %v", err)
				}
				advTmp := filepath.Join(t.TempDir(), "tmp$dollar `echo pwned` 'q' space")
				if err := os.MkdirAll(advTmp, 0o755); err != nil {
					t.Fatal(err)
				}
				advExe := filepath.Join(advTmp, "repocheck$bin `echo pwned` 'q' space.exe")
				if err := os.Symlink(exe, advExe); err != nil {
					t.Fatal(err)
				}
				for _, tc := range []struct {
					name       string
					dir        string
					helperExe  string
					syntaxOnly bool
				}{
					{name: "standard_runtime", dir: t.TempDir(), helperExe: exe, syntaxOnly: false},
					{name: "standard_syntax", dir: t.TempDir(), helperExe: exe, syntaxOnly: true},
					{name: "adversarial_tmpdir_runtime", dir: filepath.Join(advTmp, "runtime"), helperExe: advExe, syntaxOnly: false},
					{name: "adversarial_tmpdir_syntax", dir: filepath.Join(advTmp, "syntax"), helperExe: advExe, syntaxOnly: true},
				} {
					if err := os.MkdirAll(tc.dir, 0o755); err != nil {
						t.Fatal(err)
					}
					pidFile := filepath.Join(tc.dir, "bash_probe_waitdelay.pid")
					cleanupRecordedPID(t, pidFile)
					shim := filepath.Join(tc.dir, "bash")
					shimBody := buildBoundedHelperShimBody("spawner_holding_pipe", pidFile, tc.helperExe, true)
					if err := os.WriteFile(shim, []byte(shimBody), 0o700); err != nil {
						t.Fatal(err)
					}
					ok, probeErr := runBashProbeWithTimeouts(shim, tc.syntaxOnly, ":", 10*time.Second, 100*time.Millisecond)
					if ok || !errors.Is(probeErr, exec.ErrWaitDelay) {
						t.Fatalf("%s: runBashProbeWithTimeouts(syntaxOnly=%v) = (%v, %v), want (false, ErrWaitDelay)", tc.name, tc.syntaxOnly, ok, probeErr)
					}
					if !strings.Contains(probeErr.Error(), "exited while a background process held stdout/stderr pipes open") ||
						!strings.Contains(probeErr.Error(), "exec.ErrWaitDelay") {
						t.Fatalf("%s: runBashProbeWithTimeouts(syntaxOnly=%v) err = %q, want WaitDelay diagnostic", tc.name, tc.syntaxOnly, probeErr.Error())
					}
				}
			})
			t.Run("live_bash_signal_and_exit", func(t *testing.T) {
				if reason, skip := liveBashUnavailableSkipReason(runtime.GOOS, "live bash signal/exit checks", bashBin, bashLookErr); skip {
					t.Skip(reason)
				}
				sigCtx, sigCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer sigCancel()
				sigOut, sigErr := newCleanBashCmd(sigCtx, bashBin, "--noprofile", "--norc", "-c", "kill -TERM $$").CombinedOutput()
				fatalled, msg := runWithFatalCapture(t, func(tb testing.TB) {
					verifyBashNegativeExit(sigCtx, tb, "bash -e parity script", sigErr, sigOut)
				})
				if !fatalled || !strings.Contains(msg, "not signal termination") || !strings.Contains(msg, "exit=-1") {
					t.Fatalf("signal-terminated shell fatalled=%v msg=%q, want loud rejection of exit=-1", fatalled, msg)
				}

				exitCtx, exitCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer exitCancel()
				exitOut, exitErr := newCleanBashCmd(exitCtx, bashBin, "--noprofile", "--norc", "-c", "exit 2").CombinedOutput()
				fatalledExit, msgExit := runWithFatalCapture(t, func(tb testing.TB) {
					verifyBashNegativeExit(exitCtx, tb, "bash -e parity script", exitErr, exitOut)
				})
				if fatalledExit {
					t.Fatalf("positive non-zero exit unexpectedly triggered Fatalf: %s", msgExit)
				}
			})
		})
		t.Run("sim32_features_live_bash32_match", func(t *testing.T) {
			if !shouldRunSim32LiveBash32(bashBin, bashHasVer, bashMajor, bashMinor) {
				t.Skipf("skipping live Bash 3.2 drift check: bash %q (%d.%d, hasVer=%v) is not stock Bash 3.2", bashBin, bashMajor, bashMinor, bashHasVer)
			}
			if err := verifySim32FeaturesMatchLive(sim32Features, bashSupportsFeature); err != nil {
				t.Fatalf("bash %s (%d.%d) live capability mismatch against sim32Features: %v", bashBin, bashMajor, bashMinor, err)
			}
		})
		if bashBin != "" && bashVersionAtLeastPair(bashMajor, bashMinor, 5, 3, bashHasVer) {
			for feat := range bashFeatureProbes {
				ok, err := bashSupportsFeature(feat)
				if err != nil {
					t.Fatalf("bash %s (%d.%d) >= 5.3 feature probe %s errored: %v", bashBin, bashMajor, bashMinor, feat, err)
				}
				if !ok {
					t.Fatalf("bash %s (%d.%d) >= 5.3 unexpectedly failed feature probe %s", bashBin, bashMajor, bashMinor, feat)
				}
			}
			if liveSkipped != 0 {
				t.Fatalf("bash %s (%d.%d) >= 5.3 skipped %d live parity cases, want 0", bashBin, bashMajor, bashMinor, liveSkipped)
			}
		}
	})
}

func TestLiveBashUnavailableSkipReason(t *testing.T) {
	t.Parallel()
	lookErr := &exec.Error{Name: "bash", Err: exec.ErrNotFound}

	for _, tc := range []struct {
		name        string
		goos        string
		action      string
		bashBin     string
		lookErr     error
		wantSkip    bool
		wantSubstrs []string
		forbidSub   []string
	}{
		{
			name:        "windows_unsupported_os",
			goos:        "windows",
			action:      "live bash probe checks",
			wantSkip:    true,
			wantSubstrs: []string{"skipping live bash probe checks: unsupported OS (windows)"},
			forbidSub:   []string{"PATH", "bash not found", "bash unavailable"},
		},
		{
			name:        "windows_skips_even_with_bash_bin",
			goos:        "windows",
			action:      "live bash execution",
			bashBin:     `C:\Program Files\Git\bin\bash.exe`,
			wantSkip:    true,
			wantSubstrs: []string{"skipping live bash execution: unsupported OS (windows)"},
			forbidSub:   []string{"PATH", "bash not found", "bash unavailable"},
		},
		{
			name:        "linux_missing_bash_with_err",
			goos:        "linux",
			action:      "live bash execution",
			lookErr:     lookErr,
			wantSkip:    true,
			wantSubstrs: []string{"skipping live bash execution", "bash not found in PATH", lookErr.Error()},
			forbidSub:   []string{"unsupported OS"},
		},
		{
			name:        "freebsd_missing_bash_with_err",
			goos:        "freebsd",
			action:      "live bash signal/exit checks",
			lookErr:     lookErr,
			wantSkip:    true,
			wantSubstrs: []string{"skipping live bash signal/exit checks", "bash not found in PATH", lookErr.Error()},
			forbidSub:   []string{"unsupported OS"},
		},
		{
			name:        "darwin_missing_bash_nil_err",
			goos:        "darwin",
			action:      "live bash probe checks",
			wantSkip:    true,
			wantSubstrs: []string{"skipping live bash probe checks", "bash not found in PATH"},
			forbidSub:   []string{"unsupported OS"},
		},
		{
			name:     "unix_bash_available",
			goos:     "linux",
			action:   "live bash execution",
			bashBin:  "/bin/bash",
			wantSkip: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, skip := liveBashUnavailableSkipReason(tc.goos, tc.action, tc.bashBin, tc.lookErr)
			if skip != tc.wantSkip {
				t.Fatalf("liveBashUnavailableSkipReason(%q, %q, %q, %v) skip = %v (reason=%q), want %v",
					tc.goos, tc.action, tc.bashBin, tc.lookErr, skip, got, tc.wantSkip)
			}
			if !tc.wantSkip {
				if got != "" {
					t.Fatalf("expected empty skip reason when skip=false, got %q", got)
				}
				return
			}
			for _, sub := range tc.wantSubstrs {
				if !strings.Contains(got, sub) {
					t.Errorf("skip reason %q missing expected substring %q", got, sub)
				}
			}
			for _, bad := range tc.forbidSub {
				if strings.Contains(got, bad) {
					t.Errorf("skip reason %q must not contain %q", got, bad)
				}
			}
		})
	}
}

func BenchmarkSplitBashStatementsMultilineCmdSubst(b *testing.B) {
	for _, n := range []int{256, 1024, 4096} {
		src := strings.Repeat("echo \"${VAR:-$(printf item)}\"\n", n)
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				stmts, _ := splitBashStatementsForErrexitDepth(src, 0, bashParamScanOpts{allowSingleInDouble: true})
				if len(stmts) != 2*n {
					b.Fatalf("len(stmts) = %d, want %d", len(stmts), 2*n)
				}
			}
		})
	}
}

func BenchmarkScanBashCmdSubstWithCache(b *testing.B) {
	unit := "x=$(\n  echo 1\n)\n"
	const nOffsets = 1024
	src := strings.Repeat(unit, nOffsets)
	b.ReportAllocs()
	for b.Loop() {
		var cache *bashLineIndex
		for i := range nOffsets {
			if _, _, ok := scanBashCmdSubstWithCache(src, &cache, i*len(unit)+2, true, nil); !ok {
				b.Fatalf("offset %d failed", i)
			}
		}
	}
}

func BenchmarkScanBashDoubleParenWithCache(b *testing.B) {
	unit := "(( echo ok )\n"
	const nOffsets = 1024
	src := strings.Repeat(unit, nOffsets)
	b.ReportAllocs()
	for b.Loop() {
		var cache *bashLineIndex
		for i := range nOffsets {
			_, _, _, _ = scanBashDoubleParenWithCache(src, &cache, i*len(unit), false, true, nil)
		}
	}
}
