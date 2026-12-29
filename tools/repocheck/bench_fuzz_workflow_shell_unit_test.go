// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func TestBenchFuzzWorkflowShellHelpers(t *testing.T) {
	t.Run("isActiveSetPipefailCommand", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want bool
		}{
			{cmd: "set -o pipefail", want: true},
			{cmd: "set -euo pipefail", want: true},
			{cmd: "set -ou pipefail", want: true},
			{cmd: "set -o errexit -o pipefail", want: true},
			{cmd: "set -o pipefail # inline comment", want: true},
			{cmd: "set -o pipefail\t# tab comment", want: true},
			{cmd: "set -o pipefail\t# foo; bar", want: true},
			{cmd: "set -o pipefail -- arg", want: true},
			{cmd: "# set -o pipefail", want: false},
			{cmd: "set foo -o pipefail", want: false},
			{cmd: "set eu -o pipefail", want: false},
			{cmd: "set -o -o pipefail", want: false},
			{cmd: "set -oo pipefail", want: false},
			{cmd: "set -o pipefail &", want: false},
			{cmd: "(set -o pipefail)", want: false},
			{cmd: "set -o pipefail; echo ok", want: false},
			{cmd: "set -o pipefail +o pipefail", want: false},
			{cmd: `set -o "pipefail"`, want: false},
			{cmd: "set -- -o pipefail", want: false},
			{cmd: "set - -o pipefail", want: false},
			{cmd: "set -o errexit foo -o pipefail", want: false},
			{cmd: "set --unknown -o pipefail", want: false},
			{cmd: "set -e", want: false},
			{cmd: `set -o pipefail [ " # " ] &`, want: false},
			{cmd: `set -o pipefail [ " # " ] | cat`, want: false},
			{cmd: `set -o pipefail [ \ # | cat`, want: false},
			{cmd: `set -o pipefail [ \># | cat`, want: false},
		}
		for _, tc := range cases {
			if got := isActiveSetPipefailCommand(tc.cmd); got != tc.want {
				t.Errorf("isActiveSetPipefailCommand(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("shellDisablePipefailRE", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want bool
		}{
			{cmd: "set +o pipefail", want: true},
			{cmd: "set +ou pipefail", want: true},
			{cmd: "set +eo pipefail", want: true},
			{cmd: "set +euo pipefail", want: true},
			{cmd: `set +o "pipefail"`, want: true},
			{cmd: "set +o 'pipefail'", want: true},
			{cmd: "set +o\tpipefail", want: true},
			{cmd: "shopt -uo pipefail", want: true},
			{cmd: "shopt -ou pipefail", want: true},
			{cmd: "shopt -u -o pipefail", want: true},
			{cmd: "shopt -o -u pipefail", want: true},
			{cmd: `shopt -uo "pipefail"`, want: true},
			{cmd: "shopt -u -o 'pipefail'", want: true},
			{cmd: "set -o pipefail; set +o pipefail", want: true},
			{cmd: "bash -c '\nset +o pipefail\n'", want: true},
			{cmd: "bash -c 'set +o pipefail\n'", want: true},
			{cmd: "set -o pipefail", want: false},
			{cmd: "set -euo pipefail", want: false},
			{cmd: "shopt -u -o histexpand; set -o pipefail", want: false},
			{cmd: `set +o "pipefail"x`, want: false},
			{cmd: `set +o "pipefail`, want: false},
			{cmd: "echo +o pipefail", want: false},
		}
		for _, tc := range cases {
			if got := shellDisablePipefailRE.MatchString(tc.cmd); got != tc.want {
				t.Errorf("shellDisablePipefailRE.MatchString(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("shellDisableErrRE", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want bool
		}{
			{cmd: "set +e", want: true},
			{cmd: "set +ue", want: true},
			{cmd: "set +o errexit", want: true},
			{cmd: "set +ou errexit", want: true},
			{cmd: `set +o "errexit"`, want: true},
			{cmd: "set +o 'errexit'", want: true},
			{cmd: "set +o\terrexit", want: true},
			{cmd: "shopt -uo errexit", want: true},
			{cmd: `shopt -u -o "errexit"`, want: true},
			{cmd: "shopt -o -u 'errexit'", want: true},
			{cmd: "bash -c '\nset +e\n'", want: true},
			{cmd: "bash -c 'set +e\n'", want: true},
			{cmd: "set -euo pipefail; echo +e", want: false},
			{cmd: "set -euo pipefail; echo +o errexit", want: false},
			{cmd: "shopt -u -o histexpand; set -o errexit", want: false},
			{cmd: `set +o "errexit"x`, want: false},
			{cmd: `set +o "errexit`, want: false},
		}
		for _, tc := range cases {
			if got := shellDisableErrRE.MatchString(tc.cmd); got != tc.want {
				t.Errorf("shellDisableErrRE.MatchString(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("benchFuzzLogicalShellCommands_pipe_backslash_continuation", func(t *testing.T) {
		cases := []struct {
			name   string
			script string
			want   []string
		}{
			{
				name:   "pipe_backslash_then_blank_line",
				script: "go test . | \\\n\ntee out.txt\n",
				want:   []string{"go test . | tee out.txt"},
			},
			{
				name:   "pipe_backslash_then_comment",
				script: "go test . | \\\n# comment\ntee out.txt\n",
				want:   []string{"go test . | tee out.txt"},
			},
			{
				name:   "pipe_stderr_backslash_then_comment",
				script: "go test . |& \\\n# comment\ntee out.txt\n",
				want:   []string{"go test . |& tee out.txt"},
			},
			{
				name:   "or_op_backslash_continues_list",
				script: "cmd1 || \\\n# comment\ncmd2\n",
				want:   []string{"cmd1 || cmd2"},
			},
			{
				name:   "and_op_backslash_continues_list",
				script: "cmd1 && \\\n# comment\ncmd2\n",
				want:   []string{"cmd1 && cmd2"},
			},
			{
				name:   "or_op_newline_continues_list",
				script: "cmd1 ||\ncmd2\n",
				want:   []string{"cmd1 || cmd2"},
			},
			{
				name:   "and_op_newline_continues_list",
				script: "cmd1 &&\ncmd2\n",
				want:   []string{"cmd1 && cmd2"},
			},
			{
				name:   "single_amp_does_not_continue",
				script: "cmd1 &\ncmd2\n",
				want:   []string{"cmd1 &", "cmd2"},
			},
			{
				name:   "escaped_and_does_not_continue",
				script: "cmd1 \\&&\ncmd2\n",
				want:   []string{"cmd1 \\&&", "cmd2"},
			},
			{name: "pipe_with_inline_comment", script: "go test . | # pipe to tee\ntee out.txt\n", want: []string{"go test . | tee out.txt"}},
			{name: "comment_ending_in_pipe_does_not_continue", script: "# trailing pipe |\nset -o pipefail\n", want: []string{"set -o pipefail"}},
			{name: "escaped_space_before_comment_does_not_continue", script: "true \\  # c\n! go test .\n", want: []string{"true \\  # c", "! go test ."}},
			{name: "even_backslashes_do_not_continue", script: "cmd \\\\\n! go test .\n", want: []string{"cmd \\\\", "! go test ."}},
			{name: "trailing_escaped_space_does_not_continue", script: "cmd \\ \n! go test .\n", want: []string{"cmd \\ ", "! go test ."}},
			{name: "escaped_pipe_does_not_continue", script: "cmd \\|\n! go test .\n", want: []string{"cmd \\|", "! go test ."}},
			{name: "escaped_pipe_with_comment_does_not_continue", script: "cmd \\| # c\n! go test .\n", want: []string{"cmd \\| # c", "! go test ."}},
			{name: "multiline_dquote_backslash_preserves_indent", script: "echo \"a \\\n  b\"\n", want: []string{"echo \"a   b\""}},
			{name: "multiline_squote_preserves_backslash_and_indent", script: "echo 'a \\\n  b'\n", want: []string{"echo 'a \\\n  b'"}},
			{
				name:   "unsafe_mode_joins_multiline_squote_wrapper",
				script: "START=\"$(date +%s)\"\ntimeout 30m bash -c '\n  echo hi\n'\n",
				want:   []string{`START="$(date +%s)"`, "timeout 30m bash -c '\n  echo hi\n'"},
			},
			{
				name:   "ambiguous_same_line_joins_multiline_squote_wrapper",
				script: "X=$(true); bash -c '\n  echo hi\n'\n",
				want:   []string{"X=$(true); bash -c '\n  echo hi\n'"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := benchFuzzLogicalShellCommands(tc.script)
				if !slices.Equal(got, tc.want) {
					t.Fatalf("benchFuzzLogicalShellCommands(%q) = %#v, want %#v", tc.script, got, tc.want)
				}
			})
		}
	})

	t.Run("benchFuzzRoutingGateCSVRedirectRE", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want bool
		}{
			{cmd: `benchstat in.txt > "` + benchFuzzRoutingGateCSVPath + `"`, want: true},
			{cmd: `benchstat in.txt 1> "` + benchFuzzRoutingGateCSVPath + `"`, want: true},
			{cmd: `benchstat in.txt 1>"` + benchFuzzRoutingGateCSVPath + `"`, want: true},
			{cmd: `benchstat in.txt >"` + benchFuzzRoutingGateCSVPath + `" # comment`, want: true},
			{cmd: `benchstat in.txt 2> "` + benchFuzzRoutingGateCSVPath + `"`, want: false},
			{cmd: `benchstat in.txt &> "` + benchFuzzRoutingGateCSVPath + `"`, want: false},
			{cmd: `benchstat in.txt >> "` + benchFuzzRoutingGateCSVPath + `"`, want: false},
			{cmd: `benchstat in.txt >| "` + benchFuzzRoutingGateCSVPath + `"`, want: false},
			{cmd: `benchstat in.txt 12> "` + benchFuzzRoutingGateCSVPath + `"`, want: false},
			{cmd: `benchstat in.txt > "${RUNNER_TEMP}/other.csv"`, want: false},
			{cmd: `benchstat in.txt > "` + benchFuzzRoutingGateCSVPath + `"x`, want: false},
		}
		for _, tc := range cases {
			if got := benchFuzzRoutingGateCSVRedirectRE.MatchString(tc.cmd); got != tc.want {
				t.Errorf("benchFuzzRoutingGateCSVRedirectRE.MatchString(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("stripShellInlineComment", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want string
		}{
			{name: "dquoted_hash_kept", in: `echo "a #"; if`, want: `echo "a #"; if`},
			{name: "squoted_hash_kept", in: `echo ' #'; while`, want: `echo ' #'; while`},
			{name: "squoted_backslash_before_comment", in: `echo 'a\' # comment`, want: `echo 'a\'`},
			{name: "dquoted_escaped_backslash_before_comment", in: `echo "a \\" # comment`, want: `echo "a \\"`},
			{name: "dquoted_escaped_quote_and_hash", in: `echo "a \" # keep" # comment`, want: `echo "a \" # keep"`},
			{name: "escaped_hash_kept", in: `echo foo \# not-comment`, want: `echo foo \# not-comment`},
			{name: "escaped_space_before_hash_kept", in: `echo foo\ # not-comment`, want: `echo foo\ # not-comment`},
			{name: "dquoted_flag_hash_kept", in: `go test -bench="Foo #" . | tee out.txt`, want: `go test -bench="Foo #" . | tee out.txt`},
			{name: "full_line_comment", in: `# full-line comment`, want: ``},
			{name: "tab_before_comment", in: "set -o pipefail\t# foo; bar", want: "set -o pipefail"},
			{name: "escaped_space_then_comment", in: `echo \  # c`, want: `echo \ `},
			{name: "cmd_subst_hash_preserved", in: `X=$(true)#; exit 0`, want: `X=$(true)#; exit 0`},
			{name: "dquoted_cmd_subst_hash_preserved", in: `X="$(echo " # ")"; exit 0`, want: `X="$(echo " # ")"; exit 0`},
			{name: "param_expansion_hash_preserved", in: `X=${Y:- #}; exit 0`, want: `X=${Y:- #}; exit 0`},
			{name: "backtick_hash_preserved", in: "X=`echo #`; exit 0", want: "X=`echo #`; exit 0"},
			{name: "semicolon_hash_stripped", in: `if true;#;then`, want: `if true;`},
			{name: "amp_hash_stripped", in: `if true &#;then`, want: `if true &`},
			{name: "or_hash_stripped", in: `if false||#;then`, want: `if false||`},
			{name: "pipe_hash_stripped", in: `if true |#;then`, want: `if true |`},
			{name: "clobber_redir_hash_preserved", in: `cmd >|#; exit 0`, want: `cmd >|#; exit 0`},
			{name: "gt_amp_redir_hash_preserved", in: `cmd >&#; exit 0`, want: `cmd >&#; exit 0`},
			{name: "lt_amp_redir_hash_preserved", in: `cmd <&#; exit 0`, want: `cmd <&#; exit 0`},
			{name: "gt_redir_hash_preserved", in: `cmd >#; exit 0`, want: `cmd >#; exit 0`},
			{name: "case_rparen_hash_preserved", in: `case x in x)#; exit 0`, want: `case x in x)#; exit 0`},
			{name: "cr_hash_preserved", in: "echo a\r#; exit 0", want: "echo a\r#; exit 0"},
			{name: "leading_cr_hash_preserved", in: "\r#; exit 0", want: "\r#; exit 0"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := stripShellInlineComment(tc.in); got != tc.want {
					t.Errorf("stripShellInlineComment(%q) = %q, want %q", tc.in, got, tc.want)
				}
			})
		}
	})

	t.Run("benchFuzzShellCommandViews", func(t *testing.T) {
		cases := []struct {
			name          string
			cmd           string
			stripComments bool
			wantDeny      string
			wantAllow     string
			wantNextStrip bool
		}{
			{
				name:          "unambiguous_inline_comment",
				cmd:           "echo ok # exit 0",
				stripComments: true,
				wantDeny:      "echo ok",
				wantAllow:     "echo ok",
				wantNextStrip: true,
			},
			{
				name:          "ambiguous_bracket_splits_views",
				cmd:           `if [ -n "$COUNT" ] #;then`,
				stripComments: true,
				wantDeny:      `if [ -n "$COUNT" ] #;then`,
				wantAllow:     `if [ -n "$COUNT" ]`,
				wantNextStrip: true,
			},
			{
				name:          "unsafe_full_line_comment_empties_allow",
				cmd:           "# modes=(routing_disabled direct)",
				stripComments: false,
				wantDeny:      "# modes=(routing_disabled direct)",
				wantAllow:     "",
				wantNextStrip: false,
			},
			{
				name:          "unsafe_metachar_hash_strips_allow",
				cmd:           "if (( COUNT ))#;then",
				stripComments: true,
				wantDeny:      "if (( COUNT ))#;then",
				wantAllow:     "if (( COUNT ))",
				wantNextStrip: false,
			},
			{
				name:          "unsafe_midword_hash_kept_in_allow",
				cmd:           `X=$(echo "#") modes=(routing_disabled direct)`,
				stripComments: true,
				wantDeny:      `X=$(echo "#") modes=(routing_disabled direct)`,
				wantAllow:     `X=$(echo "#") modes=(routing_disabled direct)`,
				wantNextStrip: false,
			},
			{
				name:          "rparen_hash_splits_views",
				cmd:           "case x in x)#;then",
				stripComments: true,
				wantDeny:      "case x in x)#;then",
				wantAllow:     "case x in x)",
				wantNextStrip: true,
			},
			{
				name:          "redir_gt_pipe_hash_splits_views",
				cmd:           "cmd >|#;then",
				stripComments: true,
				wantDeny:      "cmd >|#;then",
				wantAllow:     "cmd >|",
				wantNextStrip: true,
			},
			{
				name:          "redir_lt_amp_hash_splits_views",
				cmd:           "cmd <&#;then",
				stripComments: true,
				wantDeny:      "cmd <&#;then",
				wantAllow:     "cmd <&",
				wantNextStrip: true,
			},
			{
				name:          "leading_whitespace_full_line_comment_empties_allow",
				cmd:           "  \t# modes=(routing_disabled direct)",
				stripComments: false,
				wantDeny:      "# modes=(routing_disabled direct)",
				wantAllow:     "",
				wantNextStrip: false,
			},
			{
				name:          "cr_before_hash_not_stripped",
				cmd:           "echo a\r#; exit 0",
				stripComments: true,
				wantDeny:      "echo a\r#; exit 0",
				wantAllow:     "echo a\r#; exit 0",
				wantNextStrip: true,
			},
			{
				name:          "cr_before_hash_unsafe_not_stripped",
				cmd:           "echo a\r#; exit 0",
				stripComments: false,
				wantDeny:      "echo a\r#; exit 0",
				wantAllow:     "echo a\r#; exit 0",
				wantNextStrip: false,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				deny, allow, nextStrip := benchFuzzShellCommandViews(tc.cmd, tc.stripComments)
				if deny != tc.wantDeny || allow != tc.wantAllow || nextStrip != tc.wantNextStrip {
					t.Fatalf("benchFuzzShellCommandViews(%q, %v) = (%q, %q, %v), want (%q, %q, %v)",
						tc.cmd, tc.stripComments, deny, allow, nextStrip, tc.wantDeny, tc.wantAllow, tc.wantNextStrip)
				}
				if !strings.HasPrefix(deny, allow) {
					t.Fatalf("allowView %q is not a prefix of denyView %q", allow, deny)
				}
			})
		}
	})

	t.Run("shellCommandBangFlags_and_isBenchPipelineNegated", func(t *testing.T) {
		bangCases := []struct {
			cmd         string
			wantBang    bool
			wantComp    bool
			wantInvokes bool
		}{
			{cmd: "time -p ! cmd", wantBang: true},
			{cmd: "time -p ! ! true", wantBang: true},
			{cmd: "then ! cmd", wantBang: true},
			{cmd: "builtin . /tmp/f", wantInvokes: true},
			{cmd: "echo !", wantBang: false},
		}
		for _, tc := range bangCases {
			gotBang, gotComp, gotInvokes := shellCommandBangFlags(tc.cmd)
			if gotBang != tc.wantBang || gotComp != tc.wantComp || gotInvokes != tc.wantInvokes {
				t.Errorf("shellCommandBangFlags(%q) = (%v, %v, %v), want (%v, %v, %v)",
					tc.cmd, gotBang, gotComp, gotInvokes, tc.wantBang, tc.wantComp, tc.wantInvokes)
			}
		}
		if !isBenchPipelineNegated(`[ ! -f /tmp/skip ] # tee "${RUNNER_TEMP}/bench-head.txt"`) {
			t.Fatal("isBenchPipelineNegated must fail closed when splitter truncates before benchmark write")
		}
		if isBenchPipelineNegated(`! false && go test -bench=. | tee "${RUNNER_TEMP}/bench-head.txt"`) {
			t.Fatal("isBenchPipelineNegated falsely rejected negated prior command separated by &&")
		}
	})

	t.Run("shellCondStartRE", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want bool
		}{
			{cmd: "if false; then :; else if cmd; then :; fi; fi", want: true},
			{cmd: "if true; then if cmd; then :; fi; fi", want: true},
			{cmd: "if true;then if cmd; then :; fi; fi", want: true},
			{cmd: "{ if cmd; then :; fi; }", want: true},
			{cmd: "case x in x) if cmd; then :; fi ;; esac", want: true},
			{cmd: "time if cmd; then :; fi", want: true},
			{cmd: "for x in 1; do if cmd; then :; fi; done", want: true},
			{cmd: "bash -c '\nif cmd; then :; fi\n'", want: true},
			{cmd: "bash -c 'if cmd; then :; fi'", want: true},
			{cmd: "bash -c 'time if cmd; then :; fi'", want: true},
			{cmd: "bash -c 'time -p if cmd; then :; fi'", want: true},
			{cmd: "bash -c $'if cmd; then :; fi'", want: true},
			{cmd: "if</dev/null cmd; then :; fi", want: true},
			{cmd: "if>/dev/null cmd; then :; fi", want: true},
			{cmd: `echo "while" if`, want: false},
			{cmd: `echo "time" if`, want: false},
		}
		for _, tc := range cases {
			if got := shellCondStartRE.MatchString(tc.cmd); got != tc.want {
				t.Errorf("shellCondStartRE.MatchString(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("shellExitZeroRE", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want bool
		}{
			{cmd: "exit 0", want: true},
			{cmd: "exit 00", want: true},
			{cmd: "exit +0", want: true},
			{cmd: "exit -0", want: true},
			{cmd: "exit -- 0", want: true},
			{cmd: "exit --", want: true},
			{cmd: "exit -- +0", want: true},
			{cmd: "exit -- -0", want: true},
			{cmd: `exit "0"`, want: true},
			{cmd: "exit '00'", want: true},
			{cmd: "exit", want: true},
			{cmd: "true; exit", want: true},
			{cmd: "if true; then exit; fi", want: true},
			{cmd: "trap 'exit 0' ERR", want: true},
			{cmd: "trap 'exit +0' ERR", want: true},
			{cmd: `trap "echo done; exit 0" EXIT`, want: true},
			{cmd: "trap 'exit 00' ERR", want: true},
			// Defensive match: bash propagates rc 1 for bare trap 'exit' ERR.
			{cmd: "trap 'exit' ERR", want: true},
			{cmd: "bash -c '\nexit 0\n'", want: true},
			{cmd: "bash -c 'cmd\nexit 0'", want: true},
			{cmd: "bash -c '\nexit\n'", want: true},
			{cmd: "exit 1", want: false},
			{cmd: "exit +1", want: false},
			{cmd: "exit -- 1", want: false},
			{cmd: `exit "1"`, want: false},
			{cmd: "exit '1'", want: false},
			{cmd: `exit "$rc"`, want: false},
			{cmd: "exit 01", want: false},
			{cmd: "exit_code=1", want: false},
			{cmd: "exit_code=0", want: false},
			{cmd: "echo exit", want: false},
			{cmd: `echo "before exit"`, want: false},
			{cmd: `trap 'rm -rf "$tmp"' EXIT`, want: false},
		}
		for _, tc := range cases {
			if got := shellExitZeroRE.MatchString(tc.cmd); got != tc.want {
				t.Errorf("shellExitZeroRE.MatchString(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
		for _, tc := range []struct {
			cmd  string
			want bool
		}{
			{cmd: "exit 256", want: true},
			{cmd: "exit -256", want: true},
			{cmd: "exit -- 512", want: true},
			{cmd: "trap 'exit 256' ERR", want: true},
			{cmd: "exit 255", want: false},
			{cmd: "exit 257", want: false},
			{cmd: "exit_code=256", want: false},
		} {
			if got := hasShellExitZero(tc.cmd); got != tc.want {
				t.Errorf("hasShellExitZero(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
	})

	t.Run("blankQuotedShellSpans", func(t *testing.T) {
		cases := []struct {
			in      string
			wantEnd bool
		}{
			{in: `if echo "x; then "`, wantEnd: false},
			{in: `if echo "x\"; then "`, wantEnd: false},
			{in: `if echo 'x; then '`, wantEnd: false},
			{in: `if echo 'x; then '; then`, wantEnd: true},
			{in: `if echo $'x\'; then '`, wantEnd: false},
			{in: `if echo $'x\'y'; then`, wantEnd: true},
			{in: `if [ -n "$(echo "x; then ")" ]`, wantEnd: false},
			{in: `if echo $(echo "x; then ")`, wantEnd: false},
			{in: `if echo $(echo 1); then`, wantEnd: true},
			{in: `if echo $(unclosed; then`, wantEnd: false},
			{in: `if echo "$(unclosed; then`, wantEnd: false},
			{in: `if echo "$(unclosed "; then`, wantEnd: false},
			{in: "if echo `echo \"x; then \"`", wantEnd: false},
			{in: "if echo `echo 1`; then", wantEnd: true},
			{in: "if echo \"`echo \\\"x; then \\\"`\"", wantEnd: false},
			{in: "if echo \"`echo \"x; then \"`\"", wantEnd: false},
			{in: "if echo \"`echo 1`\"; then", wantEnd: true},
			{in: "if echo `unclosed; then", wantEnd: false},
			{in: "if echo \"`unclosed; then", wantEnd: false},
			{in: "if echo \"`unclosed \"; then", wantEnd: false},
			{in: `if echo "${COUNT:-"; then "}"`, wantEnd: false},
			{in: `if echo "${COUNT:-"; then "}"; then`, wantEnd: true},
			{in: `if echo ${COUNT:-; then }`, wantEnd: false},
			{in: `if echo ${COUNT:-; do }`, wantEnd: false},
			{in: `if echo ${COUNT:-${OTHER:-; then }}`, wantEnd: false},
			{in: `if echo ${COUNT:-${OTHER:-x}; then }`, wantEnd: false},
			{in: `if echo "${COUNT:-${OTHER:-x}"; then "}"`, wantEnd: false},
			{in: `if echo ${COUNT:-'}' ; then }`, wantEnd: false},
			{in: `if echo "${COUNT:-'}'; then }"`, wantEnd: false},
			{in: `if echo ${COUNT:-$'\'}'; then }`, wantEnd: false},
			{in: `if echo ${COUNT:-$'a\'}; then '}`, wantEnd: false},
			{in: `if echo "${COUNT:-$(echo "}; then ")}"`, wantEnd: false},
			{in: `if echo ${COUNT:-"$(echo "}")"; then }`, wantEnd: false},
			{in: "if echo \"${COUNT:-`echo \"}; then \"`}\"", wantEnd: false},
			{in: "if echo ${COUNT:-\"`echo \"}\"`\"; then }", wantEnd: false},
			{in: `if echo ${COUNT:-"${OTHER:-x}"; then }`, wantEnd: false},
			{in: `if echo "${unclosed "; then`, wantEnd: false},
			{in: `if echo ${unclosed; then`, wantEnd: false},
			{in: `if true \; then`, wantEnd: false},
			{in: `if echo "unclosed; then`, wantEnd: false},
			{in: `if [ -n "$(echo 1)" ]; then`, wantEnd: true},
			{in: `if [ "${{ github.event_name }}" = "pull_request" ]; then`, wantEnd: true},
		}
		for _, tc := range cases {
			got := blankQuotedShellSpans(tc.in)
			if len(got) != len(tc.in) {
				t.Errorf("blankQuotedShellSpans(%q) changed length from %d to %d", tc.in, len(tc.in), len(got))
			}
			if matched := shellCondEndRE.MatchString(got); matched != tc.wantEnd {
				t.Errorf("shellCondEndRE.MatchString(blankQuotedShellSpans(%q)) = %v, want %v (blanked=%q)", tc.in, matched, tc.wantEnd, got)
			}
		}
	})

	t.Run("hasRawBackgroundAmpersand_and_exactWrite", func(t *testing.T) {
		bgCases := []struct {
			cmd  string
			want bool
		}{
			{cmd: `go test . | tee "${RUNNER_TEMP}/bench-head.txt" &`, want: true},
			{cmd: `go test . | tee "${RUNNER_TEMP}/bench-head.txt" & wait`, want: true},
			{cmd: `go test . |& tee "${RUNNER_TEMP}/bench-head.txt"`, want: false},
			{cmd: `go test . 2>&1 | tee "${RUNNER_TEMP}/bench-head.txt"`, want: false},
			{cmd: `go test . <&0 &> /dev/null`, want: false},
			{cmd: `false && go test .`, want: false},
		}
		for _, tc := range bgCases {
			if got := hasRawBackgroundAmpersand(tc.cmd); got != tc.want {
				t.Errorf("hasRawBackgroundAmpersand(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
		writeCases := []struct {
			cmd  string
			want bool
		}{
			{cmd: `go test . | tee "${RUNNER_TEMP}/bench-head.txt"`, want: true},
			{cmd: `go test . |tee "${RUNNER_TEMP}/bench-head.txt"`, want: true},
			{cmd: `go test . > "${RUNNER_TEMP}/bench-head.txt"`, want: true},
			{cmd: `go test . 1> "${RUNNER_TEMP}/bench-head.txt"`, want: true},
			{cmd: `go test . | tee "${RUNNER_TEMP}/bench-head.txt"x`, want: false},
			{cmd: `go test . | tee "${RUNNER_TEMP}/bench-head.txt"'x'`, want: false},
			{cmd: `go test . | tee "${RUNNER_TEMP}/bench-head.txt""x"`, want: false},
			{cmd: `go test . > "${RUNNER_TEMP}/bench-head.txt"x`, want: false},
			{cmd: `go test . 2> "${RUNNER_TEMP}/bench-head.txt"`, want: false},
			{cmd: `go test . >> "${RUNNER_TEMP}/bench-head.txt"`, want: false},
			{cmd: `go test . | mytee "${RUNNER_TEMP}/bench-head.txt"`, want: false},
			{cmd: `bash -c 'go test . | tee "${RUNNER_TEMP}/bench-head.txt" #'`, want: false},
			{cmd: `echo 'go test . | tee "${RUNNER_TEMP}/bench-head.txt"'`, want: false},
		}
		for _, tc := range writeCases {
			if got := runBenchStepExactWriteIndex(tc.cmd) >= 0; got != tc.want {
				t.Errorf("runBenchStepExactWriteIndex(%q) >= 0 = %v, want %v", tc.cmd, got, tc.want)
			}
		}
		if hasRawTrailingShellPipe("cmd >&&") || hasRawTrailingShellPipe("cmd <&&") {
			t.Fatal("hasRawTrailingShellPipe must reject >&& and <&&")
		}
		if !hasRawTrailingShellPipe("cmd &&") || !hasRawTrailingShellPipe("cmd ||") {
			t.Fatal("hasRawTrailingShellPipe must accept trailing && and ||")
		}
		if !isTrailingShellPipe("(true) || # c") || !isTrailingShellPipe("$(true) && # c") {
			t.Fatal("isTrailingShellPipe must continue trailing ||/&& before inline comment on bail() lines")
		}
		if hasShellHeredoc("bash -c 'true' $((1 << 2))") || !hasShellHeredoc("bash -s <<EOF") {
			t.Fatal("hasShellHeredoc must ignore $((1 << 2)) and detect <<EOF")
		}
		if inS, inD := shellLineOpenQuoteState("# don't open quote"); inS || inD {
			t.Fatalf("shellLineOpenQuoteState on comment = (%v, %v), want (false, false)", inS, inD)
		}
		if runBenchStepExactWriteIndex(`go test . | tee "${RUNNER_TEMP}/bench-head.txt"#suffix`) >= 0 ||
			runBenchStepExactWriteIndex(`go test . | tee "${RUNNER_TEMP}/bench-head.txt" # comment`) < 0 ||
			benchFuzzRoutingGateCSVRedirectRE.MatchString(`benchstat in.txt > "`+benchFuzzRoutingGateCSVPath+`"#suffix`) {
			t.Fatal("write target regexes must reject attached #suffix and accept spaced # comment")
		}
		for _, tc := range []struct {
			cmd  string
			want bool
		}{
			{`awk '{ exit 0 }' file`, false},
			{`awk 'BEGIN { exit }' file`, false},
			{`gawk -v x=1 "BEGIN { exit 256 }" file`, false},
			{`val="$(awk '{ exit 0 }' file)"`, false},
			{`awk '{ print }' file; exit 0`, true},
			{`awk '{ print }' file; eval 'exit 0'`, true},
			{`awk '{ print }' file && exit 0`, true},
			{`awk '{ print }' "$(exit 0)"`, true},
			{`awk '{ print }' $(trap 'exit 0' ERR)`, true},
			{`awk $'BEGIN { exit 0 }'`, true},
			{`awk '{ print }' #; exit 0`, true},
			{`awk '{ exit 0 }`, true},
		} {
			if got := hasShellExitZero(tc.cmd); got != tc.want {
				t.Errorf("hasShellExitZero(%q) = %v, want %v", tc.cmd, got, tc.want)
			}
		}
		if got := blankBalancedShellCmdSubst(`mode="$(if true; then echo a; fi)"`); shellCondStartRE.MatchString(got) {
			t.Errorf("blankBalancedShellCmdSubst leaked inner if: %q", got)
		}
		if got := blankBalancedShellCmdSubst(`mode="$(if true # )`); !shellCondStartRE.MatchString(got) {
			t.Errorf("blankBalancedShellCmdSubst must fail closed on unquoted # ): %q", got)
		}
		cmds, _ := benchFuzzLogicalShellCommandsWithUnsafe("X=$(true)\ngo test . | # comment\n  tee -a out\necho after\n")
		if len(cmds) != 4 || cmds[1] != "# comment" || cmds[2] != "go test . | tee -a out" || cmds[3] != "echo after" {
			t.Fatalf("trailing pipe inline comment commands = %#v", cmds)
		}
		qCmds, _ := benchFuzzLogicalShellCommandsWithUnsafe("X=$(true)\necho \"a #b\" | # c\n  tee -a out\necho after\n")
		if len(qCmds) != 4 || qCmds[1] != "# c" || qCmds[2] != `echo "a #b" | tee -a out` || qCmds[3] != "echo after" {
			t.Fatalf("quoted # before pipe comment commands = %#v", qCmds)
		}
		hCmds, _ := benchFuzzLogicalShellCommandsWithUnsafe("cat <<'EOF'\ndon't open quote\nEOF\necho ok\n")
		if len(hCmds) != 3 || hCmds[1] != "don't open quote" || hCmds[2] != "echo ok" {
			t.Fatalf("heredoc apostrophe commands = %#v", hCmds)
		}
		if specs := parseShellHeredocDelimiters("(( x = 1 ))#note <<EOF"); len(specs) != 0 {
			t.Fatalf("'#' after '))' starts a comment; specs = %#v", specs)
		}
		if specs := parseShellHeredocDelimiters("x=$[1]#c <<EOF"); len(specs) != 1 || specs[0].delimiter != "EOF" {
			t.Fatalf("'#' after '$[...]' stays in word; specs = %#v", specs)
		}
	})

	t.Run("yamlMutateFirstSetPipefailLineChecked_preserves_leading_comments_and_continuations", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want string
		}{
			{
				name: "leading_comment_and_blank_line",
				in:   "# Leading header comment\n\nset -o pipefail\nCOUNT=1\ngo test .\n",
				want: "# Leading header comment\n\nset -e\nCOUNT=1\ngo test .\n",
			},
			{
				name: "leading_comment_and_backslash_continued_pipefail",
				in:   "# Header\nset -o \\\n  pipefail\nCOUNT=1\n",
				want: "# Header\nset -e\nCOUNT=1\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				step := &yaml.Node{
					Kind: yaml.MappingNode,
					Content: []*yaml.Node{
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: "run"},
						{Kind: yaml.ScalarNode, Tag: "!!str", Value: tc.in},
					},
				}
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return "set -e\n" + rest
				})
				got := yamlMustMapValue(t, step, "run").Value
				if got != tc.want {
					t.Fatalf("yamlMutateFirstSetPipefailLineChecked got %q, want %q", got, tc.want)
				}
			})
		}
	})

	t.Run("followup_mutation_helpers", func(t *testing.T) {
		mkStep := func(run string) *yaml.Node {
			return &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "run"},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: run},
			}}
		}
		step := mkStep(`benchstat in.txt > "` + benchFuzzRoutingGateCSVPath + `"`)
		for _, want := range []string{`benchstat in.txt 1> "` + benchFuzzRoutingGateCSVPath + `"`, `benchstat in.txt > "` + benchFuzzRoutingGateCSVPath + `"`} {
			yamlReplaceBenchstatCSVRedirectChecked(t, step, "toggle", "")
			if got := yamlMustMapValue(t, step, "run").Value; got != want {
				t.Fatalf("toggle redirect = %q, want %q", got, want)
			}
		}
		for _, bad := range []string{"0>", "2>", "12>", ">>", ">|", "&>", "&>>", "1>>", "1>|"} {
			if benchFuzzCSVRedirectTokenRE.MatchString(`benchstat in.txt ` + bad + ` "` + benchFuzzRoutingGateCSVPath + `"`) {
				t.Errorf("redirect token regex matched %q", bad)
			}
		}
		if got := backgroundShellCommandLine("set -euo pipefail # keep"); got != "set -euo pipefail & # keep" || isActiveSetPipefailCommand(got) {
			t.Fatalf("backgroundShellCommandLine with comment = %q", got)
		}
		if got := backgroundShellCommandLine(`echo \  # c`); got != `echo \  & # c` {
			t.Fatalf("backgroundShellCommandLine escaped space = %q", got)
		}
		benchStep := mkStep("set -o pipefail\ngo test -run='^$' -bench=. |\n  tee \"${RUNNER_TEMP}/bench-head.txt\" # note\n")
		yamlWrapRunBenchCommandChecked(t, benchStep, "if ", "; then :; fi")
		if got := yamlMustMapValue(t, benchStep, "run").Value; !strings.Contains(got, "if go test -run='^$' -bench=. |\n  tee \"${RUNNER_TEMP}/bench-head.txt\"; then :; fi") {
			t.Fatalf("wrapped command = %q", got)
		}
	})
}

func TestBenchFuzzPR757ReviewFollowUps(t *testing.T) {
	t.Parallel()

	const benchLine = `go test ./internal/bigquery -bench=. | tee "${RUNNER_TEMP}/bench-head.txt"`
	mkStep := func(run string) ciWorkflowStep {
		return ciWorkflowStep{Name: "Run benchmarks", Run: run}
	}

	t.Run("p1_phantom_heredoc_and_delimiter_rejections", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "multiline_arith_shift_exit_zero",
				run:     "set -o pipefail\n((\n  x = 1 << 2\n))\nexit 0\n2\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "multiline_arith_shift_disable_pipefail",
				run:     "set -o pipefail\n((\n  x = 1 << true\n))\nset +o pipefail\ntrue\n" + benchLine + "\n",
				wantErr: "must not disable pipefail",
			},
			{
				name:    "multiline_arith_shift_backslash_bench_or_true",
				run:     "set -o pipefail\n((\n  x = 1 << 2\n))\n" + benchLine + " \\\n  || true\n2\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "multiline_dollar_arith_shift_exit_zero",
				run:     "set -o pipefail\nx=$((\n  1 << 2\n))\nexit 0\n2\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "for_multiline_arith_shift_exit_zero",
				run:     "set -o pipefail\nfor ((\n  i = 1 << 2; i < 5; i++\n)); do :; done\nexit 0\n2\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "array_subscript_shift_exit_zero",
				run:     "set -o pipefail\na[1<<2]=x\nexit 0\n2]=x\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "heredoc_hash_in_delimiter_exit_zero",
				run:     "set -o pipefail\ncat <<E#F >/dev/null\nbody\nE#F\nexit 0\nE\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "heredoc_ansi_c_delimiter_exit_zero",
				run:     "set -o pipefail\ncat <<$'EOF' >/dev/null\nbody\nEOF\nexit 0\n$EOF\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "heredoc_dquote_backslash_delimiter_exit_zero",
				run:     "set -o pipefail\ncat <<\"E\\OF\" >/dev/null\nbody\nE\\OF\nexit 0\nEOF\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "heredoc_dollar_dquote_delimiter_backslash_bench_or_true",
				run:     "set -o pipefail\ncat <<$\"EOF\" >/dev/null\nbody\nEOF\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "multiline_bracket_arith_shift_or_true",
				run:     "set -o pipefail\nx=$[\n  1 << 2\n]\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "multiline_bracket_arith_shift_and_true",
				run:     "set -o pipefail\nx=$[\n  1 << 2\n]\n" + benchLine + " \\\n  && true\necho done\n",
				wantErr: "must not chain benchmark command with &&",
			},
			{
				name:    "multiline_bracket_arith_shift_background",
				run:     "set -o pipefail\nx=$[\n  1 << 2\n]\n" + benchLine + " \\\n  &\n",
				wantErr: "must not run benchmark command in background with &",
			},
			{
				name:    "multiline_bracket_arith_shift_terminated_or_true",
				run:     "set -o pipefail\nx=$[\n  1 << true\n]\n" + benchLine + " \\\n  || true\ntrue\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "echo_multiline_bracket_arith_shift_or_true",
				run:     "set -o pipefail\necho $[ 1\n<< 2 ]\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "multiline_param_expansion_shift_or_true",
				run:     "set -o pipefail\nx=${y:-\n<<2}\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "multiline_quoted_shift_inside_cmd_subst_usage_or_true",
				run:     "set -o pipefail\nUSAGE=$(printf '%s\\n' 'usage:\n  tool << input\n')\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "multiline_quoted_shift_inside_cmd_subst_terminated_or_true",
				run:     "set -o pipefail\nx=$(echo '\n<<2\n')\n" + benchLine + " \\\n  || true\n2\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "compound_array_subscript_shift_or_true",
				run:     "set -o pipefail\nx=( [1<<2]=a )\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "compound_array_subscript_compact_or_true",
				run:     "set -o pipefail\nx=([1<<2]=a)\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "compound_array_subscript_declare_a_or_true",
				run:     "set -o pipefail\ndeclare -a x=( [1<<2]=a )\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "compound_array_subscript_append_or_true",
				run:     "set -o pipefail\nx+=( [1<<2]=a )\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "compound_array_subscript_assoc_or_true",
				run:     "set -o pipefail\ndeclare -A m=( [a<<b]=1 )\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "compound_array_subscript_multiline_or_true",
				run:     "set -o pipefail\nx=(\n  [1<<2]=a\n)\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "compound_array_subscript_after_nested_cmd_subst_or_true",
				run:     "set -o pipefail\nx=( $(echo hi) [1<<2]=a )\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "heredoc_body_only_bench_noop_colon",
				run:     "set -o pipefail\n: <<'EOF'\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "heredoc_body_only_bench_cat_dev_null",
				run:     "set -o pipefail\ncat >/dev/null <<'EOF'\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "heredoc_body_close_paren_does_not_pop_subshell",
				run:     "set -o pipefail\n(\n  cat <<'EOF' >/dev/null\n)\nEOF\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "heredoc_body_close_brace_does_not_pop_brace_group",
				run:     "set -o pipefail\n{\n  cat <<'EOF' >/dev/null\n}\nEOF\n  " + benchLine + "\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "heredoc_body_then_does_not_end_if_condition",
				run:     "set -o pipefail\nif\n  cat <<'EOF' >/dev/null\nthen\nEOF\n  " + benchLine + "\nthen\n  :\nfi\n",
				wantErr: "must not suppress benchmark failure in conditional",
			},
			{
				name:    "heredoc_body_backslash_continued_or_true",
				run:     "set -o pipefail\ncat <<'EOF' >/dev/null\n" + benchLine + " \\\n  || true\nEOF\n" + benchLine + "\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "non_assignment_echo_bracket_heredoc_hides_bench",
				run:     "set -o pipefail\necho a[1<<2] >/dev/null\n" + benchLine + "\n2]\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "rhs_value_bracket_heredoc_hides_bench",
				run:     "set -o pipefail\nx=a[1<<2]\n" + benchLine + "\n2]\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "unsupported_ansi_c_escape_delimiter_fails_closed",
				run:     "set -o pipefail\ncat <<$'E\\x4fF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "ambiguous heredoc",
			},
			{
				name:    "unclosed_quote_delimiter_fails_closed",
				run:     "set -o pipefail\ncat <<'EOF >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "empty_quoted_delimiter_fails_closed",
				run:     "set -o pipefail\ncat <<\"\" >/dev/null\n" + benchLine + "\n\n",
				wantErr: "ambiguous heredoc",
			},
			{
				name:    "nested_subshell_double_paren_heredoc_hides_bench",
				run:     "set -o pipefail\n((echo a) ; cat) <<EOF >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "non_for_double_paren_semicolon_shift_fails_closed",
				run:     "set -o pipefail\n((echo a; cat)) <<EOF >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "ambiguous heredoc",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
		if specs := parseShellHeredocDelimiters("cat <<E#F >/dev/null"); len(specs) != 1 || specs[0].delimiter != "E#F" {
			t.Fatalf("hash-in-delimiter specs = %#v, want E#F", specs)
		}
		if specs := parseShellHeredocDelimiters("cat <<$'EOF' >/dev/null"); len(specs) != 1 || specs[0].delimiter != "EOF" {
			t.Fatalf("ansi-c delimiter specs = %#v, want EOF", specs)
		}
		if specs := parseShellHeredocDelimiters(`cat <<$"EOF" >/dev/null`); len(specs) != 1 || specs[0].delimiter != "EOF" {
			t.Fatalf("dollar-dquote delimiter specs = %#v, want EOF", specs)
		}
		if specs := parseShellHeredocDelimiters(`cat <<"E\OF" >/dev/null`); len(specs) != 1 || specs[0].delimiter != `E\OF` {
			t.Fatalf("dquote backslash delimiter specs = %#v, want E\\OF", specs)
		}
		if specs := parseShellHeredocDelimiters("a[1<<2]=x"); len(specs) != 0 {
			t.Fatalf("array subscript shift specs = %#v, want empty", specs)
		}
		if specs := parseShellHeredocDelimiters("echo a[1<<2]"); len(specs) != 1 || specs[0].delimiter != "2]" {
			t.Fatalf("non-assignment echo bracket heredoc specs = %#v, want 2]", specs)
		}
		if specs := parseShellHeredocDelimiters("x=a[1<<2]"); len(specs) != 1 || specs[0].delimiter != "2]" {
			t.Fatalf("rhs bracket heredoc specs = %#v, want 2]", specs)
		}
		if _, ambig := parseShellHeredocDelimitersStrict("cat <<'EOF >/dev/null"); !ambig {
			t.Fatalf("unclosed quote delimiter must report ambiguous=true")
		}
		if _, ambig := parseShellHeredocDelimitersStrict(`cat <<$'E\x4fF' >/dev/null`); !ambig {
			t.Fatalf("unsupported ANSI-C escape delimiter must report ambiguous=true")
		}
		for _, valid := range []string{
			"set -o pipefail\ncat <<E#F >/dev/null\ndon't open quote\nE#F\n" + benchLine + "\n",
			"set -o pipefail\ncat <<$'EOF' >/dev/null\ndon't open quote\nEOF\n" + benchLine + "\n",
			"set -o pipefail\ncat <<$\"EOF\" >/dev/null\ndon't open quote\nEOF\n" + benchLine + "\n",
			"set -o pipefail\ncat <<\"E\\OF\" >/dev/null\ndon't open quote\nE\\OF\n" + benchLine + "\n",
		} {
			if err := checkRunBenchStepPipefail(mkStep(valid)); err != nil {
				t.Fatalf("valid heredoc delimiter rejected (%q): %v", valid, err)
			}
		}
	})

	t.Run("p2_trailing_pipe_comment_and_bash_regex_alternation", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "unsafe_multiline_quote_pipe_hash_exit_zero",
				run:     "set -o pipefail\nx=$(echo 'a\nb | # '); exit 0\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "bash_double_bracket_regex_alternation_pipe_hash",
				run:     "set -o pipefail\n[[ \"$line\" =~ ^[[:space:]]*($|#) ]] && exit 0\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "bash_double_bracket_regex_alternation_unparenthesized_pipe_hash",
				run:     "set -o pipefail\n[[ \"$line\" =~ ^[[:space:]]*|# ]] && exit 0\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "subshell_trailing_pipe_inline_comment_or_true",
				run:     "set -o pipefail\n( " + benchLine + " | # c\n  cat || true )\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "subshell_trailing_pipe_inline_comment_or_true_next_line_close",
				run:     "set -o pipefail\n( " + benchLine + " | # c\n  cat || true\n)\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "subshell_trailing_pipe_inline_comment_background",
				run:     "set -o pipefail\n( " + benchLine + " | # c\n  cat & )\n",
				wantErr: "must not run benchmark command in background with &",
			},
			{
				name:    "subshell_negated_trailing_pipe_inline_comment",
				run:     "set -o pipefail\n( ! go test ./internal/bigquery -bench=. | # comment\n  tee \"${RUNNER_TEMP}/bench-head.txt\" )\n",
				wantErr: "must not suppress benchmark failure in conditional",
			},
			{
				name:    "subshell_short_circuit_or_inline_comment",
				run:     "set -o pipefail\n( true || # comment\n  " + benchLine + " )\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
		for _, validRegex := range []string{
			"set -o pipefail\n[[ \"$line\" =~ ^[[:space:]]*($|#) ]] && echo skip\n" + benchLine + "\n",
			"set -o pipefail\n[[ \"$line\" =~ ^[[:space:]]*|# ]] && echo skip\n" + benchLine + "\n",
			"set -o pipefail\nx=$(date)\n[[ \"$line\" =~ ^[[:space:]]*|# ]] && echo skip\n" + benchLine + "\n",
			"set -o pipefail\nx=$(date)\n[[ \"$line\" =~ ^[[:space:]]*($|#) ]] && echo skip\n" + benchLine + "\n",
		} {
			if err := checkRunBenchStepPipefail(mkStep(validRegex)); err != nil {
				t.Fatalf("valid bash [[ =~ ]] regex alternation rejected (%q): %v", validRegex, err)
			}
		}
		if _, ok := stripTrailingPipeInlineComment(`[[ "$line" =~ ^[[:space:]]*|# ]] && echo skip`); ok {
			t.Fatalf("stripTrailingPipeInlineComment misclassified [[ =~ ]] regex '|#' as trailing pipe + comment")
		}
	})

	t.Run("p2_awk_blanking_eval_case_and_funcdef", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "eval_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\neval \"$(awk 'BEGIN { print \"exit 0\" }')\"\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "case_arm_awk_pattern_trap_exit_zero",
				run:     "set -o pipefail\ncase \"$tool\" in\n  awk) trap 'exit 0' EXIT ;;\nesac\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "case_arm_awk_spaced_pattern_trap_exit_zero",
				run:     "set -o pipefail\ncase \"$tool\" in\n  awk ) trap 'exit 0' EXIT ;;\nesac\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "funcdef_awk_compact_trap_exit_zero",
				run:     "set -o pipefail\nawk() { trap 'exit 0' EXIT; }; awk\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "funcdef_awk_spaced_trap_exit_zero",
				run:     "set -o pipefail\nawk () { trap 'exit 0' EXIT; }; awk\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "funcdef_awk_spaced_parens_trap_exit_zero",
				run:     "set -o pipefail\nawk ( ) { trap 'exit 0' EXIT; }; awk\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "cmd_position_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\n$(awk 'BEGIN { print \"exit 0\" }')\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "cmd_position_after_semicolon_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\ntrue; $(awk 'BEGIN { print \"exit 0\" }')\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "trap_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\ntrap \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "trap_double_dash_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\ntrap -- \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "var_awk_then_eval_var_rejected",
				run:     "set -o pipefail\nx=$(awk 'BEGIN { print \"exit 0\" }')\neval \"$x\"\n" + benchLine + "\n",
				wantErr: "must not use eval in benchmark step",
			},
			{
				name:    "quoted_eval_var_rejected",
				run:     "set -o pipefail\nx=$(awk 'BEGIN { print \"exit 0\" }')\ne'v'al \"$x\"\n" + benchLine + "\n",
				wantErr: "must not use eval in benchmark step",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		// Valid prefixed, subshell, and assignment/argument awk invocations must still be accepted.
		validAwk := []string{
			"set -o pipefail\nif awk '{ exit 0 }' /dev/null; then echo ok; fi\n" + benchLine + "\n",
			"set -o pipefail\nif true; then awk '{ exit 0 }' /dev/null; fi\n" + benchLine + "\n",
			"set -o pipefail\nenv LC_ALL=C awk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
			"set -o pipefail\nx=$(awk '{ exit 0 }' /dev/null)\n" + benchLine + "\n",
			"set -o pipefail\necho \"$(awk '{ exit 0 }' /dev/null)\"\n" + benchLine + "\n",
			"set -o pipefail\n(awk '{ exit 0 }' /dev/null)\n" + benchLine + "\n",
		}
		for i, script := range validAwk {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid prefixed awk #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("p2_multiline_cmd_subst_inside_subshell", func(t *testing.T) {
		t.Parallel()
		rejected := "set -o pipefail\n(\n  START=$(\n    date +%s\n  )\n  " + benchLine + "\n) || true\n"
		if err := checkRunBenchStepPipefail(mkStep(rejected)); err == nil || !strings.Contains(err.Error(), "must not suppress benchmark failure with ||") {
			t.Fatalf("subshell with multiline $(...) and || true = %v, want || rejection", err)
		}

		rejectedArith := "set -o pipefail\n(\n  x=$((\n    1 + 2\n  ))\n  " + benchLine + "\n) || true\n"
		if err := checkRunBenchStepPipefail(mkStep(rejectedArith)); err == nil || !strings.Contains(err.Error(), "must not suppress benchmark failure with ||") {
			t.Fatalf("subshell with multiline $((...)) and || true = %v, want || rejection", err)
		}

		rejectedProcSubst := "set -o pipefail\n(\n  <(\n    date\n  )\n  " + benchLine + "\n) || true\n"
		if err := checkRunBenchStepPipefail(mkStep(rejectedProcSubst)); err == nil || !strings.Contains(err.Error(), "must not suppress benchmark failure with ||") {
			t.Fatalf("subshell with multiline <(...) and || true = %v, want || rejection", err)
		}

		rejectedMultilineCase := "set -o pipefail\n(\n  x=$(case \"$a\" in\n    foo) echo 1 ;;\n  esac)\n  " + benchLine + "\n) || true\n"
		if err := checkRunBenchStepPipefail(mkStep(rejectedMultilineCase)); err == nil || !strings.Contains(err.Error(), "must not suppress benchmark failure with ||") {
			t.Fatalf("subshell with multiline $(case ... esac) and || true = %v, want || rejection", err)
		}

		rejectedCmdSubstBench := "set -o pipefail\nx=$(\n  " + benchLine + "\n) || true\n"
		if err := checkRunBenchStepPipefail(mkStep(rejectedCmdSubstBench)); err == nil || !strings.Contains(err.Error(), "must not suppress benchmark failure with ||") {
			t.Fatalf("multiline $(bench) || true = %v, want || rejection", err)
		}

		accepted := "set -o pipefail\n(\n  " + benchLine + "\n  x=$(\n    date\n  ) || true\n)\n"
		if err := checkRunBenchStepPipefail(mkStep(accepted)); err != nil {
			t.Fatalf("valid subshell with trailing multiline $(...) || true rejected: %v", err)
		}

		acceptedCase := "set -o pipefail\n(\n  " + benchLine + "\n  x=$(case \"$a\" in\n    foo) echo 1 ;;\n  esac) || true\n)\n"
		if err := checkRunBenchStepPipefail(mkStep(acceptedCase)); err != nil {
			t.Fatalf("valid subshell with trailing multiline $(case ... esac) || true rejected: %v", err)
		}
	})

	t.Run("p3_bracket_comment_parens_group_edge_cases_and_gaps", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "single_bracket_comment_open_paren",
				run:     "set -o pipefail\n(\n  [ -n \"ok\" ] # comment with (\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "single_bracket_comment_close_paren",
				run:     "set -o pipefail\n(\n  [ -n \"ok\" ] # comment with )\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "double_bracket_closed_then_comment_open_paren",
				run:     "set -o pipefail\n(\n  [[ -n \"ok\" ]] # comment with (\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "post_cmd_subst_brace_close_comment_ampersand_fail_closed",
				run:     "set -o pipefail\nSTART=\"$(date +%s)\"\n{\n  " + benchLine + "\n} # note & tail\n",
				wantErr: "must not run benchmark command in background with &",
			},
			{
				name:    "negated_time_brace_group",
				run:     "set -o pipefail\n! time {\n  " + benchLine + "\n}\n",
				wantErr: "must not suppress benchmark failure in conditional",
			},
			{
				name:    "fi_then_brace_close_or_true",
				run:     "set -o pipefail\n{\n  " + benchLine + "\n  if true; then :; fi } || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "close_group_kind_mismatch_ignores_stray_paren",
				run:     "set -o pipefail\n{\n  " + benchLine + "\n  )\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		// Pin heredocScanned reset after a trailing pipe.
		pipedHeredoc := "set -o pipefail\necho a | # comment\n  cat <<'EOF' >/dev/null\ndon't open quote\nEOF\n" + benchLine + "\n"
		if err := checkRunBenchStepPipefail(mkStep(pipedHeredoc)); err != nil {
			t.Fatalf("valid trailing-pipe heredoc apostrophe rejected: %v", err)
		}

		// Pin backtick half of conditional blanking (balanced accept + commented fail-closed).
		if got := blankBalancedShellCmdSubst("mode=\"`if true; then echo a; fi`\""); shellCondStartRE.MatchString(got) {
			t.Errorf("blankBalancedShellCmdSubst leaked inner backtick if: %q", got)
		}
		if got := blankBalancedShellCmdSubst("mode=\"`true; if true # `\""); !strings.Contains(got, "if true") || !shellCondStartRE.MatchString(got) {
			t.Errorf("blankBalancedShellCmdSubst must fail closed on commented backtick: %q", got)
		}
		validBacktickCond := "set -o pipefail\nmode=\"`if true; then echo a; fi`\"\n" + benchLine + "\n"
		if err := checkRunBenchStepPipefail(mkStep(validBacktickCond)); err != nil {
			t.Fatalf("valid backtick conditional before bench rejected: %v", err)
		}
	})

	t.Run("r4_n1_multiline_quote_cmd_subst_and_brace_hash", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "dquote_cmd_subst_apostrophe_then_cat_heredoc",
				run:     "set -o pipefail\nx=\"$(echo \"it's\")\"\ncat <<EOF >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "dquote_cmd_subst_apostrophe_then_quoted_cat_heredoc",
				run:     "set -o pipefail\nx=\"$(echo \"it's\")\"\ncat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "dquote_cmd_subst_apostrophe_then_colon_heredoc",
				run:     "set -o pipefail\nx=\"$(echo \"it's\")\"\n: <<EOF\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "dquote_backtick_apostrophe_then_cat_heredoc",
				run:     "set -o pipefail\nx=\"`echo \"it's\"`\"\ncat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "dquote_printf_apostrophe_then_cat_heredoc",
				run:     "set -o pipefail\nmsg=\"$(printf \"%s\" \"it's ok\")\"\ncat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "dquote_cmd_subst_squote_inner_dquote_then_heredoc",
				run:     "set -o pipefail\nx=\"$(echo 'a\"b')\"\ncat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "echo_dquote_cmd_subst_apostrophe_then_heredoc",
				run:     "set -o pipefail\necho \"$(echo \"don't\")\"\ncat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "compound_array_dquote_cmd_subst_apostrophe_then_heredoc",
				run:     "set -o pipefail\nx=( \"$(echo \"it's\")\" )\ncat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "echo_brace_hash_squote_multiline_then_heredoc",
				run:     "set -o pipefail\necho {#'\n'\ncat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "echo_brace_hash_squote_masks_inner_heredoc_or_true",
				run:     "set -o pipefail\necho {#'\ncat <<'EOF' >/dev/null\n'\n" + benchLine + " \\\n  || true\nEOF\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "dquote_cmd_subst_apostrophe_script_file_heredoc",
				run:     "set -o pipefail\nx=\"$(echo \"it's\")\"\ncat <<'EOF' > \"$RUNNER_TEMP/script.sh\"\n" + benchLine + "\nEOF\nbash \"$RUNNER_TEMP/script.sh\"\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "dquote_cmd_subst_multiline_case_apostrophe_then_heredoc",
				run:     "set -o pipefail\nx=\"$(case \"$a\" in\n  foo) echo \"it's\" ;;\nesac)\"\ncat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "dquote_nested_cmd_subst_multiline_shift_usage_or_true",
				run:     "set -o pipefail\nUSAGE=$(echo \"$(printf '%s\\n' \"usage:\n  tool << true\n\")\")\n" + benchLine + " \\\n  || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "param_brace_dquote_cmd_subst_apostrophe_then_heredoc",
				run:     "set -o pipefail\nx=${y:-\"$(echo \"it's\")\"}\ncat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "multiline_dquote_inner_cmd_subst_apostrophe_then_heredoc",
				run:     "set -o pipefail\nx=\"\n$(echo \"it's\")\n\"\ncat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "squote_unclosed_double_paren_before_heredoc",
				run:     "set -o pipefail\n: '((1' <<EOF\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "dquote_unclosed_double_paren_before_heredoc",
				run:     "set -o pipefail\n: \"((1\" <<EOF\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "ansiquote_unclosed_double_paren_before_heredoc",
				run:     "set -o pipefail\n: $'((1' <<EOF\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		// Valid controls, including top-level multiline quote shift checks (kills quote-push removal mutant).
		valid := []string{
			"set -o pipefail\nx=\"$(echo \"it's\")\"\ncat <<'EOF' >/dev/null\ndon't open quote\nEOF\n" + benchLine + "\n",
			"set -o pipefail\nmsg='\n<<EOF\n'\n" + benchLine + "\n",
			"set -o pipefail\nmsg=\"\n<<EOF\n\"\n" + benchLine + "\n",
			"set -o pipefail\nmsg=$'\n<<EOF\n'\n" + benchLine + "\n",
			"set -o pipefail\nx=$(echo '\n<<EOF\n')\n" + benchLine + "\n",
			"set -o pipefail\nUSAGE=$(echo \"$(printf '%s\\n' \"usage:\n  tool << true\n\")\")\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid multiline quote/cmd-subst script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r4_p1_1_eval_routing_gate_quoted_wrappers_and_awk_redef", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "quoted_builtin_trap_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\n\"builtin\" trap \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "escaped_command_trap_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\n\\command trap \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "quoted_builtin_eval_rejected",
				run:     "set -o pipefail\nx=$(awk 'BEGIN { print \"exit 0\" }')\n\"builtin\" eval \"$x\"\n" + benchLine + "\n",
				wantErr: "must not use eval in benchmark step",
			},
			{
				name:    "escaped_command_eval_rejected",
				run:     "set -o pipefail\nx=$(awk 'BEGIN { print \"exit 0\" }')\n\\command eval \"$x\"\n" + benchLine + "\n",
				wantErr: "must not use eval in benchmark step",
			},
			{
				name:    "exec_env_split_string_trap_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\nexec env -S 'trap' \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "env_split_string_eval_rejected",
				run:     "set -o pipefail\nenv -S 'eval \"$x\"'\n" + benchLine + "\n",
				wantErr: "must not use eval in benchmark step",
			},
			{
				name:    "exec_a_argv0_trap_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\nexec -a foo trap \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "env_u_trap_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\nenv -u FOO trap \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "awk_func_redef_then_awk_exit_zero",
				run:     "set -o pipefail\nawk() { trap \"$1\" EXIT; }\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "function_awk_redef_then_awk_exit_zero",
				run:     "set -o pipefail\nfunction awk { trap \"$1\" EXIT; }\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gawk_func_redef_then_gawk_exit_zero",
				run:     "set -o pipefail\ngawk() { trap \"$1\" EXIT; }\ngawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		// Routing benchmark gate must also reject eval and redefined awk exit 0.
		rawWF := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
		gateCases := []struct {
			name    string
			inject  string
			wantErr string
		}{
			{
				name:    "routing_gate_var_awk_then_eval_rejected",
				inject:  "x=$(awk 'BEGIN { print \"exit 0\" }')\neval \"$x\"\n",
				wantErr: "must not use eval",
			},
			{
				name:    "routing_gate_quoted_builtin_eval_rejected",
				inject:  "x=$(awk 'BEGIN { print \"exit 0\" }')\n\"builtin\" eval \"$x\"\n",
				wantErr: "must not use eval",
			},
			{
				name:    "routing_gate_awk_func_redef_exit_zero_rejected",
				inject:  "awk() { trap \"$1\" EXIT; }\nawk 'exit 0'\n",
				wantErr: "must not short-circuit with exit 0",
			},
		}
		for _, tc := range gateCases {
			t.Run(tc.name, func(t *testing.T) {
				mutated := mutateCIJobYAML(t, rawWF, "bench", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
					yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n"+tc.inject)
				})
				err := checkBenchFuzzRoutingBenchmarkGate(mutated)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkBenchFuzzRoutingBenchmarkGate() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\ncommand awk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
			"set -o pipefail\nenv LC_ALL=C awk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid wrapped awk script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r4_n2_double_bracket_command_position", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "colon_arg_double_bracket_then_bench_pipe_comment_or_true",
				run:     "set -o pipefail\n: [[ ; " + benchLine + " | # c\n  cat || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "echo_arg_double_bracket_then_bench_pipe_comment_or_true",
				run:     "set -o pipefail\necho [[ >/dev/null; " + benchLine + " | # c\n  cat || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "bench_arg_double_bracket_pipe_comment_or_true",
				run:     "set -o pipefail\n" + benchLine + " [[ | # c\n  cat || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "colon_arg_double_bracket_then_bench_pipe_comment_background",
				run:     "set -o pipefail\n: [[ ; " + benchLine + " | # c\n  cat &\n",
				wantErr: "must not run benchmark command in background with &",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\n: [[\n" + benchLine + "\n",
			"set -o pipefail\n[[ -n x ]]; " + benchLine + " | # c\n  cat\n",
			"set -o pipefail\nif [[ \"$line\" =~ ^[[:space:]]*|# ]]\nthen\n  echo skip\nfi\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid double-bracket control #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r4_n3_multiline_param_brace_and_p2_1_group_tracker", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "subshell_multiline_param_brace_cmd_subst_or_true",
				run:     "set -o pipefail\n(\n  x=${y:-$(\n  date\n  )}\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "subshell_multiline_dquote_param_brace_cmd_subst_or_true",
				run:     "set -o pipefail\n(\n  x=\"${y:-$(\n  date\n  )}\"\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "subshell_colon_param_brace_cmd_subst_or_true",
				run:     "set -o pipefail\n(\n  : ${y:=$(\n  date\n  )}\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "subshell_multiline_param_brace_cmd_subst_background",
				run:     "set -o pipefail\n(\n  x=${y:-$(\n  date\n  )}\n  " + benchLine + "\n) &\nwait\n",
				wantErr: "must not run benchmark command in background with &",
			},
			{
				name:    "subshell_multiline_param_brace_arith_or_true",
				run:     "set -o pipefail\n(\n  x=${y:-$((\n  1 + 2\n  ))}\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "brace_group_multiline_param_brace_cmd_subst_or_true",
				run:     "set -o pipefail\n{\n  x=${y:-$(\n  date\n  )}\n  " + benchLine + "\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "brace_group_multiline_param_brace_split_close_or_true",
				run:     "set -o pipefail\n{\n  x=${y:-$(\n  date\n  )\n  }\n  " + benchLine + "\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "c3a_subshell_double_bracket_multiline_cmd_subst_or_true",
				run:     "set -o pipefail\n(\n  [[ -n $(\n    echo hi\n  ) ]]\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "c3b_subshell_double_bracket_multiline_grouping_paren_or_true",
				run:     "set -o pipefail\n(\n  [[ -n \"ok\" && (\n    -n \"yes\"\n  ) ]]\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "c3c_negated_multiline_cmd_subst_bench",
				run:     "set -o pipefail\n! $(\n  " + benchLine + "\n)\n",
				wantErr: "must not suppress benchmark failure in conditional",
			},
			{
				name:    "c3d_negated_assign_multiline_cmd_subst_bench",
				run:     "set -o pipefail\n! x=$(\n  " + benchLine + "\n)\n",
				wantErr: "must not suppress benchmark failure in conditional",
			},
			{
				name:    "m1b_double_bracket_regex_hash_or_subshell_or_true",
				run:     "set -o pipefail\n[[ \"$line\" =~ ^[[:space:]]*|# ]] || (\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\n(\n  " + benchLine + "\n  x=${y:-$(\n    date\n  )} || true\n)\n",
			"set -o pipefail\n{\n  " + benchLine + "\n  x=${y:-$(\n    date\n  )} || true\n}\n",
			"set -o pipefail\n(\n  [[ -n $(\n    echo hi\n  ) ]]\n  " + benchLine + "\n)\n",
			"set -o pipefail\n(\n  [[ -n \"ok\" && (\n    -n \"yes\"\n  ) ]]\n  " + benchLine + "\n)\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid multiline param-brace/group script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r4_p3_assignment_position_m3_case_arm_and_leading_redir", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "echo_bracket_shift_equals_heredoc_hides_bench",
				run:     "set -o pipefail\necho a[1<<2]=x >/dev/null\n" + benchLine + "\n2]=x\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "colon_bracket_shift_equals_heredoc_hides_bench",
				run:     "set -o pipefail\n: a[1<<2]=x\n" + benchLine + "\n2]=x\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "printf_bracket_shift_equals_heredoc_hides_bench",
				run:     "set -o pipefail\nprintf '%s' a[1<<2]=x >/dev/null\n" + benchLine + "\n2]=x\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "cat_proc_subst_bracket_shift_equals_heredoc_hides_bench",
				run:     "set -o pipefail\ncat <(echo a) b[1<<2]=x >/dev/null\n" + benchLine + "\n2]=x\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "echo_amp_redir_bracket_shift_equals_heredoc_hides_bench",
				run:     "set -o pipefail\necho a &>/dev/null b[1<<2]=x\n" + benchLine + "\n2]=x\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "case_arm_array_subscript_shift_or_true",
				run:     "set -o pipefail\ncase y in y) a[1<<2]=x;; esac\n{\n2]=x\n" + benchLine + "\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "leading_redir_array_subscript_shift_or_true",
				run:     "set -o pipefail\n>/dev/null a[1<<2]=x\n{\n2]=x\n" + benchLine + "\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "leading_fd_redir_array_subscript_shift_or_true",
				run:     "set -o pipefail\n2>/dev/null a[1<<2]=x\n{\n2]=x\n" + benchLine + "\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "leading_amp_redir_array_subscript_shift_or_true",
				run:     "set -o pipefail\n&>/dev/null a[1<<2]=x\n{\n2]=x\n" + benchLine + "\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "case_arm_multiline_compound_array_shift_or_true",
				run:     "set -o pipefail\ncase y in y) a=(\n  [1<<2]=x\n);; esac\n{\n2]=x\n" + benchLine + "\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "split_leading_redir_multiline_compound_array_shift_or_true",
				run:     "set -o pipefail\n> /dev/null a=(\n  [1<<2]=x\n)\n{\n2]=x\n" + benchLine + "\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\ncase y in y) a[1<<2]=x;; esac\n" + benchLine + "\n",
			"set -o pipefail\n>/dev/null a[1<<2]=x\n" + benchLine + "\n",
			"set -o pipefail\n2>/dev/null a[1<<2]=x\n" + benchLine + "\n",
			"set -o pipefail\n&>/dev/null a[1<<2]=x\n" + benchLine + "\n",
			"set -o pipefail\n{ a[1<<2]=x; }\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid assignment-position shift script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r5_1_multiline_dquote_polarity_and_post_bench_subst", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "multiline_dquote_cmd_subst_then_subshell_or_true",
				run:     "set -o pipefail\nx=\"$(\n  echo hi\n)\"\n(\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "multiline_dquote_cmd_subst_then_brace_or_true",
				run:     "set -o pipefail\nx=\"$(\n  echo hi\n)\"\n{\n  " + benchLine + "\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "multiline_dquote_cmd_subst_then_subshell_bg",
				run:     "set -o pipefail\nx=\"$(\n  echo hi\n)\"\n(\n  " + benchLine + "\n) &\nwait\n",
				wantErr: "must not run benchmark command in background with &",
			},
			{
				name:    "multiline_dquote_cmd_subst_then_negated_subshell",
				run:     "set -o pipefail\nx=\"$(\n  echo hi\n)\"\n! (\n  " + benchLine + "\n)\n",
				wantErr: "must not suppress benchmark failure in conditional",
			},
			{
				name:    "multiline_dquote_param_brace_then_subshell_or_true",
				run:     "set -o pipefail\nx=\"${y:-\n  hi\n}\"\n(\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "multiline_dquote_cmd_subst_then_heredoc_hides_bench",
				run:     "set -o pipefail\nx=\"$(\n  echo hi\n)\"\ncat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "post_bench_unquoted_multiline_cmd_subst_or_true",
				run:     "set -o pipefail\n" + benchLine + " $(\n  echo /dev/null\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "post_bench_dquoted_multiline_cmd_subst_or_true",
				run:     "set -o pipefail\n" + benchLine + " \"$(\n  echo /dev/null\n)\" || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "post_bench_unquoted_multiline_param_brace_or_true",
				run:     "set -o pipefail\n" + benchLine + " ${EXTRA_TEE:-\n/dev/null\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "post_bench_unquoted_multiline_cmd_subst_and_true",
				run:     "set -o pipefail\n" + benchLine + " $(\n  echo /dev/null\n) && true\n",
				wantErr: "must not chain benchmark command with &&",
			},
			{
				name:    "post_bench_unquoted_multiline_cmd_subst_bg",
				run:     "set -o pipefail\n" + benchLine + " $(\n  echo /dev/null\n) &\nwait\n",
				wantErr: "must not run benchmark command in background with &",
			},
			{
				name:    "post_bench_multiline_proc_subst_or_true",
				run:     "set -o pipefail\n" + benchLine + " >(\n  cat >/dev/null\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "post_bench_chained_multiline_cmd_subst_or_true",
				run:     "set -o pipefail\n" + benchLine + " $(\n  echo /dev/null\n) $(\n  echo /dev/null\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\nx=\"$(\n  echo hi\n)\"\n" + benchLine + "\n",
			"set -o pipefail\nx=\"${y:-\n  hi\n}\"\n" + benchLine + "\n",
			"set -o pipefail\nx=\"$(\n  echo \"hi\"\n)\"\n" + benchLine + "\n",
			"set -o pipefail\nx=\"$(case \"$a\" in\n  foo) echo \"it's\" ;;\nesac)\"\n" + benchLine + "\n",
			"set -o pipefail\nx=\"$(\n  echo '\n<<EOF\n'\n)\"\n" + benchLine + "\n",
			"set -o pipefail\n" + benchLine + "; x=$(\n  date\n) || true\n",
			"set -o pipefail\n" + benchLine + " $(\n  echo /dev/null\n)\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid r5_1 script #%d rejected: %v", i, err)
			}
		}

		rawWF := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
		validGateInjects := []string{
			"x=\"$(\n  echo hi\n)\"\n",
			"x=\"${y:-\n  hi\n}\"\n",
			"x=\"$(\n  echo \"hi\"\n)\"\n",
		}
		for i, inject := range validGateInjects {
			mutated := mutateCIJobYAML(t, rawWF, "bench", func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n"+inject)
			})
			if err := checkBenchFuzzRoutingBenchmarkGate(mutated); err != nil {
				t.Fatalf("valid routing-gate multiline dquote script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r5_2_double_bracket_case_arm_and_assign_prefix", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "case_arm_double_bracket_regex_hash_then_subshell_or_true",
				run:     "set -o pipefail\ncase y in y) [[ \"$a\" =~ b|# ]];; esac\n(\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "assign_prefix_double_bracket_then_subshell_or_true",
				run:     "set -o pipefail\nx=1 [[ || true\n(\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "assign_prefix_double_bracket_then_brace_or_true",
				run:     "set -o pipefail\nx=1 [[ || true\n{\n  " + benchLine + "\n} || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "multi_assign_prefix_double_bracket_then_subshell_or_true",
				run:     "set -o pipefail\nx=1 y=2 [[ || true\n(\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\ncase y in y) [[ \"$a\" =~ b|# ]];; esac\n" + benchLine + "\n",
			"set -o pipefail\ncase y in y) ! [[ \"$a\" =~ b|# ]];; esac\n" + benchLine + "\n",
			"set -o pipefail\ncase y in y) if [[ \"$a\" =~ b|# ]]\n  then echo ok\n  fi;; esac\n" + benchLine + "\n",
			"set -o pipefail\nx=1 [[ || true\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid r5_2 script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r5_3_leading_redirs_and_fail_closed_awk_blanking", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "glued_redir_trap_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\n>/dev/null trap \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "split_redir_trap_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\n> /dev/null trap \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "fd_redir_eval_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\n2>/dev/null eval \"$(awk 'BEGIN { print \"exit 0\" }')\"\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "fd_redir_eval_var_rejected",
				run:     "set -o pipefail\nx=$(awk 'BEGIN { print \"exit 0\" }')\n2>/dev/null eval \"$x\"\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "wrapper_redir_eval_rejected",
				run:     "set -o pipefail\nbuiltin >/dev/null eval \"$x\"\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "leading_redir_cmd_position_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\n>/dev/null \"$(awk 'BEGIN { print \"exit 0\" }')\"\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "case_arm_trap_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\ncase y in y) trap \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT;; esac\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "case_arm_eval_rejected",
				run:     "set -o pipefail\ncase y in y) eval \"$x\";; esac\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "alias_awk_eval_exit_zero",
				run:     "set -o pipefail\nshopt -s expand_aliases\nalias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "bash_aliases_awk_eval_exit_zero",
				run:     "set -o pipefail\nshopt -s expand_aliases\nBASH_ALIASES[awk]=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "command_wrapper_func_redef_awk_exit_zero",
				run:     "set -o pipefail\ncommand() { trap \"$2\" EXIT; }\ncommand awk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "env_wrapper_func_redef_awk_exit_zero",
				run:     "set -o pipefail\nenv() { trap \"$2\" EXIT; }\nenv awk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "builtin_wrapper_func_redef_awk_exit_zero",
				run:     "set -o pipefail\nbuiltin() { trap \"$2\" EXIT; }\nbuiltin awk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "path_qualified_awk_func_redef_exit_zero",
				run:     "set -o pipefail\n/usr/bin/awk() { trap \"$1\" EXIT; }\n/usr/bin/awk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "awk_func_redef_tight_brace_exit_zero",
				run:     "set -o pipefail\nawk(){ trap \"$1\" EXIT; }\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "case_arm_awk_func_redef_exit_zero",
				run:     "set -o pipefail\ncase y in y) awk() { trap \"$1\" EXIT; };; esac\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "leading_redir_alias_awk_eval_exit_zero",
				run:     "set -o pipefail\nshopt -s expand_aliases\n>/dev/null alias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "leading_redir_dot_source_disables_awk_blanking",
				run:     "set -o pipefail\n> /dev/null . /tmp/helper.sh\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "dot_source_disables_awk_blanking",
				run:     "set -o pipefail\n. /tmp/helper.sh\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "source_builtin_disables_awk_blanking",
				run:     "set -o pipefail\nsource /tmp/helper.sh\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		rawWF := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
		gateCases := []struct {
			name    string
			inject  string
			wantErr string
		}{
			{
				name:    "routing_gate_fd_redir_eval_cmd_subst_rejected",
				inject:  "2>/dev/null eval \"$(awk 'BEGIN { print \"exit 0\" }')\"\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_gate_fd_redir_eval_var_rejected",
				inject:  "x=$(awk 'BEGIN { print \"exit 0\" }')\n2>/dev/null eval \"$x\"\n",
				wantErr: "must not use eval",
			},
			{
				name:    "routing_gate_alias_awk_exit_zero_rejected",
				inject:  "shopt -s expand_aliases\nalias awk=eval\nawk 'exit 0'\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_gate_command_wrapper_redef_rejected",
				inject:  "command() { trap \"$2\" EXIT; }\ncommand awk 'exit 0'\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_gate_path_awk_redef_rejected",
				inject:  "/usr/bin/awk() { trap \"$1\" EXIT; }\n/usr/bin/awk 'exit 0'\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_gate_dot_source_disables_awk_blanking",
				inject:  ". /tmp/helper.sh\nawk 'exit 0'\n",
				wantErr: "must not short-circuit with exit 0",
			},
		}
		for _, tc := range gateCases {
			t.Run(tc.name, func(t *testing.T) {
				mutated := mutateCIJobYAML(t, rawWF, "bench", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
					yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n"+tc.inject)
				})
				err := checkBenchFuzzRoutingBenchmarkGate(mutated)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkBenchFuzzRoutingBenchmarkGate() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\n>/dev/null x=$(awk '{ exit 0 }' /dev/null)\n" + benchLine + "\n",
			"set -o pipefail\n>/dev/null echo \"$(awk '{ exit 0 }' /dev/null)\"\n" + benchLine + "\n",
			"set -o pipefail\necho alias . source\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid r5_3 script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r5_4_time_options_and_coproc", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "negated_time_p_subshell",
				run:     "set -o pipefail\n! time -p (\n  " + benchLine + "\n)\n",
				wantErr: "must not suppress benchmark failure in conditional",
			},
			{
				name:    "time_p_subshell_or_true",
				run:     "set -o pipefail\ntime -p (\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "negated_time_p_brace_group",
				run:     "set -o pipefail\n! time -p {\n  " + benchLine + "\n}\n",
				wantErr: "must not suppress benchmark failure in conditional",
			},
			{
				name:    "negated_time_double_dash_subshell",
				run:     "set -o pipefail\n! time -- (\n  " + benchLine + "\n)\n",
				wantErr: "must not suppress benchmark failure in conditional",
			},
			{
				name:    "negated_time_p_double_dash_subshell",
				run:     "set -o pipefail\n! time -p -- (\n  " + benchLine + "\n)\n",
				wantErr: "must not suppress benchmark failure in conditional",
			},
			{
				name:    "time_p_negated_subshell",
				run:     "set -o pipefail\ntime -p ! (\n  " + benchLine + "\n)\n",
				wantErr: "must not suppress benchmark failure in conditional",
			},
			{
				name:    "coproc_single_line_bench",
				run:     "set -o pipefail\ncoproc " + benchLine + "\n",
				wantErr: "must not run benchmark command in background with coproc",
			},
			{
				name:    "coproc_unnamed_brace_bench",
				run:     "set -o pipefail\ncoproc {\n  " + benchLine + "\n}\n",
				wantErr: "must not run benchmark command in background with coproc",
			},
			{
				name:    "coproc_named_brace_bench",
				run:     "set -o pipefail\ncoproc MYPROC {\n  " + benchLine + "\n}\n",
				wantErr: "must not run benchmark command in background with coproc",
			},
			{
				name:    "coproc_unnamed_subshell_bench",
				run:     "set -o pipefail\ncoproc (\n  " + benchLine + "\n)\n",
				wantErr: "must not run benchmark command in background with coproc",
			},
			{
				name:    "coproc_named_subshell_bench",
				run:     "set -o pipefail\ncoproc MYPROC (\n  " + benchLine + "\n)\n",
				wantErr: "must not run benchmark command in background with coproc",
			},
			{
				name:    "coproc_if_compound_bench",
				run:     "set -o pipefail\ncoproc if true; then\n  " + benchLine + "\nfi\n",
				wantErr: "must not run benchmark command in background with coproc",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\ntime -p " + benchLine + "\n",
			"set -o pipefail\ncoproc helper { sleep 0; }\nwait\n" + benchLine + "\n",
			"set -o pipefail\ncoproc helper { sleep 0; }; " + benchLine + "\n",
			"set -o pipefail\ncoproc if true; then\n  echo ok\nfi\nwait\n" + benchLine + "\n",
			"set -o pipefail\necho coproc\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid r5_4 script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r5_5_mutant_pinning_m3_mb_m4_mk_me", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "m3_saved_double_bracket_after_multiline_cmd_subst",
				run:     "set -o pipefail\n(\n  [[ $(\n    echo a\n  ) =~ a|# ]] && (\n    echo ok\n  )\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "mb_saved_double_bracket_after_multiline_param_brace",
				run:     "set -o pipefail\n(\n  [[ ${x:-\n    a\n  } =~ a|# ]] && (\n    echo ok\n  )\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "m4_param_brace_multiline_cmd_subst_heredoc_hides_bench",
				run:     "set -o pipefail\nx=${y:-$(\n  cat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n)}\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "m4_compound_array_multiline_cmd_subst_heredoc_hides_bench",
				run:     "set -o pipefail\narr=( $(\n  [ -n x <<'EOF' ]\n" + benchLine + "\nEOF\n) )\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "mk_param_brace_multiline_cmd_subst_case_heredoc_hides_bench",
				run:     "set -o pipefail\nx=${y:-$(\n  case \"$a\" in\n    foo) echo hi ;;\n  esac\n  cat <<'EOF' >/dev/null\n" + benchLine + "\nEOF\n)}\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "me_env_split_string_single_arg_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\nenv -S 'sh -c' \"$(awk 'BEGIN { print \"exit 0\" }')\"\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("r6_1_unquoted_newline_prescan_func_body_and_alias_hardening", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "n1_multiline_dquote_then_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\necho \"a\nb\"; eval \"$x\"\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "n1_multiline_squote_then_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\necho 'a\nb'; eval \"$x\"\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "n1_multiline_dquote_and_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\necho \"a\nb\" && eval \"$x\"\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "n1_multiline_dquote_then_awk_redef",
				run:     "set -o pipefail\necho \"a\nb\"; awk() { trap \"$1\" \"$2\"; }\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "n1_multiline_squote_then_awk_redef",
				run:     "set -o pipefail\necho 'a\nb'; awk() { trap \"$1\" \"$2\"; }\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "n1_multiline_dquote_then_alias_awk",
				run:     "set -o pipefail\necho \"a\nb\"; shopt -s expand_aliases; alias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "n1_multiline_dquote_then_command_redef",
				run:     "set -o pipefail\necho \"a\nb\"; command() { trap \"$2\" EXIT; }\ncommand awk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "n1_multiline_dquote_then_dot_source",
				run:     "set -o pipefail\necho \"a\nb\"; . /tmp/helper.sh\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "vl0_unquoted_newline_inside_dquote_cmd_subst_eval",
				run:     "set -o pipefail\nx=\"$(\n  echo a\n  eval \"echo hi\"\n)\"\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "n2_use_before_def_func_awk_exit_zero",
				run:     "set -o pipefail\nf() {\n  awk 'exit 0' EXIT\n}\nawk() { trap \"$1\" \"$2\"; }\nf\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "n2_loop_order_awk_redef_exit_zero",
				run:     "set -o pipefail\nfor i in 1 2; do\n  if [ \"$i\" = 2 ]; then awk 'exit 0' EXIT; fi\n  awk() { trap \"$1\" \"$2\"; }\ndone\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "n2_nested_awk_redef_in_func_body",
				run:     "set -o pipefail\ng() { awk() { trap \"$1\" \"$2\"; }; }\ng\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "n2_nested_awk_redef_in_function_keyword_body",
				run:     "set -o pipefail\nfunction g { awk() { trap \"$1\" \"$2\"; }; }\ng\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "n2_nested_command_redef_in_func_body",
				run:     "set -o pipefail\ng() { command() { trap \"$2\" EXIT; }; }\ng\ncommand awk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "n2_glued_case_arm_awk_redef",
				run:     "set -o pipefail\ncase x in x)awk() { trap \"$1\" \"$2\"; };; esac\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "n2_glued_case_arm_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\ncase a in a)eval \"$x\";; esac\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "c2a_func_body_eval_rejected",
				run:     "set -o pipefail\nx=$(awk 'BEGIN { print \"exit 0\" }')\nf() { eval \"$x\"; }\nf\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "c2a_tight_brace_func_body_eval_rejected",
				run:     "set -o pipefail\nx=$(awk 'BEGIN { print \"exit 0\" }')\nf(){ eval \"$x\"; }\nf\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "c2b_function_keyword_body_trap_awk_exit_zero",
				run:     "set -o pipefail\nfunction f { trap \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT; }\nf\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "c2b_func_if_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\nf() if $(awk 'BEGIN { print \"exit 0\" }'); then :; fi\nf\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "c2b_function_if_cmd_subst_awk_exit_zero",
				run:     "set -o pipefail\nfunction f if $(awk 'BEGIN { print \"exit 0\" }'); then :; fi\nf\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "c2b_paren_func_body_trap_awk_exit_zero",
				run:     "set -o pipefail\nf() { trap \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT; }\nf\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "c2c_quoted_expand_aliases_and_func_body_alias",
				run:     "set -o pipefail\nshopt -s expand_a\"liases\"\nf() { alias awk='trap'; }\nf\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "c2c_func_body_alias_only",
				run:     "set -o pipefail\nf() { alias awk='trap'; }\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "c2c_quoted_expand_aliases_only",
				run:     "set -o pipefail\nshopt -s expand_a\"liases\"\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "c2d_time_double_dash_shopt_and_alias",
				run:     "set -o pipefail\ntime -- shopt -s expand_aliases\ntime -- alias awk='trap'\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "h3_posix_declare_quoted_bash_aliases",
				run:     "set -o pipefail\nset -o posix\ndeclare \"BASH\"\"_ALIASES[awk]=eval\"\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "h3_shopt_quoted_expand_aliases_declare_bash_aliases",
				run:     "set -o pipefail\nshopt -s \"expand_\"\"aliases\"\ndeclare \"BASH\"\"_ALIASES[awk]=eval\"\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "h3_posix_printf_v_quoted_bash_aliases",
				run:     "set -o pipefail\nset -o posix\nprintf -v \"BASH\"\"_ALIASES[awk]\" %s eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "h3_posix_dynamic_alias_cmd",
				run:     "set -o pipefail\nset -o posix\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "h3_posixly_correct_dynamic_alias_cmd",
				run:     "set -o pipefail\nPOSIXLY_CORRECT=1\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "h3_shopt_dynamic_var_alias_cmd",
				run:     "set -o pipefail\no=expand_aliases\nshopt -s \"$o\"\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		rawWF := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
		gateCases := []struct {
			name    string
			inject  string
			wantErr string
		}{
			{
				name:    "gate_n1_multiline_dquote_eval",
				inject:  "x=\"exi\"; x=\"${x}t 0\"\necho \"a\nb\"; eval \"$x\"\n",
				wantErr: "must not use eval",
			},
			{
				name:    "gate_n1_multiline_dquote_awk_redef",
				inject:  "echo \"a\nb\"; awk() { trap \"$1\" \"$2\"; }\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_n2_use_before_def_awk",
				inject:  "f() {\n  awk 'exit 0' EXIT\n}\nawk() { trap \"$1\" \"$2\"; }\nf\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_n2_nested_awk_in_func",
				inject:  "g() { awk() { trap \"$1\" \"$2\"; }; }\ng\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_n2_glued_case_arm_awk",
				inject:  "case x in x)awk() { trap \"$1\" \"$2\"; };; esac\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_c2a_func_body_eval",
				inject:  "x=$(awk 'BEGIN { print \"exit 0\" }')\nf() { eval \"$x\"; }\nf\n",
				wantErr: "must not use eval",
			},
			{
				name:    "gate_c2b_function_body_trap_awk",
				inject:  "function f { trap \"$(awk 'BEGIN { print \"exit 0\" }')\" EXIT; }\nf\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_c2c_quoted_expand_aliases_func_alias",
				inject:  "shopt -s expand_a\"liases\"\nf() { alias awk='trap'; }\nf\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_c2d_time_double_dash_shopt_alias",
				inject:  "time -- shopt -s expand_aliases\ntime -- alias awk='trap'\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_h3_posix_quoted_bash_aliases",
				inject:  "set -o posix\ndeclare \"BASH\"\"_ALIASES[awk]=eval\"\nawk 'exit 0'\n",
				wantErr: "must not short-circuit with exit 0",
			},
		}
		for _, tc := range gateCases {
			t.Run(tc.name, func(t *testing.T) {
				mutated := mutateCIJobYAML(t, rawWF, "bench", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
					yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n"+tc.inject)
				})
				err := checkBenchFuzzRoutingBenchmarkGate(mutated)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkBenchFuzzRoutingBenchmarkGate() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\necho \"note:\neval is not used here\"\n" + benchLine + "\n",
			"set -o pipefail\necho \"note:\nsource is not used\"\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
			"set -o pipefail\necho \"note:\nalias is not used\"\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
			"set -o pipefail\necho { eval\n" + benchLine + "\n",
			"set -o pipefail\ntime -- [[ \"$a\" =~ b|# ]]\n" + benchLine + "\n",
			"set -o pipefail\nf() { echo \"$(awk '{ exit 0 }' /dev/null)\"; }\n" + benchLine + "\n",
			"set -o pipefail\nfunction f { echo \"$(awk '{ exit 0 }' /dev/null)\"; }\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid r6_1 script #%d rejected: %v", i, err)
			}
		}

		mutatedValidGate := mutateCIJobYAML(t, rawWF, "bench", func(t *testing.T, jobNode *yaml.Node) {
			_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
			yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\necho \"note:\neval is not used here\"\n")
		})
		if err := checkBenchFuzzRoutingBenchmarkGate(mutatedValidGate); err != nil {
			t.Fatalf("valid routing-gate multiline quoted eval note rejected: %v", err)
		}
	})

	t.Run("r6_2_comment_aware_multiline_cmd_subst", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "c1a_post_bench_multiline_dquote_comment_paren_or_true",
				run:     "set -o pipefail\n" + benchLine + " \"$(\n  echo /dev/null # )\"\n)\" || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "c1b_paired_comment_paren_subshell_or_true",
				run:     "set -o pipefail\na=\"$(\n  echo 1 # )\"\n)\"\n( # \"\n  " + benchLine + "\n  b=\"$(\n    echo 2 # )\"\n  )\"\n) || true # \"\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "c1d_paired_param_brace_comment_paren_subshell_or_true",
				run:     "set -o pipefail\na=\"${UNSET_X:-$(\n  echo 1 # )}\"\n)}\"\n( # \"\n  " + benchLine + "\n  b=\"${UNSET_X:-$(\n    echo 2 # )}\"\n  )}\"\n) || true # \"\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\nMSG=\"$(\n  # don't panic\n  echo ok\n)\"\n" + benchLine + "\n",
			"set -o pipefail\nMSG=\"$(\n  echo a#b\n)\"\n" + benchLine + "\n",
			"set -o pipefail\nMSG=\"${UNSET_X:-$(\n  # don't panic\n  echo ok\n)}\"\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid r6_2 script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r6_3_coproc_select_backtick_and_swallowed_subst", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "c3a_coproc_select_bench",
				run:     "set -o pipefail\ncoproc select x in 1; do\n  " + benchLine + "\n  break\ndone <<< \"1\"\nwait\n",
				wantErr: "must not run benchmark command in background with coproc",
			},
			{
				name:    "c3b_post_bench_unquoted_multiline_backtick_or_true",
				run:     "set -o pipefail\n" + benchLine + " `\n  echo /dev/null\n` || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "c3b_post_bench_unquoted_multiline_backtick_bg",
				run:     "set -o pipefail\n" + benchLine + " `\n  echo /dev/null\n` &\nwait\n",
				wantErr: "must not run benchmark command in background with &",
			},
			{
				name:    "c3c_post_bench_dquoted_multiline_backtick_or_true",
				run:     "set -o pipefail\n" + benchLine + " \"`\n  echo /dev/null\n`\" || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
			{
				name:    "c3d_echo_multiline_cmd_subst_bench",
				run:     "set -o pipefail\necho $(\n  " + benchLine + "\n)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "c3d_export_multiline_cmd_subst_bench",
				run:     "set -o pipefail\nexport OUT=$(\n  " + benchLine + "\n)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "c3d_echo_multiline_backtick_bench",
				run:     "set -o pipefail\necho `\n  " + benchLine + "\n`\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "c3e_export_dquoted_multiline_cmd_subst_bench",
				run:     "set -o pipefail\nexport OUT=\"$(\n  " + benchLine + "\n)\"\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "c3f_cat_multiline_proc_subst_bench",
				run:     "set -o pipefail\ncat <(\n  " + benchLine + "\n)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "c3f_echo_multiline_param_brace_cmd_subst_bench",
				run:     "set -o pipefail\necho ${UNSET_X:-$(\n  " + benchLine + "\n)}\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "c3f_echo_multiline_param_brace_nextline_cmd_subst_bench",
				run:     "set -o pipefail\necho ${UNSET_X:-\n$(\n  " + benchLine + "\n)}\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\ncoproc select x in 1; do\n  echo \"$x\"\n  break\ndone <<< \"1\"\nwait\n" + benchLine + "\n",
			"set -o pipefail\nx=`\n  date\n`\n" + benchLine + "\n",
			"set -o pipefail\n" + benchLine + " `\n  echo /dev/null\n`\n",
			"set -o pipefail\ncat <(\n  echo hi\n)\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid r6_3 script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r6_4_pin_r5_mutants_mq_mba_mal_met_mspc", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "mq_phantom_dquote_counts_dead_quoted_bench",
				run:     "set -o pipefail\nx=\"$(\n  date\n)\"\n: \"\n" + benchLine + "\n\"\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "mq_status_discarded_echo_dquoted_cmd_subst_bench",
				run:     "set -o pipefail\necho \"$(\n  " + benchLine + "\n)\"\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "mq_phantom_dquote_param_brace_counts_dead_quoted_bench",
				run:     "set -o pipefail\nx=\"${y:-\n  default}\"\n: \"\n" + benchLine + "\n\"\n",
				wantErr: "missing active benchmark command",
			},
			{
				name:    "mba_bash_aliases_alone_disables_awk_blanking",
				run:     "set -o pipefail\nBASH_ALIASES[awk]=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "mal_alias_alone_disables_awk_blanking",
				run:     "set -o pipefail\nalias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "mal_quoted_alias_alone_disables_awk_blanking",
				run:     "set -o pipefail\n\"al\"\"ias\" awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "msh_shopt_expand_aliases_alone_disables_awk_blanking",
				run:     "set -o pipefail\nshopt -s expand_aliases\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "met_time_p_eval_rejected",
				run:     "set -o pipefail\ntime -p eval \"$x\"\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "met_time_p_double_dash_eval_rejected",
				run:     "set -o pipefail\ntime -p -- eval \"$x\"\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "mspc_spaced_awk_func_def_exit_zero",
				run:     "set -o pipefail\nawk () { trap \"$1\" \"$2\"; }\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "mspc_spaced_command_func_def_exit_zero",
				run:     "set -o pipefail\ncommand () { trap \"$2\" EXIT; }\ncommand awk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "time_double_dash_double_bracket_regex_hash_or_true",
				run:     "set -o pipefail\ntime -- [[ \"$a\" =~ b|# ]]\n(\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("r7_1_spaced_glued_parens_shopt_posix_and_nested_case_arms", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "new1a_awk_spaced_parens",
				run:     "set -o pipefail\nawk ( ) { trap \"$1\" \"$2\"; }\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "new1a_gawk_spaced_parens_newline_brace",
				run:     "set -o pipefail\ngawk ( )\n{ trap \"$1\" \"$2\"; }\ngawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "new1a_command_spaced_parens",
				run:     "set -o pipefail\ncommand ( ) { trap \"$2\" \"$3\"; }\ncommand awk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "new1a_builtin_spaced_parens",
				run:     "set -o pipefail\nbuiltin ( ) { trap \"$2\" \"$3\"; }\nbuiltin awk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "new1a_env_spaced_parens",
				run:     "set -o pipefail\nenv ( ) { trap \"$2\" \"$3\"; }\nenv awk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "new1a_awk_glued_open_paren",
				run:     "set -o pipefail\nawk( ) { trap \"$1\" \"$2\"; }\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "new1a_command_glued_open_paren",
				run:     "set -o pipefail\ncommand( ) { trap \"$2\" \"$3\"; }\ncommand awk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "new1b_shopt_backtick_expand_aliases",
				run:     "set -o pipefail\nshopt -s `echo expand_aliases`\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "new1b_shopt_brace_expand_aliases_nullglob",
				run:     "set -o pipefail\nshopt -s {expand_aliases,nullglob}\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "new1b_shopt_brace_expand_aliases_suffix",
				run:     "set -o pipefail\nshopt -s expand_aliases{,}\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "new1b_shopt_backtick_dynamic_opt",
				run:     "set -o pipefail\nshopt -s `printf '%s%s' expand_ aliases`\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "p1_1_shopt_so_posix",
				run:     "set -o pipefail\nshopt -so posix\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "p1_1_shopt_s_o_posix",
				run:     "set -o pipefail\nshopt -s -o posix\na=a\n${a}lias awk=trap\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "p1_1_shopt_o_s_posix",
				run:     "set -o pipefail\nshopt -o -s posix\na=a\n${a}lias awk=trap\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "p1_1_set_o_backtick_posix",
				run:     "set -o pipefail\nset -o `echo posix`\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "nested_glued_case_arm_awk_def",
				run:     "set -o pipefail\ncase x in x) case y in y)awk() { trap \"$1\" \"$2\"; };; esac;; esac\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "nested_glued_case_arm_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\ncase x in x) case y in (y)eval \"$x\";; esac;; esac\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		rawWF := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
		gateCases := []struct {
			name    string
			inject  string
			wantErr string
		}{
			{
				name:    "gate_new1a_awk_spaced_parens",
				inject:  "awk ( ) { trap \"$1\" \"$2\"; }\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_new1a_command_spaced_parens",
				inject:  "command ( ) { trap \"$2\" \"$3\"; }\ncommand awk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_new1a_awk_glued_open_paren",
				inject:  "awk( ) { trap \"$1\" \"$2\"; }\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_new1b_shopt_backtick_expand_aliases",
				inject:  "shopt -s `echo expand_aliases`\na=a\n${a}lias awk=eval\nawk 'exit 0'\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_new1b_shopt_brace_expand_aliases",
				inject:  "shopt -s {expand_aliases,nullglob}\na=a\n${a}lias awk=eval\nawk 'exit 0'\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_p1_1_shopt_so_posix",
				inject:  "shopt -so posix\na=a\n${a}lias awk=eval\nawk 'exit 0'\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_p1_1_shopt_s_o_posix",
				inject:  "shopt -s -o posix\na=a\n${a}lias awk=trap\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_p1_1_set_o_backtick_posix",
				inject:  "set -o `echo posix`\na=a\n${a}lias awk=eval\nawk 'exit 0'\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gate_nested_glued_case_arm_awk_def",
				inject:  "case x in x) case y in y)awk() { trap \"$1\" \"$2\"; };; esac;; esac\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
		}
		for _, tc := range gateCases {
			t.Run(tc.name, func(t *testing.T) {
				mutated := mutateCIJobYAML(t, rawWF, "bench", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
					yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n"+tc.inject)
				})
				err := checkBenchFuzzRoutingBenchmarkGate(mutated)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkBenchFuzzRoutingBenchmarkGate() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\nshopt -s {nullglob,dotglob}\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
			"set -o pipefail\nshopt -s nullglob\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid r7_1 script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r7_2_assign_multiline_subst_trailing_cmd_or_subst", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "n3a_assign_cmd_subst_trailing_true",
				run:     "set -o pipefail\nx=$(\n  " + benchLine + "\n) true\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "n3b_assign_cmd_subst_trailing_assign_subst",
				run:     "set -o pipefail\nx=$(\n  " + benchLine + "\n) y=$(true)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "n3b_assign_cmd_subst_trailing_quoted_assign_subst",
				run:     "set -o pipefail\nx=$(\n  " + benchLine + "\n) y=\"$(true)\"\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "n3d_assign_backtick_trailing_colon",
				run:     "set -o pipefail\nx=`\n  " + benchLine + "\n` :\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "n3e_assign_param_brace_cmd_subst_trailing_colon",
				run:     "set -o pipefail\nx=${UNSET_V:-$(\n  " + benchLine + "\n)} :\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "n3g_assign_cmd_subst_concat_subst",
				run:     "set -o pipefail\nx=$(\n  " + benchLine + "\n)$(true)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "assign_cmd_subst_trailing_multiline_subst",
				run:     "set -o pipefail\nx=$(\n  " + benchLine + "\n) y=$(\n  true\n)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "subshell_assign_cmd_subst_trailing_true",
				run:     "set -o pipefail\n(\n  x=$(\n    " + benchLine + "\n  ) true\n)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "assign_cmd_subst_or_true_keeps_or_error",
				run:     "set -o pipefail\nx=$(\n  " + benchLine + "\n) || true\n",
				wantErr: "must not suppress benchmark failure with ||",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\nx=$(\n  " + benchLine + "\n)\n",
			"set -o pipefail\nx=$(\n  " + benchLine + "\n) y=1\n",
			"set -o pipefail\nx=$(\n  " + benchLine + "\n) >/dev/null\n",
			"set -o pipefail\n" + benchLine + " \"$(\n  echo ok\n)\"\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid r7_2 script #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("r7_3_pin_r6_mutants_mfh_msetd_msetx_mexp", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "mfh_function_keyword_body_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\nfunction f { eval \"$x\"; }\nf\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "mfh_function_keyword_parens_body_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\nfunction f() { eval \"$x\"; }\nf\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "msetd_set_o_dynamic_var_posix",
				run:     "set -o pipefail\no=posix\nset -o \"$o\"\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "msetx_set_eo_clustered_posix",
				run:     "set -o pipefail\nset -eo posix\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "mexp_export_posixly_correct",
				run:     "set -o pipefail\nexport POSIXLY_CORRECT=1\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "mexp_declare_posixly_correct",
				run:     "set -o pipefail\ndeclare POSIXLY_CORRECT=1\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "mexp_typeset_posixly_correct",
				run:     "set -o pipefail\ntypeset POSIXLY_CORRECT=1\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "readonly_posixly_correct",
				run:     "set -o pipefail\nreadonly POSIXLY_CORRECT=1\na=a\n${a}lias awk=eval\nawk 'exit 0'\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("func_header_glued_braces_and_spaced_parens", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "spaced_parens_glued_brace_shopt_posix",
				run:     "set -o pipefail\nf ( ){ shopt -so posix; }\nf\na=a\n${a}lias awk=trap\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "glued_open_paren_glued_brace_awk_def",
				run:     "set -o pipefail\nf( ){ awk() { trap \"$1\" \"$2\"; }; }\nf\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "spaced_parens_glued_brace_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\nf ( ){ eval \"$x\"; }\nf\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "glued_open_paren_glued_brace_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\nf( ){ eval \"$x\"; }\nf\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "function_kw_spaced_parens_glued_brace_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\nfunction f ( ){ eval \"$x\"; }\nf\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "function_kw_glued_open_paren_glued_brace_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\nfunction f( ){ eval \"$x\"; }\nf\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
			{
				name:    "function_kw_awk_glued_open_paren",
				run:     "set -o pipefail\nfunction awk( ) { trap \"$1\" \"$2\"; }\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "function_kw_command_glued_open_paren",
				run:     "set -o pipefail\nfunction command( ) { trap \"$2\" \"$3\"; }\ncommand awk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "spaced_parens_glued_subshell_eval",
				run:     "set -o pipefail\nx=\"exi\"; x=\"${x}t 0\"\nf ( )(eval \"$x\")\nf\n" + benchLine + "\n",
				wantErr: "must not use eval",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		rawWF := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
		routingCases := []struct {
			name    string
			inject  string
			wantErr string
		}{
			{
				name:    "routing_spaced_parens_glued_brace_shopt_posix",
				inject:  "f ( ){ shopt -so posix; }\nf\na=a\n${a}lias awk=trap\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_glued_open_paren_glued_brace_awk_def",
				inject:  "f( ){ awk() { trap \"$1\" \"$2\"; }; }\nf\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_spaced_parens_glued_brace_eval",
				inject:  "x=\"exi\"; x=\"${x}t 0\"\nf ( ){ eval \"$x\"; }\nf\n",
				wantErr: "must not use eval",
			},
			{
				name:    "routing_function_kw_spaced_parens_glued_brace_eval",
				inject:  "x=\"exi\"; x=\"${x}t 0\"\nfunction f ( ){ eval \"$x\"; }\nf\n",
				wantErr: "must not use eval",
			},
			{
				name:    "routing_function_kw_awk_glued_open_paren",
				inject:  "function awk( ) { trap \"$1\" \"$2\"; }\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_function_kw_command_glued_open_paren",
				inject:  "function command( ) { trap \"$2\" \"$3\"; }\ncommand awk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
		}
		for _, tc := range routingCases {
			t.Run(tc.name, func(t *testing.T) {
				mutated := mutateCIJobYAML(t, rawWF, "bench", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
					yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n"+tc.inject)
				})
				err := checkBenchFuzzRoutingBenchmarkGate(mutated)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkBenchFuzzRoutingBenchmarkGate() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
	})

	t.Run("dynamic_shopt_and_set_flag_words", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "shopt_dynamic_flag_var",
				run:     "set -o pipefail\nf=so; x=posix\nshopt -\"$f\" \"$x\"\na=a\n${a}lias awk=trap\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "shopt_dynamic_flag_backtick",
				run:     "set -o pipefail\nshopt -`printf '\\163\\157'` `printf '\\160\\157\\163\\151\\170'`\na=a\n${a}lias awk=trap\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "set_dynamic_flag_var",
				run:     "set -o pipefail\nf=o; x=posix\nset -\"$f\" \"$x\"\na=a\n${a}lias awk=trap\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "set_dynamic_flag_backtick",
				run:     "set -o pipefail\nset -`printf '\\157'` `printf '\\160\\157\\163\\151\\170'`\na=a\n${a}lias awk=trap\nawk 'exit 0' EXIT\n" + benchLine + "\n",
				wantErr: "must not short-circuit with exit 0",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		rawWF := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
		for _, tc := range []struct {
			name   string
			inject string
		}{
			{
				name:   "routing_shopt_dynamic_flag_var",
				inject: "f=so; x=posix\nshopt -\"$f\" \"$x\"\na=a\n${a}lias awk=trap\nawk 'exit 0' EXIT\n",
			},
			{
				name:   "routing_set_dynamic_flag_var",
				inject: "f=o; x=posix\nset -\"$f\" \"$x\"\na=a\n${a}lias awk=trap\nawk 'exit 0' EXIT\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mutated := mutateCIJobYAML(t, rawWF, "bench", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
					yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n"+tc.inject)
				})
				err := checkBenchFuzzRoutingBenchmarkGate(mutated)
				if err == nil || !strings.Contains(err.Error(), "must not short-circuit with exit 0") {
					t.Fatalf("checkBenchFuzzRoutingBenchmarkGate() = %v, want exit 0 rejection", err)
				}
			})
		}

		valid := []string{
			"set -o pipefail\nset -- \"$@\"\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
			"set -o pipefail\nset -- \"$1\"\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
			"set -o pipefail\nset -o pipefail -- \"$@\"\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid dynamic-flag control #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("group_tracker_enclosing_brace_array_and_cmdpos_subst", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			run     string
			wantErr string
		}{
			{
				name:    "enclosing_brace_concat_subst",
				run:     "set -o pipefail\nx=${UNSET_V:-$(\n  " + benchLine + "\n)$(true)}\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "enclosing_brace_space_multiline_subst",
				run:     "set -o pipefail\nx=${UNSET_V:-$(\n  " + benchLine + "\n) $(\n  true\n)}\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "enclosing_brace_nextline_subst",
				run:     "set -o pipefail\nx=${UNSET_V:-$(\n  " + benchLine + "\n)\n$(true)}\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "enclosing_brace_nextline_quoted_subst",
				run:     "set -o pipefail\nx=${UNSET_V:-$(\n  " + benchLine + "\n)\n\"$(true)\"}\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "nested_cmd_subst_assign_trailing_true",
				run:     "set -o pipefail\ny=$(\n  x=$(\n    " + benchLine + "\n  ) true\n)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "compound_array_inline_second_subst",
				run:     "set -o pipefail\nx=($(\n  " + benchLine + "\n) $(true))\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "compound_array_multiline_second_subst",
				run:     "set -o pipefail\nx=(\n  $(\n    " + benchLine + "\n  )\n  $(true)\n)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "compound_array_multiline_quoted_second_subst",
				run:     "set -o pipefail\nx=(\n  $(\n    " + benchLine + "\n  )\n  \"$(true)\"\n)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "compound_array_trailing_cmd",
				run:     "set -o pipefail\nx=($(\n  " + benchLine + "\n)) true\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "declare_compound_array_swallows_exit",
				run:     "set -o pipefail\ndeclare -a x=(\n  $(\n    " + benchLine + "\n  )\n)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "cmdpos_multiline_subst_trailing_true",
				run:     "set -o pipefail\n$(\n  " + benchLine + " >/dev/null\n) true\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "cmdpos_multiline_backtick_trailing_colon",
				run:     "set -o pipefail\n`\n  " + benchLine + " >/dev/null\n` :\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "assign_subst_trailing_multiline_brace_subst",
				run:     "set -o pipefail\nx=$(\n  " + benchLine + "\n) y=${UNSET_V:-\n  $(true)\n}\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
			{
				name:    "assign_subst_trailing_multiline_array_subst",
				run:     "set -o pipefail\nx=$(\n  " + benchLine + "\n) y=(\n  $(true)\n)\n",
				wantErr: "must not suppress benchmark failure in command or process substitution",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep(tc.run))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\nx=${UNSET_V:-$(\n  " + benchLine + "\n)}\n",
			"set -o pipefail\nx=${UNSET_V:-$(\n  " + benchLine + "\n) foo}\n",
			"set -o pipefail\nx=(\n  $(\n    " + benchLine + "\n  )\n)\n",
			"set -o pipefail\nx=($(\n  " + benchLine + "\n) foo)\n",
			"set -o pipefail\na=1 x=$(\n  " + benchLine + "\n)\n",
			"set -o pipefail\nx=$(\n  " + benchLine + "\n) # trailing comment\n",
			"set -o pipefail\n" + benchLine + " \"$(\n  echo ok\n)\" -count=1\n",
			"set -o pipefail\n" + benchLine + " $(\n  echo ok\n) -count=1\n",
			"set -o pipefail\n$(\n  " + benchLine + " >/dev/null\n)\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid group-tracker control #%d rejected: %v", i, err)
			}
		}
	})

	t.Run("func_header_glued_compound_keyword_bodies", func(t *testing.T) {
		t.Parallel()
		benchCases := []struct {
			name    string
			inject  string
			wantErr string
		}{
			{
				name:    "awk_glued_if",
				inject:  "awk()if true; then trap \"$1\" \"$2\"; fi\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "awk_spaced_parens_glued_if",
				inject:  "awk ()if true; then trap \"$1\" \"$2\"; fi\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "awk_inner_space_glued_if",
				inject:  "awk( )if true; then trap \"$1\" \"$2\"; fi\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "awk_spaced_both_glued_until",
				inject:  "awk ( )until false; do trap \"$1\" \"$2\"; break; done\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "gawk_glued_for",
				inject:  "gawk()for _ in 1; do trap \"$1\" \"$2\"; done\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "awk_glued_for_arith",
				inject:  "awk()for((i=0;i<1;i++)); do trap \"$1\" \"$2\"; done\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "awk_glued_while",
				inject:  "awk()while false; do :; done\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "awk_glued_case",
				inject:  "awk()case 1 in 1) trap \"$1\" \"$2\";; esac\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "awk_glued_select",
				inject:  "awk()select _ in 1; do break; done\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "awk_glued_double_bracket",
				inject:  "awk()[[ 1 -eq 1 ]]\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "command_glued_if",
				inject:  "command()if true; then trap \"$1\" \"$2\"; fi\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "env_glued_for",
				inject:  "env()for _ in 1; do trap \"$1\" \"$2\"; done\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "builtin_spaced_glued_while",
				inject:  "builtin ( )while false; do :; done\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "nested_brace_awk_glued_if",
				inject:  "f( ){ awk()if true; then trap \"$1\" \"$2\"; fi; }\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "nested_if_subshell_awk_glued_if",
				inject:  "f()if(awk()if true; then trap \"$1\" \"$2\"; fi); then :; fi\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "eval_in_glued_if_condition",
				inject:  "f()if eval \"$x\"; then :; fi\n",
				wantErr: "must not use eval",
			},
			{
				name:    "eval_in_spaced_glued_while_condition",
				inject:  "f ( )while eval \"$x\"; do :; done\n",
				wantErr: "must not use eval",
			},
			{
				name:    "eval_in_glued_until_condition",
				inject:  "f()until eval \"$x\"; do :; done\n",
				wantErr: "must not use eval",
			},
			{
				name:    "eval_in_glued_if_subshell_condition",
				inject:  "f()if(eval \"$x\"); then :; fi\n",
				wantErr: "must not use eval",
			},
		}
		for _, tc := range benchCases {
			t.Run(tc.name, func(t *testing.T) {
				err := checkRunBenchStepPipefail(mkStep("set -o pipefail\n" + tc.inject + benchLine + "\n"))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkRunBenchStepPipefail() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		rawWF := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
		for _, tc := range []struct {
			name    string
			inject  string
			wantErr string
		}{
			{
				name:    "routing_awk_glued_if",
				inject:  "awk()if true; then trap \"$1\" \"$2\"; fi\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_awk_spaced_glued_until",
				inject:  "awk ( )until false; do trap \"$1\" \"$2\"; break; done\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_gawk_glued_for",
				inject:  "gawk()for _ in 1; do trap \"$1\" \"$2\"; done\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_command_glued_if",
				inject:  "command()if true; then trap \"$1\" \"$2\"; fi\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_env_glued_for",
				inject:  "env()for _ in 1; do trap \"$1\" \"$2\"; done\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_builtin_spaced_glued_while",
				inject:  "builtin ( )while false; do :; done\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_nested_awk_glued_if",
				inject:  "f( ){ awk()if true; then trap \"$1\" \"$2\"; fi; }\nawk 'exit 0' EXIT\n",
				wantErr: "must not short-circuit with exit 0",
			},
			{
				name:    "routing_eval_in_glued_if_condition",
				inject:  "f()if eval \"$x\"; then :; fi\n",
				wantErr: "must not use eval",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mutated := mutateCIJobYAML(t, rawWF, "bench", func(t *testing.T, jobNode *yaml.Node) {
					_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
					yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n"+tc.inject)
				})
				err := checkBenchFuzzRoutingBenchmarkGate(mutated)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("checkBenchFuzzRoutingBenchmarkGate() = %v, want substring %q", err, tc.wantErr)
				}
			})
		}

		valid := []string{
			"set -o pipefail\nf()if true; then :; fi\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
			"set -o pipefail\nf()for eval in a; do :; done\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
			"set -o pipefail\nf()[[ eval == a ]]\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
			"set -o pipefail\nf()for source in a; do :; done\nawk '{ exit 0 }' /dev/null\n" + benchLine + "\n",
		}
		for i, script := range valid {
			if err := checkRunBenchStepPipefail(mkStep(script)); err != nil {
				t.Fatalf("valid glued-keyword control #%d rejected: %v", i, err)
			}
		}
	})
}
