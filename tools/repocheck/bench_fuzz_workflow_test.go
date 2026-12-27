// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	benchFuzzWorkflowPath      = ".github/workflows/bench-fuzz.yml"
	benchFuzzArtifactName      = "bench-head"
	benchFuzzArtifactPath      = "${{ runner.temp }}/bench-head.txt"
	benchFuzzArtifactRetention = 30
	uploadArtifactPinnedUsesRE = `^actions/upload-artifact@[0-9a-f]{40}$`
)

var uploadArtifactPinnedRE = regexp.MustCompile(uploadArtifactPinnedUsesRE)

// normalizeWorkflowCondition strips optional ${{ ... }} framing and collapses
// whitespace so equivalent GitHub Actions if: expressions compare cleanly.
func normalizeWorkflowCondition(v any) (string, bool) {
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(s)
	if inner, hasPrefix := strings.CutPrefix(s, "${{"); hasPrefix {
		inner, hasSuffix := strings.CutSuffix(inner, "}}")
		if !hasSuffix {
			return "", false
		}
		s = strings.TrimSpace(inner)
	}
	return strings.Join(strings.Fields(s), " "), true
}

func isScheduleOrPushMainCondition(v any, benchStepID string) bool {
	norm, ok := normalizeWorkflowCondition(v)
	if !ok || benchStepID == "" {
		return false
	}
	compact := strings.ReplaceAll(norm, " ", "")
	// Require !cancelled() (never always()) AND steps.<benchStepID>.outcome == 'success'
	// so bench-head.txt is uploaded when a later step (such as the routing gate)
	// fails, is never uploaded as a 0-byte/partial file when Run microbenchmarks
	// fails, and never triggers spurious if-no-files-found errors when checkout
	// or Go setup fails.
	wantOutcome := "steps." + benchStepID + ".outcome=='success'"
	prefixA := "!cancelled()&&" + wantOutcome + "&&("
	prefixB := wantOutcome + "&&!cancelled()&&("
	var inner string
	switch {
	case strings.HasPrefix(compact, prefixA) && strings.HasSuffix(compact, ")"):
		inner = compact[len(prefixA) : len(compact)-1]
	case strings.HasPrefix(compact, prefixB) && strings.HasSuffix(compact, ")"):
		inner = compact[len(prefixB) : len(compact)-1]
	default:
		return false
	}
	switch inner {
	case `github.event_name=='schedule'||(github.event_name=='push'&&github.ref=='refs/heads/main')`,
		`(github.event_name=='push'&&github.ref=='refs/heads/main')||github.event_name=='schedule'`,
		`github.event_name=='schedule'||(github.ref=='refs/heads/main'&&github.event_name=='push')`,
		`(github.ref=='refs/heads/main'&&github.event_name=='push')||github.event_name=='schedule'`:
		return true
	default:
		return false
	}
}

type benchFuzzRunDefaults struct {
	Run struct {
		Shell string `yaml:"shell"`
	} `yaml:"run"`
}

func checkBenchFuzzRunDefaults(scope string, defaults benchFuzzRunDefaults) error {
	if shell := strings.TrimSpace(defaults.Run.Shell); shell != "" && shell != "bash" {
		return fmt.Errorf("%s %s defaults.run.shell = %q, want empty (default bash) or \"bash\"", benchFuzzWorkflowPath, scope, defaults.Run.Shell)
	}
	return nil
}

// checkBenchFuzzBenchArtifactUpload verifies that .github/workflows/bench-fuzz.yml
// retains minimal read-only permissions, does not override defaults.run.shell
// away from bash, writes ${RUNNER_TEMP}/bench-head.txt in jobs.bench with
// active top-level pipefail protection (so tee cannot mask benchmark failures),
// and uploads that file via a SHA-pinned actions/upload-artifact step strictly
// on schedule and push-to-main runs with 30-day retention and
// if-no-files-found: error.
func checkBenchFuzzBenchArtifactUpload(raw string) error {
	var wf struct {
		On          any                  `yaml:"on"`
		Permissions map[string]string    `yaml:"permissions"`
		Defaults    benchFuzzRunDefaults `yaml:"defaults"`
		Jobs        map[string]struct {
			Defaults benchFuzzRunDefaults `yaml:"defaults"`
			Steps    []ciWorkflowStep     `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		return fmt.Errorf("unmarshaling %s: %w", benchFuzzWorkflowPath, err)
	}
	if !workflowOnHasTrigger(wf.On, "schedule") || !workflowOnHasTrigger(wf.On, "push") {
		return fmt.Errorf("%s must trigger on both schedule and push", benchFuzzWorkflowPath)
	}
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		return fmt.Errorf("%s permissions = %v, want strictly contents: read", benchFuzzWorkflowPath, wf.Permissions)
	}
	if err := checkBenchFuzzRunDefaults("workflow", wf.Defaults); err != nil {
		return err
	}
	benchJob, ok := wf.Jobs["bench"]
	if !ok {
		return fmt.Errorf("%s is missing jobs.bench", benchFuzzWorkflowPath)
	}
	if err := checkBenchFuzzRunDefaults("jobs.bench", benchJob.Defaults); err != nil {
		return err
	}

	var fuzzUploadUses string
	if fuzzJob, hasFuzz := wf.Jobs["fuzz"]; hasFuzz {
		for _, s := range fuzzJob.Steps {
			if strings.HasPrefix(s.Uses, "actions/upload-artifact@") {
				fuzzUploadUses = strings.TrimSpace(s.Uses)
				break
			}
		}
	}

	runBenchIdx := -1
	uploadIdx := -1
	var uploadStep ciWorkflowStep
	for i, step := range benchJob.Steps {
		if isRunBenchStepRun(step.Run) {
			if runBenchIdx >= 0 {
				return fmt.Errorf("%s jobs.bench defines multiple benchmark steps writing ${RUNNER_TEMP}/bench-head.txt", benchFuzzWorkflowPath)
			}
			runBenchIdx = i
		}
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") {
			if uploadIdx >= 0 {
				return fmt.Errorf("%s jobs.bench defines multiple actions/upload-artifact steps", benchFuzzWorkflowPath)
			}
			uploadIdx = i
			uploadStep = step
		}
	}
	if runBenchIdx < 0 {
		return fmt.Errorf("%s jobs.bench missing benchmark step writing ${RUNNER_TEMP}/bench-head.txt", benchFuzzWorkflowPath)
	}
	benchStep := benchJob.Steps[runBenchIdx]
	benchStepID := strings.TrimSpace(benchStep.ID)
	if benchStepID == "" {
		return fmt.Errorf("%s jobs.bench benchmark step must set id so upload-artifact can gate on its outcome", benchFuzzWorkflowPath)
	}
	if err := checkRunBenchStepPipefail(benchStep); err != nil {
		return fmt.Errorf("%s jobs.bench benchmark step: %w", benchFuzzWorkflowPath, err)
	}
	if uploadIdx < 0 {
		return fmt.Errorf("%s jobs.bench missing actions/upload-artifact step for %s", benchFuzzWorkflowPath, benchFuzzArtifactPath)
	}
	if uploadIdx <= runBenchIdx {
		return fmt.Errorf("%s jobs.bench upload-artifact step[%d] must run after benchmark step[%d]", benchFuzzWorkflowPath, uploadIdx, runBenchIdx)
	}
	uses := strings.TrimSpace(uploadStep.Uses)
	if !uploadArtifactPinnedRE.MatchString(uses) {
		return fmt.Errorf("%s jobs.bench upload-artifact uses %q, want full 40-char SHA pin", benchFuzzWorkflowPath, uploadStep.Uses)
	}
	if fuzzUploadUses != "" && uses != fuzzUploadUses {
		return fmt.Errorf("%s jobs.bench upload-artifact uses %q, want same pin as jobs.fuzz (%q)", benchFuzzWorkflowPath, uses, fuzzUploadUses)
	}
	if !isScheduleOrPushMainCondition(uploadStep.If, benchStepID) {
		return fmt.Errorf("%s jobs.bench upload-artifact if = %v, want !cancelled() && steps.%s.outcome == 'success' && schedule or push-to-main guard", benchFuzzWorkflowPath, uploadStep.If, benchStepID)
	}
	if continueOnErrorSet(uploadStep.ContinueOnError) {
		return fmt.Errorf("%s jobs.bench upload-artifact must not set continue-on-error", benchFuzzWorkflowPath)
	}
	name, ok := uploadStep.With["name"].(string)
	name = strings.TrimSpace(name)
	if !ok || name == "" || strings.Contains(name, "${{") {
		return fmt.Errorf("%s jobs.bench upload-artifact with.name = %v, want static non-empty name without expression interpolation", benchFuzzWorkflowPath, uploadStep.With["name"])
	}
	if name != benchFuzzArtifactName {
		return fmt.Errorf("%s jobs.bench upload-artifact with.name = %q, want %q", benchFuzzWorkflowPath, name, benchFuzzArtifactName)
	}
	uploadPath, ok := uploadStep.With["path"].(string)
	if !ok || strings.TrimSpace(uploadPath) != benchFuzzArtifactPath {
		return fmt.Errorf("%s jobs.bench upload-artifact with.path = %v, want %q", benchFuzzWorkflowPath, uploadStep.With["path"], benchFuzzArtifactPath)
	}
	retention, ok := uploadStep.With["retention-days"].(int)
	if !ok || retention != benchFuzzArtifactRetention {
		return fmt.Errorf("%s jobs.bench upload-artifact with.retention-days = %v (%T), want integer %d", benchFuzzWorkflowPath, uploadStep.With["retention-days"], uploadStep.With["retention-days"], benchFuzzArtifactRetention)
	}
	ifNoFiles, ok := uploadStep.With["if-no-files-found"].(string)
	if !ok || strings.TrimSpace(ifNoFiles) != "error" {
		return fmt.Errorf("%s jobs.bench upload-artifact with.if-no-files-found = %v, want \"error\"", benchFuzzWorkflowPath, uploadStep.With["if-no-files-found"])
	}
	return nil
}

func isUploadArtifactStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	uses, ok := yamlMapLookup(step, "uses")
	return ok && uses != nil && strings.HasPrefix(uses.Value, "actions/upload-artifact@")
}

func runBenchStepWriteIndex(run string) int {
	teeIdx := strings.Index(run, `tee "${RUNNER_TEMP}/bench-head.txt"`)
	redirIdx := strings.Index(run, `> "${RUNNER_TEMP}/bench-head.txt"`)
	switch {
	case teeIdx < 0:
		return redirIdx
	case redirIdx < 0:
		return teeIdx
	case teeIdx < redirIdx:
		return teeIdx
	default:
		return redirIdx
	}
}

func runBenchStepExactWriteIndex(cmd string) int {
	blanked := blankQuotedShellSpans(cmd)
	for _, m := range benchFuzzHeadWriteRE.FindAllStringIndex(cmd, -1) {
		q := strings.IndexByte(cmd[m[0]:m[1]], '"')
		if blanked[m[0]:m[0]+q] == cmd[m[0]:m[0]+q] {
			return m[0]
		}
	}
	return -1
}

// findBalancedShellSubshellEndCommentAware scans a bash "$(...)" command
// substitution starting at openParenIdx ('(') to its matching ')', tracking
// quotes, ANSI-C quotes, nested expansions, case ... esac pattern arms,
// '[[ ... ]]' tests, and unquoted word-start '#' comments.
func findBalancedShellSubshellEndCommentAware(s string, openParenIdx int) (int, bool) {
	if openParenIdx >= len(s) || s[openParenIdx] != '(' {
		return 0, false
	}
	type caseFrame struct {
		state          byte // 'W' waiting for subject + `in`, 'P' pattern arm, 'B' body
		depth          int
		wordsAfterCase int
		atPatternStart bool
	}
	depth := 1
	subSingle := false
	subAnsiSingle := false
	subDouble := false
	subEsc := false
	expectingCmd := true
	inDoubleBracket := false
	var caseStack []caseFrame
	wordStart := -1
	hadWordToken := false
	flushWord := func(end int) {
		var w string
		if wordStart >= 0 && wordStart < end {
			w = s[wordStart:end]
		}
		wordStart = -1
		if w == "" && !hadWordToken {
			return
		}
		hadWordToken = false
		if inDoubleBracket {
			if w == "]]" {
				inDoubleBracket = false
				expectingCmd = false
			}
			return
		}
		if len(caseStack) > 0 {
			top := &caseStack[len(caseStack)-1]
			if top.depth == depth {
				switch top.state {
				case 'W':
					switch {
					case top.wordsAfterCase == 0:
						top.wordsAfterCase = 1
						expectingCmd = false
						return
					case top.wordsAfterCase == 1 && w == "in":
						top.state = 'P'
						top.atPatternStart = true
						expectingCmd = false
						return
					default:
						caseStack = caseStack[:len(caseStack)-1]
					}
				case 'P':
					if w == "esac" && top.atPatternStart {
						caseStack = caseStack[:len(caseStack)-1]
						expectingCmd = false
						return
					}
					top.atPatternStart = false
					expectingCmd = false
					return
				case 'B':
					if w == "esac" && expectingCmd {
						caseStack = caseStack[:len(caseStack)-1]
						expectingCmd = false
						return
					}
				}
			}
		}
		if w == "[[" && expectingCmd {
			inDoubleBracket = true
			expectingCmd = false
			return
		}
		if w == "case" && expectingCmd {
			caseStack = append(caseStack, caseFrame{state: 'W', depth: depth})
			expectingCmd = false
			return
		}
		if expectingCmd {
			switch w {
			case "then", "do", "else", "elif", "if", "while", "until", "!", "time", "-p", "--", "coproc", "{":
			default:
				expectingCmd = false
			}
		}
	}
	popIncompleteCaseAtDepth := func() {
		if len(caseStack) > 0 && caseStack[len(caseStack)-1].depth == depth && caseStack[len(caseStack)-1].state == 'W' {
			caseStack = caseStack[:len(caseStack)-1]
		}
	}
	for j := openParenIdx + 1; j < len(s); j++ {
		ch := s[j]
		if subEsc {
			subEsc = false
			continue
		}
		if subSingle {
			if ch == '\'' {
				subSingle = false
			}
			continue
		}
		if subAnsiSingle {
			if ch == '\\' && j+1 < len(s) {
				j++
				continue
			}
			if ch == '\'' {
				subAnsiSingle = false
			}
			continue
		}
		if subDouble {
			switch ch {
			case '\\':
				subEsc = true
			case '"':
				subDouble = false
			case '`':
				endIdx, ok := findBalancedShellBacktickEnd(s, j)
				if !ok {
					return 0, false
				}
				j = endIdx
			case '$':
				if j+1 < len(s) && s[j+1] == '[' {
					if endIdx, ok := matchBalancedShellBracketArithEnd(s, j+1); ok {
						j = endIdx
						continue
					}
				}
				if j+1 < len(s) && s[j+1] == '{' {
					endIdx, ok := findBalancedShellBraceParamEnd(s, j+1)
					if !ok {
						return 0, false
					}
					j = endIdx
					continue
				}
				if j+1 < len(s) && s[j+1] == '(' {
					if j+2 < len(s) && s[j+2] == '(' {
						if endIdx, ok := matchBalancedShellArithEnd(s, j+1); ok {
							j = endIdx
							continue
						}
					}
					endIdx, ok := findBalancedShellSubshellEndCommentAware(s, j+1)
					if !ok {
						return 0, false
					}
					j = endIdx
				}
			}
			continue
		}
		switch ch {
		case '#':
			if !inDoubleBracket && wordStart < 0 && !hadWordToken {
				nl := strings.IndexByte(s[j+1:], '\n')
				if nl < 0 {
					return 0, false
				}
				popIncompleteCaseAtDepth()
				if len(caseStack) == 0 || caseStack[len(caseStack)-1].depth != depth || caseStack[len(caseStack)-1].state != 'P' {
					expectingCmd = true
				}
				j += 1 + nl
				continue
			}
			hadWordToken = true
			if wordStart < 0 {
				wordStart = j
			}
		case '\\':
			hadWordToken = true
			subEsc = true
		case '\'':
			hadWordToken = true
			subSingle = true
		case '"':
			hadWordToken = true
			subDouble = true
		case '`':
			hadWordToken = true
			endIdx, ok := findBalancedShellBacktickEnd(s, j)
			if !ok {
				return 0, false
			}
			j = endIdx
		case '$':
			hadWordToken = true
			if j+1 < len(s) && s[j+1] == '\'' {
				subAnsiSingle = true
				j++
				continue
			}
			if j+1 < len(s) && s[j+1] == '{' {
				endIdx, ok := findBalancedShellBraceParamEnd(s, j+1)
				if !ok {
					return 0, false
				}
				j = endIdx
				continue
			}
			if j+1 < len(s) && s[j+1] == '(' {
				if j+2 < len(s) && s[j+2] == '(' {
					if endIdx, ok := matchBalancedShellArithEnd(s, j+1); ok {
						j = endIdx
						continue
					}
				}
				endIdx, ok := findBalancedShellSubshellEndCommentAware(s, j+1)
				if !ok {
					return 0, false
				}
				j = endIdx
				continue
			}
			if wordStart < 0 {
				wordStart = j
			}
		case ' ', '\t', '\r':
			flushWord(j)
		case '\n':
			flushWord(j)
			popIncompleteCaseAtDepth()
			if len(caseStack) == 0 || caseStack[len(caseStack)-1].depth != depth || caseStack[len(caseStack)-1].state != 'P' {
				expectingCmd = true
			}
		case '|', '&':
			flushWord(j)
			popIncompleteCaseAtDepth()
			if !inDoubleBracket && (len(caseStack) == 0 || caseStack[len(caseStack)-1].depth != depth || caseStack[len(caseStack)-1].state != 'P') {
				expectingCmd = true
			}
		case ';':
			flushWord(j)
			inDoubleBracket = false
			popIncompleteCaseAtDepth()
			if len(caseStack) > 0 && caseStack[len(caseStack)-1].state == 'B' && caseStack[len(caseStack)-1].depth == depth {
				if j+1 < len(s) && (s[j+1] == ';' || s[j+1] == '&') {
					caseStack[len(caseStack)-1].state = 'P'
					caseStack[len(caseStack)-1].atPatternStart = true
					expectingCmd = false
					j++
					if j+1 < len(s) && s[j] == ';' && s[j+1] == '&' {
						j++
					}
					continue
				}
			}
			expectingCmd = true
		case '(':
			flushWord(j)
			if inDoubleBracket {
				continue
			}
			if len(caseStack) > 0 && caseStack[len(caseStack)-1].state == 'P' && caseStack[len(caseStack)-1].depth == depth &&
				(j == 0 || s[j-1] != '$') {
				caseStack[len(caseStack)-1].atPatternStart = false
				continue
			}
			depth++
			expectingCmd = true
		case ')':
			flushWord(j)
			if inDoubleBracket {
				continue
			}
			popIncompleteCaseAtDepth()
			if len(caseStack) > 0 && caseStack[len(caseStack)-1].state == 'P' && caseStack[len(caseStack)-1].depth == depth {
				caseStack[len(caseStack)-1].state = 'B'
				caseStack[len(caseStack)-1].atPatternStart = false
				expectingCmd = true
				continue
			}
			depth--
			if depth == 0 {
				return j, true
			}
			expectingCmd = false
		default:
			hadWordToken = true
			if wordStart < 0 {
				wordStart = j
			}
		}
	}
	return 0, false
}

// findBalancedShellBraceParamEnd scans a bash parameter expansion starting at
// the '{' of "${...}" to its matching '}', tracking nested "${...}", quotes,
// backslash escapes, "$(...)", and backtick command substitutions.
func findBalancedShellBraceParamEnd(s string, openBraceIdx int) (int, bool) {
	if openBraceIdx >= len(s) || s[openBraceIdx] != '{' {
		return 0, false
	}
	depth := 1
	subSingle := false
	subAnsiSingle := false
	subDouble := false
	for i := openBraceIdx + 1; i < len(s); i++ {
		ch := s[i]
		switch {
		case subSingle:
			if ch == '\'' {
				subSingle = false
			}
		case subAnsiSingle:
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '\'' {
				subAnsiSingle = false
			}
		case subDouble:
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
				endIdx, ok := findBalancedShellSubshellEndCommentAware(s, i+1)
				if !ok {
					return 0, false
				}
				i = endIdx
				continue
			}
			if ch == '`' {
				endIdx, ok := findBalancedShellBacktickEnd(s, i)
				if !ok {
					return 0, false
				}
				i = endIdx
				continue
			}
			if ch == '$' && i+1 < len(s) && s[i+1] == '{' {
				endIdx, ok := findBalancedShellBraceParamEnd(s, i+1)
				if !ok {
					return 0, false
				}
				i = endIdx
				continue
			}
			if ch == '"' {
				subDouble = false
			}
		case ch == '\\':
			if i+1 < len(s) {
				i++
			}
		case ch == '\'':
			subSingle = true
		case ch == '$' && i+1 < len(s) && s[i+1] == '\'':
			subAnsiSingle = true
			i++
		case ch == '"':
			subDouble = true
		case ch == '$' && i+1 < len(s) && s[i+1] == '(':
			endIdx, ok := findBalancedShellSubshellEndCommentAware(s, i+1)
			if !ok {
				return 0, false
			}
			i = endIdx
		case ch == '`':
			endIdx, ok := findBalancedShellBacktickEnd(s, i)
			if !ok {
				return 0, false
			}
			i = endIdx
		case ch == '$' && i+1 < len(s) && s[i+1] == '{':
			depth++
			i++
		case ch == '}':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

// hasRawBackgroundAmpersand reports whether cmd contains a '&' that is not part
// of '&&', '|&', '>&', '<&', or '&>'.
func hasRawBackgroundAmpersand(cmd string) bool {
	for i := 0; i < len(cmd); i++ {
		if cmd[i] != '&' {
			continue
		}
		if (i > 0 && cmd[i-1] == '&') || (i+1 < len(cmd) && cmd[i+1] == '&') {
			continue
		}
		if i > 0 && (cmd[i-1] == '|' || cmd[i-1] == '>' || cmd[i-1] == '<') {
			continue
		}
		if i+1 < len(cmd) && cmd[i+1] == '>' {
			continue
		}
		return true
	}
	return false
}

// scanBlankQuotedShellSpans replaces quoted spans, escaped bytes, "${...}"
// parameter expansions, and "$(...)" or backtick command substitutions with
// same-length 'x' placeholders and reports whether s ends inside an unclosed
// single- or double-quoted span. When stopAtComment is true, scanning stops at
// an unquoted word-leading '#' comment.
func scanBlankQuotedShellSpans(s string, stopAtComment bool) (blanked string, inSingle, inDouble bool) {
	return scanBlankQuotedShellSpansMode(s, stopAtComment, false)
}

func scanBlankQuotedShellSpansMode(s string, stopAtComment, preserveUnclosedCmdSubst bool) (blanked string, inSingle, inDouble bool) {
	out := []byte(s)
	inAnsiSingle := false
	atWord := true
	for i := 0; i < len(out); i++ {
		ch := out[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			}
			out[i] = 'x'
		case inAnsiSingle:
			if ch == '\\' && i+1 < len(out) {
				out[i] = 'x'
				out[i+1] = 'x'
				i++
				continue
			}
			if ch == '\'' {
				inAnsiSingle = false
			}
			out[i] = 'x'
		case inDouble:
			if ch == '\\' && i+1 < len(out) {
				out[i] = 'x'
				out[i+1] = 'x'
				i++
				continue
			}
			if ch == '$' && i+1 < len(out) && out[i+1] == '(' {
				endIdx, ok := findBalancedShellSubshellEndCommentAware(s, i+1)
				if !ok {
					if preserveUnclosedCmdSubst {
						inDouble = false
						atWord = true
						i++
						continue
					}
					endIdx = len(out) - 1
				}
				for j := i; j <= endIdx; j++ {
					out[j] = 'x'
				}
				i = endIdx
				continue
			}
			if ch == '$' && i+1 < len(out) && out[i+1] == '{' {
				endIdx, ok := findBalancedShellBraceParamEnd(s, i+1)
				if !ok {
					if preserveUnclosedCmdSubst {
						inDouble = false
						atWord = true
						i++
						continue
					}
					endIdx = len(out) - 1
				}
				for j := i; j <= endIdx; j++ {
					out[j] = 'x'
				}
				i = endIdx
				continue
			}
			if ch == '`' {
				endIdx, ok := findBalancedShellBacktickEnd(s, i)
				if !ok {
					endIdx = len(out) - 1
				}
				for j := i; j <= endIdx; j++ {
					out[j] = 'x'
				}
				i = endIdx
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			out[i] = 'x'
		case stopAtComment && ch == '#' && atWord:
			return string(out), false, false
		case ch == '\\':
			atWord = false
			out[i] = 'x'
			if i+1 < len(out) {
				out[i+1] = 'x'
				i++
			}
		case ch == '\'':
			inSingle = true
			atWord = false
			out[i] = 'x'
		case ch == '"':
			inDouble = true
			atWord = false
			out[i] = 'x'
		case ch == '$' && i+1 < len(out) && out[i+1] == '\'':
			inAnsiSingle = true
			atWord = false
			out[i] = 'x'
			out[i+1] = 'x'
			i++
		case ch == '$' && i+1 < len(out) && out[i+1] == '(':
			atWord = false
			endIdx, ok := findBalancedShellSubshellEndCommentAware(s, i+1)
			if !ok {
				if preserveUnclosedCmdSubst {
					atWord = true
					i++
					continue
				}
				endIdx = len(out) - 1
			}
			for j := i; j <= endIdx; j++ {
				out[j] = 'x'
			}
			i = endIdx
		case ch == '$' && i+1 < len(out) && out[i+1] == '{':
			atWord = false
			endIdx, ok := findBalancedShellBraceParamEnd(s, i+1)
			if !ok {
				if preserveUnclosedCmdSubst {
					atWord = true
					i++
					continue
				}
				endIdx = len(out) - 1
			}
			for j := i; j <= endIdx; j++ {
				out[j] = 'x'
			}
			i = endIdx
		case ch == '`':
			atWord = false
			endIdx, ok := findBalancedShellBacktickEnd(s, i)
			if !ok {
				if preserveUnclosedCmdSubst {
					atWord = true
					continue
				}
				endIdx = len(out) - 1
			}
			for j := i; j <= endIdx; j++ {
				out[j] = 'x'
			}
			i = endIdx
		default:
			atWord = isShellCommentWordStartBoundary(ch)
		}
	}
	return string(out), inSingle || inAnsiSingle, inDouble
}

func blankQuotedShellSpans(s string) string {
	blanked, _, _ := scanBlankQuotedShellSpans(s, false)
	return blanked
}

func blankQuotedShellSpansPreservingUnclosedCmdSubst(s string) string {
	blanked, _, _ := scanBlankQuotedShellSpansMode(s, false, true)
	return blanked
}

func shellLineOpenQuoteState(s string) (inSingle, inDouble bool) {
	_, inSingle, inDouble = scanBlankQuotedShellSpansMode(s, true, true)
	if !inSingle && !inDouble {
		_, _, inDouble = scanBlankQuotedShellSpansMode(s, true, false)
	}
	return inSingle, inDouble
}

func hasShellHeredoc(cmd string) bool {
	return strings.Contains(blankQuotedShellSpans(cmd), "<<")
}

func isRunBenchStepRun(run string) bool {
	return runBenchStepWriteIndex(run) >= 0
}

func isRunBenchStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	run, ok := yamlMapLookup(step, "run")
	return ok && run != nil && isRunBenchStepRun(run.Value)
}

type benchFuzzLineScan struct {
	codeEnd       int
	hasComment    bool
	trailingPipe  bool
	ambiguous     bool
	stickyUnsafe  bool
	unsafeForBang bool
	inSingle      bool
	inDouble      bool
}

func hasRawBackslashSuffix(s string) bool {
	return strings.HasSuffix(s, `\`) && (len(s)-len(strings.TrimRight(s, `\`)))%2 == 1
}

func hasRawTrailingShellPipe(line string) bool {
	s := strings.TrimRight(line, " \t")
	switch {
	case strings.HasSuffix(s, "|&"):
		s = s[:len(s)-2]
	case strings.HasSuffix(s, "&&") && !strings.HasSuffix(s, ">&&") && !strings.HasSuffix(s, "<&&"):
		s = s[:len(s)-2]
	case strings.HasSuffix(s, "|") && !strings.HasSuffix(s, ">|"):
		s = s[:len(s)-1]
	default:
		return false
	}
	return (len(s)-len(strings.TrimRight(s, `\`)))%2 == 0
}

type shellDoubleBracketFrame struct {
	kind    byte // '$' for unclosed $(, 'B' for unclosed ${
	savedDB bool
}

type shellDoubleBracketLineTracker struct {
	inDoubleBracket bool
	frames          []shellDoubleBracketFrame
}

func (t *shellDoubleBracketLineTracker) clone() shellDoubleBracketLineTracker {
	return shellDoubleBracketLineTracker{
		inDoubleBracket: t.inDoubleBracket,
		frames:          slices.Clone(t.frames),
	}
}

func (t *shellDoubleBracketLineTracker) active() bool {
	return t.inDoubleBracket || len(t.frames) > 0
}

func (t *shellDoubleBracketLineTracker) stripTrailingPipeInlineComment(s string) (string, bool) {
	blanked := blankQuotedShellSpansPreservingUnclosedCmdSubst(s)
	expectingCmd, afterTime := true, false
	for i := 0; i < len(blanked); i++ {
		switch blanked[i] {
		case ' ', '\t', '\r':
		case ';', '\n':
			t.inDoubleBracket = false
			expectingCmd, afterTime = true, false
		case '|', '&':
			if !t.inDoubleBracket {
				expectingCmd, afterTime = true, false
			}
		case '(':
			if i > 0 && blanked[i-1] == '$' {
				if t.active() {
					t.frames = append(t.frames, shellDoubleBracketFrame{kind: '$', savedDB: t.inDoubleBracket})
					t.inDoubleBracket = false
				}
				expectingCmd, afterTime = true, false
				continue
			}
			if !t.inDoubleBracket {
				expectingCmd, afterTime = true, false
			}
		case ')':
			if t.inDoubleBracket {
				continue
			}
			if n := len(t.frames); n > 0 && t.frames[n-1].kind == '$' {
				t.inDoubleBracket = t.frames[n-1].savedDB
				t.frames = t.frames[:n-1]
				expectingCmd, afterTime = false, false
				continue
			}
			expectingCmd, afterTime = true, false
		case '#':
			if !t.inDoubleBracket && (i == 0 || isShellCommentWordStartBoundary(blanked[i-1])) {
				prefix := strings.TrimRight(s[:i], " \t")
				if hasRawTrailingShellPipe(prefix) {
					return prefix, true
				}
				return s, false
			}
		default:
			ws := i
			for i+1 < len(blanked) && !isShellCommentWordStartBoundary(blanked[i+1]) && blanked[i+1] != '\r' {
				i++
			}
			w := blanked[ws : i+1]
			if t.active() && strings.Contains(w, "${") {
				for k := 0; k+1 < len(w); k++ {
					if w[k] == '$' && w[k+1] == '{' {
						t.frames = append(t.frames, shellDoubleBracketFrame{kind: 'B', savedDB: t.inDoubleBracket})
						t.inDoubleBracket = false
						k++
					}
				}
			}
			if n := len(t.frames); n > 0 && t.frames[n-1].kind == 'B' && strings.Contains(w, "}") {
				for k := 0; k < len(w); k++ {
					if w[k] == '}' && len(t.frames) > 0 && t.frames[len(t.frames)-1].kind == 'B' {
						t.inDoubleBracket = t.frames[len(t.frames)-1].savedDB
						t.frames = t.frames[:len(t.frames)-1]
					}
				}
				expectingCmd, afterTime = false, false
				continue
			}
			if !t.inDoubleBracket && expectingCmd && afterTime && (w == "-p" || w == "--") {
				if w == "--" {
					afterTime = false
				}
				continue
			}
			afterTime = false
			switch {
			case t.inDoubleBracket:
				if w == "]]" {
					t.inDoubleBracket = false
					expectingCmd = false
				}
			case expectingCmd && w == "[[":
				t.inDoubleBracket = true
				expectingCmd = false
			case expectingCmd && w == "time":
				afterTime = true
				expectingCmd = true
			case expectingCmd && slices.Contains([]string{"!", "{", "if", "elif", "while", "until", "then", "do", "else", "coproc"}, w):
				expectingCmd = true
			default:
				expectingCmd = false
			}
		}
	}
	if hasRawTrailingShellPipe(s) {
		return strings.TrimRight(s, " \t"), true
	}
	return s, false
}

// stripTrailingPipeInlineComment reports whether s ends with a trailing shell
// pipe/list operator ('|', '|&', '||', '&&'), optionally followed by an
// unquoted word-start '#' comment outside command-position '[[ ... ]]' tests,
// and returns s with any such trailing comment removed while preserving quoted
// '#' characters before the operator.
func stripTrailingPipeInlineComment(s string) (string, bool) {
	if hasRawTrailingShellPipe(s) {
		return strings.TrimRight(s, " \t"), true
	}
	var tr shellDoubleBracketLineTracker
	return tr.stripTrailingPipeInlineComment(s)
}

func hasRawTrailingShellPipeOrComment(line string) bool {
	_, ok := stripTrailingPipeInlineComment(line)
	return ok
}

// scanBenchFuzzShellLine locates an unquoted inline '#' comment (under-stripping
// on ambiguous constructs), trailing '|' / '|&' / '||' / '&&', heredocs, and
// quote/grouping state.
func scanBenchFuzzShellLine(line string) benchFuzzLineScan {
	var inSingle, inDouble, trailingEsc, prevRedir, prevMetaNoStrip, lastPipe, noCommentStrip, stickyBracket, hasGrouping bool
	atWord := true
	lastCodeEnd := 0
	bail := func() benchFuzzLineScan {
		return benchFuzzLineScan{
			codeEnd:       len(line),
			trailingPipe:  hasRawTrailingShellPipeOrComment(line),
			ambiguous:     true,
			stickyUnsafe:  true,
			unsafeForBang: true,
		}
	}
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			}
		case ch == '\\':
			if i+1 < len(line) {
				i++
			} else {
				trailingEsc = true
			}
		case ch == '`':
			return bail()
		case ch == '$':
			if i+1 < len(line) {
				switch line[i+1] {
				case '(':
					return bail()
				case '\'':
					if !inDouble {
						return bail()
					}
				case '{':
					if m := simpleShellBraceParamRE.FindStringIndex(line[i+2:]); m != nil {
						i += 1 + m[1]
					} else {
						return bail()
					}
				}
			}
		case inDouble:
			if ch == '"' {
				inDouble = false
			}
		default:
			switch ch {
			case ' ', '\t', '\n':
				atWord, prevRedir, prevMetaNoStrip = true, false, false
				continue
			case ';':
				atWord, prevRedir, prevMetaNoStrip, lastPipe, lastCodeEnd = true, false, false, false, i+1
				continue
			case '&':
				wasRedir := prevRedir
				isAnd := !prevRedir && i+1 < len(line) && line[i+1] == '&'
				if isAnd {
					i++
				}
				atWord = !wasRedir
				prevMetaNoStrip = wasRedir
				prevRedir, lastPipe, lastCodeEnd = false, isAnd, i+1
				continue
			case '#':
				if atWord && !noCommentStrip {
					return benchFuzzLineScan{
						codeEnd:       lastCodeEnd,
						hasComment:    true,
						trailingPipe:  lastPipe,
						unsafeForBang: hasGrouping,
					}
				}
				if !atWord && prevMetaNoStrip {
					noCommentStrip = true
				}
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				return bail()
			case '[':
				noCommentStrip = true
				if !atWord || (i+1 < len(line) && line[i+1] == '[') {
					stickyBracket = true
				}
			case ')':
				hasGrouping, prevMetaNoStrip, atWord, prevRedir, lastPipe, lastCodeEnd = true, true, false, false, false, i+1
				continue
			case '{', '}':
				hasGrouping = true
			case '<':
				if i+1 < len(line) && line[i+1] == '<' {
					return bail()
				}
				prevRedir, prevMetaNoStrip, lastPipe, lastCodeEnd, atWord = true, true, false, i+1, false
				continue
			case '>':
				prevRedir, prevMetaNoStrip, lastPipe, lastCodeEnd, atWord = true, true, false, i+1, false
				continue
			case '|':
				wasRedir := prevRedir
				switch {
				case prevRedir:
					lastPipe = false
				case i+1 < len(line) && line[i+1] == '|':
					i++
					lastPipe = true
				default:
					if i+1 < len(line) && line[i+1] == '&' {
						i++
					}
					lastPipe = true
				}
				atWord = !wasRedir
				prevMetaNoStrip = wasRedir
				prevRedir, lastCodeEnd = false, i+1
				continue
			}
		}
		lastCodeEnd, atWord, prevRedir, prevMetaNoStrip, lastPipe = i+1, false, false, false, false
	}
	unclosed := inSingle || inDouble || trailingEsc
	codeEnd := lastCodeEnd
	trailingPipe := !unclosed && lastPipe
	if noCommentStrip {
		codeEnd = len(line)
		trailingPipe = trailingPipe || hasRawTrailingShellPipeOrComment(line)
	}
	return benchFuzzLineScan{
		codeEnd:       codeEnd,
		trailingPipe:  trailingPipe,
		ambiguous:     noCommentStrip,
		stickyUnsafe:  stickyBracket || (noCommentStrip && unclosed),
		unsafeForBang: hasGrouping || unclosed,
		inSingle:      inSingle,
		inDouble:      inDouble,
	}
}

func isShellCommentWordStartBoundary(b byte) bool {
	switch b {
	case ' ', '\t', '\n', ';', '&', '|', '(', ')', '<', '>':
		return true
	default:
		return false
	}
}

// stripShellCommentOver over-strips '#' comments for allow/presence checks and
// condition closers on ambiguous or unsafe commands: full-line '#' comments
// become empty, and any word-leading '#' (at index 0 or immediately after
// whitespace or a shell metacharacter) truncates the remainder of cmd.
func stripShellCommentOver(cmd string) string {
	trimmed := strings.TrimLeft(cmd, " \t")
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '#' && (i == 0 || isShellCommentWordStartBoundary(trimmed[i-1])) {
			return strings.TrimRight(trimmed[:i], " \t")
		}
	}
	return strings.TrimRight(trimmed, " \t")
}

// benchFuzzShellCommandViews returns monotonic dual views of a logical shell
// command: denyView under-strips on ambiguous/unsafe constructs (for deny
// checks and condition openers), while allowView over-strips word-leading '#'
// and full-line '#' comments on ambiguous/unsafe constructs (for presence
// checks and condition closers). allowView is always a prefix of denyView so
// byte offsets remain directly comparable.
func benchFuzzShellCommandViews(cmd string, stripComments bool) (denyView, allowView string, nextStrip bool) {
	base := strings.TrimLeft(cmd, " \t")
	if stripComments {
		sc := scanBenchFuzzShellLine(base)
		if !sc.stickyUnsafe {
			if !sc.ambiguous {
				stripped := base[:sc.codeEnd]
				return stripped, stripped, true
			}
			return base, stripShellCommentOver(base), true
		}
		return base, stripShellCommentOver(base), false
	}
	return base, stripShellCommentOver(base), false
}

func stripShellInlineComment(cmd string) string {
	return strings.TrimLeft(cmd[:scanBenchFuzzShellLine(cmd).codeEnd], " \t")
}

func hasRawShellBackslashContinuation(rawLine string) bool {
	if !hasRawBackslashSuffix(rawLine) {
		return false
	}
	sc := scanBenchFuzzShellLine(rawLine)
	if sc.hasComment || (sc.ambiguous && strings.Contains(rawLine, "#")) {
		return false
	}
	return true
}

func shellCommandBangFlags(cmd string) (leadingBang, hasCompound, invokesShell bool) {
	prefix := true
	for _, tok := range shellTokens(cmd) {
		switch path.Base(tok.text) {
		case "eval", "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "source":
			invokesShell = true
		case ".":
			if prefix {
				invokesShell = true
			}
		}
		if tok.quoted {
			prefix = false
			continue
		}
		if prefix {
			switch tok.text {
			case "!":
				leadingBang = true
				continue
			case "then", "do", "else", "elif", "time", "-p", "--", "builtin", "command":
				continue
			}
			prefix = false
		}
		switch tok.text {
		case "if", "while", "until", "for", "select", "case", "coproc":
			hasCompound = true
		}
	}
	return leadingBang, hasCompound, invokesShell
}

func benchCommandInvokesShell(cmd string) bool {
	for _, sc := range splitShellSimpleCommands(cmd, true) {
		_, _, invokesShell := shellCommandBangFlags(sc.cmd)
		if invokesShell {
			return true
		}
	}
	_, _, invokesShell := shellCommandBangFlags(cmd)
	return invokesShell
}

func isShellListOrPipeSep(blanked string, i int) (bool, int) {
	ch := blanked[i]
	if (ch == '|' && i > 0 && blanked[i-1] == '>' && (i+1 >= len(blanked) || blanked[i+1] != '|')) ||
		(ch == '&' && ((i > 0 && (blanked[i-1] == '>' || blanked[i-1] == '<')) || (i+1 < len(blanked) && blanked[i+1] == '>'))) {
		return false, 0
	}
	if i+1 < len(blanked) && (blanked[i+1] == ch || (ch == '|' && blanked[i+1] == '&')) {
		return true, 1
	}
	return true, 0
}

// visitBalancedShellCmdSubst calls fn for each balanced "$(...)" (and backticks
// when includeBackticks is true) outside single quotes with no unquoted '#'.
func visitBalancedShellCmdSubst(s string, includeBackticks bool, fn func(start, innerStart, end int)) {
	inS, inAnsi, inD := false, false, false
	match := func(i int) (int, bool) {
		endIdx, innerStart, ok := 0, 0, false
		switch {
		case includeBackticks && s[i] == '`':
			endIdx, ok = findBalancedShellBacktickEnd(s, i)
			innerStart = i + 1
		case s[i] == '$' && i+1 < len(s) && s[i+1] == '(':
			endIdx, ok = findBalancedShellSubshellEndCommentAware(s, i+1)
			innerStart = i + 2
		}
		if !ok || strings.Contains(blankQuotedShellSpans(s[innerStart:endIdx]), "#") {
			return i, false
		}
		fn(i, innerStart, endIdx)
		return endIdx, true
	}
	for i := 0; i < len(s); i++ {
		switch ch := s[i]; {
		case inS:
			inS = ch != '\''
		case inAnsi:
			if ch == '\\' && i+1 < len(s) {
				i++
			} else {
				inAnsi = ch != '\''
			}
		case inD:
			if ch == '\\' && i+1 < len(s) {
				i++
			} else if next, ok := match(i); ok {
				i = next
			} else if ch == '"' {
				inD = false
			}
		case ch == '\\' && i+1 < len(s):
			i++
		case ch == '\'':
			inS = true
		case ch == '$' && i+1 < len(s) && s[i+1] == '\'':
			inAnsi, i = true, i+1
		case ch == '"':
			inD = true
		default:
			i, _ = match(i)
		}
	}
}

// isShellCaseArmCloseToken reports whether tok is an unquoted case-arm pattern
// token ending in ')' (for example "foo)" or "(foo)").
func isShellCaseArmCloseToken(tok shellToken) bool {
	return !tok.quoted && strings.HasSuffix(tok.text, ")") && !strings.Contains(tok.text[1:], "(")
}

// isShellAwkOrWrapperName reports whether name is an awk implementation or a
// command-dispatch wrapper whose redefinition can subvert awk blanking.
func isShellAwkOrWrapperName(name string) bool {
	return isAwkCommandName(name) || slices.Contains([]string{"command", "builtin", "exec", "env"}, name)
}

// splitShellUnquotedNewlines splits cmd only at newline bytes that lie outside
// quoted spans, parameter expansions, and balanced command substitutions.
func splitShellUnquotedNewlines(cmd string) []string {
	blanked := blankQuotedShellSpans(cmd)
	var parts []string
	start := 0
	for i := 0; i < len(blanked); i++ {
		if blanked[i] == '\n' {
			parts = append(parts, cmd[start:i])
			start = i + 1
		}
	}
	parts = append(parts, cmd[start:])
	return parts
}

// stripGluedCaseArmPrefix strips repeated leading "case <word> in" headers
// (after optional leading command-prefix keywords) and/or leading single-word
// case patterns ending at an unquoted ')' (including glued forms like "x)eval"
// or "\"x\")awk() { ... }") while preserving subshells and "name()" functions.
func stripGluedCaseArmPrefix(seg string) string {
	s := strings.TrimSpace(seg)
	// Cap repeated glued case-arm prefix stripping to 8 nesting levels.
	for range 8 {
		prev := s
		blanked := blankQuotedShellSpans(s)
		// Skip optional leading command-prefix keywords before "case <word> in".
		if toks := shellTokens(s); len(toks) >= 3 {
			kwSkip := 0
			for kwSkip < len(toks) && !toks[kwSkip].quoted &&
				slices.Contains([]string{"then", "do", "else", "elif", "if", "!", "{"}, toks[kwSkip].text) {
				kwSkip++
			}
			if kwSkip+2 < len(toks) && !toks[kwSkip].quoted && toks[kwSkip].text == "case" &&
				!toks[kwSkip+2].quoted && toks[kwSkip+2].text == "in" {
				i, seen := 0, 0
				for i < len(blanked) && seen < kwSkip+3 {
					for i < len(blanked) && (blanked[i] == ' ' || blanked[i] == '\t') {
						i++
					}
					for i < len(blanked) && blanked[i] != ' ' && blanked[i] != '\t' {
						i++
					}
					seen++
				}
				s = strings.TrimSpace(s[i:])
				blanked = blankQuotedShellSpans(s)
			}
		}
		if s == "" {
			return s
		}
		i := 0
		hasOpenParen := false
		if blanked[i] == '(' {
			hasOpenParen = true
			i++
			for i < len(blanked) && (blanked[i] == ' ' || blanked[i] == '\t') {
				i++
			}
		}
		patStart := i
		for i < len(blanked) && blanked[i] != ')' && blanked[i] != '(' && blanked[i] != ' ' && blanked[i] != '\t' {
			i++
		}
		if i > patStart && (i >= len(blanked) || blanked[i] != '(') {
			for i < len(blanked) && (blanked[i] == ' ' || blanked[i] == '\t') {
				i++
			}
			if i < len(blanked) && blanked[i] == ')' {
				rest := strings.TrimSpace(s[i+1:])
				if !hasOpenParen || rest != "" {
					s = rest
				}
			}
		}
		if s == prev {
			break
		}
	}
	return s
}

// isSafeCmdSubstForAwkBlanking reports whether a $(...) command substitution
// starting at substStart in cmd sits in an assignment or safe argument position
// (never in command position or as an argument to eval/trap/shell/xargs).
func isSafeCmdSubstForAwkBlanking(cmd string, substStart int) bool {
	blanked := blankQuotedShellSpans(cmd[:substStart])
	segStart := 0
	for i := 0; i < len(blanked); i++ {
		switch blanked[i] {
		case ';', '\n', ')':
			segStart = i + 1
		case '(':
			if i == 0 || (blanked[i-1] != '<' && blanked[i-1] != '>' && blanked[i-1] != '$') {
				segStart = i + 1
			}
		case '{':
			if (i == 0 || isShellCommentWordStartBoundary(blanked[i-1])) &&
				(i+1 >= len(blanked) || isShellCommentWordStartBoundary(blanked[i+1])) {
				segStart = i + 1
			}
		case '|', '&':
			if sep, skip := isShellListOrPipeSep(blanked, i); sep {
				i += skip
				segStart = i + 1
			}
		}
	}
	prefix := cmd[segStart:substStart]
	wordStart := len(prefix)
	for wordStart > 0 && !isShellCommentWordStartBoundary(prefix[wordStart-1]) {
		wordStart--
	}
	wordHead := strings.TrimLeft(prefix[wordStart:], "\"'")
	beforeWord := strings.TrimSpace(prefix[:wordStart])

	cmdWord, sawEnv, sawWrapper, sawTime, skipArg, skipRedirTarget := "", false, "", false, false, false
	for _, tok := range shellTokens(beforeWord) {
		if skipRedirTarget {
			skipRedirTarget = false
			continue
		}
		if opLen, isRedir := matchShellRedirectionPrefix(tok.text); isRedir && opLen <= tok.unquotedPrefixLen {
			skipRedirTarget = opLen == len(tok.text)
			continue
		}
		if skipArg {
			skipArg = false
			continue
		}
		if !tok.quoted && sawWrapper == "" && !sawEnv {
			if sawTime && (tok.text == "-p" || tok.text == "--") {
				if tok.text == "--" {
					sawTime = false
				}
				continue
			}
			sawTime = false
			if tok.text == "time" {
				sawTime = true
				continue
			}
			if slices.Contains([]string{"if", "elif", "while", "until", "then", "do", "else", "!", "(", "{"}, tok.text) {
				continue
			}
			if eq := strings.IndexByte(tok.text, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(tok.text[:eq], "+")) {
				continue
			}
		}
		if sawEnv {
			if tok.text == "--" {
				sawEnv = false
				continue
			}
			if tok.text == "-S" || tok.text == "--split-string" || strings.HasPrefix(tok.text, "-S") || strings.HasPrefix(tok.text, "--split-string=") {
				return false
			}
			if strings.HasPrefix(tok.text, "-") {
				skipArg = slices.Contains([]string{"-u", "-C"}, tok.text)
				continue
			}
			if eq := strings.IndexByte(tok.text, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(tok.text[:eq], "+")) {
				continue
			}
			sawEnv = false
		}
		if sawWrapper != "" {
			if tok.text == "--" {
				sawWrapper = ""
				continue
			}
			if strings.HasPrefix(tok.text, "-") {
				if sawWrapper == "exec" && tok.text == "-a" {
					skipArg = true
				}
				continue
			}
			sawWrapper = ""
		}
		switch {
		case tok.text == "command" || tok.text == "builtin" || tok.text == "exec":
			sawWrapper = tok.text
			continue
		case path.Base(tok.text) == "env":
			sawEnv = true
			continue
		}
		cmdWord = path.Base(tok.text)
		break
	}
	if cmdWord == "" {
		if eq := strings.IndexByte(wordHead, '='); eq > 0 {
			return isValidShellVarIdent(strings.TrimSuffix(wordHead[:eq], "+"))
		}
		return false
	}
	if strings.HasSuffix(cmdWord, "()") {
		return false
	}
	switch cmdWord {
	case "eval", "trap", "sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "source", ".", "xargs", "function":
		return false
	default:
		return true
	}
}

// shellCommandInvokesEval reports whether cmd invokes bash's eval builtin in
// command position (including through quoted/escaped builtin/command/exec/env
// wrappers, leading redirections, case arms, function bodies, env -S, or
// balanced command substitutions).
func shellCommandInvokesEval(cmd string) bool {
	found := false
	visitBalancedShellCmdSubst(cmd, true, func(_, innerStart, end int) {
		if !found && shellCommandInvokesEval(cmd[innerStart:end]) {
			found = true
		}
	})
	if found {
		return true
	}
	for _, line := range splitShellUnquotedNewlines(cmd) {
		for _, sc := range splitShellSimpleCommands(line, true) {
			toks := shellTokens(stripGluedCaseArmPrefix(sc.cmd))
			prefix, sawEnv, sawWrapper, sawTime, skipArg, skipRedirTarget, nextEnvSplit := true, false, "", false, false, false, false
			for idx := 0; idx < len(toks); idx++ {
				tok := toks[idx]
				if skipRedirTarget {
					skipRedirTarget = false
					continue
				}
				if opLen, isRedir := matchShellRedirectionPrefix(tok.text); isRedir && opLen <= tok.unquotedPrefixLen {
					skipRedirTarget = opLen == len(tok.text)
					continue
				}
				if isShellCaseArmCloseToken(tok) {
					prefix, sawEnv, sawWrapper, sawTime, skipArg, nextEnvSplit = true, false, "", false, false, false
					continue
				}
				if !prefix {
					continue
				}
				if nextEnvSplit {
					if shellCommandInvokesEval(tok.text) {
						return true
					}
					nextEnvSplit = false
					continue
				}
				if skipArg {
					skipArg = false
					continue
				}
				w := tok.text
				if !tok.quoted && strings.HasPrefix(w, "(") && len(w) > 1 {
					w = strings.TrimLeft(w, "(")
					if w == "" {
						continue
					}
				}
				if !tok.quoted && sawWrapper == "" && !sawEnv {
					if sawTime && (w == "-p" || w == "--") {
						if w == "--" {
							sawTime = false
						}
						continue
					}
					sawTime = false
					if w == "time" {
						sawTime = true
						continue
					}
					if slices.Contains([]string{"!", "then", "do", "else", "elif", "if", "while", "until", "coproc", "(", "{"}, w) {
						continue
					}
					if eq := strings.IndexByte(w, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
						continue
					}
				}
				if sawEnv {
					switch {
					case w == "--":
						sawEnv = false
						continue
					case w == "-S" || w == "--split-string":
						nextEnvSplit = true
						continue
					case strings.HasPrefix(w, "-S"):
						if shellCommandInvokesEval(strings.TrimPrefix(w, "-S")) {
							return true
						}
						continue
					case strings.HasPrefix(w, "--split-string="):
						if shellCommandInvokesEval(strings.TrimPrefix(w, "--split-string=")) {
							return true
						}
						continue
					case strings.HasPrefix(w, "-"):
						skipArg = slices.Contains([]string{"-u", "-C"}, w)
						continue
					case strings.Contains(w, "="):
						eq := strings.IndexByte(w, '=')
						if eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
							continue
						}
					}
					sawEnv = false
				}
				if sawWrapper != "" {
					if w == "--" {
						sawWrapper = ""
						continue
					}
					if strings.HasPrefix(w, "-") {
						if sawWrapper == "exec" && w == "-a" {
							skipArg = true
						}
						continue
					}
					sawWrapper = ""
				}
				// Advance through nested function headers while keeping command position.
				hdrConsumed := false
				for range 8 {
					_, nextIdx, inlineCmd, ok := consumeShellFuncHeader(toks, idx, w)
					if !ok {
						break
					}
					idx = nextIdx
					if inlineCmd == "" {
						hdrConsumed = true
						break
					}
					if inlineCmd == w || isNonCmdPosCompoundOpener(inlineCmd) {
						w = inlineCmd
						break
					}
					w = inlineCmd
				}
				if hdrConsumed {
					continue
				}
				switch {
				case w == "builtin" || w == "command" || w == "exec":
					sawWrapper = w
					continue
				case path.Base(w) == "env":
					sawEnv = true
					continue
				case w == "eval":
					return true
				}
				prefix = false
			}
		}
	}
	return false
}

func isAwkCommandName(name string) bool {
	return slices.Contains([]string{"awk", "gawk", "mawk", "nawk"}, name)
}

func isNonCmdPosCompoundOpener(tok string) bool {
	switch tok {
	case "for", "select", "case", "[[":
		return true
	}
	return strings.HasPrefix(tok, "for(")
}

func consumeShellFuncAfterParens(after string) (inlineCmd string, ok bool) {
	if after == "" || after == "{" {
		return "", true
	}
	if strings.HasPrefix(after, "(") {
		return strings.TrimLeft(after, "("), true
	}
	switch after {
	case "if", "while", "until":
		return "", true
	case "for", "select", "case", "[[":
		// Matched as a function header; returning the opener lets callers exit
		// command position after checking funcName so operands are not commands.
		return after, true
	}
	for _, kw := range []string{"if(", "while(", "until("} {
		if strings.HasPrefix(after, kw) {
			return strings.TrimLeft(after[len(kw):], "("), true
		}
	}
	if strings.HasPrefix(after, "for(") {
		return after, true
	}
	return "", false
}

// consumeShellFuncHeader checks whether toks[idx:] starts a bash function
// header ("function f [() | ( )] [{|(|<kw>]", "f()[{|(|<kw>]",
// "f( )[{|(|<kw>]", "f ()[{|(|<kw>]", or "f ( )[{|(|<kw>]"), including glued
// compound-command openers (if, while, until, for, select, case, [[). When
// matched, it returns the declared function name, the updated token index, any
// inline body token glued after an opening '(' or non-command-position opener,
// and matched=true.
func consumeShellFuncHeader(toks []shellToken, idx int, w string) (funcName string, nextIdx int, inlineCmd string, matched bool) {
	if !toks[idx].quoted && w == "function" {
		for j := idx + 1; j < len(toks); j++ {
			if opLen, isRedir := matchShellRedirectionPrefix(toks[j].text); isRedir && opLen <= toks[j].unquotedPrefixLen {
				if opLen == len(toks[j].text) {
					j++
				}
				continue
			}
			raw := toks[j].text
			switch {
			case strings.Index(raw, "()") > 0:
				paren := strings.Index(raw, "()")
				if inline, ok := consumeShellFuncAfterParens(raw[paren+2:]); ok {
					return raw[:paren], j, inline, true
				}
				return raw[:paren], j, "", true
			case strings.HasSuffix(raw, "(") && len(raw) > 1:
				name := raw[:len(raw)-1]
				if j+1 < len(toks) && toks[j+1].unquotedPrefixLen > 0 && strings.HasPrefix(toks[j+1].text, ")") {
					if inline, ok := consumeShellFuncAfterParens(toks[j+1].text[1:]); ok {
						return name, j + 1, inline, true
					}
				}
				return name, j, "", true
			default:
				if j+1 < len(toks) && !toks[j+1].quoted && strings.HasPrefix(toks[j+1].text, "()") {
					if inline, ok := consumeShellFuncAfterParens(toks[j+1].text[2:]); ok {
						return raw, j + 1, inline, true
					}
				} else if j+1 < len(toks) && toks[j+1].unquotedPrefixLen > 0 && toks[j+1].text == "(" &&
					j+2 < len(toks) && toks[j+2].unquotedPrefixLen > 0 && strings.HasPrefix(toks[j+2].text, ")") {
					if inline, ok := consumeShellFuncAfterParens(toks[j+2].text[1:]); ok {
						return raw, j + 2, inline, true
					}
				}
				return raw, j, "", true
			}
		}
		return "", idx, "", true
	}
	if paren := strings.Index(w, "()"); paren > 0 && !strings.Contains(w[:paren], "=") {
		if inline, ok := consumeShellFuncAfterParens(w[paren+2:]); ok {
			return w[:paren], idx, inline, true
		}
		return "", idx, "", false
	}
	if strings.HasSuffix(w, "(") && len(w) > 1 && !strings.Contains(w[:len(w)-1], "=") {
		name := w[:len(w)-1]
		if idx+1 < len(toks) && toks[idx+1].unquotedPrefixLen > 0 && strings.HasPrefix(toks[idx+1].text, ")") {
			if inline, ok := consumeShellFuncAfterParens(toks[idx+1].text[1:]); ok {
				return name, idx + 1, inline, true
			}
		} else if idx+1 == len(toks) {
			return name, idx, "", true
		}
		return "", idx, "", false
	}
	if idx+1 < len(toks) && toks[idx+1].unquotedPrefixLen > 0 && strings.HasPrefix(toks[idx+1].text, "(") && !strings.Contains(w, "=") {
		if !toks[idx+1].quoted && strings.HasPrefix(toks[idx+1].text, "()") {
			if inline, ok := consumeShellFuncAfterParens(toks[idx+1].text[2:]); ok {
				return w, idx + 1, inline, true
			}
		} else if toks[idx+1].text == "(" {
			if idx+2 < len(toks) && toks[idx+2].unquotedPrefixLen > 0 && strings.HasPrefix(toks[idx+2].text, ")") {
				if inline, ok := consumeShellFuncAfterParens(toks[idx+2].text[1:]); ok {
					return w, idx + 2, inline, true
				}
			} else if idx+2 == len(toks) {
				return w, idx + 1, "", true
			}
		}
	}
	return "", idx, "", false
}

// shellCommandDisablesAwkBlanking reports whether cmd may shadow awk/gawk/mawk/
// nawk or command/builtin/exec/env wrappers (via function definitions, aliases,
// BASH_ALIASES, shopt expand_aliases, POSIX mode, or dot/source), disabling awk
// program blanking for the step.
func shellCommandDisablesAwkBlanking(cmd string) bool {
	for _, line := range splitShellUnquotedNewlines(cmd) {
		for _, sc := range splitShellSimpleCommands(line, true) {
			toks := shellTokens(stripGluedCaseArmPrefix(sc.cmd))
			for _, tok := range toks {
				if strings.Contains(tok.text, "BASH_ALIASES") {
					return true
				}
			}
			prefix, sawEnv, sawWrapper, sawTime, skipArg, skipRedirTarget := true, false, "", false, false, false
			for idx := 0; idx < len(toks); idx++ {
				tok := toks[idx]
				if skipRedirTarget {
					skipRedirTarget = false
					continue
				}
				if opLen, isRedir := matchShellRedirectionPrefix(tok.text); isRedir && opLen <= tok.unquotedPrefixLen {
					skipRedirTarget = opLen == len(tok.text)
					continue
				}
				if isShellCaseArmCloseToken(tok) {
					prefix, sawEnv, sawWrapper, sawTime, skipArg = true, false, "", false, false
					continue
				}
				if !prefix {
					continue
				}
				if skipArg {
					skipArg = false
					continue
				}
				w := tok.text
				if !tok.quoted && strings.HasPrefix(w, "(") && len(w) > 1 {
					w = strings.TrimLeft(w, "(")
					if w == "" {
						continue
					}
				}
				if !tok.quoted && sawWrapper == "" && !sawEnv {
					if sawTime && (w == "-p" || w == "--") {
						if w == "--" {
							sawTime = false
						}
						continue
					}
					sawTime = false
					if w == "time" {
						sawTime = true
						continue
					}
					if slices.Contains([]string{"!", "then", "do", "else", "elif", "if", "while", "until", "coproc", "(", "{"}, w) {
						continue
					}
					if eq := strings.IndexByte(w, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
						if strings.TrimSuffix(w[:eq], "+") == "POSIXLY_CORRECT" {
							return true
						}
						continue
					}
				}
				if sawEnv {
					if w == "--" {
						sawEnv = false
						continue
					}
					if strings.HasPrefix(w, "-") {
						skipArg = slices.Contains([]string{"-u", "-C"}, w)
						continue
					}
					if eq := strings.IndexByte(w, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
						if strings.TrimSuffix(w[:eq], "+") == "POSIXLY_CORRECT" {
							return true
						}
						continue
					}
					sawEnv = false
				}
				if sawWrapper != "" {
					if w == "--" {
						sawWrapper = ""
						continue
					}
					if strings.HasPrefix(w, "-") {
						if sawWrapper == "exec" && w == "-a" {
							skipArg = true
						}
						continue
					}
					sawWrapper = ""
				}
				hdrConsumed := false
				for range 8 {
					funcName, nextIdx, inlineCmd, ok := consumeShellFuncHeader(toks, idx, w)
					if !ok {
						break
					}
					if funcName != "" && isShellAwkOrWrapperName(path.Base(funcName)) {
						return true
					}
					idx = nextIdx
					if inlineCmd == "" {
						hdrConsumed = true
						break
					}
					if inlineCmd == w || isNonCmdPosCompoundOpener(inlineCmd) {
						w = inlineCmd
						break
					}
					w = inlineCmd
				}
				if hdrConsumed {
					continue
				}
				switch {
				case w == "alias" || w == "." || w == "source":
					return true
				// Intentionally fail closed on alias/POSIX options (including
				// brace/substring expansions like "{expand_aliases,nullglob}",
				// "shopt -o posix", any shopt argument containing "$"/backtick,
				// and any set argument before "--"/"-" containing "$"/backtick
				// that may resolve to expand_aliases or posix at runtime).
				case w == "shopt":
					for _, arg := range toks[idx+1:] {
						if strings.Contains(arg.text, "expand_aliases") ||
							strings.Contains(arg.text, "posix") ||
							strings.Contains(arg.text, "$") ||
							strings.Contains(arg.text, "`") {
							return true
						}
					}
				case w == "set":
					for j := idx + 1; j < len(toks); j++ {
						arg := toks[j].text
						if arg == "--" || arg == "-" {
							break
						}
						if strings.Contains(arg, "$") || strings.Contains(arg, "`") {
							return true
						}
						if strings.HasPrefix(arg, "-") && strings.Contains(arg[1:], "o") && j+1 < len(toks) {
							opt := toks[j+1].text
							if opt == "posix" || strings.Contains(opt, "$") || strings.Contains(opt, "`") {
								return true
							}
							j++
						}
					}
				case w == "export" || w == "declare" || w == "typeset" || w == "local" || w == "readonly":
					for _, arg := range toks[idx+1:] {
						if arg.text == "POSIXLY_CORRECT" ||
							strings.HasPrefix(arg.text, "POSIXLY_CORRECT=") ||
							strings.HasPrefix(arg.text, "POSIXLY_CORRECT+=") {
							return true
						}
					}
				case w == "command" || w == "builtin" || w == "exec":
					sawWrapper = w
					continue
				case path.Base(w) == "env":
					sawEnv = true
					continue
				}
				prefix = false
			}
		}
	}
	return false
}

// stepDisablesAwkBlanking prescans all non-heredoc commands in a step to decide
// whether awk program blanking must be disabled for the whole step.
func stepDisablesAwkBlanking(cmds []benchFuzzLogicalCmd, unsafeFrom int) bool {
	stripComments := true
	for i, c := range cmds {
		if unsafeFrom >= 0 && i >= unsafeFrom {
			stripComments = false
		}
		denyView, _, nextStrip := benchFuzzShellCommandViews(c.text, stripComments)
		stripComments = nextStrip
		if !c.heredocBody && shellCommandDisablesAwkBlanking(denyView) {
			return true
		}
	}
	return false
}

// blankAwkQuotedPrograms blanks balanced quoted arguments (single-quoted, or
// double-quoted without command substitutions) of awk/gawk/mawk/nawk simple
// commands so awk "exit" statements do not trigger hasShellExitZero, while
// keeping real shell "exit" commands outside awk, after '#', or in $(...).
func blankAwkQuotedPrograms(cmd string) string {
	out := []byte(cmd)
	if !benchCommandInvokesShell(cmd) {
		visitBalancedShellCmdSubst(cmd, false, func(start, innerStart, end int) {
			if inner := cmd[innerStart:end]; strings.Contains(inner, "awk") && isSafeCmdSubstForAwkBlanking(cmd, start) {
				copy(out[innerStart:end], blankAwkQuotedPrograms(inner))
			}
		})
	}
	blankSegment := func(start, end int) {
		seg, i, isAwk := cmd[start:end], 0, false
		for i < len(seg) {
			for i < len(seg) && strings.IndexByte(" \t({", seg[i]) >= 0 {
				i++
			}
			ws := i
			for i < len(seg) && !isShellCommentWordStartBoundary(seg[i]) && strings.IndexByte("'\"\\$`", seg[i]) < 0 {
				i++
			}
			if ws == i || (i < len(seg) && strings.IndexByte(" \t<>", seg[i]) < 0) {
				break
			}
			w := seg[ws:i]
			if eq := strings.IndexByte(w, '='); (eq > 0 && isValidShellVarIdent(w[:eq])) ||
				slices.Contains([]string{"if", "elif", "while", "until", "then", "do", "else", "!", "time", "-p", "command", "builtin", "env"}, w) {
				continue
			}
			isAwk = slices.Contains([]string{"awk", "gawk", "mawk", "nawk"}, path.Base(w))
			break
		}
		if !isAwk {
			return
		}
		for atWord := true; i < len(seg); i++ {
			switch ch := seg[i]; ch {
			case ')':
				return
			case '#':
				if atWord {
					return
				}
				atWord = false
			case '\\':
				if i+1 < len(seg) {
					i++
				}
				atWord = false
			case '$':
				if i+1 < len(seg) && seg[i+1] == '\'' {
					return
				}
				if i+1 < len(seg) && seg[i+1] == '(' {
					endIdx, ok := findBalancedShellSubshellEndCommentAware(seg, i+1)
					if !ok {
						return
					}
					i = endIdx
				}
				atWord = false
			case '`':
				endIdx, ok := findBalancedShellBacktickEnd(seg, i)
				if !ok {
					return
				}
				i, atWord = endIdx, false
			case '\'':
				rel := strings.IndexByte(seg[i+1:], '\'')
				if rel < 0 {
					return
				}
				for j := i + 1; j < i+1+rel; j++ {
					out[start+j] = 'x'
				}
				i, atWord = i+1+rel, false
			case '"':
				j, hasSubst := i+1, false
				for ; j < len(seg) && seg[j] != '"'; j++ {
					if seg[j] == '\\' && j+1 < len(seg) {
						j++
						continue
					}
					hasSubst = hasSubst || seg[j] == '`' || (seg[j] == '$' && j+1 < len(seg) && seg[j+1] == '(')
				}
				if j >= len(seg) {
					return
				}
				if !hasSubst {
					for k := i + 1; k < j; k++ {
						out[start+k] = 'x'
					}
				}
				i, atWord = j, false
			default:
				atWord = isShellCommentWordStartBoundary(ch)
			}
		}
	}
	blanked, openS, openD := scanBlankQuotedShellSpans(cmd, false)
	segStart := 0
	for i := 0; i < len(blanked); i++ {
		switch blanked[i] {
		case ';', '\n':
			blankSegment(segStart, i)
			segStart = i + 1
		case '|', '&':
			if sep, skip := isShellListOrPipeSep(blanked, i); sep {
				blankSegment(segStart, i)
				i += skip
				segStart = i + 1
			}
		}
	}
	if !openS && !openD {
		blankSegment(segStart, len(cmd))
	}
	return string(out)
}

func hasShellExitZero(cmd string) bool {
	return hasShellExitZeroWithAwkBlanking(cmd, true)
}

func hasShellExitZeroWithAwkBlanking(cmd string, allowAwkBlanking bool) bool {
	if allowAwkBlanking && strings.Contains(cmd, "awk") {
		cmd = blankAwkQuotedPrograms(cmd)
	}
	if shellExitZeroRE.MatchString(cmd) {
		return true
	}
	for _, m := range shellExitNumericArgRE.FindAllStringSubmatch(cmd, -1) {
		raw := m[1] + m[2] + m[3]
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n%256 == 0 {
			return true
		}
	}
	return false
}

// blankBalancedShellCmdSubst replaces balanced "$(...)" and backtick command
// substitutions without a benchmark write or unquoted '#' comment with
// same-length 'x' placeholders so a completed "if ... fi" inside a command
// substitution cannot leak into outer conditional state, while unclosed
// substitutions fail closed.
func blankBalancedShellCmdSubst(s string) string {
	out := []byte(s)
	visitBalancedShellCmdSubst(s, true, func(start, _, end int) {
		if runBenchStepWriteIndex(s[start:end+1]) < 0 {
			for j := start; j <= end; j++ {
				out[j] = 'x'
			}
		}
	})
	return string(out)
}

type benchShellGroupFrame struct {
	kind                 byte // '{', '(', '$' (non-subshell parens like $(, <(, >(), 'A' (compound array x=(...)), 'B' (unclosed ${), or '`' (unclosed backtick)
	hasBench, negated    bool
	benchInside          bool
	coproc               bool
	swallowsExit         bool
	fromAssign           bool
	savedInDoubleBracket bool
}

// shellTextHasSubstOutsideSingleQuotes reports whether raw contains a command
// or process substitution ("$(", "`", "<(", ">(") outside single quotes.
func shellTextHasSubstOutsideSingleQuotes(raw string) bool {
	inSingle, inAnsiSingle, inDouble := false, false, false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			}
		case inAnsiSingle:
			if ch == '\\' && i+1 < len(raw) {
				i++
			} else if ch == '\'' {
				inAnsiSingle = false
			}
		case inDouble:
			switch {
			case ch == '\\' && i+1 < len(raw):
				i++
			case ch == '"':
				inDouble = false
			case ch == '`' || (ch == '$' && i+1 < len(raw) && raw[i+1] == '('):
				return true
			}
		case ch == '\\' && i+1 < len(raw):
			i++
		case ch == '\'':
			inSingle = true
		case ch == '$' && i+1 < len(raw) && raw[i+1] == '\'':
			inAnsiSingle = true
			i++
		case ch == '"':
			inDouble = true
		case ch == '`' || ((ch == '$' || ch == '<' || ch == '>') && i+1 < len(raw) && raw[i+1] == '('):
			return true
		}
	}
	return false
}

// assignSubstTailSwallowsExit reports whether the remainder of a simple
// command after a benchmark-containing substitution or compound array
// assignment (e.g. "x=$(<bench>) ..." or "$(<bench>) true") executes a command
// or another command/process substitution, overwriting the benchmark's exit
// status in bash.
func assignSubstTailSwallowsExit(rawTail string, allowTrailingAssign bool) bool {
	if shellTextHasSubstOutsideSingleQuotes(rawTail) {
		return true
	}
	// Skip any value-continuation suffix glued directly to the closing token
	// (e.g. x=$(...)/suffix), stopping at whitespace or redirection operators.
	i := 0
	inSingle, inAnsiSingle, inDouble := false, false, false
	for i < len(rawTail) {
		ch := rawTail[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			}
		case inAnsiSingle:
			if ch == '\\' && i+1 < len(rawTail) {
				i++
			} else if ch == '\'' {
				inAnsiSingle = false
			}
		case inDouble:
			if ch == '\\' && i+1 < len(rawTail) {
				i++
			} else if ch == '"' {
				inDouble = false
			}
		case ch == '\\' && i+1 < len(rawTail):
			i++
		case ch == '\'':
			inSingle = true
		case ch == '$' && i+1 < len(rawTail) && rawTail[i+1] == '\'':
			inAnsiSingle = true
			i++
		case ch == '"':
			inDouble = true
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '<' || ch == '>':
			goto checkTokens
		}
		i++
	}
checkTokens:
	skipRedirTarget := false
	for _, tok := range shellTokens(rawTail[i:]) {
		if skipRedirTarget {
			skipRedirTarget = false
			continue
		}
		if opLen, isRedir := matchShellRedirectionPrefix(tok.text); isRedir && opLen <= tok.unquotedPrefixLen {
			skipRedirTarget = opLen == len(tok.text)
			continue
		}
		if allowTrailingAssign {
			if eq := strings.IndexByte(tok.text, '='); eq > 0 && eq < tok.unquotedPrefixLen &&
				isValidShellVarIdent(strings.TrimSuffix(tok.text[:eq], "+")) {
				continue
			}
		}
		return true
	}
	return false
}

type benchShellCaseFrame struct {
	state            byte // 'W' waiting for subject+'in', 'P' pattern, 'B' body
	depth, afterCase int
	atPatternStart   bool
}

// benchShellGroupTracker tracks multi-line '{ ... }' brace groups,
// '( ... )' subshells, unclosed '$(...)' / '<(...)' / '${...' frames,
// multi-line '[[ ... ]]' tests, and asynchronous 'coproc' commands across
// statements in checkRunBenchStepPipefail so trailing '||', '&&', '&', leading
// '!', or 'coproc' on an enclosing group or benchmark pipeline is rejected.
type benchShellGroupTracker struct {
	groups              []benchShellGroupFrame
	cases               []benchShellCaseFrame
	inDoubleBracket     bool
	coprocCompoundDepth int
}

func (tr *benchShellGroupTracker) processStatement(cmd, denyView string, benchPos int) error {
	blanked := blankQuotedShellSpansPreservingUnclosedCmdSubst(denyView)
	topIsBenchArrayOrBrace := func() bool {
		if n := len(tr.groups); n > 0 {
			top := tr.groups[n-1]
			return (top.kind == 'A' || top.kind == 'B') && top.benchInside
		}
		return false
	}
	if topIsBenchArrayOrBrace() {
		topKind := tr.groups[len(tr.groups)-1].kind
		insideEnd := len(blanked)
		parenDepth, braceDepth := 0, 0
		for p := 0; p < len(blanked); p++ {
			switch blanked[p] {
			case '(':
				parenDepth++
			case ')':
				if topKind == 'A' && parenDepth == 0 {
					insideEnd = p
					goto checkEnclosingInside
				}
				if parenDepth > 0 {
					parenDepth--
				}
			case '{':
				if topKind == 'B' {
					braceDepth++
				}
			case '}':
				if topKind == 'B' && braceDepth == 0 {
					insideEnd = p
					goto checkEnclosingInside
				}
				if braceDepth > 0 {
					braceDepth--
				}
			}
		}
	checkEnclosingInside:
		if shellTextHasSubstOutsideSingleQuotes(denyView[:insideEnd]) {
			return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
		}
	}
	expectingCmd, pendingBang, sawAssign, afterTime := true, false, false, false
	pendingCoproc, sawCoprocName, stmtCoproc := false, false, false
	stmtHasBench, stmtClosedSubstBench, markedBench := false, false, benchPos < 0
	resetCmdStart := func(expect bool) {
		expectingCmd, pendingBang, sawAssign, afterTime, pendingCoproc, sawCoprocName = expect, false, false, false, false, false
	}
	topCase := func() *benchShellCaseFrame {
		if n := len(tr.cases); n > 0 && tr.cases[n-1].depth == len(tr.groups) {
			return &tr.cases[n-1]
		}
		return nil
	}
	popW := func() {
		if top := topCase(); top != nil && top.state == 'W' {
			tr.cases = tr.cases[:len(tr.cases)-1]
		}
	}
	markBench := func(pos int) error {
		if !markedBench && pos >= benchPos {
			markedBench = true
			stmtHasBench = true
			if stmtCoproc || tr.coprocCompoundDepth > 0 {
				return fmt.Errorf("must not run benchmark command in background with coproc: %s", cmd)
			}
			for k := range tr.groups {
				tr.groups[k].hasBench = true
				tr.groups[k].benchInside = true
				if tr.groups[k].coproc {
					return fmt.Errorf("must not run benchmark command in background with coproc: %s", cmd)
				}
				if tr.groups[k].swallowsExit {
					return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
				}
			}
		}
		return nil
	}
	closeGroup := func(kind byte, closeIdx int) error {
		n := len(tr.groups)
		if n == 0 || tr.groups[n-1].kind != kind {
			return nil
		}
		g := tr.groups[n-1]
		tr.groups = tr.groups[:n-1]
		resetCmdStart(false)
		if kind == '$' || kind == 'B' || kind == '`' {
			tr.inDoubleBracket = g.savedInDoubleBracket
		}
		if !g.hasBench {
			return nil
		}
		isSubstOrArray := kind == '$' || kind == 'B' || kind == '`' || kind == 'A'
		if isSubstOrArray {
			stmtHasBench = true
		}
		if g.coproc {
			return fmt.Errorf("must not run benchmark command in background with coproc: %s", cmd)
		}
		if g.negated {
			return fmt.Errorf("must not suppress benchmark failure in conditional: %s", cmd)
		}
		end := len(blanked)
		if rel := strings.IndexAny(blanked[closeIdx+1:], ";\n"); rel >= 0 {
			end = closeIdx + 1 + rel
		}
		// Intentionally inspect under-stripped denyView so unsafe-mode group
		// closers stay fail-closed (even if a trailing '#' comment holds '&').
		tail := denyView[closeIdx+1 : end]
		switch {
		case shellOrOpRE.MatchString(tail):
			return fmt.Errorf("must not suppress benchmark failure with ||: %s", cmd)
		case shellAndOpRE.MatchString(tail):
			return fmt.Errorf("must not chain benchmark command with &&: %s", cmd)
		case hasRawBackgroundAmpersand(tail):
			return fmt.Errorf("must not run benchmark command in background with &: %s", cmd)
		}
		if isSubstOrArray && g.benchInside {
			stmtClosedSubstBench = true
			enclosing := byte(0)
			if len(tr.groups) > 0 {
				enclosing = tr.groups[len(tr.groups)-1].kind
			}
			stmtEnd := end
			parenDepth, braceDepth := 0, 0
			for p := closeIdx + 1; p < end; p++ {
				ch := blanked[p]
				switch {
				case ch == '(':
					parenDepth++
				case ch == ')':
					if parenDepth == 0 {
						stmtEnd = p
						goto checkTail
					}
					parenDepth--
				case enclosing == 'B' && ch == '{':
					braceDepth++
				case enclosing == 'B' && ch == '}':
					if braceDepth == 0 {
						stmtEnd = p
						goto checkTail
					}
					braceDepth--
				case parenDepth == 0 && braceDepth == 0 && (ch == ';' || ch == '\n'):
					stmtEnd = p
					goto checkTail
				case parenDepth == 0 && braceDepth == 0 && ch == '#' && !tr.inDoubleBracket && (p == 0 || isShellCommentWordStartBoundary(blanked[p-1])):
					stmtEnd = p
					goto checkTail
				case parenDepth == 0 && braceDepth == 0 && (ch == '|' || ch == '&'):
					if sep, _ := isShellListOrPipeSep(blanked, p); sep {
						stmtEnd = p
						goto checkTail
					}
				}
			}
		checkTail:
			tailSlice := denyView[closeIdx+1 : stmtEnd]
			if enclosing == 'A' || enclosing == 'B' {
				if shellTextHasSubstOutsideSingleQuotes(tailSlice) {
					return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
				}
			} else if assignSubstTailSwallowsExit(tailSlice, g.fromAssign) {
				return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
			}
		}
		return nil
	}
	for i := 0; i < len(blanked); i++ {
		if err := markBench(i); err != nil {
			return err
		}
		switch blanked[i] {
		case ' ', '\t', '\r', '<', '>':
		case '#':
			if !tr.inDoubleBracket && (i == 0 || isShellCommentWordStartBoundary(blanked[i-1])) {
				if nl := strings.IndexByte(blanked[i:], '\n'); nl >= 0 {
					i += nl - 1
				} else {
					i = len(blanked)
				}
			}
		case '\n':
			popW()
			stmtHasBench, stmtClosedSubstBench, stmtCoproc = false, false, false
			if top := topCase(); top == nil || top.state != 'P' {
				resetCmdStart(true)
			}
		case ';':
			tr.inDoubleBracket = false
			popW()
			stmtHasBench, stmtClosedSubstBench, stmtCoproc = false, false, false
			if top := topCase(); top != nil && top.state == 'B' && i+1 < len(blanked) && (blanked[i+1] == ';' || blanked[i+1] == '&') {
				top.state, top.atPatternStart = 'P', true
				resetCmdStart(false)
				if i++; i+1 < len(blanked) && blanked[i] == ';' && blanked[i+1] == '&' {
					i++
				}
				continue
			}
			resetCmdStart(true)
		case '|', '&':
			if sep, skip := isShellListOrPipeSep(blanked, i); sep {
				opStart := i
				i += skip
				popW()
				if !tr.inDoubleBracket {
					stmtClosedSubstBench = false
					if blanked[opStart] == '&' || (skip > 0 && blanked[opStart] == '|' && blanked[opStart+1] == '|') {
						stmtCoproc = false
					}
					if top := topCase(); top == nil || top.state != 'P' {
						resetCmdStart(true)
					}
				}
			}
		case '(':
			if i > 0 && blanked[i-1] == '$' {
				if stmtClosedSubstBench || topIsBenchArrayOrBrace() {
					return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
				}
				savedDB := tr.inDoubleBracket
				tr.inDoubleBracket = false
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '$', hasBench: stmtHasBench, negated: pendingBang, swallowsExit: !expectingCmd && !stmtHasBench, fromAssign: sawAssign && expectingCmd && !stmtHasBench, savedInDoubleBracket: savedDB})
				if i+1 < len(blanked) && blanked[i+1] == '(' {
					tr.groups = append(tr.groups, benchShellGroupFrame{kind: '$'})
					i++
					resetCmdStart(false)
				} else {
					resetCmdStart(true)
				}
				continue
			}
			if tr.inDoubleBracket {
				continue
			}
			switch {
			case topCase() != nil && topCase().state == 'P':
				topCase().atPatternStart = false
			case i > 0 && (blanked[i-1] == '<' || blanked[i-1] == '>'):
				if stmtClosedSubstBench || topIsBenchArrayOrBrace() {
					return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
				}
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '$', hasBench: stmtHasBench, swallowsExit: !stmtHasBench})
				resetCmdStart(true)
			case i > 0 && blanked[i-1] == '=':
				if stmtClosedSubstBench || topIsBenchArrayOrBrace() {
					return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
				}
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: 'A', swallowsExit: !expectingCmd && !stmtHasBench, fromAssign: sawAssign && expectingCmd && !stmtHasBench})
				resetCmdStart(true)
			case expectingCmd:
				if i+1 < len(blanked) && blanked[i+1] == '(' {
					if endIdx, ok := matchBalancedShellArithEnd(blanked, i); ok {
						i = endIdx
						resetCmdStart(false)
						continue
					}
				}
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '(', negated: pendingBang, coproc: pendingCoproc})
				resetCmdStart(true)
			default:
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '$'})
			}
		case '`':
			if n := len(tr.groups); n > 0 && tr.groups[n-1].kind == '`' {
				if err := closeGroup('`', i); err != nil {
					return err
				}
				continue
			}
			if stmtClosedSubstBench || topIsBenchArrayOrBrace() {
				return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
			}
			savedDB := tr.inDoubleBracket
			tr.inDoubleBracket = false
			tr.groups = append(tr.groups, benchShellGroupFrame{kind: '`', hasBench: stmtHasBench, negated: pendingBang, swallowsExit: !expectingCmd && !stmtHasBench, fromAssign: sawAssign && expectingCmd && !stmtHasBench, savedInDoubleBracket: savedDB})
			resetCmdStart(true)
		case ')':
			if tr.inDoubleBracket {
				continue
			}
			popW()
			if top := topCase(); top != nil && top.state == 'P' {
				top.state, top.atPatternStart = 'B', false
				resetCmdStart(true)
			} else if n := len(tr.groups); n > 0 && (tr.groups[n-1].kind == '$' || tr.groups[n-1].kind == 'A') {
				if err := closeGroup(tr.groups[n-1].kind, i); err != nil {
					return err
				}
				if i > 0 && blanked[i-1] == '(' {
					resetCmdStart(true)
				}
			} else if err := closeGroup('(', i); err != nil {
				return err
			}
		default:
			ws := i
			for i < len(blanked) && !isShellCommentWordStartBoundary(blanked[i]) && blanked[i] != '\r' && blanked[i] != '`' {
				i++
			}
			w, endIdx := blanked[ws:i], i-1
			i = endIdx
			if w == "]]" && tr.inDoubleBracket {
				tr.inDoubleBracket = false
				resetCmdStart(false)
				continue
			}
			if strings.Contains(w, "${") {
				eq := strings.IndexByte(w, '=')
				wordAssign := eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+"))
				for k := 0; k+1 < len(w); k++ {
					if w[k] == '$' && w[k+1] == '{' {
						if stmtClosedSubstBench || topIsBenchArrayOrBrace() {
							return fmt.Errorf("must not suppress benchmark failure in command or process substitution: %s", cmd)
						}
						savedDB := tr.inDoubleBracket
						tr.inDoubleBracket = false
						tr.groups = append(tr.groups, benchShellGroupFrame{kind: 'B', hasBench: stmtHasBench, negated: pendingBang, swallowsExit: !expectingCmd && !stmtHasBench, fromAssign: (sawAssign || (wordAssign && eq < k)) && expectingCmd && !stmtHasBench, savedInDoubleBracket: savedDB})
						k++
					}
				}
			}
			if n := len(tr.groups); n > 0 && tr.groups[n-1].kind == 'B' && strings.Contains(w, "}") {
				for k := 0; k < len(w); k++ {
					if w[k] == '}' {
						if err := closeGroup('B', ws+k); err != nil {
							return err
						}
					}
				}
				continue
			}
			if tr.inDoubleBracket {
				continue
			}
			if top := topCase(); top != nil {
				switch {
				case top.state == 'W' && top.afterCase == 0:
					top.afterCase = 1
					resetCmdStart(false)
					continue
				case top.state == 'W' && top.afterCase == 1 && w == "in":
					top.state, top.atPatternStart = 'P', true
					resetCmdStart(false)
					continue
				case top.state == 'W':
					tr.cases = tr.cases[:len(tr.cases)-1]
				case top.state == 'P':
					if w == "esac" && top.atPatternStart {
						tr.cases = tr.cases[:len(tr.cases)-1]
						if tr.coprocCompoundDepth > 0 {
							tr.coprocCompoundDepth--
						}
						resetCmdStart(true)
					} else {
						top.atPatternStart = false
						resetCmdStart(false)
					}
					continue
				case top.state == 'B' && w == "esac" && expectingCmd:
					tr.cases = tr.cases[:len(tr.cases)-1]
					if tr.coprocCompoundDepth > 0 {
						tr.coprocCompoundDepth--
					}
					resetCmdStart(true)
					continue
				}
			}
			if !expectingCmd {
				continue
			}
			if afterTime && (w == "-p" || w == "--") {
				if w == "--" {
					afterTime = false
				}
				continue
			}
			afterTime = false
			if sawAssign {
				if w == "$" {
					continue
				}
				if eq := strings.IndexByte(w, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
					continue
				}
				resetCmdStart(false)
				continue
			}
			switch w {
			case "[[":
				tr.inDoubleBracket = true
				resetCmdStart(false)
			case "{":
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '{', negated: pendingBang, coproc: pendingCoproc})
				resetCmdStart(true)
			case "}":
				if err := closeGroup('{', endIdx); err != nil {
					return err
				}
			case "!":
				pendingBang = !pendingBang
			case "time":
				afterTime = true
				expectingCmd = true
			case "coproc":
				pendingCoproc, sawCoprocName, stmtCoproc = true, false, true
				pendingBang = false
				expectingCmd = true
			case "case":
				if pendingCoproc || tr.coprocCompoundDepth > 0 {
					tr.coprocCompoundDepth++
				}
				tr.cases = append(tr.cases, benchShellCaseFrame{state: 'W', depth: len(tr.groups)})
				resetCmdStart(false)
			case "for", "select":
				if pendingCoproc || tr.coprocCompoundDepth > 0 {
					tr.coprocCompoundDepth++
				}
				resetCmdStart(false)
			case "if", "while", "until":
				if pendingCoproc || tr.coprocCompoundDepth > 0 {
					tr.coprocCompoundDepth++
				}
				resetCmdStart(true)
			case "fi", "done":
				if tr.coprocCompoundDepth > 0 {
					tr.coprocCompoundDepth--
				}
				resetCmdStart(true)
			case "then", "do", "else", "elif":
				resetCmdStart(true)
			default:
				if w == "$" {
					continue
				}
				if pendingCoproc && !sawCoprocName && isValidShellVarIdent(w) {
					sawCoprocName = true
					continue
				}
				if eq := strings.IndexByte(w, '='); eq > 0 && isValidShellVarIdent(strings.TrimSuffix(w[:eq], "+")) {
					sawAssign = true
					pendingCoproc, sawCoprocName = false, false
					continue
				}
				resetCmdStart(false)
			}
		}
	}
	return markBench(len(blanked))
}

// isBenchPipelineNegated fails closed on any '!' byte inside the benchmark
// pipeline, negated compound pipelines, grouping/expansions, or nested shells.
func isBenchPipelineNegated(stripped string) bool {
	if !strings.Contains(stripped, "!") {
		return false
	}
	if scanBenchFuzzShellLine(stripped).unsafeForBang {
		return true
	}
	cmds := splitShellSimpleCommands(stripped, true)
	matched := false
	for i := 0; i < len(cmds); {
		j := i
		hasBench := runBenchStepWriteIndex(cmds[j].cmd) >= 0
		for (cmds[j].nextOp == "|" || cmds[j].nextOp == "|&") && j+1 < len(cmds) {
			j++
			hasBench = hasBench || runBenchStepWriteIndex(cmds[j].cmd) >= 0
		}
		var pipeNegated, pipeHasCompound bool
		for k := i; k <= j; k++ {
			leadingBang, hasCompound, invokesShell := shellCommandBangFlags(cmds[k].cmd)
			if invokesShell || (hasBench && (strings.Contains(cmds[k].cmd, "!") || isNegatedShellCommand(cmds[k].cmd))) {
				return true
			}
			pipeNegated = pipeNegated || leadingBang || isNegatedShellCommand(cmds[k].cmd)
			pipeHasCompound = pipeHasCompound || hasCompound
		}
		if !hasBench && pipeNegated && pipeHasCompound {
			return true
		}
		matched = matched || hasBench
		i = j + 1
	}
	return !matched
}

func condTestStateAt(inCondTest bool, startMatches, endMatches [][]int, limit int) bool {
	lastStart := -1
	for _, m := range startMatches {
		if m[0] < limit {
			lastStart = m[1]
		}
	}
	lastEnd := -1
	for _, m := range endMatches {
		if m[0] < limit {
			lastEnd = m[1]
		}
	}
	if lastStart > lastEnd {
		return true
	}
	if lastEnd > lastStart {
		return false
	}
	return inCondTest
}

func isActiveSetPipefailCommand(cmd string) bool {
	cmd = stripShellInlineComment(cmd)
	if strings.ContainsAny(cmd, ";|&()") {
		return false
	}
	fields := strings.Fields(cmd)
	if len(fields) < 3 || fields[0] != "set" {
		return false
	}
	enables := false
	for i := 1; i < len(fields); i++ {
		tok := fields[i]
		if tok == "--" || tok == "-" {
			break
		}
		if strings.HasPrefix(tok, "+") {
			return false
		}
		if !strings.HasPrefix(tok, "-") {
			// POSIX/bash set stops option parsing at the first non-option operand.
			break
		}
		flags := tok[1:]
		if flags == "" || strings.ContainsFunc(flags, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
		}) {
			return false
		}
		if count := strings.Count(flags, "o"); count > 0 {
			if count != 1 || i+1 >= len(fields) {
				return false
			}
			i++
			if fields[i] == "pipefail" {
				enables = true
			}
		}
	}
	return enables
}

func checkRunBenchStepPipefail(step ciWorkflowStep) error {
	if shell := strings.TrimSpace(step.Shell); shell != "" && shell != "bash" {
		return fmt.Errorf("shell = %q, want empty (default bash) or \"bash\"", step.Shell)
	}
	if continueOnErrorSet(step.ContinueOnError) {
		return errors.New("must not set continue-on-error")
	}
	cmds, unsafeFrom, ambiguousHeredoc := benchFuzzLogicalShellCommandsDetailed(step.Run)
	if ambiguousHeredoc {
		return errors.New("ambiguous heredoc delimiter or syntax in benchmark step")
	}
	// Require pipefail to be enabled as the first top-level statement so it
	// cannot be buried inside a PR-only if branch, function, or heredoc.
	pipefailActive := len(cmds) > 0 && !cmds[0].heredocBody && unsafeFrom != 0 && isActiveSetPipefailCommand(cmds[0].text)
	sawBenchWrite := false
	inCondTest := false
	nestedShellWrapper := false
	awkRedefined := stepDisablesAwkBlanking(cmds, unsafeFrom)
	stripComments := true
	var groups benchShellGroupTracker
	for i, c := range cmds {
		cmd := c.text
		if unsafeFrom >= 0 && i >= unsafeFrom {
			stripComments = false
		}
		denyView, allowView, nextStrip := benchFuzzShellCommandViews(cmd, stripComments)
		stripComments = nextStrip
		if hasShellExitZeroWithAwkBlanking(denyView, !awkRedefined) {
			return fmt.Errorf("must not short-circuit with exit 0: %s", cmd)
		}
		if shellDisablePipefailRE.MatchString(denyView) {
			return fmt.Errorf("must not disable pipefail: %s", cmd)
		}
		if shellDisableErrRE.MatchString(denyView) {
			return fmt.Errorf("must not disable errexit: %s", cmd)
		}
		startMatches := shellCondStartRE.FindAllStringIndex(blankBalancedShellCmdSubst(denyView), -1)
		endMatches := shellCondEndRE.FindAllStringIndex(blankQuotedShellSpans(allowView), -1)
		benchPos := runBenchStepWriteIndex(denyView)
		if benchPos >= 0 {
			if condTestStateAt(inCondTest, startMatches, endMatches, benchPos) || isBenchPipelineNegated(denyView) {
				return fmt.Errorf("must not suppress benchmark failure in conditional: %s", cmd)
			}
			if nestedShellWrapper || benchCommandInvokesShell(denyView) {
				return fmt.Errorf("must not wrap benchmark command in nested shell: %s", cmd)
			}
			if shellOrOpRE.MatchString(denyView) {
				return fmt.Errorf("must not suppress benchmark failure with ||: %s", cmd)
			}
			if shellAndOpRE.MatchString(denyView) {
				return fmt.Errorf("must not chain benchmark command with &&: %s", cmd)
			}
			if hasRawBackgroundAmpersand(denyView) {
				return fmt.Errorf("must not run benchmark command in background with &: %s", cmd)
			}
			if strings.Contains(denyView, "|") && !pipefailActive {
				return errors.New(`missing active "set -o pipefail" before piped benchmark command`)
			}
		}
		if shellCommandInvokesEval(denyView) {
			return fmt.Errorf("must not use eval in benchmark step: %s", cmd)
		}
		// Heredoc body lines are deny-only: they must never satisfy active-bench
		// presence checks or mutate group/conditional/wrapper parser state.
		if c.heredocBody {
			continue
		}
		if err := groups.processStatement(cmd, denyView, benchPos); err != nil {
			return err
		}
		if benchCommandInvokesShell(denyView) {
			inS, inD := shellLineOpenQuoteState(denyView)
			if hasShellHeredoc(denyView) || inS || inD {
				nestedShellWrapper = true
			}
		}
		if runBenchStepExactWriteIndex(allowView) >= 0 {
			sawBenchWrite = true
		}
		inCondTest = condTestStateAt(inCondTest, startMatches, endMatches, len(denyView))
	}
	if !sawBenchWrite {
		return errors.New("missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt")
	}
	return nil
}

func yamlReplaceStepRunChecked(t *testing.T, step *yaml.Node, old, replacement string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	if !strings.Contains(runNode.Value, old) {
		t.Fatalf("step run does not contain %q", old)
	}
	next := strings.ReplaceAll(runNode.Value, old, replacement)
	if next == runNode.Value {
		t.Fatalf("replacing %q with %q produced a no-op mutation", old, replacement)
	}
	runNode.Value = next
}

func yamlReplaceStepRunRegexpChecked(t *testing.T, step *yaml.Node, re *regexp.Regexp, replacement string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	if !re.MatchString(runNode.Value) {
		t.Fatalf("step run does not match %q", re.String())
	}
	next := re.ReplaceAllString(runNode.Value, replacement)
	if next == runNode.Value {
		t.Fatalf("replacing %q with %q produced a no-op mutation", re.String(), replacement)
	}
	runNode.Value = next
}

func yamlReplaceStepRunRegexpFuncChecked(t *testing.T, step *yaml.Node, re *regexp.Regexp, replace func(string) string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	if !re.MatchString(runNode.Value) {
		t.Fatalf("step run does not match %q", re.String())
	}
	next := re.ReplaceAllStringFunc(runNode.Value, replace)
	if next == runNode.Value {
		t.Fatalf("replacing %q produced a no-op mutation", re.String())
	}
	runNode.Value = next
}

func nextShellStatement(run string, offset int, followPipe bool) (start, end, next int, ok bool) {
	nextLine := func(pos int) (string, int) {
		if nl := strings.IndexByte(run[pos:], '\n'); nl >= 0 {
			return run[pos : pos+nl], pos + nl + 1
		}
		return run[pos:], len(run)
	}
	for offset < len(run) {
		line, curEnd := nextLine(offset)
		if trimmed := strings.TrimSpace(line); trimmed == "" || strings.HasPrefix(trimmed, "#") {
			offset = curEnd
			continue
		}
		for curEnd < len(run) {
			switch {
			case hasRawShellBackslashContinuation(line):
				line, curEnd = nextLine(curEnd)
				continue
			case followPipe && isTrailingShellPipe(line):
				for curEnd < len(run) {
					line, curEnd = nextLine(curEnd)
					if lt := strings.TrimSpace(line); lt != "" && !strings.HasPrefix(lt, "#") {
						break
					}
				}
				continue
			}
			break
		}
		return offset, offset + len(strings.TrimSuffix(run[offset:curEnd], "\n")), curEnd, true
	}
	return 0, 0, len(run), false
}

func splitFirstShellStatement(run string) (prefix, stmt, rest string, ok bool) {
	start, end, next, ok := nextShellStatement(run, 0, false)
	if !ok {
		return "", "", "", false
	}
	return run[:start], run[start:end], run[next:], true
}

func backgroundShellCommandLine(cmd string) string {
	sc := scanBenchFuzzShellLine(cmd)
	if !sc.hasComment {
		return cmd[:sc.codeEnd] + " &"
	}
	return cmd[:sc.codeEnd] + " &" + cmd[sc.codeEnd:]
}

func yamlWrapRunBenchCommandChecked(t *testing.T, step *yaml.Node, before, after string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	run := runNode.Value
	var matches [][2]int
	for offset := 0; offset < len(run); {
		start, end, nextOffset, ok := nextShellStatement(run, offset, true)
		if !ok {
			break
		}
		if cmds := benchFuzzLogicalShellCommands(run[start:end]); len(cmds) == 1 && isRunBenchStepRun(stripShellInlineComment(cmds[0])) {
			matches = append(matches, [2]int{start, end})
		}
		offset = nextOffset
	}
	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 benchmark command statement, got %d", len(matches))
	}
	rawStmt := run[matches[0][0]:matches[0][1]]
	indentLen := len(rawStmt) - len(strings.TrimLeft(rawStmt, " \t"))
	body := rawStmt[indentLen:]
	if nl := strings.LastIndexByte(body, '\n'); nl >= 0 {
		last := body[nl+1:]
		body = body[:nl+1] + last[:scanBenchFuzzShellLine(last).codeEnd]
	} else {
		body = stripShellInlineComment(body)
	}
	next := run[:matches[0][0]] + rawStmt[:indentLen] + before + body + after + run[matches[0][1]:]
	if next == run {
		t.Fatal("benchmark command wrapper mutation produced a no-op")
	}
	runNode.Value = next
}

func yamlReplaceBenchstatCSVRedirectChecked(t *testing.T, step *yaml.Node, newOp, newTarget string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	matches := benchFuzzCSVRedirectTokenRE.FindAllStringSubmatchIndex(runNode.Value, -1)
	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 benchstat CSV stdout redirect, got %d", len(matches))
	}
	m := matches[0]
	op, sep, target := runNode.Value[m[4]:m[5]], runNode.Value[m[6]:m[7]], runNode.Value[m[8]:m[9]]
	if newOp == "toggle" {
		newOp = "1>"
		if op == "1>" {
			newOp = ">"
		}
	}
	if newOp != "" {
		op = newOp
	}
	if newTarget != "" {
		target = newTarget
	}
	next := runNode.Value[:m[4]] + op + sep + target + runNode.Value[m[9]:]
	if next == runNode.Value {
		t.Fatal("benchstat CSV redirect mutation produced a no-op")
	}
	runNode.Value = next
}

func yamlMutateFirstSetPipefailLineChecked(t *testing.T, step *yaml.Node, mutate func(firstLine, rest string) string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	prefix, stmt, rest, ok := splitFirstShellStatement(runNode.Value)
	if !ok {
		t.Fatalf("expected active set -o pipefail in run script, got %q", runNode.Value)
	}
	cmds := benchFuzzLogicalShellCommands(stmt)
	if len(cmds) != 1 || !isActiveSetPipefailCommand(cmds[0]) {
		t.Fatalf("expected active set -o pipefail as first statement of run script, got %q", stmt)
	}
	next := prefix + mutate(cmds[0], rest)
	if next == runNode.Value {
		t.Fatal("first-line pipefail mutation produced a no-op")
	}
	runNode.Value = next
}

func TestBenchFuzzWorkflowUploadsScheduledAndMainBenchmarks(t *testing.T) {
	raw := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
	if err := checkBenchFuzzBenchArtifactUpload(raw); err != nil {
		t.Fatal(err)
	}

	onRoot := func(mutate func(t *testing.T, root *yaml.Node)) func(t *testing.T) string {
		return func(t *testing.T) string {
			t.Helper()
			return mutateWorkflowRootYAML(t, raw, mutate)
		}
	}
	onBench := func(mutate func(t *testing.T, jobNode *yaml.Node)) func(t *testing.T) string {
		return func(t *testing.T) string {
			t.Helper()
			return mutateCIJobYAML(t, raw, "bench", mutate)
		}
	}
	onRunBench := func(mutate func(t *testing.T, step *yaml.Node)) func(t *testing.T) string {
		return onBench(func(t *testing.T, jobNode *yaml.Node) {
			_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
			mutate(t, step)
		})
	}
	onUpload := func(mutate func(t *testing.T, step *yaml.Node)) func(t *testing.T) string {
		return onBench(func(t *testing.T, jobNode *yaml.Node) {
			_, step, _ := yamlFindJobStep(t, jobNode, "bench", isUploadArtifactStepNode)
			mutate(t, step)
		})
	}
	wrapBench := func(before, after string) func(t *testing.T) string {
		return onRunBench(func(t *testing.T, step *yaml.Node) { yamlWrapRunBenchCommandChecked(t, step, before, after) })
	}

	type benchMutant struct {
		name  string
		build func(t *testing.T) string
		want  string
	}
	mutants := []benchMutant{
		{
			name: "missing_upload_step",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				steps, _, idx := yamlFindJobStep(t, jobNode, "bench", isUploadArtifactStepNode)
				steps.Content = slices.Delete(steps.Content, idx, idx+1)
			}),
			want: "missing actions/upload-artifact step",
		},
		{
			name: "upload_before_benchmarks",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				steps, step, idx := yamlFindJobStep(t, jobNode, "bench", isUploadArtifactStepNode)
				steps.Content = slices.Delete(steps.Content, idx, idx+1)
				steps.Content = slices.Insert(steps.Content, 0, step)
			}),
			want: "must run after benchmark step",
		},
		{
			name: "floating_action_tag",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "uses", "!!str", "actions/upload-artifact@v7")
			}),
			want: "want full 40-char SHA pin",
		},
		{
			name: "mismatched_sha_vs_fuzz",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "uses", "!!str", "actions/upload-artifact@0000000000000000000000000000000000000000")
			}),
			want: "want same pin as jobs.fuzz",
		},
		{
			name: "missing_if_condition",
			build: onUpload(func(_ *testing.T, step *yaml.Node) {
				yamlDeleteMapKey(step, "if")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "missing_benchmark_step_id",
			build: onRunBench(func(_ *testing.T, step *yaml.Node) {
				yamlDeleteMapKey(step, "id")
			}),
			want: "benchmark step must set id",
		},
		{
			name: "run_benchmarks_missing_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_commented_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return "# " + firstLine + "\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_set_e_only",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return "set -e\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_set_foo_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return "set foo -o pipefail\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_set_eu_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return "set eu -o pipefail\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_set_o_o_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return "set -o -o pipefail\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_pipefail_backgrounded",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return backgroundShellCommandLine(firstLine) + "\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_disables_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +o pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_set_plus_ou_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +ou pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_set_plus_o_quoted_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +o \"pipefail\"\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_shopt_uo_quoted_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nshopt -uo \"pipefail\"\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_continue_on_error",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			want: "must not set continue-on-error",
		},
		{
			name: "run_benchmarks_or_true",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `tee "${RUNNER_TEMP}/bench-head.txt"`, `tee "${RUNNER_TEMP}/bench-head.txt" || true`)
			}),
			want: "must not suppress benchmark failure with ||",
		},
		{
			name: "run_benchmarks_early_exit_zero",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nexit 0\n" + rest
				})
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "run_benchmarks_set_plus_e",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +e\n" + rest
				})
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_o_errexit",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +o errexit\n" + rest
				})
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_ou_errexit",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +ou errexit\n" + rest
				})
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_o_quoted_errexit",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +o 'errexit'\n" + rest
				})
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_ue",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +ue\n" + rest
				})
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_eo_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +eo pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_set_plus_euo_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset +euo pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_shopt_uo_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nshopt -uo pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_shopt_u_o_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nshopt -u -o pipefail\n" + rest
				})
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_commented_out_bench_command",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go test -run='^$' -bench=.", "# go test -run='^$' -bench=.")
			}),
			want: "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt",
		},
		{
			name: "run_benchmarks_pipe_stderr_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "|& tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_tight_pipe_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "|tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_double_space_pipe_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "|  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_tab_pipe_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "|\ttee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_multiline_pipe_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "|\n  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_pipe_backslash_comment_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "| \\\n# comment\n  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_pipe_inline_comment_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "| tee", "| # comment\n  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_ansi_c_quote_pipe_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlWrapRunBenchCommandChecked(t, step, `X=$'\'' `, "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\n  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_unsafe_pipe_comment_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlWrapRunBenchCommandChecked(t, step, "X=$(true)\n", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\n# comment\n  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_ambig_bs_pipe_blank_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlWrapRunBenchCommandChecked(t, step, `X=$(echo "#") `, "")
				yamlReplaceStepRunChecked(t, step, "| tee", "| \\\n\ntee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_ambig_bs_pipe_comment_without_pipefail",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlWrapRunBenchCommandChecked(t, step, `X=$(echo "#") `, "")
				yamlReplaceStepRunChecked(t, step, "| tee", "| \\\n# comment\ntee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_unsafe_pipe_comment_negated",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, "X=$(true)\n! ", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\n# comment\n  tee")
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_ambig_bs_pipe_blank_negated",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, `X=$(echo "#"); ! `, "")
				yamlReplaceStepRunChecked(t, step, "| tee", "| \\\n\ntee")
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_ambig_bs_pipe_comment_negated",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, `X=$(echo "#"); ! `, "")
				yamlReplaceStepRunChecked(t, step, "| tee", "| \\\n# comment\ntee")
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_ambig_bs_bang_then_pipe_negated",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, "X=$(echo \"#\"); ! \\\n", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\ntee")
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_ambig_bs_bang_then_pipe_comment_negated",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, "X=$(echo \"#\"); ! \\\n", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\n# comment\ntee")
			}),
			want: "must not suppress benchmark failure in conditional",
		},
		{
			name: "run_benchmarks_pipefail_only_in_pr_if_branch",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string { return rest })
				yamlReplaceStepRunChecked(t, step, "COUNT=6", "set -o pipefail\n  COUNT=6")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "workflow_defaults_run_shell_sh",
			build: onRoot(func(t *testing.T, root *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, root, "shell", "!!str", "sh")
			}),
			want: "workflow defaults.run.shell",
		},
		{
			name: "job_defaults_run_shell_custom_bash",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, jobNode, "shell", "!!str", "bash {0}")
			}),
			want: "jobs.bench defaults.run.shell",
		},
		{
			name: "run_benchmarks_pipefail_in_subshell",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return "(" + firstLine + ")\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_pipefail_after_tee",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return rest + "\n" + firstLine + "\n"
				})
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_non_bash_shell",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "shell", "!!str", "sh")
			}),
			want: `want empty (default bash) or "bash"`,
		},
		{
			name: "allows_pull_request",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || github.event_name == 'pull_request')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "push_without_main_ref",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || github.event_name == 'push')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "drops_schedule",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'push' && github.ref == 'refs/heads/main')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "always_condition",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "always()")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "uses_always_instead_of_not_cancelled",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "${{ always() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')) }}")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "drops_benchmark_outcome_guard",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "${{ !cancelled() && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')) }}")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "wrong_benchmark_outcome_step_id",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "${{ !cancelled() && steps.other-step.outcome == 'success' && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')) }}")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "skips_on_gate_failure",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "continue_on_error",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			want: "must not set continue-on-error",
		},
		{
			name: "shell_env_runner_temp_path",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "path", "!!str", "${RUNNER_TEMP}/bench-head.txt")
			}),
			want: `want "${{ runner.temp }}/bench-head.txt"`,
		},
		{
			name: "interpolated_artifact_name",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "name", "!!str", "bench-${{ github.head_ref }}")
			}),
			want: "without expression interpolation",
		},
		{
			name: "retention_days_wrong",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "retention-days", "!!int", "7")
			}),
			want: "want integer 30",
		},
		{
			name: "retention_days_string",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "retention-days", "!!str", "30")
			}),
			want: "want integer 30",
		},
		{
			name: "if_no_files_found_warn",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "if-no-files-found", "!!str", "warn")
			}),
			want: `want "error"`,
		},
		{
			name: "write_permissions",
			build: onRoot(func(t *testing.T, root *yaml.Node) {
				perms := yamlMustMapValue(t, root, "permissions")
				yamlSetMapScalarChecked(t, perms, "contents", "!!str", "write")
			}),
			want: "want strictly contents: read",
		},
	}

	for _, tc := range []struct {
		name, before, after, want string
	}{
		{"run_benchmarks_cmd_subst_hash_exit_zero", "X=$(true)#; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_param_hash_exit_zero", "X=${Y:- #}; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_backtick_hash_exit_zero", "X=`echo #`; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_cmd_subst_hash_or_true", "", " $(true)# || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_wrapped_in_if_not", "if ! ", "; then echo warn; fi", ""},
		{"run_benchmarks_wrapped_in_if", "if ", "; then echo ok; fi", ""},
		{"run_benchmarks_negated_with_bang", "! ", "", ""},
		{"run_benchmarks_multiline_if_not", "if !\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_comment_then", "if true # then\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_test_arg_do", "if test x != do\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_bracket_arg_then", "if [ \"$v\" = then ] || true\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_while_comment_do", "while true # do\n  ", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_bang_unspaced_subshell", "!(", ")", ""},
		{"run_benchmarks_if_unspaced_subshell", "if(", "); then echo ok; fi", ""},
		{"run_benchmarks_closed_if_then_open_if", "if true; then :; fi; if\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_else_if_1line", "if false; then :; else if ", "; then :; fi; fi", ""},
		{"run_benchmarks_then_if_1line", "if true; then if ", "; then :; fi; fi", ""},
		{"run_benchmarks_brace_if_1line", "{ if ", "; then :; fi; }", ""},
		{"run_benchmarks_case_arm_if", "case x in x) if ", "; then :; fi ;; esac", ""},
		{"run_benchmarks_double_quoted_hash_before_if", "echo \"a #\"; if\n  ", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_single_quoted_hash_before_while", "echo ' #'; while\n  ", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_time_p_negated", "time -p ! ", "", ""},
		{"run_benchmarks_double_negated", "! ! ", "", ""},
		{"run_benchmarks_negated_env_cmd_subst", `! env X="$(echo ";")" `, "", ""},
		{"run_benchmarks_negated_unspaced_redir", "!>/dev/null ", "", ""},
		{"run_benchmarks_negated_case_arm", "case x in (x) ! ", ";; esac", ""},
		{"run_benchmarks_negated_subshell_case", "(case x in x) ! ", ";; esac)", ""},
		{"run_benchmarks_negated_func_body", "f() { ! ", "; }", ""},
		{"run_benchmarks_negated_if_compound", "! if true; then ", "; fi", ""},
		{"run_benchmarks_escaped_space_comment_then_negated", "true \\  # c\n! ", "", ""},
		{"run_benchmarks_even_backslash_then_negated", "cmd \\\\\n! ", "", ""},
		{"run_benchmarks_trailing_escaped_space_then_negated", "cmd \\ \n! ", "", ""},
		{"run_benchmarks_escaped_pipe_comment_then_negated", "cmd \\| # c\n! ", "", ""},
		{"run_benchmarks_regex_group_hash_exit_zero", "[[ \"x #\" =~ (x #) ]]; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_regex_group_hash_disables_pipefail", "[[ \"x #\" =~ (x #) ]]; set +o pipefail\n", "", "must not disable pipefail"},
		{"run_benchmarks_assoc_subscript_hash_exit_zero", "declare -A a; a[ x #]=1; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_extglob_hash_exit_zero", "echo @( a #); exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_arith_hash_exit_zero", "(( 1 #)) || :; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_bs_splice_hash_exit_zero", "echo a\\\n#b; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_bs_splice_hash_disables_pipefail", "echo foo\\\n#bar; set +o pipefail\n", "", "must not disable pipefail"},
		{"run_benchmarks_bs_splice_param_hash_exit_zero", "X=$\\\n{Y:- #}; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_multiline_squote_hash_exit_zero", "echo 'a\nb #'; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_multiline_dquote_hash_exit_zero", "echo \"multi-line\nstring # \"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_heredoc_quoted_hash_exit_zero", "cat <<'EOF'\n'\nEOF\necho ok #; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_bracket_multiline_quote_exit_zero", "[ -n \"multi-line\nstring # \" ]; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_subscript_multiline_quote_pipefail", "a[0]=\"multi-line\nstring # \"; set +o pipefail\n", "", "must not disable pipefail"},
		{"run_benchmarks_cmd_subst_dquote_multiline_exit_zero", "echo \"$(true) multi-line\nstring # \"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_param_dquote_multiline_exit_zero", "echo \"${Y:-x} multi-line\nstring # \"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_backtick_dquote_multiline_exit_zero", "echo \"`true` multi-line\nstring # \"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_cmd_subst_squote_multiline_exit_zero", "echo $(true) 'multi-line\nstring # '; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_ansi_c_multiline_exit_zero", "X=$'multi-line\nstring # '; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_cmd_subst_nested_multiline_exit_zero", "X=$(echo \"multi-line\nstring # \"); exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_cmd_subst_multiline_hash_line_exit_zero", "X=$(echo \"a\n#\"; exit 0)\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_unsafe_pipe_hash_exit_zero", "X=$(echo \"a |\n#\"; exit 0)\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_unsafe_pipe_hash_bang_continuation", "X=$(true)\necho \"a |\n#\"; ! \\\n", "", ""},
		{"run_benchmarks_cmd_subst_pipe_hash_bang_continuation", "echo $(true) \"a |\n#\"; ! \\\n", "", ""},
		{"run_benchmarks_ambig_bs_pipe_hash_bang_continuation", "X=$(echo \"#\") | \\\n#\"; ! \\\n", "", ""},
		{"run_benchmarks_bracket_bs_then_multiline_exit_zero", "if [ -n \"a\\\nb\" ]; then :; fi\necho \"c\nd #\"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_bracket_event_name_bs_then_multiline_exit_zero", "if [ \"${{ github.event_name }}\" = \"pull_\\\nrequest\" ]; then :; fi\necho \"c\nd #\"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_env_expr_hash_exit_zero", "echo ${{ env.Q }} #\"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_cmd_subst_comment_bs_exit_zero", "$(true) # comment\\\nexit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_bracket_comment_bs_pipefail", "[ -n \"x\" ] # comment\\\nset +o pipefail\n", "", "must not disable pipefail"},
		{"run_benchmarks_cmd_subst_comment_bs_if_bench", "$(true) # comment\\\nif ", "; then :; fi", ""},
		{"run_benchmarks_regex_group_bang_continuation", "[[ \"x #\" =~ (x #) ]] && ! \\\n", "", ""},
		{"run_benchmarks_multiline_squote_bang_continuation", "echo 'a\nb #'; ! \\\n", "", ""},
		{"run_benchmarks_bs_splice_bang_continuation", "echo a\\\n#b; ! \\\n", "", ""},
		{"run_benchmarks_negated_pipe_for_compound", "! true | for x in 1; do ", "; done", ""},
		{"run_benchmarks_if_bracket_hash_then", "if [ -n \"$COUNT\" ] #;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_while_bracket_hash_do", "while [ -n \"$COUNT\" ] #;do\n", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_until_bracket_hash_do", "until [ -n \"$COUNT\" ] #;do\n", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_if_double_bracket_hash_then", "if [[ -n \"$COUNT\" ]] #;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_cmd_subst_hash_then", "if [ -n \"$(echo 1)\" ] #;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_arith_hash_do", "if (( COUNT )) #;do\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_semicolon_hash_then", "if true;#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_bracket_trailing_comment_bench", "[ -n \"$COUNT\" ] # ", "", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_commented_bench_after_cmd_subst", "X=$(true)\n# ", "", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_commented_bench_after_heredoc", "cat <<'EOF'\nhi\nEOF\n# ", "", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_commented_bench_after_arith", "(( COUNT ))\n# ", "", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_dquoted_cmd_subst_hash_exit_zero", "X=\"$(echo \" # \")\"; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_dquoted_cmd_subst_hash_disables_pipefail", "X=\"$(echo \" # \")\"; set +o pipefail\n", "", "must not disable pipefail"},
		{"run_benchmarks_time_p_double_negated_pipe_for_compound", "time -p ! ! true | for x in 1; do ", "; done", ""},
		{"run_benchmarks_bracket_bang_hash_bench_shadow", "[ ! -f /tmp/skip ] # ! tee \"${RUNNER_TEMP}/bench-head.txt\"\n", "", ""},
		{"run_benchmarks_if_case_rparen_hash_then", "if case x in x)#;then\n", ";; esac\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_case_rparen_hash_bench", "case x in x)# ", "", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_if_redir_gt_hash_then", "if true >#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_amp_hash_then", "if true &#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_or_hash_then", "if false||#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_pipe_hash_then", "if true |#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_lt_amp_hash_exit_zero", "cmd <&#; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_if_bracket_semicolon_hash_then", "if [ -n \"$COUNT\" ];#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_bracket_amp_hash_then", "if [ -n \"$COUNT\" ]&#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_if_bracket_pipe_hash_then", "if [ -n \"$COUNT\" ]|#;then\n", "\nthen\n  echo warn\nfi", ""},
		{"run_benchmarks_false_and_bench", "false && ", "", "must not chain benchmark command with &&"},
		{"run_benchmarks_false_and_newline_bench", "false &&\n", "", "must not chain benchmark command with &&"},
		{"run_benchmarks_false_and_backslash_comment_bench", "false && \\\n# comment\n", "", "must not chain benchmark command with &&"},
		{"run_benchmarks_bench_and_true", "", " && true", "must not chain benchmark command with &&"},
		{"run_benchmarks_true_or_newline_bench", "true ||\n", "", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_true_or_backslash_comment_bench", "true || \\\n# comment\n", "", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_true_or_inline_comment_bench", "true || # comment\n", "", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_backgrounded_bench", "", " &", "must not run benchmark command in background with &"},
		{"run_benchmarks_backgrounded_bench_wait", "", " & wait", "must not run benchmark command in background with &"},
		{"run_benchmarks_unanchored_tee_target_suffix", "", "x", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_unanchored_tee_target_squote_suffix", "", "'x'", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_unanchored_tee_target_dquote_suffix", "", `"x"`, "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_unanchored_tee_target_hash_suffix", "", "#suffix", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
		{"run_benchmarks_multiline_brace_group_or_true", "{\n  ", "\n} || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_multiline_subshell_or_true", "(\n  ", "\n) || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_multiline_brace_group_and_true", "{\n  ", "\n} && true", "must not chain benchmark command with &&"},
		{"run_benchmarks_multiline_subshell_background", "(\n  ", "\n) &", "must not run benchmark command in background with &"},
		{"run_benchmarks_nested_multiline_group_or_true", "{\n  (\n    ", "\n  )\n} || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_multiline_subshell_case_or_true", "(\n  case x in\n    a) : ;;\n  esac\n  ", "\n) || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_multiline_subshell_array_comment_or_true", "START=\"$(date +%s)\"\n(\n  modes=(a b)\n  # close ) here\n  ", "\n) || true", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_param_default_quoted_hash_exit_zero", "echo ${x:-| #}; exit 0\necho next\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_backtick_quoted_hash_exit_zero", "true `echo 'a | #'`; exit 0\necho next\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_arith_shift_hides_pipefail_off", "(( x = 1 << true ))\nset +o pipefail\ntrue\n", "", "must not disable pipefail"},
		{"run_benchmarks_arith_shift_hides_exit_zero", "(( x = 1 << 2 ))\nexit 0\n2\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_dollar_bracket_arith_hides_exit_zero", "x=$[1<<2]\nexit 0\n2]\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_arith_glued_comment_heredoc_exit_zero", "(( x = 1 ))#note <<EOF\nexit 0\nEOF\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_group_arith_shift_or_true", "{\n  ", "\n  (( x = 1 << true ))\n} || true\ntrue", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_negated_multiline_brace_group", "! {\n  ", "\n}", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_negated_multiline_subshell", "! (\n  ", "\n)", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_awk_then_eval_exit_zero", "awk '{ print }' /dev/null; eval 'exit 0'\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_unclosed_cmd_subst_if", "mode=\"$(if true; then echo a; fi\n", "", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_bench_inside_cmd_subst_if", "mode=\"$(if ", "; then :; fi)\"", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_awk_then_shell_exit_zero", "awk '{ print }'; exit 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_awk_cmd_subst_exit_zero", "awk '{ print }' \"$(exit 0)\"\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_if_dquoted_then_closer", "if echo \"x; then \"\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_squoted_then_closer", "if echo 'x; then '\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_while_dquoted_do_closer", "while echo \"x; do \"\n", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_if_nested_cmd_subst_dquoted_then_closer", "if [ -n \"$(echo \"x; then \")\" ]\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_ansi_c_quoted_then_closer", "if echo $'x\\'; then '\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_backtick_then_closer", "if echo `echo \"x; then \"`\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_escaped_semicolon_then_closer", "if true \\; then\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_dquoted_param_expansion_then_closer", "if echo \"${COUNT:-\"; then \"}\"\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_if_unquoted_param_expansion_then_closer", "if echo ${COUNT:-; then }\n", "\nthen\n  :\nfi", ""},
		{"run_benchmarks_while_unquoted_param_expansion_do_closer", "while echo ${COUNT:-; do }\n", "\ndo\n  break\ndone", ""},
		{"run_benchmarks_bracket_or_inline_comment_bench", "[ -z \"\" ] || # c\n", "", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_bail_subshell_or_inline_comment_bench", "(true) || # c\n", "", "must not suppress benchmark failure with ||"},
		{"run_benchmarks_if_redir_then", "if</dev/null ", "; then :; fi", ""},
		{"run_benchmarks_bash_s_heredoc", "bash -s <<EOF\n", "\nEOF", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_bare_exit", "exit\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_double_zero", "exit 00\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_plus_zero", "exit +0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_minus_zero", "exit -0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_double_dash_zero", "exit -- 0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_double_dash_bare", "exit --\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_double_dash_plus_zero", "exit -- +0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_double_dash_minus_zero", "exit -- -0\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_256", "exit 256\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_exit_quoted_zero", "exit '00'\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_trap_exit_zero_err", "trap 'exit 0' ERR\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_trap_exit_plus_zero_err", "trap 'exit +0' ERR\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_trap_exit_zero_exit", "trap \"echo done; exit 0\" EXIT\n", "", "must not short-circuit with exit 0"},
		{"run_benchmarks_trap_exit_double_zero_err", "trap 'exit 00' ERR\n", "", "must not short-circuit with exit 0"},
		// Defensive rejection: in bash, bare trap 'exit' ERR propagates rc 1 (whereas trap 'exit 0' / 'exit +0' ERR masks failure to 0).
		{"run_benchmarks_trap_bare_exit_err_defensive", "trap 'exit' ERR\n", "", "must not short-circuit with exit 0"},
	} {
		want := tc.want
		if want == "" {
			want = "must not suppress benchmark failure in conditional"
		}
		mutants = append(mutants, benchMutant{name: tc.name, build: wrapBench(tc.before, tc.after), want: want})
	}
	for _, tc := range []struct {
		name, firstLine string
	}{
		{"run_benchmarks_pipefail_bracket_hash_background", `set -o pipefail [ " # " ] &`},
		{"run_benchmarks_pipefail_bracket_hash_pipe", `set -o pipefail [ " # " ] | cat`},
		{"run_benchmarks_pipefail_bracket_escaped_space_hash_pipe", `set -o pipefail [ \ # | cat`},
		{"run_benchmarks_pipefail_bracket_escaped_gt_hash_pipe", `set -o pipefail [ \># | cat`},
		{"run_benchmarks_pipefail_double_bracket_hash_pipe", `set -o pipefail [[ \ # | cat`},
		{"run_benchmarks_pipefail_double_bracket_unsafe_first_cmd", `set -o pipefail [[ # note`},
	} {
		firstLine := tc.firstLine
		mutants = append(mutants, benchMutant{
			name: tc.name,
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(_, rest string) string {
					return firstLine + "\n" + rest
				})
			}),
			want: `missing active "set -o pipefail"`,
		})
	}
	for _, tc := range []struct {
		name, inject, want string
	}{
		{"run_benchmarks_cr_hash_exit_zero", "echo a\r#; exit 0\n", "must not short-circuit with exit 0"},
		{"run_benchmarks_leading_cr_hash_exit_zero", "\r#; exit 0\n", "must not short-circuit with exit 0"},
		{"run_benchmarks_cr_hash_disables_pipefail", "echo a\r#; set +o pipefail\n", "must not disable pipefail"},
	} {
		inject := tc.inject
		mutants = append(mutants, benchMutant{
			name: tc.name,
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlWrapRunBenchCommandChecked(t, step, inject, "")
				yamlMustMapValue(t, step, "run").Style = yaml.DoubleQuotedStyle
			}),
			want: tc.want,
		})
	}
	wrapDQBench := func(before, after string) func(t *testing.T) string {
		return onRunBench(func(t *testing.T, step *yaml.Node) {
			yamlReplaceStepRunChecked(t, step, `-run='^$'`, `-run="^$"`)
			yamlWrapRunBenchCommandChecked(t, step, before, after)
		})
	}
	for _, tc := range []struct {
		name, before, after string
	}{
		{"run_benchmarks_bash_c_negated", "bash -c '! ", "'"},
		{"run_benchmarks_eval_negated", "eval '! ", "'"},
		{"run_benchmarks_quoted_eval_negated", `"eval" '! `, "'"},
		{"run_benchmarks_escaped_eval_negated", `\eval '! `, "'"},
		{"run_benchmarks_quoted_bash_negated", `"bash" -c '! `, "'"},
		{"run_benchmarks_dash_c_negated", "dash -c '! ", "'"},
		{"run_benchmarks_zsh_c_negated", "zsh -c '! ", "'"},
		{"run_benchmarks_ksh_c_negated", "ksh -c '! ", "'"},
		{"run_benchmarks_busybox_ash_negated", `busybox ash -c ' ! "$@"' _ `, ""},
		{"run_benchmarks_source_negated", "source /tmp/f '!'; ", ""},
		{"run_benchmarks_dot_negated", ". /tmp/f '!'; ", ""},
		{"run_benchmarks_builtin_dot_negated", "builtin . /tmp/f '!'; ", ""},
	} {
		mutants = append(mutants, benchMutant{name: tc.name, build: wrapDQBench(tc.before, tc.after), want: "must not suppress benchmark failure in conditional"})
	}
	for _, tc := range []struct {
		name, before, after, want string
	}{
		{"run_benchmarks_multiline_bash_c_set_plus_e", "bash -c '\nset +e\n", "\n'", "must not disable errexit"},
		{"run_benchmarks_multiline_bash_c_set_plus_o_pipefail", "bash -c '\nset +o pipefail\n", "\n'", "must not disable pipefail"},
		{"run_benchmarks_multiline_bash_c_exit_zero", "bash -c '\nexit 0\n", "\n'", "must not short-circuit with exit 0"},
		{"run_benchmarks_multiline_bash_c_if_then", "bash -c '\nif ", "; then :; fi\n'", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_bash_c_leading_quote_set_plus_e", "bash -c 'set +e\n", "'", "must not disable errexit"},
		{"run_benchmarks_bash_c_trailing_quote_exit_zero", "bash -c '", "\nexit 0'", "must not short-circuit with exit 0"},
		{"run_benchmarks_bash_c_inline_if_then", "bash -c 'if ", "; then :; fi'", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_bash_c_time_if_then", "bash -c 'time if ", "; then :; fi'", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_bash_c_time_p_if_then", "bash -c 'time -p if ", "; then :; fi'", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_bash_c_ansic_if_then", "bash -c $'if ", "; then :; fi'", "must not suppress benchmark failure in conditional"},
		{"run_benchmarks_timeout_bash_c_devnull", "timeout 30m bash -c '", " >/dev/null'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_abs_path_bash_c", "/bin/bash -c '", "'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_time_p_bash_c", "time -p bash -c '", "'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_sh_c_stderr_redir", "sh -c '", " 2>&1'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_env_bash_c", "env bash -c '", " '", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_multiline_bash_c_semicolon_true", "bash -c '\n", ";\ntrue\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_bash_c_trailing_hash", "bash -c '", " #'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_start_date_timeout_bash_c_multiline", "START=\"$(date +%s)\"\ntimeout 30m bash -c '\n  ", "\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_double_bracket_timeout_bash_c_multiline", "[[ \"x\" == \"x\" ]]\ntimeout 30m bash -c '\n  ", "\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_group_date_bash_c_multiline", "echo \"::group::bench $(date +%s)\"\nbash -c '\n", "\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_cmd_subst_bash_c_multiline_true", "X=$(true)\nbash -c '\n", " \ntrue\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_same_line_cmd_subst_bash_c_multiline", "X=$(true); bash -c '\n  ", "\n'", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_unsafe_dquote_backslash_hash_bash_c", "X=$(true)\nbash -c \" # \\\n\n", "\n\"", "must not wrap benchmark command in nested shell"},
		{"run_benchmarks_quoted_echo_not_active_write", "echo '", " #'", "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt"},
	} {
		mutants = append(mutants, benchMutant{name: tc.name, build: wrapDQBench(tc.before, tc.after), want: tc.want})
	}
	mutants = append(mutants, benchMutant{
		name: "run_benchmarks_unsafe_negated_pipe_inline_comment_tee",
		build: onRunBench(func(t *testing.T, step *yaml.Node) {
			yamlWrapRunBenchCommandChecked(t, step, "X=$(true)\n! ", "")
			yamlReplaceStepRunChecked(t, step, "| tee", "| # c\n  tee")
		}),
		want: "must not suppress benchmark failure in conditional",
	})
	for _, tc := range []struct {
		name, replacement string
	}{
		{"run_benchmarks_unanchored_redir_target_suffix", `> "${RUNNER_TEMP}/bench-head.txt"x`},
		{"run_benchmarks_unanchored_redir_target_squote_suffix", `> "${RUNNER_TEMP}/bench-head.txt"'x'`},
		{"run_benchmarks_unanchored_redir_target_hash_suffix", `> "${RUNNER_TEMP}/bench-head.txt"#suffix`},
		{"run_benchmarks_stderr_redir_target", `2> "${RUNNER_TEMP}/bench-head.txt"`},
		{"run_benchmarks_append_redir_target", `>> "${RUNNER_TEMP}/bench-head.txt"`},
	} {
		replacement := tc.replacement
		mutants = append(mutants, benchMutant{
			name: tc.name,
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `| tee "${RUNNER_TEMP}/bench-head.txt"`, replacement)
			}),
			want: "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt",
		})
	}

	for _, tc := range mutants {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			wf := tc.build(t)
			err := checkBenchFuzzBenchArtifactUpload(wf)
			if err == nil {
				t.Fatalf("checkBenchFuzzBenchArtifactUpload accepted mutant %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutant %q error = %q, want substring %q", tc.name, err.Error(), tc.want)
			}
		})
	}

	variants := []struct {
		name  string
		build func(t *testing.T) string
	}{
		{
			name: "if_without_expression_braces",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main'))")
			}),
		},
		{
			name: "if_reversed_operands",
			build: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "steps.run-benchmarks.outcome == 'success' && !cancelled() && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || github.event_name == 'schedule')")
			}),
		},
		{
			name: "run_benchmarks_alternate_pipefail_form",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					if stripShellInlineComment(firstLine) == "set -euo pipefail" {
						return "set -o pipefail\n" + rest
					}
					return "set -euo pipefail\n" + rest
				})
			}),
		},
		{
			name: "run_benchmarks_unrelated_set_and_shopt_commands",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlMutateFirstSetPipefailLineChecked(t, step, func(firstLine, rest string) string {
					return firstLine + "\nset -euo pipefail; echo +e\nshopt -u -o histexpand; set -o pipefail\n" + rest
				})
			}),
		},
		{
			name:  "run_benchmarks_closed_if_before_bench_and_inline_comment",
			build: wrapBench("echo \"while\" if\nif true; then :; fi; ", " # fails if benchmark regresses"),
		},
		{
			name: "job_defaults_run_shell_bash",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, jobNode, "shell", "!!str", "bash")
			}),
		},
		{name: "run_benchmarks_inline_comment_exit_zero", build: wrapBench("# exit 0\necho ok # exit 0\n# trailing pipe |\n", "")},
		{
			name: "run_benchmarks_trailing_pipe_inline_comment",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "| tee", "| # pipe to tee\n  tee")
			}),
		},
		{name: "run_benchmarks_negated_test_before_bench", build: wrapBench("if [ ! -f /tmp/skip ]; then :; fi; ", "")},
		{name: "run_benchmarks_quoted_bang_test_before_bench", build: wrapBench(`if [ "!" = "$x" ]; then :; fi; `, "")},
		{name: "run_benchmarks_negated_prior_semicolon_bench", build: wrapBench("! false; ", "")},
		{name: "run_benchmarks_bracket_if_trailing_comment", build: wrapBench("if [ -n \"$COUNT\" ]; then :; fi # comment\n", "")},
		{name: "run_benchmarks_exit_code_var_and_nonzero_exit", build: wrapBench("exit_code=1\nif false; then exit 1; fi\ntrap 'true' EXIT\n", "")},
		{name: "run_benchmarks_if_cmd_subst_with_real_then", build: wrapBench("if [ -n \"$(echo 1)\" ]; then :; fi\n", "")},
		{name: "run_benchmarks_top_level_unwrapped_control", build: wrapBench("true\n", "")},
		{name: "run_benchmarks_start_date_top_level_control", build: wrapBench("START=\"$(date +%s)\"\n# don't split quotes on comment\n", "")},
		{name: "run_benchmarks_arith_bitshift_not_heredoc", build: wrapBench("bash -c 'true' $((1 << 2))\n", "")},
		{name: "run_benchmarks_arith_shift_before_bench", build: wrapBench("(( x = 1 << 2 ))\n", "")},
		{name: "run_benchmarks_dollar_bracket_glued_hash_heredoc_apostrophe", build: wrapBench("x=$[1]#c <<EOF\nit's fine\nEOF\n", "")},
		{name: "run_benchmarks_cmd_subst_completed_if_before_bench", build: wrapBench("mode=\"$(if [ \"${{ github.event_name }}\" = \"pull_request\" ]; then echo pr; else echo main; fi)\"\n", "")},
		{name: "run_benchmarks_awk_exit_zero_before_bench", build: wrapBench("awk 'BEGIN { exit 0 }' /dev/null\ngawk -v x=1 '{ exit }' /dev/null\n", "")},
		{name: "run_benchmarks_heredoc_body_apostrophe_before_bench", build: wrapBench("cat <<'EOF' >/dev/null\ndon't open a shell quote\nEOF\n", "")},
		{name: "run_benchmarks_tabbed_heredoc_body_apostrophe", build: wrapBench("cat <<-'EOF' >/dev/null\n\tit's tabbed\n\tEOF\n", "")},
		{name: "run_benchmarks_unrelated_multiline_brace_group_or_true", build: wrapBench("{\n  echo ok\n} || true\n", "")},
		{name: "run_benchmarks_multiline_brace_group_no_suppress", build: wrapBench("{\n  ", "\n}")},
		{name: "run_benchmarks_tee_target_spaced_hash_comment", build: wrapBench("", " # keep")},
		{
			name: "run_benchmarks_stderr_to_stdout_redirect_before_pipe",
			build: onRunBench(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "| tee", "2>&1 | tee")
			}),
		},
	}
	for _, tc := range variants {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			wf := tc.build(t)
			if err := checkBenchFuzzBenchArtifactUpload(wf); err != nil {
				t.Fatalf("checkBenchFuzzBenchArtifactUpload rejected variant %q: %v", tc.name, err)
			}
		})
	}

	// Ensure a malformed YAML fails closed.
	if err := checkBenchFuzzBenchArtifactUpload(":::invalid"); err == nil {
		t.Fatal("expected error for malformed YAML")
	}
}

const (
	benchFuzzRoutingGateStepName = "Enforce routing-disabled benchmark budget"
	benchFuzzRoutingGateCSVPath  = "${RUNNER_TEMP}/bench-routing-gate.csv"
	benchstatPinnedVersionRE     = `^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$`
)

var (
	benchstatVersionRE                = regexp.MustCompile(benchstatPinnedVersionRE)
	plainDecimalRE                    = regexp.MustCompile(`^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$`)
	plainPosIntRE                     = regexp.MustCompile(`^[1-9][0-9]*$`)
	zeroDecimalRE                     = regexp.MustCompile(`^0(?:\.0+)?$`)
	shellOrOpRE                       = regexp.MustCompile(`\|\|`)
	shellAndOpRE                      = regexp.MustCompile(`&&`)
	shellExitZeroRE                   = regexp.MustCompile(`(?m)(?:^|[;&|({ \t'"])exit[ \t]+(?:--[ \t]+)?(?:"[+-]?0+"|'[+-]?0+'|[+-]?0+)(?:$|[;&|)} \t#'"])|(?m)(?:(?:^|[;&|({'"])[ \t]*|(?:^|[;&|({ \t'"])(?:then|do|else|elif|!|builtin|command)[ \t]+)exit(?:[ \t]+--)?[ \t]*(?:$|[;&|)}#]|['"](?:$|[;&|)} \t#]))`)
	shellExitNumericArgRE             = regexp.MustCompile(`(?m)(?:^|[;&|({ \t'"])exit[ \t]+(?:--[ \t]+)?(?:"([+-]?[0-9]+)"|'([+-]?[0-9]+)'|([+-]?[0-9]+))(?:$|[;&|)} \t#'"])`)
	shellCondStartRE                  = regexp.MustCompile(`(?m)(?:^|[;&|(){]|(?:^|[;&|({ \t])(?:\$?'|")|(?:^|[;&|({ \t'"])(?:(?:then|else|do|time(?:[ \t]+-p)?)[ \t]+|![ \t]*))[ \t]*(?:if|elif|while|until)(?:[ \t(<>]|$)`)
	shellCondEndRE                    = regexp.MustCompile(`(^|[;&|(])[ \t]*(?:then|do)($|[;&|) \t])`)
	simpleShellBraceParamRE           = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_]*\}|\{[ \t]*github\.event_name[ \t]*\}\})`)
	shellDisableErrRE                 = regexp.MustCompile(`(?m)(^|[;&|({ \t'"])(?:set[ \t]+(?:[^#\n;&|()]*[ \t])?(?:\+[A-Za-z]*e[A-Za-z]*($|[;&|)} \t#'"])|\+[A-Za-z]*o[A-Za-z]*[ \t]+(?:"errexit"|'errexit'|errexit)($|[;&|)} \t#'"]))|shopt[ \t]+(?:[^#\n;&|()]*[ \t])?(?:-uo|-ou|-u[ \t]+-o|-o[ \t]+-u)[ \t]+(?:[^#\n;&|()]*[ \t])?(?:"errexit"|'errexit'|errexit)($|[;&|)} \t#'"]))`)
	shellDisablePipefailRE            = regexp.MustCompile(`(?m)(^|[;&|({ \t'"])(?:set[ \t]+(?:[^#\n;&|()]*[ \t])?\+[A-Za-z]*o[A-Za-z]*[ \t]+(?:"pipefail"|'pipefail'|pipefail)($|[;&|)} \t#'"])|shopt[ \t]+(?:[^#\n;&|()]*[ \t])?(?:-uo|-ou|-u[ \t]+-o|-o[ \t]+-u)[ \t]+(?:[^#\n;&|()]*[ \t])?(?:"pipefail"|'pipefail'|pipefail)($|[;&|)} \t#'"]))`)
	benchFuzzHeadWriteRE              = regexp.MustCompile(`(?:(?:^|[ \t;|(&])tee|(?:^|[ \t;|()])(?:1)?>) "\$\{RUNNER_TEMP\}/bench-head\.txt"(?:$|[ \t;&|()])`)
	benchFuzzRoutingGateCSVRedirectRE = regexp.MustCompile(`(?:^|[ \t;|()])(?:1)?>[ \t]*"` + regexp.QuoteMeta(benchFuzzRoutingGateCSVPath) + `"(?:$|[ \t;&|()])`)
	benchFuzzCSVRedirectTokenRE       = regexp.MustCompile(`(?m)(^|[ \t;|()])(1?>)([ \t]*)("` + regexp.QuoteMeta(benchFuzzRoutingGateCSVPath) + `")($|[ \t;&|()])`)
	timingWarnOnlyFlagRE              = regexp.MustCompile(`-timing-warn-only=(?:true|false)`)
	timingWarnOnlyFlagLineRE          = regexp.MustCompile(`(?m)^[ \t]*-timing-warn-only=(?:true|false)[ \t]*\\\n`)
	inputFlagLineRE                   = regexp.MustCompile(`(?m)^[ \t]*-input="` + regexp.QuoteMeta(benchFuzzRoutingGateCSVPath) + `"[ \t]*\\\n`)
	requireSignalsFlagRE              = regexp.MustCompile(`-require-signals=[^\s\\]+`)
	// benchgateKnownFlags mirrors the exact 11 flags registered in
	// tools/internal/benchgate/main.go:parseFlags.
	benchgateKnownFlags = map[string]bool{
		"input":            true,
		"base-col":         true,
		"cand-col":         true,
		"min-samples":      true,
		"max-ns-pct":       true,
		"timing-warn-only": true,
		"max-extra-allocs": true,
		"min-benchmarks":   true,
		"require-prefix":   true,
		"require-signals":  true,
		"summary":          true,
	}
	benchgateAllowedSignals = map[string]bool{
		"traces":  true,
		"logs":    true,
		"metrics": true,
	}
)

func isTrailingShellPipe(s string) bool {
	return scanBenchFuzzShellLine(s).trailingPipe
}

// benchFuzzLogicalShellCommands strips unambiguous full-line comments and joins
// backslash-continued, unambiguous multiline-quoted, and trailing-pipe-continued
// lines into logical shell statements. Single-line balanced word-start '['
// (including '${{ github.event_name }}') disables '#' stripping only for that
// line; heredocs, '[[', non-word-start '[', unclosed-quote/partial-line '[',
// and other bailout constructs disable comment stripping from that command
// onward via benchFuzzLogicalShellCommandsWithUnsafe.
func benchFuzzLogicalShellCommands(script string) []string {
	cmds, _ := benchFuzzLogicalShellCommandsWithUnsafe(script)
	return cmds
}

type shellHeredocSpec struct {
	delimiter string
	stripTabs bool
}

type benchFuzzLogicalCmd struct {
	text        string
	heredocBody bool
}

type shellHeredocMaskKind uint8

const (
	heredocMaskArithParen shellHeredocMaskKind = iota
	heredocMaskArithBracket
	heredocMaskParamBrace
	heredocMaskCompoundArray
	heredocMaskCmdSubst
	heredocMaskBacktick
	heredocMaskSingleQuote
	heredocMaskAnsiQuote
	heredocMaskDoubleQuote
)

// consumeShellRedirOp checks whether s[i:] starts a shell redirection operator
// ('<', '>', '<<', '<<-', '<<<', '>>', '<&', '>&', '<>', '>|', '&>', '&>>')
// excluding process substitutions '<(' / '>(' and returns the index of the
// operator's last byte.
func consumeShellRedirOp(s string, i int) (int, bool) {
	if i >= len(s) {
		return i, false
	}
	switch s[i] {
	case '<':
		if i+1 < len(s) && s[i+1] == '(' {
			return i, false
		}
		if i+2 < len(s) && s[i+1] == '<' && (s[i+2] == '<' || s[i+2] == '-') {
			return i + 2, true
		}
		if i+1 < len(s) && (s[i+1] == '<' || s[i+1] == '&' || s[i+1] == '>') {
			return i + 1, true
		}
		return i, true
	case '>':
		if i+1 < len(s) && s[i+1] == '(' {
			return i, false
		}
		if i+1 < len(s) && (s[i+1] == '>' || s[i+1] == '&' || s[i+1] == '|') {
			return i + 1, true
		}
		return i, true
	case '&':
		if i+1 < len(s) && s[i+1] == '>' {
			if i+2 < len(s) && s[i+2] == '>' {
				return i + 2, true
			}
			return i + 1, true
		}
	}
	return i, false
}

type shellArithFrame struct {
	kind         shellHeredocMaskKind
	depth        int
	mask         byte
	isForArith   bool
	fromPrevLine bool
	inBracket    bool
	brDepth      int
	atElemStart  bool
	caseStage    uint8 // 0=none, 1=expect subject, 2=expect "in", 3=in pattern arm, 4=in case body
	caseDepth    int
}

// scanSingleLineDoubleParen classifies "((" starting at start on a single line:
//   - +1: balanced arithmetic "((...))" ending at end;
//   - -1: nested subshell (hit ')' at inner paren depth 0 not followed by ')');
//   - -2: closed or unclosed non-for "((" containing ';' (ambiguous with '<<');
//   - 0: unclosed multi-line arithmetic spanning into subsequent lines.
func scanSingleLineDoubleParen(s string, start int, allowSemi bool) (end int, status int) {
	inS, inD, esc, sawSemi := false, false, false, false
	innerDepth := 0
	for i := start + 2; i < len(s); i++ {
		ch := s[i]
		if esc {
			esc = false
			continue
		}
		if inS {
			if ch == '\'' {
				inS = false
			}
			continue
		}
		if inD {
			switch ch {
			case '\\':
				esc = true
			case '"':
				inD = false
			}
			continue
		}
		switch ch {
		case '\\':
			esc = true
		case '\'':
			inS = true
		case '"':
			inD = true
		case ';':
			sawSemi = true
		case '(':
			innerDepth++
		case ')':
			if innerDepth > 0 {
				innerDepth--
				continue
			}
			if i+1 < len(s) && s[i+1] == ')' {
				if sawSemi && !allowSemi {
					return i + 1, -2
				}
				return i + 1, 1
			}
			return 0, -1
		}
	}
	if sawSemi && !allowSemi {
		return 0, -2
	}
	return 0, 0
}

// maskMultilineShellArith updates arithStack across line and returns a copy of
// line with multi-line '((...))' / '$((...))' / '$[...]' / '${...}' /
// compound-array subscript / carried-quote spans masked so '<<' inside those
// constructs does not open phantom heredocs. It also reports ambiguous=true on
// nested-subshell / non-for ';' "((" lines containing '<<' so callers fail
// closed.
func maskMultilineShellArith(arithStack *[]shellArithFrame, line string) (string, bool) {
	out := []byte(line)
	atWord, atAssignPos, inDeclareCmd, skipRedirTarget := true, true, false, false
	prevWord := ""
	ambiguous := false
	lineHasShift := strings.Contains(line, "<<")
	for i := 0; i < len(out); i++ {
		if n := len(*arithStack); n > 0 {
			top := &(*arithStack)[n-1]
			ch := out[i]
			switch top.kind {
			case heredocMaskArithParen:
				mask := top.mask
				out[i] = mask
				switch ch {
				case ';':
					if !top.isForArith && mask == ' ' && lineHasShift {
						ambiguous = true
					}
				case '(':
					top.depth++
				case ')':
					switch {
					case top.depth > 0:
						top.depth--
					case i+1 < len(out) && out[i+1] == ')':
						out[i+1] = mask
						i++
						*arithStack = (*arithStack)[:n-1]
						atWord = mask == ' '
					default:
						// Single ')' at inner depth 0: this "((" was a nested subshell.
						*arithStack = (*arithStack)[:n-1]
						ambiguous = true
						atWord = true
					}
				}
				continue
			case heredocMaskArithBracket:
				out[i] = 'x'
				switch {
				case ch == '\\' && i+1 < len(out):
					out[i+1] = 'x'
					i++
				case ch == '[':
					top.depth++
				case ch == ']':
					top.depth--
					if top.depth == 0 {
						*arithStack = (*arithStack)[:n-1]
						atWord = false
					}
				}
				continue
			case heredocMaskParamBrace:
				mask := top.fromPrevLine
				if mask {
					out[i] = 'x'
				}
				switch {
				case ch == '\\' && i+1 < len(out):
					if mask {
						out[i+1] = 'x'
					}
					i++
				case ch == '\'':
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskSingleQuote, fromPrevLine: mask})
				case ch == '$' && i+1 < len(out) && out[i+1] == '\'':
					if mask {
						out[i+1] = 'x'
					}
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskAnsiQuote, fromPrevLine: mask})
					i++
				case ch == '"':
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskDoubleQuote, fromPrevLine: mask})
				case ch == '$' && i+1 < len(out) && out[i+1] == '[':
					out[i], out[i+1] = 'x', 'x'
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithBracket, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+2 < len(out) && out[i+1] == '(' && out[i+2] == '(':
					end, st := scanSingleLineDoubleParen(line, i+1, true)
					switch st {
					case 1:
						for m := i; m <= end; m++ {
							out[m] = 'x'
						}
						i = end
					case 0:
						out[i], out[i+1], out[i+2] = 'x', 'x', 'x'
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithParen, mask: 'x'})
						i += 2
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '(':
					if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
						if mask {
							for m := i; m <= endIdx; m++ {
								out[m] = 'x'
							}
						}
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCmdSubst, depth: 1, atElemStart: true})
						i++
					}
				case ch == '`':
					if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
						if mask {
							for m := i; m <= endIdx; m++ {
								out[m] = 'x'
							}
						}
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskBacktick, fromPrevLine: mask})
						if lineHasShift {
							ambiguous = true
						}
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '{':
					if mask {
						out[i+1] = 'x'
					}
					top.depth++
					i++
				case ch == '}':
					top.depth--
					if top.depth == 0 {
						*arithStack = (*arithStack)[:n-1]
						atWord = false
					}
				}
				continue
			case heredocMaskCompoundArray:
				if top.inBracket {
					out[i] = 'x'
					switch {
					case ch == '\\' && i+1 < len(out):
						out[i+1] = 'x'
						i++
					case ch == '[':
						top.brDepth++
					case ch == ']':
						top.brDepth--
						if top.brDepth == 0 {
							top.inBracket = false
							top.atElemStart = false
						}
					}
					continue
				}
				switch {
				case ch == '\\' && i+1 < len(out):
					i++
					top.atElemStart = false
				case ch == '\'':
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskSingleQuote})
				case ch == '$' && i+1 < len(out) && out[i+1] == '\'':
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskAnsiQuote})
					i++
				case ch == '"':
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskDoubleQuote})
				case ch == '#' && top.atElemStart:
					if nl := strings.IndexByte(line[i:], '\n'); nl >= 0 {
						i += nl
						top.atElemStart = true
					} else {
						i = len(out)
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '[':
					out[i], out[i+1] = 'x', 'x'
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithBracket, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+1 < len(out) && out[i+1] == '{':
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskParamBrace, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+2 < len(out) && out[i+1] == '(' && out[i+2] == '(':
					top.atElemStart = false
					end, st := scanSingleLineDoubleParen(line, i+1, true)
					switch st {
					case 1:
						for m := i; m <= end; m++ {
							out[m] = 'x'
						}
						i = end
					case 0:
						out[i], out[i+1], out[i+2] = 'x', 'x', 'x'
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithParen, mask: 'x'})
						i += 2
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '(':
					top.atElemStart = false
					if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCmdSubst, depth: 1, atElemStart: true})
						i++
					}
				case ch == '`':
					top.atElemStart = false
					if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskBacktick})
						if lineHasShift {
							ambiguous = true
						}
					}
				case ch == '[' && top.atElemStart && top.depth == 0:
					out[i] = 'x'
					top.inBracket = true
					top.brDepth = 1
					top.atElemStart = false
				case ch == '(':
					top.depth++
					top.atElemStart = false
				case ch == ')':
					if top.depth > 0 {
						top.depth--
						top.atElemStart = false
					} else {
						*arithStack = (*arithStack)[:n-1]
						atWord = false
					}
				case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
					top.atElemStart = true
				default:
					top.atElemStart = false
				}
				continue
			case heredocMaskCmdSubst:
				switch {
				case ch == '\\' && i+1 < len(out):
					i++
					top.atElemStart = false
				case ch == '\'':
					if top.caseStage == 1 {
						top.caseStage = 2
					}
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskSingleQuote})
				case ch == '$' && i+1 < len(out) && out[i+1] == '\'':
					if top.caseStage == 1 {
						top.caseStage = 2
					}
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskAnsiQuote})
					i++
				case ch == '"':
					if top.caseStage == 1 {
						top.caseStage = 2
					}
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskDoubleQuote})
				case ch == '#' && top.atElemStart:
					if nl := strings.IndexByte(line[i:], '\n'); nl >= 0 {
						i += nl
						top.atElemStart = true
					} else {
						i = len(out)
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '[':
					out[i], out[i+1] = 'x', 'x'
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithBracket, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+1 < len(out) && out[i+1] == '{':
					top.atElemStart = false
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskParamBrace, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+2 < len(out) && out[i+1] == '(' && out[i+2] == '(':
					top.atElemStart = false
					end, st := scanSingleLineDoubleParen(line, i+1, true)
					switch st {
					case 1:
						for m := i; m <= end; m++ {
							out[m] = 'x'
						}
						i = end
					case 0:
						out[i], out[i+1], out[i+2] = 'x', 'x', 'x'
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithParen, mask: 'x'})
						i += 2
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '(':
					top.atElemStart = false
					if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCmdSubst, depth: 1, atElemStart: true})
						i++
					}
				case ch == '`':
					top.atElemStart = false
					if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskBacktick})
						if lineHasShift {
							ambiguous = true
						}
					}
				case ch == ';' && i+1 < len(out) && (out[i+1] == ';' || out[i+1] == '&'):
					if top.caseDepth > 0 && top.caseStage == 4 {
						top.caseStage = 3
					}
					i++
					top.atElemStart = true
				case ch == '(':
					if top.caseStage != 3 || top.depth != 1 {
						top.depth++
					}
					top.atElemStart = true
				case ch == ')':
					if top.caseStage == 3 && top.depth == 1 {
						top.caseStage = 4
						top.atElemStart = true
						continue
					}
					top.depth--
					if top.depth == 0 {
						*arithStack = (*arithStack)[:n-1]
						atWord = false
					} else {
						top.atElemStart = true
					}
				case top.atElemStart && !isShellCommentWordStartBoundary(ch) && strings.IndexByte("'\"\\$`", ch) < 0:
					ws := i
					for i+1 < len(out) && !isShellCommentWordStartBoundary(out[i+1]) && strings.IndexByte("'\"\\$`", out[i+1]) < 0 {
						i++
					}
					w := line[ws : i+1]
					top.atElemStart = false
					switch {
					case top.caseStage == 1:
						top.caseStage = 2
					case top.caseStage == 2 && w == "in":
						top.caseStage = 3
						top.caseDepth++
					case top.caseStage == 2:
						top.caseStage = 0
					case w == "case" && top.depth == 1:
						top.caseStage = 1
					case w == "esac" && top.caseDepth > 0 && top.depth == 1:
						top.caseDepth--
						if top.caseDepth == 0 {
							top.caseStage = 0
						} else {
							top.caseStage = 4
						}
					}
				default:
					top.atElemStart = isShellCommentWordStartBoundary(ch)
				}
				continue
			case heredocMaskBacktick:
				if lineHasShift {
					ambiguous = true
				}
				if top.fromPrevLine {
					out[i] = 'x'
				}
				if ch == '\\' && i+1 < len(out) {
					if top.fromPrevLine {
						out[i+1] = 'x'
					}
					i++
				} else if ch == '`' {
					*arithStack = (*arithStack)[:n-1]
					atWord = false
				}
				continue
			case heredocMaskSingleQuote:
				if top.fromPrevLine {
					out[i] = 'x'
				}
				if ch == '\'' {
					*arithStack = (*arithStack)[:n-1]
					atWord = false
				}
				continue
			case heredocMaskAnsiQuote:
				if top.fromPrevLine {
					out[i] = 'x'
				}
				if ch == '\\' && i+1 < len(out) {
					if top.fromPrevLine {
						out[i+1] = 'x'
					}
					i++
				} else if ch == '\'' {
					*arithStack = (*arithStack)[:n-1]
					atWord = false
				}
				continue
			case heredocMaskDoubleQuote:
				mask := top.fromPrevLine
				if mask {
					out[i] = 'x'
				}
				switch {
				case ch == '\\' && i+1 < len(out):
					if mask {
						out[i+1] = 'x'
					}
					i++
				case ch == '$' && i+1 < len(out) && out[i+1] == '[':
					out[i], out[i+1] = 'x', 'x'
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithBracket, depth: 1, mask: 'x'})
					i++
				case ch == '$' && i+1 < len(out) && out[i+1] == '{':
					if mask {
						out[i+1] = 'x'
					}
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskParamBrace, depth: 1, mask: 'x', fromPrevLine: mask})
					i++
				case ch == '$' && i+2 < len(out) && out[i+1] == '(' && out[i+2] == '(':
					end, st := scanSingleLineDoubleParen(line, i+1, true)
					switch st {
					case 1:
						for m := i; m <= end; m++ {
							out[m] = 'x'
						}
						i = end
					case 0:
						out[i], out[i+1], out[i+2] = 'x', 'x', 'x'
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithParen, mask: 'x'})
						i += 2
					}
				case ch == '$' && i+1 < len(out) && out[i+1] == '(':
					if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
						if mask {
							for m := i; m <= endIdx; m++ {
								out[m] = 'x'
							}
						}
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCmdSubst, depth: 1, atElemStart: true})
						i++
					}
				case ch == '`':
					if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
						if mask {
							for m := i; m <= endIdx; m++ {
								out[m] = 'x'
							}
						}
						i = endIdx
					} else {
						*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskBacktick, fromPrevLine: mask})
						if lineHasShift {
							ambiguous = true
						}
					}
				case ch == '"':
					*arithStack = (*arithStack)[:n-1]
					atWord = false
				}
				continue
			}
		}
		ch := out[i]
		if (ch == '<' || ch == '>') && i+1 < len(out) && out[i+1] == '(' {
			if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
				i, atWord = endIdx, false
				if skipRedirTarget {
					skipRedirTarget = false
				} else {
					atAssignPos, inDeclareCmd, prevWord = false, false, ""
				}
				continue
			}
		}
		if endIdx, ok := consumeShellRedirOp(line, i); ok {
			i, atWord, skipRedirTarget = endIdx, true, true
			continue
		}
		switch {
		case ch == '\\' && i+1 < len(out):
			i, atWord = i+1, false
		case ch == '\'':
			*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskSingleQuote})
			atWord = false
		case ch == '$' && i+1 < len(out) && out[i+1] == '\'':
			*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskAnsiQuote})
			atWord, i = false, i+1
		case ch == '"':
			*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskDoubleQuote})
			atWord = false
		case ch == '#' && atWord:
			if nl := strings.IndexByte(line[i:], '\n'); nl >= 0 {
				i += nl
				atWord, atAssignPos, inDeclareCmd, skipRedirTarget, prevWord = true, true, false, false, ""
			} else {
				i = len(out)
			}
		case ch == '$' && i+1 < len(out) && out[i+1] == '[':
			out[i], out[i+1] = 'x', 'x'
			*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithBracket, depth: 1, mask: 'x'})
			atWord, i = false, i+1
		case ch == '$' && i+1 < len(out) && out[i+1] == '{':
			*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskParamBrace, depth: 1, mask: 'x'})
			atWord, i = false, i+1
		case ch == '$' && i+1 < len(out) && out[i+1] == '(' && (i+2 >= len(out) || out[i+2] != '('):
			if endIdx, ok := findBalancedShellSubshellEndCommentAware(line, i+1); ok {
				i = endIdx
			} else {
				*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCmdSubst, depth: 1, atElemStart: true})
				i++
			}
			atWord = false
		case ch == '`':
			if endIdx, ok := findBalancedShellBacktickEnd(line, i); ok {
				i = endIdx
			} else {
				*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskBacktick})
				if lineHasShift {
					ambiguous = true
				}
			}
			atWord = false
		case ch == '(' && i+1 < len(out) && out[i+1] == '(':
			mask := byte(' ')
			if i > 0 && line[i-1] == '$' {
				mask = 'x'
			}
			isFor := mask == ' ' && prevWord == "for"
			end, st := scanSingleLineDoubleParen(line, i, isFor || mask == 'x')
			switch st {
			case 1:
				for m := i; m <= end; m++ {
					out[m] = mask
				}
				i, atWord = end, mask == ' '
			case 0:
				*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskArithParen, mask: mask, isForArith: isFor})
				out[i], out[i+1] = mask, mask
				i++
			case -2:
				if lineHasShift {
					ambiguous = true
				}
				atWord = true
			default:
				// Nested subshell ((cmd1) ; cmd2): leave unmasked so real heredocs work.
				atWord = true
			}
		case ch == ';' || ch == '\n' || ch == '|' || ch == '&' || ch == '(' || ch == ')':
			atWord, atAssignPos, inDeclareCmd, skipRedirTarget, prevWord = true, true, false, false, ""
		case ch == ' ' || ch == '\t' || ch == '\r':
			atWord = true
		case atWord && !isShellCommentWordStartBoundary(ch) && strings.IndexByte("'\"\\$`", ch) < 0:
			ws := i
			for i+1 < len(out) && !isShellCommentWordStartBoundary(out[i+1]) && strings.IndexByte("'\"\\$`", out[i+1]) < 0 {
				i++
			}
			w := line[ws : i+1]
			atWord = false
			if skipRedirTarget {
				skipRedirTarget = false
				continue
			}
			if isAllASCIIDigits(w) && i+1 < len(out) && (out[i+1] == '<' || out[i+1] == '>') {
				continue
			}
			if (atAssignPos || inDeclareCmd) && i+1 < len(out) && out[i+1] == '(' && strings.HasSuffix(w, "=") {
				lhs := strings.TrimSuffix(strings.TrimSuffix(w, "="), "+")
				if isValidShellVarIdent(lhs) {
					*arithStack = append(*arithStack, shellArithFrame{kind: heredocMaskCompoundArray, atElemStart: true})
					i++ // consume '('
					prevWord = ""
					continue
				}
			}
			switch {
			case atAssignPos && w == "for":
				prevWord = "for"
			case atAssignPos && slices.Contains([]string{"declare", "typeset", "local", "readonly", "export"}, w):
				inDeclareCmd, atAssignPos, prevWord = true, false, ""
			case atAssignPos && slices.Contains([]string{"{", "if", "elif", "while", "until", "then", "do", "else", "!", "time", "-p"}, w):
				prevWord = ""
			case atAssignPos && strings.Contains(w, "="):
				eq := strings.IndexByte(w, '=')
				lhs := strings.TrimSuffix(w[:eq], "+")
				if !isValidShellVarIdent(lhs) {
					atAssignPos = false
				}
				prevWord = ""
			case inDeclareCmd && (strings.HasPrefix(w, "-") || strings.HasPrefix(w, "+")):
				prevWord = ""
			default:
				atAssignPos, inDeclareCmd, prevWord = false, false, ""
			}
		default:
			atWord = isShellCommentWordStartBoundary(ch)
		}
	}
	for k := range *arithStack {
		switch (*arithStack)[k].kind {
		case heredocMaskParamBrace, heredocMaskBacktick, heredocMaskSingleQuote, heredocMaskAnsiQuote, heredocMaskDoubleQuote:
			(*arithStack)[k].fromPrevLine = true
		case heredocMaskCompoundArray, heredocMaskCmdSubst:
			(*arithStack)[k].atElemStart = true
		}
	}
	return string(out), ambiguous
}

// blankShellArithmeticSpans masks balanced "((...))" arithmetic commands with
// spaces (preserving word-start boundaries before glued '#'), "$[...]"
// arithmetic expansions, assignment-LHS "ident[...]=" / "ident[...]+="
// subscripts, and compound-assignment "( [k]=v )" subscripts with 'x' so
// arithmetic '<<' shifts are not parsed as heredocs, while keeping real
// heredocs on non-assignment words like "echo a[1<<2]" and "x=a[1<<2]".
func blankShellArithmeticSpans(blanked string) string {
	bb := []byte(blanked)
	atAssignPos, inDeclareCmd, atWord, skipRedirTarget := true, false, true, false
	prevWord := ""
	for k := 0; k < len(bb); k++ {
		if k+1 < len(bb) && bb[k] == '(' && bb[k+1] == '(' {
			isDollar := k > 0 && bb[k-1] == '$'
			allowSemi := isDollar || prevWord == "for"
			if end, st := scanSingleLineDoubleParen(blanked, k, allowSemi); st == 1 {
				mask := byte(' ')
				if isDollar {
					mask = 'x'
				}
				for m := k; m <= end; m++ {
					bb[m] = mask
				}
				k, atWord = end, mask == ' '
				prevWord = ""
				continue
			}
		}
		if k+1 < len(bb) && bb[k] == '$' && bb[k+1] == '[' {
			if end, ok := matchBalancedShellBracketArithEnd(blanked, k+1); ok {
				for m := k; m <= end; m++ {
					bb[m] = 'x'
				}
				k, atWord = end, false
				continue
			}
		}
		ch := bb[k]
		if (ch == '<' || ch == '>') && k+1 < len(bb) && bb[k+1] == '(' {
			if end, ok := findBalancedShellSubshellEndCommentAware(blanked, k+1); ok {
				k, atWord = end, false
				if skipRedirTarget {
					skipRedirTarget = false
				} else {
					atAssignPos, inDeclareCmd, prevWord = false, false, ""
				}
				continue
			}
		}
		if end, ok := consumeShellRedirOp(blanked, k); ok {
			k, atWord, skipRedirTarget = end, true, true
			continue
		}
		switch ch {
		case ';', '\n', '|', '&', '(', ')':
			atAssignPos, inDeclareCmd, atWord, skipRedirTarget, prevWord = true, false, true, false, ""
		case ' ', '\t', '\r':
			atWord = true
		default:
			if !atWord {
				atWord = isShellCommentWordStartBoundary(ch)
				continue
			}
			ws := k
			for k+1 < len(bb) && !isShellCommentWordStartBoundary(bb[k+1]) {
				k++
			}
			w := blanked[ws : k+1]
			atWord = false
			if skipRedirTarget {
				skipRedirTarget = false
				continue
			}
			if isAllASCIIDigits(w) && k+1 < len(bb) && (bb[k+1] == '<' || bb[k+1] == '>') {
				continue
			}
			// Assignment-LHS array subscript: ident[...]= or ident[...]+=.
			if atAssignPos || inDeclareCmd {
				if brRel := strings.IndexByte(w, '['); brRel > 0 && isValidShellVarIdent(w[:brRel]) {
					brIdx := ws + brRel
					if end, ok := matchBalancedShellBracketArithEnd(blanked, brIdx); ok {
						if (end+1 < len(bb) && bb[end+1] == '=') || (end+2 < len(bb) && bb[end+1] == '+' && bb[end+2] == '=') {
							for m := brIdx; m <= end; m++ {
								bb[m] = 'x'
							}
							if end > k {
								k = end
								for k+1 < len(bb) && !isShellCommentWordStartBoundary(bb[k+1]) {
									k++
								}
							}
							prevWord = ""
							continue
						}
					}
				}
			}
			// Compound array assignment: ident=( [k]=v ) or declare -a/-A ident=( [k]=v ).
			if (atAssignPos || inDeclareCmd) && k+1 < len(bb) && bb[k+1] == '(' && strings.HasSuffix(w, "=") {
				lhs := strings.TrimSuffix(strings.TrimSuffix(w, "="), "+")
				if isValidShellVarIdent(lhs) {
					m, depth, atElem := k+2, 0, true
					for m < len(bb) {
						if bb[m] == ')' && depth == 0 {
							break
						}
						switch {
						case bb[m] == '(':
							depth++
							atElem = false
						case bb[m] == ')':
							depth--
							atElem = false
						case bb[m] == '[' && atElem && depth == 0:
							if end, ok := matchBalancedShellBracketArithEnd(blanked, m); ok {
								if (end+1 < len(bb) && bb[end+1] == '=') || (end+2 < len(bb) && bb[end+1] == '+' && bb[end+2] == '=') {
									for j := m; j <= end; j++ {
										bb[j] = 'x'
									}
									m = end + 1
									atElem = false
									continue
								}
							}
							atElem = false
						case bb[m] == ' ' || bb[m] == '\t' || bb[m] == '\n' || bb[m] == '\r':
							atElem = true
						default:
							atElem = false
						}
						m++
					}
					if m < len(bb) && bb[m] == ')' {
						k = m
					}
					prevWord = ""
					continue
				}
			}
			switch {
			case atAssignPos && w == "for":
				prevWord = "for"
			case atAssignPos && slices.Contains([]string{"declare", "typeset", "local", "readonly", "export"}, w):
				inDeclareCmd, atAssignPos, prevWord = true, false, ""
			case atAssignPos && slices.Contains([]string{"{", "if", "elif", "while", "until", "then", "do", "else", "!", "time", "-p"}, w):
				prevWord = ""
			case atAssignPos && strings.Contains(w, "="):
				eq := strings.IndexByte(w, '=')
				lhs := strings.TrimSuffix(w[:eq], "+")
				if !isValidShellVarIdent(lhs) {
					atAssignPos = false
				}
				prevWord = ""
			case inDeclareCmd && (strings.HasPrefix(w, "-") || strings.HasPrefix(w, "+")):
				prevWord = ""
			default:
				atAssignPos, inDeclareCmd, prevWord = false, false, ""
			}
		}
	}
	return string(bb)
}

// parseShellHeredocDelimiters extracts unquoted '<<' / '<<-' heredoc
// delimiters from line (skipping '<<<' here-strings, quotes, expansions,
// '((...))' / '$[...]' / assignment-subscript arithmetic spans, and comments).
// Returns nil on an unclosed quote or unsupported ANSI-C escape inside a
// delimiter.
func parseShellHeredocDelimiters(line string) []shellHeredocSpec {
	specs, ambiguous := parseShellHeredocDelimitersStrict(line)
	if ambiguous {
		return nil
	}
	return specs
}

// parseShellHeredocDelimitersStrict extracts unquoted '<<' / '<<-' heredoc
// delimiters from line and explicitly signals ambiguous=true on an unclosed
// quote or unsupported ANSI-C escape inside a delimiter so callers fail closed.
func parseShellHeredocDelimitersStrict(line string) ([]shellHeredocSpec, bool) {
	blanked := blankShellArithmeticSpans(blankQuotedShellSpans(line))
	var specs []shellHeredocSpec
	for i, atWord := 0, true; i < len(blanked); i++ {
		if blanked[i] == '#' && atWord {
			return specs, false
		}
		if blanked[i] != '<' || i+1 >= len(blanked) || blanked[i+1] != '<' {
			atWord = isShellCommentWordStartBoundary(blanked[i])
			continue
		}
		if i+2 < len(blanked) && blanked[i+2] == '<' {
			i, atWord = i+2, false
			continue
		}
		j := i + 2
		stripTabs := j < len(line) && line[j] == '-'
		if stripTabs {
			j++
		}
		for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
			j++
		}
		var delim strings.Builder
		sawQuote := false
		for j < len(line) && !isShellCommentWordStartBoundary(line[j]) && (line[j] != '#' || delim.Len() > 0 || sawQuote) {
			switch line[j] {
			case '$':
				if j+1 < len(line) && line[j+1] == '\'' {
					sawQuote = true
					j += 2
					for ; j < len(line) && line[j] != '\''; j++ {
						if line[j] == '\\' && j+1 < len(line) {
							if strings.IndexByte(`'"\`, line[j+1]) < 0 {
								return nil, true
							}
							j++
						}
						delim.WriteByte(line[j])
					}
					if j >= len(line) {
						return nil, true
					}
					j++
					continue
				}
				if j+1 < len(line) && line[j+1] == '"' {
					sawQuote = true
					j += 2
					for ; j < len(line) && line[j] != '"'; j++ {
						if line[j] == '\\' && j+1 < len(line) && strings.IndexByte("\"\\$`", line[j+1]) >= 0 {
							j++
						}
						delim.WriteByte(line[j])
					}
					if j >= len(line) {
						return nil, true
					}
					j++
					continue
				}
				delim.WriteByte(line[j])
				j++
			case '\'':
				sawQuote = true
				rel := strings.IndexByte(line[j+1:], '\'')
				if rel < 0 {
					return nil, true
				}
				delim.WriteString(line[j+1 : j+1+rel])
				j += rel + 2
			case '"':
				sawQuote = true
				j++
				for ; j < len(line) && line[j] != '"'; j++ {
					if line[j] == '\\' && j+1 < len(line) && strings.IndexByte("\"\\$`", line[j+1]) >= 0 {
						j++
					}
					delim.WriteByte(line[j])
				}
				if j >= len(line) {
					return nil, true
				}
				j++
			case '\\':
				if j++; j < len(line) {
					delim.WriteByte(line[j])
					j++
				}
			default:
				delim.WriteByte(line[j])
				j++
			}
		}
		if delim.Len() > 0 {
			specs = append(specs, shellHeredocSpec{delimiter: delim.String(), stripTabs: stripTabs})
		} else if sawQuote {
			return nil, true
		}
		i, atWord = j-1, false
	}
	return specs, false
}

func benchFuzzLogicalShellCommandsWithUnsafe(script string) ([]string, int) {
	detailed, unsafeFrom, _ := benchFuzzLogicalShellCommandsDetailed(script)
	cmds := make([]string, len(detailed))
	for i, c := range detailed {
		cmds[i] = c.text
	}
	return cmds, unsafeFrom
}

func benchFuzzLogicalShellCommandsDetailed(script string) ([]benchFuzzLogicalCmd, int, bool) {
	rawLines := strings.Split(strings.ReplaceAll(script, "\r\n", "\n"), "\n")
	var (
		cmds             []benchFuzzLogicalCmd
		cur              strings.Builder
		heredocCur       strings.Builder
		ambigBS          string
		pendingHeredocs  []shellHeredocSpec
		arithStack       []shellArithFrame
		dbTrack          shellDoubleBracketLineTracker
		heredocScanned   int
		continuingPipe   bool
		inSingle         bool
		inDouble         bool
		unsafeComments   bool
		ambiguousHeredoc bool
	)
	unsafeFrom := -1
	stripTrailingPipe := func(s string) (string, bool) {
		cp := dbTrack.clone()
		return cp.stripTrailingPipeInlineComment(s)
	}
	appendCmd := func(text string) {
		cmds = append(cmds, benchFuzzLogicalCmd{text: text})
	}
	appendHeredocBody := func(text string) {
		cmds = append(cmds, benchFuzzLogicalCmd{text: text, heredocBody: true})
	}
	flushHeredocBody := func() {
		if heredocCur.Len() > 0 {
			appendHeredocBody(strings.TrimRight(heredocCur.String(), " \t"))
			heredocCur.Reset()
		}
	}
	markUnsafe := func() {
		if !unsafeComments {
			unsafeComments = true
			if unsafeFrom < 0 {
				unsafeFrom = len(cmds)
			}
		}
	}
	for _, rawLine := range rawLines {
		if len(pendingHeredocs) > 0 {
			cand := rawLine
			if pendingHeredocs[0].stripTabs {
				cand = strings.TrimLeft(cand, "\t")
			}
			if cand == pendingHeredocs[0].delimiter {
				flushHeredocBody()
				pendingHeredocs = pendingHeredocs[1:]
				continue
			}
			if hasRawBackslashSuffix(rawLine) {
				heredocCur.WriteString(strings.TrimSuffix(rawLine, `\`))
				continue
			}
			if heredocCur.Len() > 0 {
				heredocCur.WriteString(rawLine)
				flushHeredocBody()
			} else {
				appendHeredocBody(strings.TrimRight(rawLine, " \t"))
			}
			continue
		}
		inQuote := inSingle || inDouble
		trimmed := strings.Trim(rawLine, " \t")
		if !inQuote && (cur.Len() == 0 || continuingPipe) {
			switch {
			case trimmed == "":
				if !hasRawTrailingShellPipeOrComment(ambigBS) {
					ambigBS = ""
				}
				continue
			case !unsafeComments && strings.HasPrefix(trimmed, "#"):
				continue
			case unsafeComments && continuingPipe && strings.HasPrefix(trimmed, "#"):
				// The '#' may continue a multiline quote that the unsafe joiner
				// cannot track, so also shadow-join the line verbatim.
				shadow := ambigBS
				if shadow == "" {
					shadow = cur.String()
				}
				switch {
				case hasRawBackslashSuffix(rawLine):
					ambigBS = shadow + strings.TrimSuffix(rawLine, `\`)
				case hasRawTrailingShellPipeOrComment(rawLine):
					ambigBS = strings.TrimRight(shadow+rawLine, " \t") + " "
				default:
					appendCmd(strings.TrimRight(shadow+rawLine, " \t"))
					if !hasRawTrailingShellPipeOrComment(ambigBS) {
						ambigBS = ""
					}
				}
				appendCmd(trimmed)
				continue
			}
		}
		if ambigBS != "" {
			switch {
			case hasRawBackslashSuffix(rawLine):
				ambigBS += strings.TrimSuffix(rawLine, `\`)
			case strings.HasPrefix(trimmed, "#") && hasRawTrailingShellPipeOrComment(ambigBS):
				appendCmd(strings.TrimRight(ambigBS+rawLine, " \t"))
			default:
				joined := strings.TrimRight(ambigBS+rawLine, " \t")
				appendCmd(joined)
				if hasRawTrailingShellPipeOrComment(joined) {
					ambigBS = joined + " "
				} else {
					ambigBS = ""
				}
			}
		}
		piece := rawLine
		if !inQuote && (cur.Len() == 0 || continuingPipe || strings.HasSuffix(cur.String(), " ") || strings.HasSuffix(cur.String(), "\t")) {
			piece = strings.TrimLeft(rawLine, " \t")
		}
		continuingPipe = false
		combined := cur.String() + piece
		var sc benchFuzzLineScan
		if unsafeComments {
			inS, inD := shellLineOpenQuoteState(combined)
			_, tp := stripTrailingPipe(combined)
			sc = benchFuzzLineScan{
				codeEnd:      len(combined),
				trailingPipe: !inS && !inD && tp,
				ambiguous:    true,
				stickyUnsafe: true,
				inSingle:     inS,
				inDouble:     inD,
			}
		} else {
			sc = scanBenchFuzzShellLine(combined)
			if sc.ambiguous && !sc.inSingle && !sc.inDouble {
				sc.inSingle, sc.inDouble = shellLineOpenQuoteState(combined)
			}
			if sc.trailingPipe && dbTrack.active() {
				_, sc.trailingPipe = stripTrailingPipe(combined)
			}
		}
		if !sc.inSingle && hasRawBackslashSuffix(rawLine) && !sc.hasComment {
			if (unsafeComments || sc.ambiguous) && strings.Contains(rawLine, "#") {
				markUnsafe()
				inSingle, inDouble = false, false
				if ambigBS == "" {
					ambigBS = strings.TrimSuffix(combined, `\`)
				}
				appendCmd(strings.TrimRight(combined, " \t"))
				cur.Reset()
				heredocScanned = 0
				continue
			}
			cur.WriteString(strings.TrimSuffix(piece, `\`))
			if unsafeComments {
				continuingPipe = hasRawTrailingShellPipeOrComment(cur.String())
				continue
			}
			sc2 := scanBenchFuzzShellLine(cur.String())
			if sc2.stickyUnsafe {
				markUnsafe()
			}
			if !unsafeComments && !sc2.ambiguous {
				inSingle, inDouble = sc2.inSingle, sc2.inDouble
			} else {
				inSingle, inDouble = false, false
			}
			continuingPipe = !inSingle && !inDouble && sc2.trailingPipe
			continue
		}
		if sc.stickyUnsafe {
			markUnsafe()
		}
		if sc.inSingle || sc.inDouble {
			cur.WriteString(piece)
			cur.WriteByte('\n')
			inSingle, inDouble = sc.inSingle, sc.inDouble
			continue
		}
		inSingle, inDouble = false, false
		if heredocScanned < len(combined) {
			arithMasked, arithAmbig := maskMultilineShellArith(&arithStack, combined[heredocScanned:])
			if arithAmbig {
				ambiguousHeredoc = true
			}
			if strings.Contains(arithMasked, "<<") {
				specs, delimAmbig := parseShellHeredocDelimitersStrict(arithMasked)
				if delimAmbig {
					ambiguousHeredoc = true
				}
				if len(specs) > 0 {
					pendingHeredocs = append(pendingHeredocs, specs...)
				}
			}
		}
		if sc.trailingPipe {
			raw := strings.TrimRight(combined, " \t")
			prefix := combined[:sc.codeEnd]
			if stripped, ok := stripTrailingPipe(prefix); ok {
				prefix = stripped
			}
			// In unsafe/ambiguous mode, emit the stripped tail verbatim (even if
			// comment-only) so fail-closed deny checks still inspect text that may
			// sit inside an untracked multi-line quote.
			if (unsafeComments || sc.ambiguous) && len(prefix) < len(raw) {
				if tail := strings.TrimSpace(raw[len(prefix):]); tail != "" {
					appendCmd(tail)
				}
			}
			cur.Reset()
			cur.WriteString(prefix)
			cur.WriteByte(' ')
			heredocScanned = cur.Len()
			continuingPipe = true
			continue
		}
		out := combined[:sc.codeEnd]
		if sc.hasComment || unsafeComments || sc.ambiguous {
			out = strings.TrimRight(combined, " \t")
		}
		dbTrack.stripTrailingPipeInlineComment(out)
		appendCmd(out)
		cur.Reset()
		heredocScanned = 0
	}
	flushHeredocBody()
	if cur.Len() > 0 {
		appendCmd(strings.TrimLeft(cur.String(), " \t"))
	}
	return cmds, unsafeFrom, ambiguousHeredoc
}

// splitBenchgateCommandWords performs quote-aware shell word splitting so
// quoted spaces inside flag values (such as -require-signals="traces, ,logs,metrics")
// stay attached to their flag instead of splitting into spurious tokens.
func splitBenchgateCommandWords(cmd string) ([]string, error) {
	var (
		words    []string
		cur      strings.Builder
		inSingle bool
		inDouble bool
		inWord   bool
	)
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
		case inDouble:
			if ch == '"' {
				inDouble = false
			} else {
				cur.WriteByte(ch)
			}
		case ch == '\'':
			inSingle = true
			inWord = true
		case ch == '"':
			inDouble = true
			inWord = true
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(ch)
			inWord = true
		}
	}
	if inSingle || inDouble {
		return nil, fmt.Errorf("unterminated quote in benchgate command: %s", cmd)
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, nil
}

func checkBenchgateCommandFlags(cmd string) error {
	// Reject any command chaining/redirection/subshell bypass on the gate line.
	for _, bad := range []string{"||", "&&", ";", "|", "`", "$("} {
		if strings.Contains(cmd, bad) {
			return fmt.Errorf("benchgate command must not chain or suppress exit status with %q: %s", bad, cmd)
		}
	}
	fields, err := splitBenchgateCommandWords(cmd)
	if err != nil {
		return err
	}
	if len(fields) < 4 || fields[0] != "go" || fields[1] != "run" || fields[2] != "./tools/internal/benchgate" {
		return fmt.Errorf("unexpected benchgate invocation %q", cmd)
	}
	seen := make(map[string]string, len(fields))
	for i := 3; i < len(fields); i++ {
		tok := fields[i]
		if tok == "-" || tok == "--" {
			return fmt.Errorf("unexpected flag terminator %q in benchgate command", tok)
		}
		if !strings.HasPrefix(tok, "-") {
			return fmt.Errorf("unexpected positional token %q in benchgate command", tok)
		}
		if strings.HasPrefix(tok, "---") {
			return fmt.Errorf("bad flag syntax %q in benchgate command", tok)
		}
		flagTok := strings.TrimPrefix(strings.TrimPrefix(tok, "-"), "-")
		name, val, hasEq := strings.Cut(flagTok, "=")
		if name == "" {
			return fmt.Errorf("bad flag syntax %q in benchgate command", tok)
		}
		if !benchgateKnownFlags[name] {
			return fmt.Errorf("unknown benchgate flag -%s in benchgate command", name)
		}
		if name == "timing-warn-only" && !hasEq {
			return errors.New("benchgate flag -timing-warn-only must use explicit =true or =false syntax")
		}
		if !hasEq {
			if i+1 >= len(fields) {
				return fmt.Errorf("flag -%s missing value in benchgate command", name)
			}
			i++
			val = fields[i]
		}
		if prev, dup := seen[name]; dup {
			return fmt.Errorf("duplicate benchgate flag -%s (previous=%q, next=%q)", name, prev, val)
		}
		seen[name] = val
	}
	if hasRawBackgroundAmpersand(cmd) {
		return fmt.Errorf("benchgate command must not run in background with &: %s", cmd)
	}

	inputPath, ok := seen["input"]
	if !ok {
		return errors.New("benchgate command missing -input")
	}
	if inputPath != benchFuzzRoutingGateCSVPath {
		return fmt.Errorf("benchgate -input=%q, want %q", inputPath, benchFuzzRoutingGateCSVPath)
	}
	if summaryPath, hasSummary := seen["summary"]; hasSummary && strings.TrimSpace(summaryPath) == "" {
		return errors.New("benchgate -summary must not be empty when set")
	}

	maxNsRaw, ok := seen["max-ns-pct"]
	if !ok {
		return errors.New("benchgate command missing -max-ns-pct")
	}
	if !plainDecimalRE.MatchString(maxNsRaw) {
		return fmt.Errorf("benchgate -max-ns-pct=%q must be a plain decimal without scientific notation or leading zeros", maxNsRaw)
	}
	maxNs, err := strconv.ParseFloat(maxNsRaw, 64)
	if err != nil || maxNs <= 0 || maxNs > 2.0 {
		return fmt.Errorf("benchgate -max-ns-pct=%q must be in (0, 2.0]", maxNsRaw)
	}

	maxAllocRaw, ok := seen["max-extra-allocs"]
	if !ok {
		return errors.New("benchgate command missing -max-extra-allocs")
	}
	if !zeroDecimalRE.MatchString(maxAllocRaw) {
		return fmt.Errorf("benchgate -max-extra-allocs=%q must be strictly 0 without leading zeros", maxAllocRaw)
	}

	minBenchRaw, ok := seen["min-benchmarks"]
	if !ok {
		return errors.New("benchgate command missing -min-benchmarks")
	}
	if !plainPosIntRE.MatchString(minBenchRaw) {
		return fmt.Errorf("benchgate -min-benchmarks=%q must be a positive base-10 integer", minBenchRaw)
	}
	minBench, err := strconv.Atoi(minBenchRaw)
	if err != nil || minBench < 3 {
		return fmt.Errorf("benchgate -min-benchmarks=%d, want >= 3", minBench)
	}

	minSamplesRaw, ok := seen["min-samples"]
	if !ok {
		return errors.New("benchgate command missing -min-samples")
	}
	if !plainPosIntRE.MatchString(minSamplesRaw) {
		return fmt.Errorf("benchgate -min-samples=%q must be a positive base-10 integer", minSamplesRaw)
	}
	minSamples, err := strconv.Atoi(minSamplesRaw)
	if err != nil || minSamples < 6 {
		return fmt.Errorf("benchgate -min-samples=%d, want >= 6", minSamples)
	}

	if got := seen["base-col"]; got != "direct" {
		return fmt.Errorf("benchgate -base-col=%q, want \"direct\"", got)
	}
	if got := seen["cand-col"]; got != "routing_disabled" {
		return fmt.Errorf("benchgate -cand-col=%q, want \"routing_disabled\"", got)
	}
	if got := seen["require-prefix"]; got != "SingleDestinationRoutingDisabled" {
		return fmt.Errorf("benchgate -require-prefix=%q, want \"SingleDestinationRoutingDisabled\"", got)
	}
	timingWarnOnlyRaw, ok := seen["timing-warn-only"]
	if !ok {
		return errors.New(`benchgate command missing -timing-warn-only (want "true" or "false")`)
	}
	if timingWarnOnlyRaw != "true" && timingWarnOnlyRaw != "false" {
		return fmt.Errorf(`benchgate -timing-warn-only=%q, want "true" or "false"`, timingWarnOnlyRaw)
	}
	reqSignalsRaw, ok := seen["require-signals"]
	if !ok {
		return errors.New("benchgate command missing -require-signals")
	}
	reqSignals := make(map[string]bool, 3)
	for _, rawSig := range strings.Split(reqSignalsRaw, ",") {
		sig := strings.TrimSpace(rawSig)
		if sig == "" {
			return fmt.Errorf("benchgate -require-signals=%q contains an empty entry", reqSignalsRaw)
		}
		if !benchgateAllowedSignals[sig] {
			return fmt.Errorf("benchgate -require-signals=%q contains unknown signal %q", reqSignalsRaw, sig)
		}
		if reqSignals[sig] {
			return fmt.Errorf("benchgate -require-signals=%q contains duplicate signal %q", reqSignalsRaw, sig)
		}
		reqSignals[sig] = true
	}
	for _, wantSig := range []string{"traces", "logs", "metrics"} {
		if !reqSignals[wantSig] {
			return fmt.Errorf("benchgate -require-signals=%q missing required signal %q", reqSignalsRaw, wantSig)
		}
	}
	return nil
}

// checkBenchFuzzRoutingBenchmarkGate verifies that .github/workflows/bench-fuzz.yml
// pins benchstat to an explicit version (never @latest), runs jobs.bench
// unconditionally and fail-closed, alternates ABBA mode order across 6 samples
// of BenchmarkSingleDestinationRoutingDisabled, and runs tools/internal/benchgate
// with fail-closed 0 extra allocs/op and a < 2.0% sec/op threshold (warn-only
// when -timing-warn-only=true, blocking when -timing-warn-only=false).
func checkBenchFuzzRoutingBenchmarkGate(raw string) error {
	var wf struct {
		Defaults benchFuzzRunDefaults `yaml:"defaults"`
		Jobs     map[string]struct {
			If              any                  `yaml:"if"`
			ContinueOnError any                  `yaml:"continue-on-error"`
			Defaults        benchFuzzRunDefaults `yaml:"defaults"`
			Env             map[string]string    `yaml:"env"`
			Steps           []ciWorkflowStep     `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		return fmt.Errorf("unmarshaling %s: %w", benchFuzzWorkflowPath, err)
	}
	if err := checkBenchFuzzRunDefaults("workflow", wf.Defaults); err != nil {
		return err
	}
	benchJob, ok := wf.Jobs["bench"]
	if !ok {
		return fmt.Errorf("%s is missing jobs.bench", benchFuzzWorkflowPath)
	}
	if err := checkBenchFuzzRunDefaults("jobs.bench", benchJob.Defaults); err != nil {
		return err
	}
	if benchJob.If != nil {
		norm, ok := normalizeWorkflowCondition(benchJob.If)
		if !ok || norm != "success()" {
			return fmt.Errorf("%s jobs.bench must run unconditionally, got if=%v", benchFuzzWorkflowPath, benchJob.If)
		}
	}
	if continueOnErrorSet(benchJob.ContinueOnError) {
		return fmt.Errorf("%s jobs.bench must not set continue-on-error", benchFuzzWorkflowPath)
	}
	benchstatVer := strings.TrimSpace(benchJob.Env["BENCHSTAT_VERSION"])
	if !benchstatVersionRE.MatchString(benchstatVer) {
		return fmt.Errorf("%s jobs.bench env.BENCHSTAT_VERSION = %q, want pinned semver/pseudo-version matching %s", benchFuzzWorkflowPath, benchstatVer, benchstatPinnedVersionRE)
	}

	gateIdx := -1
	var gateStep ciWorkflowStep
	for i, step := range benchJob.Steps {
		if strings.Contains(step.Run, "benchstat@latest") {
			return fmt.Errorf("%s jobs.bench step %q must pin benchstat instead of @latest", benchFuzzWorkflowPath, step.Name)
		}
		if strings.TrimSpace(step.Name) == benchFuzzRoutingGateStepName {
			if gateIdx >= 0 {
				return fmt.Errorf("%s jobs.bench defines multiple %q steps", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
			}
			gateIdx = i
			gateStep = step
		}
	}
	if gateIdx < 0 {
		return fmt.Errorf("%s jobs.bench missing %q step", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if gateStep.If != nil {
		norm, ok := normalizeWorkflowCondition(gateStep.If)
		if !ok || norm != "success()" {
			return fmt.Errorf("%s jobs.bench %q must run unconditionally, got if=%v", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, gateStep.If)
		}
	}
	if continueOnErrorSet(gateStep.ContinueOnError) {
		return fmt.Errorf("%s jobs.bench %q must not set continue-on-error", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if strings.TrimSpace(gateStep.Shell) != "bash" {
		return fmt.Errorf("%s jobs.bench %q shell = %q, want \"bash\"", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, gateStep.Shell)
	}
	if strings.Contains(gateStep.Run, "${{") {
		return fmt.Errorf("%s jobs.bench %q must not interpolate ${{ expressions in run shell", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}

	cmds, unsafeFrom, ambiguousHeredoc := benchFuzzLogicalShellCommandsDetailed(gateStep.Run)
	if ambiguousHeredoc {
		return fmt.Errorf("%s jobs.bench %q contains ambiguous heredoc delimiter or syntax", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	var (
		hasStrictMode = len(cmds) > 0 && !cmds[0].heredocBody && unsafeFrom != 0 && stripShellInlineComment(cmds[0].text) == "set -euo pipefail"
		hasSixPasses  bool
		hasABBAOrder  bool
		hasBenchCmd   bool
		hasBenchstat  bool
		benchgateCmds []string
	)
	stripComments := true
	awkRedefined := stepDisablesAwkBlanking(cmds, unsafeFrom)
	for i, c := range cmds {
		cmd := c.text
		if unsafeFrom >= 0 && i >= unsafeFrom {
			stripComments = false
		}
		denyView, allowView, nextStrip := benchFuzzShellCommandViews(cmd, stripComments)
		stripComments = nextStrip
		if shellOrOpRE.MatchString(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not suppress errors with ||: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if hasShellExitZeroWithAwkBlanking(denyView, !awkRedefined) {
			return fmt.Errorf("%s jobs.bench %q must not short-circuit with exit 0: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if shellDisablePipefailRE.MatchString(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not disable pipefail: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if shellDisableErrRE.MatchString(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not disable errexit: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if shellCommandInvokesEval(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not use eval: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if c.heredocBody {
			continue
		}
		if strings.Contains(allowView, "for pass in 1 2 3 4 5 6;") {
			hasSixPasses = true
		}
		if strings.Contains(allowView, "modes=(routing_disabled direct)") {
			hasABBAOrder = true
		}
		if strings.Contains(allowView, "go test ") &&
			strings.Contains(allowView, "BenchmarkSingleDestinationRoutingDisabled") &&
			strings.Contains(allowView, "-benchmem") &&
			strings.Contains(allowView, "mode=${mode}") {
			hasBenchCmd = true
		}
		if strings.Contains(allowView, `golang.org/x/perf/cmd/benchstat@${BENCHSTAT_VERSION}`) &&
			strings.Contains(allowView, "-col /mode") &&
			strings.Contains(allowView, "-filter '.name:SingleDestinationRoutingDisabled'") &&
			strings.Contains(allowView, "-format csv") &&
			benchFuzzRoutingGateCSVRedirectRE.MatchString(allowView) {
			hasBenchstat = true
		}
		if strings.HasPrefix(allowView, "go run ./tools/internal/benchgate") || strings.Contains(allowView, "tools/internal/benchgate") {
			benchgateCmds = append(benchgateCmds, denyView)
		}
	}
	if !hasStrictMode {
		return fmt.Errorf("%s jobs.bench %q missing active \"set -euo pipefail\"", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if !hasSixPasses {
		return fmt.Errorf("%s jobs.bench %q must collect 6 benchmark passes for benchstat", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if !hasABBAOrder {
		return fmt.Errorf("%s jobs.bench %q must alternate ABBA mode order (direct->routing_disabled and routing_disabled->direct)", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if !hasBenchCmd {
		return fmt.Errorf("%s jobs.bench %q missing go test -benchmem command for BenchmarkSingleDestinationRoutingDisabled", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if !hasBenchstat {
		return fmt.Errorf("%s jobs.bench %q missing pinned benchstat -col /mode -format csv command", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if len(benchgateCmds) != 1 {
		return fmt.Errorf("%s jobs.bench %q has %d benchgate invocations, want exactly 1", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, len(benchgateCmds))
	}
	if err := checkBenchgateCommandFlags(benchgateCmds[0]); err != nil {
		return fmt.Errorf("%s jobs.bench %q: %w", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, err)
	}
	return nil
}

func isRoutingGateStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	name, ok := yamlMapLookup(step, "name")
	return ok && name != nil && strings.TrimSpace(name.Value) == benchFuzzRoutingGateStepName
}

func TestBenchFuzzWorkflowEnforcesRoutingBenchmarkGate(t *testing.T) {
	raw := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
	if err := checkBenchFuzzRoutingBenchmarkGate(raw); err != nil {
		t.Fatal(err)
	}

	onRoot := func(mutate func(t *testing.T, root *yaml.Node)) func(t *testing.T) string {
		return func(t *testing.T) string {
			t.Helper()
			return mutateWorkflowRootYAML(t, raw, mutate)
		}
	}
	onBench := func(mutate func(t *testing.T, jobNode *yaml.Node)) func(t *testing.T) string {
		return func(t *testing.T) string {
			t.Helper()
			return mutateCIJobYAML(t, raw, "bench", mutate)
		}
	}
	onGate := func(mutate func(t *testing.T, step *yaml.Node)) func(t *testing.T) string {
		return onBench(func(t *testing.T, jobNode *yaml.Node) {
			_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
			mutate(t, step)
		})
	}

	mutants := []struct {
		name  string
		build func(t *testing.T) string
		want  string
	}{
		{
			name: "missing_gate_step",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				steps, _, idx := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
				steps.Content = slices.Delete(steps.Content, idx, idx+1)
			}),
			want: "missing",
		},
		{
			name: "job_continue_on_error",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetMapScalarChecked(t, jobNode, "continue-on-error", "!!bool", "true")
			}),
			want: "jobs.bench must not set continue-on-error",
		},
		{
			name: "job_if_false",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetMapScalarChecked(t, jobNode, "if", "!!bool", "false")
			}),
			want: "jobs.bench must run unconditionally",
		},
		{
			name: "unpinned_benchstat_version_latest",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				env := yamlMustMapValue(t, jobNode, "env")
				yamlSetMapScalarChecked(t, env, "BENCHSTAT_VERSION", "!!str", "latest")
			}),
			want: "want pinned semver/pseudo-version",
		},
		{
			name: "inline_benchstat_at_latest",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "benchstat@${BENCHSTAT_VERSION}", "benchstat@latest")
			}),
			want: "must pin benchstat instead of @latest",
		},
		{
			name: "gate_continue_on_error",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			want: "must not set continue-on-error",
		},
		{
			name: "gate_conditional_on_pull_request",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "github.event_name == 'pull_request'")
			}),
			want: "must run unconditionally",
		},
		{
			name: "gate_missing_bash_shell",
			build: onGate(func(_ *testing.T, step *yaml.Node) {
				yamlDeleteMapKey(step, "shell")
			}),
			want: `want "bash"`,
		},
		{
			name: "gate_interpolates_expression",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value += "\necho ${{ github.ref }}\n"
			}),
			want: "must not interpolate",
		},
		{
			name: "gate_strict_mode_not_first",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"set -euo pipefail\n: > \"${RUNNER_TEMP}/bench-routing-gate.txt\"\n",
					": > \"${RUNNER_TEMP}/bench-routing-gate.txt\"\nset -euo pipefail\n",
				)
			}),
			want: `missing active "set -euo pipefail"`,
		},
		{
			name: "gate_strict_mode_missing_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -eu\n")
			}),
			want: `missing active "set -euo pipefail"`,
		},
		{
			name: "gate_benchstat_redirected_elsewhere",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, "", `"${RUNNER_TEMP}/other.csv"`)
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_stderr_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, "2>", "")
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_append_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, ">>", "")
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_combined_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, "&>", "")
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_benchstat_fd12_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, "12>", "")
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_appends_or_true",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`-summary="${GITHUB_STEP_SUMMARY}"`,
					`-summary="${GITHUB_STEP_SUMMARY}" || true`,
				)
			}),
			want: "must not suppress errors with ||",
		},
		{
			name: "gate_short_circuits_exit_0",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_weakens_ns_budget",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-max-ns-pct=2.0", "-max-ns-pct=5.0")
			}),
			want: "must be in (0, 2.0]",
		},
		{
			name: "gate_duplicate_max_ns_pct_override",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-max-ns-pct=2.0", "-max-ns-pct=2.0 -max-ns-pct=50")
			}),
			want: "duplicate benchgate flag -max-ns-pct",
		},
		{
			name: "gate_scientific_notation_max_ns_pct",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-max-ns-pct=2.0", "-max-ns-pct=2.0e3")
			}),
			want: "without scientific notation",
		},
		{
			name: "gate_leading_zero_max_extra_allocs",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-max-extra-allocs=0", "-max-extra-allocs=010")
			}),
			want: "must be strictly 0 without leading zeros",
		},
		{
			name: "gate_weakens_alloc_budget",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-max-extra-allocs=0", "-max-extra-allocs=1")
			}),
			want: "must be strictly 0",
		},
		{
			name: "gate_weakens_min_samples",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-min-samples=6", "-min-samples=3")
			}),
			want: "benchgate -min-samples=3, want >= 6",
		},
		{
			name: "gate_inverts_base_and_cand_cols",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-base-col=direct", "-base-col=routing_disabled")
			}),
			want: `benchgate -base-col="routing_disabled", want "direct"`,
		},
		{
			name: "gate_drops_six_samples",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "for pass in 1 2 3 4 5 6;", "for pass in 1 2;")
			}),
			want: "must collect 6 benchmark passes",
		},
		{
			name: "gate_drops_abba_alternation",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "modes=(routing_disabled direct)", "modes=(direct routing_disabled)")
			}),
			want: "must alternate ABBA mode order",
		},
		{
			name: "gate_drops_timing_warn_only",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, timingWarnOnlyFlagLineRE, "")
			}),
			want: "missing -timing-warn-only",
		},
		{
			name: "gate_space_separated_timing_warn_only_true",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, timingWarnOnlyFlagRE, "-timing-warn-only true")
			}),
			want: "must use explicit =true or =false syntax",
		},
		{
			name: "gate_space_separated_timing_warn_only_false",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, timingWarnOnlyFlagRE, "-timing-warn-only false")
			}),
			want: "must use explicit =true or =false syntax",
		},
		{
			name: "gate_bare_timing_warn_only",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, timingWarnOnlyFlagRE, "-timing-warn-only")
			}),
			want: "must use explicit =true or =false syntax",
		},
		{
			name: "gate_invalid_timing_warn_only_value",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, timingWarnOnlyFlagRE, "-timing-warn-only=maybe")
			}),
			want: `benchgate -timing-warn-only="maybe", want "true" or "false"`,
		},
		{
			name: "gate_drops_required_signal",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, "-require-signals=traces,logs")
			}),
			want: `missing required signal "metrics"`,
		},
		{
			name: "gate_duplicate_required_signal",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, "-require-signals=traces,logs,metrics,traces")
			}),
			want: `contains duplicate signal "traces"`,
		},
		{
			name: "gate_empty_required_signal_middle",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, "-require-signals=traces,,logs,metrics")
			}),
			want: "contains an empty entry",
		},
		{
			name: "gate_empty_required_signal_trailing",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, "-require-signals=traces,logs,metrics,")
			}),
			want: "contains an empty entry",
		},
		{
			name: "gate_whitespace_required_signal",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, `-require-signals="traces, ,logs,metrics"`)
			}),
			want: "contains an empty entry",
		},
		{
			name: "gate_unknown_required_signal",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, requireSignalsFlagRE, "-require-signals=traces,logs,metrics,bogus")
			}),
			want: `contains unknown signal "bogus"`,
		},
		{
			name: "gate_disables_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +o pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_cmd_subst_hash_disables_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nX=$(true)#; set +o pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_regex_group_hash_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n[[ \"x #\" =~ (x #) ]]; exit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_regex_group_hash_disables_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n[[ \"x #\" =~ (x #) ]]; set +o pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_multiline_quote_hash_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\necho \"multi-line\nstring # \"; exit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_ambiguous_multiline_quote_hash_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\necho \"$(true) multi-line\nstring # \"; exit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_cmd_subst_comment_bs_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n$(true) # comment\\\nexit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_bracket_bs_then_multiline_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nif [ -n \"a\\\nb\" ]; then :; fi\necho \"c\nd #\"; exit 0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_set_plus_ou_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +ou pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_set_plus_o_quoted_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +o \"pipefail\"\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_set_plus_eo_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +eo pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_shopt_uo_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nshopt -uo pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_set_plus_o_errexit",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +o errexit\n")
			}),
			want: "must not disable errexit",
		},
		{
			name: "gate_set_plus_ou_errexit",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +ou errexit\n")
			}),
			want: "must not disable errexit",
		},
		{
			name: "gate_double_dash_terminator",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}" -- extra_pos`)
			}),
			want: `unexpected flag terminator "--"`,
		},
		{
			name: "gate_bare_dash_token",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}" - extra_pos`)
			}),
			want: `unexpected flag terminator "-"`,
		},
		{
			name: "gate_triple_dash_flag",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}" ---bogus=1`)
			}),
			want: `bad flag syntax "---bogus=1"`,
		},
		{
			name: "gate_unknown_flag",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary-out="${GITHUB_STEP_SUMMARY}"`)
			}),
			want: "unknown benchgate flag -summary-out",
		},
		{
			name: "gate_missing_input_flag",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpChecked(t, step, inputFlagLineRE, "")
			}),
			want: "benchgate command missing -input",
		},
		{
			name: "gate_wrong_input_path",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-input="${RUNNER_TEMP}/bench-routing-gate.csv"`, `-input="${RUNNER_TEMP}/other.csv"`)
			}),
			want: `benchgate -input="${RUNNER_TEMP}/other.csv", want "${RUNNER_TEMP}/bench-routing-gate.csv"`,
		},
		{
			name: "gate_empty_summary_flag",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary=""`)
			}),
			want: "benchgate -summary must not be empty when set",
		},
		{
			name: "gate_unterminated_quote",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}`)
			}),
			want: "unterminated quote in benchgate command",
		},
		{
			name: "workflow_defaults_run_shell_sh",
			build: onRoot(func(t *testing.T, root *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, root, "shell", "!!str", "sh")
			}),
			want: "workflow defaults.run.shell",
		},
		{
			name: "job_defaults_run_shell_sh",
			build: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, jobNode, "shell", "!!str", "sh")
			}),
			want: "jobs.bench defaults.run.shell",
		},
		{
			name: "gate_commented_abba_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"modes=(routing_disabled direct)",
					"# modes=(routing_disabled direct)\n      modes=(direct routing_disabled)",
				)
			}),
			want: "must alternate ABBA mode order",
		},
		{
			name: "gate_commented_go_test_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go test -run='^$' \\", "# go test -run='^$' \\")
			}),
			want: "missing go test -benchmem command for BenchmarkSingleDestinationRoutingDisabled",
		},
		{
			name: "gate_commented_benchstat_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					`go run "golang.org/x/perf/cmd/benchstat@${BENCHSTAT_VERSION}" \`,
					`# go run "golang.org/x/perf/cmd/benchstat@${BENCHSTAT_VERSION}" \`,
				)
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_commented_six_passes_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "for pass in 1 2 3 4 5 6; do", "for pass in 1 2; do")
				yamlReplaceStepRunChecked(
					t,
					step,
					"if (( pass % 2 == 1 )); then",
					"if (( pass % 2 == 1 )); then\n      # for pass in 1 2 3 4 5 6;",
				)
			}),
			want: "must collect 6 benchmark passes",
		},
		{
			name: "gate_commented_benchgate_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go run ./tools/internal/benchgate \\", "# go run ./tools/internal/benchgate \\")
			}),
			want: "has 0 benchgate invocations, want exactly 1",
		},
		{
			name: "gate_benchgate_param_hash_background",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary=${GITHUB_STEP_SUMMARY:- #} &`)
			}),
			want: "unexpected positional token",
		},
		{
			// Fail-closed: splitBenchgateCommandWords is intentionally stricter than bash double-quoting on escaped quotes.
			name: "gate_benchgate_dquoted_escaped_hash_background",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="\" # " &`)
			}),
			want: "unterminated quote in benchgate command",
		},
		{
			name: "gate_benchgate_param_hash_duplicate_allocs",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary=${GITHUB_STEP_SUMMARY:- #} -max-extra-allocs=999999`)
			}),
			want: "unexpected positional token",
		},
		{
			name: "gate_benchgate_escaped_space_hash_background",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}"\ # &`)
			}),
			want: "unexpected positional token",
		},
		{
			name: "gate_benchgate_escaped_space_hash_duplicate_allocs",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}"\ # -max-extra-allocs=1000`)
			}),
			want: "unexpected positional token",
		},
		{
			name: "gate_cr_hash_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\necho a\r#; exit 0\n")
				yamlMustMapValue(t, step, "run").Style = yaml.DoubleQuotedStyle
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_case_rparen_hash_six_passes",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"for pass in 1 2 3 4 5 6; do",
					"case x in x)# for pass in 1 2 3 4 5 6;\nfor pass in 1 2; do",
				)
			}),
			want: "must collect 6 benchmark passes",
		},
		{
			name: "gate_case_rparen_hash_go_test",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"for pass in 1 2 3 4 5 6; do",
					"case x in x)# go test -bench=BenchmarkSingleDestinationRoutingDisabled -benchmem mode=${mode}\nfor pass in 1 2 3 4 5 6; do",
				)
				yamlReplaceStepRunChecked(t, step, "go test -run='^$' \\", "# go test -run='^$' \\")
			}),
			want: "missing go test -benchmem command for BenchmarkSingleDestinationRoutingDisabled",
		},
		{
			name: "gate_bare_exit",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_exit_double_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit 00\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_trap_exit_zero_err",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\ntrap 'exit 0' ERR\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_trap_exit_zero_exit",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\ntrap \"exit 0\" EXIT\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_true_or_newline_benchgate",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go run ./tools/internal/benchgate \\", "true ||\ngo run ./tools/internal/benchgate \\")
			}),
			want: "must not suppress errors with ||",
		},
		{
			name: "gate_false_and_newline_benchgate",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go run ./tools/internal/benchgate \\", "false &&\ngo run ./tools/internal/benchgate \\")
			}),
			want: `must not chain or suppress exit status with "&&"`,
		},
		{
			name: "gate_multiline_bash_c_set_plus_e",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nbash -c '\nset +e\ntrue\n'\n")
			}),
			want: "must not disable errexit",
		},
		{
			name: "gate_multiline_bash_c_set_plus_o_pipefail",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nbash -c '\nset +o pipefail\ntrue\n'\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_multiline_bash_c_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nbash -c '\nexit 0\n'\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_benchgate_attached_background_ampersand",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}"&`)
			}),
			want: "benchgate command must not run in background with &",
		},
		{
			name: "gate_false_and_inline_comment_benchgate",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "go run ./tools/internal/benchgate \\", "false && # skip\ngo run ./tools/internal/benchgate \\")
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, "-summary=\"${GITHUB_STEP_SUMMARY}\"\ntrue")
			}),
			want: `must not chain or suppress exit status with "&&"`,
		},
		{
			name: "gate_csv_redir_attached_hash_suffix",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `> "${RUNNER_TEMP}/bench-routing-gate.csv"`, `> "${RUNNER_TEMP}/bench-routing-gate.csv"#suffix`)
			}),
			want: "missing pinned benchstat -col /mode -format csv command",
		},
		{
			name: "gate_exit_plus_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit +0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_exit_double_dash_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit -- -0\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_exit_256",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nexit 256\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_param_default_quoted_hash_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\necho ${x:-| #}; exit 0\necho next\n")
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_arith_glued_comment_heredoc_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n(( x = 1 ))#note <<EOF\nexit 0\nEOF\n")
			}),
			want: "must not short-circuit with exit 0",
		},
	}

	for _, tc := range mutants {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			wf := tc.build(t)
			err := checkBenchFuzzRoutingBenchmarkGate(wf)
			if err == nil {
				t.Fatalf("checkBenchFuzzRoutingBenchmarkGate accepted mutant %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutant %q error = %q, want substring %q", tc.name, err.Error(), tc.want)
			}
		})
	}

	variants := []struct {
		name  string
		build func(t *testing.T) string
	}{
		{
			name: "timing_warn_only_toggled",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpFuncChecked(t, step, timingWarnOnlyFlagRE, func(match string) string {
					if match == "-timing-warn-only=true" {
						return "-timing-warn-only=false"
					}
					return "-timing-warn-only=true"
				})
			}),
		},
		{
			name: "require_signals_reordered",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunRegexpFuncChecked(t, step, requireSignalsFlagRE, func(match string) string {
					if match == "-require-signals=metrics,traces,logs" {
						return "-require-signals=traces,logs,metrics"
					}
					return "-require-signals=metrics,traces,logs"
				})
			}),
		},
		{
			name: "benchstat_explicit_stdout_fd_redirect",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceBenchstatCSVRedirectChecked(t, step, "toggle", "")
			}),
		},
		{
			name: "unrelated_set_and_shopt_commands",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"set -euo pipefail\n",
					"set -euo pipefail\nset -euo pipefail; echo +e\nshopt -u -o histexpand; set -o pipefail\n",
				)
			}),
		},
		{
			name: "gate_inline_comment_exit_zero",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail # keep\necho ok # exit 0\n")
			}),
		},
		{
			name: "gate_comment_mentioning_benchgate_after_arith",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"go run ./tools/internal/benchgate \\",
					"# Invoke tools/internal/benchgate to enforce the routing-disabled budget.\ngo run ./tools/internal/benchgate \\",
				)
			}),
		},
		{
			name: "gate_exit_code_var_and_nonzero_exit",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(
					t,
					step,
					"set -euo pipefail\n",
					"set -euo pipefail\nexit_code=1\nif false; then exit 1; fi\n",
				)
			}),
		},
		{
			name: "gate_trailing_pipe_inline_comment_before_tee",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, ". | tee -a", ". | # stream to tee\n        tee -a")
			}),
		},
		{
			name: "gate_awk_exit_zero_and_heredoc_apostrophe",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nawk '{ exit 0 }' /dev/null\ncat <<'EOF' >/dev/null\ndon't open quote\nEOF\n")
			}),
		},
		{
			name: "gate_arith_shift_before_bench",
			build: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\n(( shift = 1 << 2 ))\n")
			}),
		},
	}
	for _, tc := range variants {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			wf := tc.build(t)
			if err := checkBenchFuzzRoutingBenchmarkGate(wf); err != nil {
				t.Fatalf("checkBenchFuzzRoutingBenchmarkGate rejected variant %q: %v", tc.name, err)
			}
		})
	}

	if err := checkBenchFuzzRoutingBenchmarkGate(":::invalid"); err == nil {
		t.Fatal("expected error for malformed YAML")
	}
}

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
