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
				endIdx, ok := findBalancedShellSubshellEnd(s, i+1)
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
			endIdx, ok := findBalancedShellSubshellEnd(s, i+1)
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
				endIdx, ok := findBalancedShellSubshellEnd(s, i+1)
				if !ok {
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
			endIdx, ok := findBalancedShellSubshellEnd(s, i+1)
			if !ok {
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

func shellLineOpenQuoteState(s string) (inSingle, inDouble bool) {
	_, inSingle, inDouble = scanBlankQuotedShellSpans(s, true)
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

// stripTrailingPipeInlineComment reports whether s ends with a trailing shell
// pipe/list operator ('|', '|&', '||', '&&'), optionally followed by an
// unquoted word-start '#' comment, and returns s with any such trailing
// comment removed while preserving quoted '#' characters before the operator.
func stripTrailingPipeInlineComment(s string) (string, bool) {
	if hasRawTrailingShellPipe(s) {
		return strings.TrimRight(s, " \t"), true
	}
	blanked := blankQuotedShellSpans(s)
	for i := 0; i < len(blanked); i++ {
		if blanked[i] == '#' && (i == 0 || isShellCommentWordStartBoundary(blanked[i-1])) {
			prefix := strings.TrimRight(s[:i], " \t")
			if hasRawTrailingShellPipe(prefix) {
				return prefix, true
			}
			return s, false
		}
	}
	return s, false
}

func hasRawTrailingShellPipeOrComment(line string) bool {
	_, ok := stripTrailingPipeInlineComment(line)
	return ok || hasRawTrailingShellPipe(stripShellCommentOver(line))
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
			endIdx, ok = findBalancedShellSubshellEnd(s, i+1)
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

// blankAwkQuotedPrograms blanks balanced quoted arguments (single-quoted, or
// double-quoted without command substitutions) of awk/gawk/mawk/nawk simple
// commands so awk "exit" statements do not trigger hasShellExitZero, while
// keeping real shell "exit" commands outside awk, after '#', or in $(...).
func blankAwkQuotedPrograms(cmd string) string {
	out := []byte(cmd)
	visitBalancedShellCmdSubst(cmd, false, func(_, innerStart, end int) {
		if inner := cmd[innerStart:end]; strings.Contains(inner, "awk") {
			copy(out[innerStart:end], blankAwkQuotedPrograms(inner))
		}
	})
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
			if ws == i || (i < len(seg) && !isShellCommentWordStartBoundary(seg[i])) {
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
					endIdx, ok := findBalancedShellSubshellEnd(seg, i+1)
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
	if strings.Contains(cmd, "awk") {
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
	kind              byte // '{' or '('
	hasBench, negated bool
}

type benchShellCaseFrame struct {
	state            byte // 'W' waiting for subject+'in', 'P' pattern, 'B' body
	depth, afterCase int
	atPatternStart   bool
}

// benchShellGroupTracker tracks multi-line '{ ... }' brace groups and
// '( ... )' subshells across statements in checkRunBenchStepPipefail so
// trailing '||', '&&', '&', or leading '!' on an enclosing group is rejected.
type benchShellGroupTracker struct {
	groups        []benchShellGroupFrame
	cases         []benchShellCaseFrame
	ignoredParens int
}

func (tr *benchShellGroupTracker) processStatement(cmd, denyView string, benchPos int) error {
	blanked := blankQuotedShellSpans(denyView)
	expectingCmd, pendingBang, markedBench := true, false, benchPos < 0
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
	markBench := func(pos int) {
		if !markedBench && pos >= benchPos {
			for k := range tr.groups {
				tr.groups[k].hasBench = true
			}
			markedBench = true
		}
	}
	closeGroup := func(kind byte, closeIdx int) error {
		n := len(tr.groups)
		if n == 0 || tr.groups[n-1].kind != kind {
			return nil
		}
		g := tr.groups[n-1]
		tr.groups, expectingCmd, pendingBang = tr.groups[:n-1], false, false
		if !g.hasBench {
			return nil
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
		return nil
	}
	for i := 0; i < len(blanked); i++ {
		markBench(i)
		switch blanked[i] {
		case ' ', '\t', '\r', '<', '>':
		case '#':
			if (i == 0 || isShellCommentWordStartBoundary(blanked[i-1])) && !strings.Contains(blanked[:i], "[") {
				if nl := strings.IndexByte(blanked[i:], '\n'); nl >= 0 {
					i += nl - 1
				} else {
					i = len(blanked)
				}
			}
		case '\n':
			popW()
			if top := topCase(); top == nil || top.state != 'P' {
				expectingCmd, pendingBang = true, false
			}
		case ';':
			popW()
			if top := topCase(); top != nil && top.state == 'B' && i+1 < len(blanked) && (blanked[i+1] == ';' || blanked[i+1] == '&') {
				top.state, top.atPatternStart, expectingCmd, pendingBang = 'P', true, false, false
				if i++; i+1 < len(blanked) && blanked[i] == ';' && blanked[i+1] == '&' {
					i++
				}
				continue
			}
			expectingCmd, pendingBang = true, false
		case '|', '&':
			if sep, skip := isShellListOrPipeSep(blanked, i); sep {
				i += skip
				popW()
				if top := topCase(); top == nil || top.state != 'P' {
					expectingCmd, pendingBang = true, false
				}
			}
		case '(':
			if top := topCase(); top != nil && top.state == 'P' {
				top.atPatternStart = false
			} else if expectingCmd {
				if i+1 < len(blanked) && blanked[i+1] == '(' {
					if endIdx, ok := matchBalancedShellArithEnd(blanked, i); ok {
						i, expectingCmd, pendingBang = endIdx, false, false
						continue
					}
				}
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '(', negated: pendingBang})
				expectingCmd, pendingBang = true, false
			} else {
				tr.ignoredParens++
			}
		case ')':
			popW()
			if top := topCase(); top != nil && top.state == 'P' {
				top.state, top.atPatternStart, expectingCmd, pendingBang = 'B', false, true, false
			} else if tr.ignoredParens > 0 {
				tr.ignoredParens--
				if i > 0 && blanked[i-1] == '(' {
					expectingCmd, pendingBang = true, false
				}
			} else if err := closeGroup('(', i); err != nil {
				return err
			}
		default:
			ws := i
			for i < len(blanked) && !isShellCommentWordStartBoundary(blanked[i]) && blanked[i] != '\r' {
				i++
			}
			w, endIdx := blanked[ws:i], i-1
			i = endIdx
			if top := topCase(); top != nil {
				switch {
				case top.state == 'W' && top.afterCase == 0:
					top.afterCase, expectingCmd, pendingBang = 1, false, false
					continue
				case top.state == 'W' && top.afterCase == 1 && w == "in":
					top.state, top.atPatternStart, expectingCmd, pendingBang = 'P', true, false, false
					continue
				case top.state == 'W':
					tr.cases = tr.cases[:len(tr.cases)-1]
				case top.state == 'P':
					if w == "esac" && top.atPatternStart {
						tr.cases = tr.cases[:len(tr.cases)-1]
					} else {
						top.atPatternStart = false
					}
					expectingCmd, pendingBang = false, false
					continue
				case top.state == 'B' && w == "esac" && expectingCmd:
					tr.cases = tr.cases[:len(tr.cases)-1]
					expectingCmd, pendingBang = false, false
					continue
				}
			}
			if !expectingCmd {
				continue
			}
			switch w {
			case "{":
				tr.groups = append(tr.groups, benchShellGroupFrame{kind: '{', negated: pendingBang})
				expectingCmd, pendingBang = true, false
			case "}":
				if err := closeGroup('{', endIdx); err != nil {
					return err
				}
			case "!":
				pendingBang = !pendingBang
			case "case":
				tr.cases = append(tr.cases, benchShellCaseFrame{state: 'W', depth: len(tr.groups)})
				expectingCmd, pendingBang = false, false
			case "then", "do", "else", "elif", "if", "while", "until", "time", "coproc":
				expectingCmd, pendingBang = true, false
			default:
				expectingCmd, pendingBang = false, false
			}
		}
	}
	markBench(len(blanked))
	return nil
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
	cmds, unsafeFrom := benchFuzzLogicalShellCommandsWithUnsafe(step.Run)
	// Require pipefail to be enabled as the first top-level statement so it
	// cannot be buried inside a PR-only if branch, function, or heredoc.
	pipefailActive := len(cmds) > 0 && unsafeFrom != 0 && isActiveSetPipefailCommand(cmds[0])
	sawBenchWrite := false
	inCondTest := false
	nestedShellWrapper := false
	stripComments := true
	var groups benchShellGroupTracker
	for i, cmd := range cmds {
		if unsafeFrom >= 0 && i >= unsafeFrom {
			stripComments = false
		}
		denyView, allowView, nextStrip := benchFuzzShellCommandViews(cmd, stripComments)
		stripComments = nextStrip
		if hasShellExitZero(denyView) {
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
	keepBody  bool
}

// blankShellArithmeticSpans masks balanced "((...))" arithmetic commands with
// spaces (preserving word-start boundaries before glued '#') and "$[...]"
// expansions with 'x' (inside a word) so arithmetic '<<' shifts are not parsed
// as heredocs.
func blankShellArithmeticSpans(blanked string) string {
	bb := []byte(blanked)
	for k := 0; k+1 < len(bb); k++ {
		end, ok := 0, false
		switch {
		case bb[k] == '(' && bb[k+1] == '(':
			end, ok = matchBalancedShellArithEnd(blanked, k)
		case bb[k] == '$' && bb[k+1] == '[':
			end, ok = matchBalancedShellBracketArithEnd(blanked, k+1)
		}
		if ok {
			mask := byte('x') // "$[...]" sits inside a word: "x=$[1]#c" keeps '#'.
			if bb[k] == '(' {
				mask = ' ' // "((...))" is a whole command: '#' after "))" starts a comment.
			}
			for m := k; m <= end; m++ {
				bb[m] = mask
			}
			k = end
		}
	}
	return string(bb)
}

// parseShellHeredocDelimiters extracts unquoted '<<' / '<<-' heredoc
// delimiters from line (skipping '<<<' here-strings, quotes, expansions,
// '((...))' / '$[...]' arithmetic spans, and comments). Returns nil on an
// unclosed quote inside a delimiter so callers fail closed.
func parseShellHeredocDelimiters(line string, keepBody bool) []shellHeredocSpec {
	blanked := blankShellArithmeticSpans(blankQuotedShellSpans(line))
	var specs []shellHeredocSpec
	for i, atWord := 0, true; i < len(blanked); i++ {
		if blanked[i] == '#' && atWord {
			return specs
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
		for j < len(line) && !isShellCommentWordStartBoundary(line[j]) && line[j] != '#' {
			switch line[j] {
			case '\'':
				rel := strings.IndexByte(line[j+1:], '\'')
				if rel < 0 {
					return nil
				}
				delim.WriteString(line[j+1 : j+1+rel])
				j += rel + 2
			case '"':
				j++
				for ; j < len(line) && line[j] != '"'; j++ {
					if line[j] == '\\' && j+1 < len(line) {
						j++
					}
					delim.WriteByte(line[j])
				}
				if j >= len(line) {
					return nil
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
			specs = append(specs, shellHeredocSpec{delimiter: delim.String(), stripTabs: stripTabs, keepBody: keepBody})
		}
		i, atWord = j-1, false
	}
	return specs
}

func benchFuzzLogicalShellCommandsWithUnsafe(script string) ([]string, int) {
	rawLines := strings.Split(strings.ReplaceAll(script, "\r\n", "\n"), "\n")
	var (
		cmds            []string
		cur             strings.Builder
		ambigBS         string
		pendingHeredocs []shellHeredocSpec
		heredocScanned  int
		continuingPipe  bool
		inSingle        bool
		inDouble        bool
		unsafeComments  bool
	)
	unsafeFrom := -1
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
				pendingHeredocs = pendingHeredocs[1:]
				continue
			}
			if pendingHeredocs[0].keepBody {
				cmds = append(cmds, strings.TrimRight(rawLine, " \t"))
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
					cmds = append(cmds, strings.TrimRight(shadow+rawLine, " \t"))
					if !hasRawTrailingShellPipeOrComment(ambigBS) {
						ambigBS = ""
					}
				}
				cmds = append(cmds, trimmed)
				continue
			}
		}
		if ambigBS != "" {
			switch {
			case hasRawBackslashSuffix(rawLine):
				ambigBS += strings.TrimSuffix(rawLine, `\`)
			case strings.HasPrefix(trimmed, "#") && hasRawTrailingShellPipeOrComment(ambigBS):
				cmds = append(cmds, strings.TrimRight(ambigBS+rawLine, " \t"))
			default:
				joined := strings.TrimRight(ambigBS+rawLine, " \t")
				cmds = append(cmds, joined)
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
			sc = benchFuzzLineScan{
				codeEnd:      len(combined),
				trailingPipe: !inS && !inD && hasRawTrailingShellPipeOrComment(combined),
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
		}
		if !sc.inSingle && hasRawBackslashSuffix(rawLine) && !sc.hasComment {
			if (unsafeComments || sc.ambiguous) && strings.Contains(rawLine, "#") {
				markUnsafe()
				inSingle, inDouble = false, false
				if ambigBS == "" {
					ambigBS = strings.TrimSuffix(combined, `\`)
				}
				cmds = append(cmds, strings.TrimRight(combined, " \t"))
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
		if heredocScanned < len(combined) && strings.Contains(combined[heredocScanned:], "<<") {
			if specs := parseShellHeredocDelimiters(combined[heredocScanned:], benchCommandInvokesShell(combined)); len(specs) > 0 {
				pendingHeredocs = append(pendingHeredocs, specs...)
			}
		}
		if sc.trailingPipe {
			prefix := combined[:sc.codeEnd]
			if stripped, ok := stripTrailingPipeInlineComment(prefix); ok {
				prefix = stripped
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
		cmds = append(cmds, out)
		cur.Reset()
		heredocScanned = 0
	}
	if cur.Len() > 0 {
		cmds = append(cmds, strings.TrimLeft(cur.String(), " \t"))
	}
	return cmds, unsafeFrom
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

	cmds, unsafeFrom := benchFuzzLogicalShellCommandsWithUnsafe(gateStep.Run)
	var (
		hasStrictMode = len(cmds) > 0 && unsafeFrom != 0 && stripShellInlineComment(cmds[0]) == "set -euo pipefail"
		hasSixPasses  bool
		hasABBAOrder  bool
		hasBenchCmd   bool
		hasBenchstat  bool
		benchgateCmds []string
	)
	stripComments := true
	for i, cmd := range cmds {
		if unsafeFrom >= 0 && i >= unsafeFrom {
			stripComments = false
		}
		denyView, allowView, nextStrip := benchFuzzShellCommandViews(cmd, stripComments)
		stripComments = nextStrip
		if shellOrOpRE.MatchString(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not suppress errors with ||: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if hasShellExitZero(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not short-circuit with exit 0: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if shellDisablePipefailRE.MatchString(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not disable pipefail: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if shellDisableErrRE.MatchString(denyView) {
			return fmt.Errorf("%s jobs.bench %q must not disable errexit: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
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
		if len(cmds) != 3 || cmds[1] != "go test . | tee -a out" || cmds[2] != "echo after" {
			t.Fatalf("trailing pipe inline comment commands = %#v", cmds)
		}
		qCmds, _ := benchFuzzLogicalShellCommandsWithUnsafe("X=$(true)\necho \"a #b\" | # c\n  tee -a out\necho after\n")
		if len(qCmds) != 3 || qCmds[1] != `echo "a #b" | tee -a out` || qCmds[2] != "echo after" {
			t.Fatalf("quoted # before pipe comment commands = %#v", qCmds)
		}
		hCmds, _ := benchFuzzLogicalShellCommandsWithUnsafe("cat <<'EOF'\ndon't open quote\nEOF\necho ok\n")
		if len(hCmds) != 2 || hCmds[1] != "echo ok" {
			t.Fatalf("heredoc apostrophe commands = %#v", hCmds)
		}
		if specs := parseShellHeredocDelimiters("(( x = 1 ))#note <<EOF", false); len(specs) != 0 {
			t.Fatalf("'#' after '))' starts a comment; specs = %#v", specs)
		}
		if specs := parseShellHeredocDelimiters("x=$[1]#c <<EOF", false); len(specs) != 1 || specs[0].delimiter != "EOF" {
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
