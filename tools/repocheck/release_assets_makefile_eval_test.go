// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

type makeTemplateCall struct {
	name         string
	args         []string
	inEval       bool
	fromOneShell bool
	fromValue    bool
	isPattern    bool
}

type makeTemplateDef struct {
	rawLines              []string
	calls                 []makeTemplateCall
	singleEvalBodies      []string // `$(eval ...)` — runs on first/immediate expansion (e.g. `READY := $(enable_fast)`)
	doubleEvalBodies      []string // `$$(eval ...)` — runs only when already evaluated inside `$(eval ...)`
	dynamic               bool
	unresolvedDynamic     bool // true iff freeze/expansion left an unresolvable dynamic ref that rawLines cannot refute
	maybeUnresolvedDefine bool // true iff an earlier unresolved `define $(NAME)` may have overwritten this non-override def
	freezeOverflow        bool // true iff freezeImmediateTemplateDef exceeded maxFreezeStates
	override              bool // true iff `override` was set on ALL paths reaching this point
	partialOverride       bool // true iff `override` was set on SOME (but not all) conditional branches
}

func cloneMakeTemplateDefs(src map[string]makeTemplateDef) map[string]makeTemplateDef {
	out := make(map[string]makeTemplateDef, len(src))
	for k, v := range src {
		out[k] = makeTemplateDef{
			rawLines:              slices.Clone(v.rawLines),
			calls:                 slices.Clone(v.calls),
			singleEvalBodies:      slices.Clone(v.singleEvalBodies),
			doubleEvalBodies:      slices.Clone(v.doubleEvalBodies),
			dynamic:               v.dynamic,
			unresolvedDynamic:     v.unresolvedDynamic,
			maybeUnresolvedDefine: v.maybeUnresolvedDefine,
			freezeOverflow:        v.freezeOverflow,
			override:              v.override,
			partialOverride:       v.partialOverride,
		}
	}
	return out
}

func makeTemplateCallKey(c makeTemplateCall) string {
	var flags byte
	if c.inEval {
		flags |= 1
	}
	if c.fromOneShell {
		flags |= 2
	}
	if c.fromValue {
		flags |= 4
	}
	if c.isPattern {
		flags |= 8
	}
	return string([]byte{flags + '0', '\x00'}) + c.name + "\x00" + strings.Join(c.args, "\x00")
}

func makeVarAlwaysDefined(envs []makeVarEnv, name string) bool {
	if len(envs) == 0 {
		return false
	}
	for _, env := range envs {
		st, exists := env[name]
		if !exists || (st.cliCleared && st.val == "" && !st.unresolved) {
			return false
		}
	}
	return true
}

func makeVarAlwaysResolved(envs []makeVarEnv, name string) bool {
	if len(envs) == 0 {
		return false
	}
	for _, env := range envs {
		st, exists := env[name]
		if !exists || st.unresolved || (st.cliCleared && st.val == "" && !st.unresolved) {
			return false
		}
	}
	return true
}

func mergeMakeTemplateDef(dst *makeTemplateDef, src makeTemplateDef) {
	for _, l := range src.rawLines {
		if !slices.Contains(dst.rawLines, l) {
			dst.rawLines = append(dst.rawLines, l)
		}
	}
	if len(src.calls) > 0 {
		seenCalls := make(map[string]bool, len(dst.calls)+len(src.calls))
		for _, c := range dst.calls {
			seenCalls[makeTemplateCallKey(c)] = true
		}
		for _, c := range src.calls {
			k := makeTemplateCallKey(c)
			if !seenCalls[k] {
				seenCalls[k] = true
				dst.calls = append(dst.calls, c)
			}
		}
	}
	for _, eb := range src.singleEvalBodies {
		if !slices.Contains(dst.singleEvalBodies, eb) {
			dst.singleEvalBodies = append(dst.singleEvalBodies, eb)
		}
	}
	for _, eb := range src.doubleEvalBodies {
		if !slices.Contains(dst.doubleEvalBodies, eb) {
			dst.doubleEvalBodies = append(dst.doubleEvalBodies, eb)
		}
	}
	dst.dynamic = dst.dynamic || src.dynamic
	dst.unresolvedDynamic = dst.unresolvedDynamic || src.unresolvedDynamic
	dst.maybeUnresolvedDefine = dst.maybeUnresolvedDefine || src.maybeUnresolvedDefine
	dst.freezeOverflow = dst.freezeOverflow || src.freezeOverflow
}

type makeTemplateDefCondFrame struct {
	entryDefs     map[string]makeTemplateDef
	completedDefs []map[string]makeTemplateDef
	sawPlainElse  bool
}

type makeTemplateDefCondStack []makeTemplateDefCondFrame

func (s *makeTemplateDefCondStack) handleCondLine(trimmedLine string, defs *map[string]makeTemplateDef) bool {
	cond := classifyMakefileConditionalLine(trimmedLine)
	if cond == makeCondNone {
		return false
	}
	switch cond {
	case makeCondOpen:
		*s = append(*s, makeTemplateDefCondFrame{
			entryDefs: cloneMakeTemplateDefs(*defs),
		})
	case makeCondElse:
		if len(*s) == 0 {
			return true
		}
		frame := &(*s)[len(*s)-1]
		frame.completedDefs = append(frame.completedDefs, cloneMakeTemplateDefs(*defs))
		if isPlainMakeElse(trimmedLine) {
			frame.sawPlainElse = true
		}
		*defs = cloneMakeTemplateDefs(frame.entryDefs)
	case makeCondClose:
		if len(*s) == 0 {
			return true
		}
		frame := (*s)[len(*s)-1]
		*s = (*s)[:len(*s)-1]
		branches := make([]map[string]makeTemplateDef, 0, len(frame.completedDefs)+2)
		branches = append(branches, frame.completedDefs...)
		branches = append(branches, *defs)
		if !frame.sawPlainElse {
			branches = append(branches, frame.entryDefs)
		}
		allNames := map[string]bool{}
		for _, br := range branches {
			for k := range br {
				allNames[k] = true
			}
		}
		merged := make(map[string]makeTemplateDef, len(allNames))
		for name := range allNames {
			var acc makeTemplateDef
			allOv := true
			anyOv := false
			for _, br := range branches {
				d, ok := br[name]
				if !ok {
					allOv = false
					continue
				}
				mergeMakeTemplateDef(&acc, d)
				if d.override {
					anyOv = true
				} else {
					allOv = false
					if d.partialOverride {
						anyOv = true
					}
				}
			}
			acc.override = allOv
			acc.partialOverride = anyOv && !allOv
			merged[name] = acc
		}
		*defs = merged
	case makeCondNone:
	}
	return true
}

// makefileUnconditionalPhonyTargets returns concrete target names declared as
// `.PHONY` unconditionally across all conditional branches (including multiple
// `.PHONY:` rules, line continuations, and CLI-immune variable expansions such
// as `override PHONY_TARGETS := collector-check`). Per GNU Make §4.6, GNU Make
// skips implicit `%` pattern-rule search for `.PHONY` targets, while targets
// declared `.PHONY` only inside a partial `ifeq` branch stay non-phony on the
// sibling branch and remain checked.
func makefileUnconditionalPhonyTargets(logicalLines []string) map[string]bool {
	vt := newMakeVarTracker()
	type phonyCondFrame struct {
		entryPhony     map[string]bool
		completedPhony []map[string]bool
		sawPlainElse   bool
	}
	var condStack []phonyCondFrame
	curPhony := map[string]bool{}
	defineDepth := 0

	for _, line := range logicalLines {
		trimmed := strings.TrimSpace(line)
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
			} else if isMakeEndefLine(line) {
				defineDepth--
			}
			continue
		}
		if cond := classifyMakefileConditionalLine(trimmed); cond != makeCondNone {
			vt.handleCondLine(trimmed)
			switch cond {
			case makeCondOpen:
				condStack = append(condStack, phonyCondFrame{entryPhony: maps.Clone(curPhony)})
			case makeCondElse:
				if len(condStack) > 0 {
					frame := &condStack[len(condStack)-1]
					frame.completedPhony = append(frame.completedPhony, maps.Clone(curPhony))
					if isPlainMakeElse(trimmed) {
						frame.sawPlainElse = true
					}
					curPhony = maps.Clone(frame.entryPhony)
				}
			case makeCondClose:
				if len(condStack) > 0 {
					frame := condStack[len(condStack)-1]
					condStack = condStack[:len(condStack)-1]
					branches := make([]map[string]bool, 0, len(frame.completedPhony)+2)
					branches = append(branches, frame.completedPhony...)
					branches = append(branches, curPhony)
					if !frame.sawPlainElse {
						branches = append(branches, frame.entryPhony)
					}
					nextPhony := map[string]bool{}
					for tgt := range branches[0] {
						inAll := true
						for _, br := range branches[1:] {
							if !br[tgt] {
								inAll = false
								break
							}
						}
						if inAll {
							nextPhony[tgt] = true
						}
					}
					curPhony = nextPhony
				}
			case makeCondNone:
			}
			continue
		}
		if _, _, _, ok := vt.handleDefineHeader(line); ok {
			defineDepth = 1
			continue
		}
		if vt.handleUndefine(line) {
			continue
		}
		if vt.handleGlobalVarAssign(line) {
			continue
		}
		addPhonyPrereqs := func(rawPrereqs []string) {
			for _, rawPr := range rawPrereqs {
				if rawPr == "|" {
					continue
				}
				if !strings.Contains(rawPr, "$") {
					if !strings.Contains(rawPr, "%") {
						curPhony[normalizeMakeTargetName(rawPr)] = true
					}
					continue
				}
				// Require the `.PHONY` prerequisite expansion to be immune to
				// command-line override and consistent across all active envs.
				var common map[string]bool
				immune := len(vt.envs) > 0 && !vt.overflow
				for _, env := range vt.envs {
					cliPr := makeCommandLineOverridablePattern(rawPr, env)
					if hasUnescapedMakeVarRef(cliPr) {
						immune = false
						break
					}
					expPr, u, ov := expandMakeVarsChecked(rawPr, env, 0, false)
					if u || ov {
						immune = false
						break
					}
					envSet := map[string]bool{}
					for _, tok := range strings.Fields(expPr) {
						if tok != "|" && !strings.Contains(tok, "%") && !strings.Contains(tok, "$") {
							envSet[normalizeMakeTargetName(tok)] = true
						}
					}
					if common == nil {
						common = envSet
					} else {
						for k := range common {
							if !envSet[k] {
								delete(common, k)
							}
						}
					}
				}
				if immune {
					for tgt := range common {
						curPhony[tgt] = true
					}
				}
			}
		}
		rawTargets, rawPrereqs, ok := parseMakefileRulePrereqs(line)
		if ok && slices.Contains(rawTargets, ".PHONY") {
			addPhonyPrereqs(rawPrereqs)
			continue
		}
		// Also honor unconditional direct top-level `$(eval .PHONY: ...)`
		// declarations and always-executed CLI-immune wrappers (`$(strip ...)`,
		// truthy `override` `$(if ...)`, `$(and ...)`, `$(or ...)`), while
		// refusing to credit `.PHONY` inside falsy or CLI-overridable wrappers.
		if strings.Contains(trimmed, "eval") && strings.Contains(trimmed, ".PHONY") {
			for _, eb := range extractUnconditionalMakeEvalBodies(trimmed, vt.envs, vt.overflow, 0) {
				for _, ebLine := range strings.Split(eb, "\n") {
					if ebTgts, ebPrereqs, ebOK := parseMakefileRulePrereqs(ebLine); ebOK && slices.Contains(ebTgts, ".PHONY") {
						addPhonyPrereqs(ebPrereqs)
					}
				}
			}
		}
	}
	return curPhony
}

// extractUnconditionalMakeEvalBodies extracts bodies of `$(eval ...)` /
// `${eval ...}` expressions on line that are guaranteed to execute unconditionally
// across envs (direct top-level `$(eval ...)`, `$(strip ...)`, and CLI-immune
// always-taken branches of `$(if ...)`, `$(and ...)`, `$(or ...)`).
func extractUnconditionalMakeEvalBodies(line string, envs []makeVarEnv, globalOverflow bool, depth int) []string {
	if depth > 8 || !strings.Contains(line, "eval") {
		return nil
	}
	var out []string
	for i := 0; i < len(line); i++ {
		if line[i] != '$' || i+1 >= len(line) {
			continue
		}
		next := line[i+1]
		if next == '$' {
			i++
			continue
		}
		if next != '(' && next != '{' {
			continue
		}
		closeCh := byte(')')
		if next == '{' {
			closeCh = '}'
		}
		nest := 1
		j := i + 2
		for j < len(line) && nest > 0 {
			if line[j] == next {
				nest++
			} else if line[j] == closeCh {
				nest--
				if nest == 0 {
					break
				}
			}
			j++
		}
		if nest != 0 {
			break
		}
		inner := strings.TrimSpace(line[i+2 : j])
		head := makeExprHeadToken(inner)
		if len(head) < len(inner) && (inner[len(head)] == ' ' || inner[len(head)] == '\t') {
			rest := strings.TrimLeft(inner[len(head):], " \t")
			switch head {
			case "eval":
				if rest != "" {
					out = append(out, rest)
				}
			case "strip":
				out = append(out, extractUnconditionalMakeEvalBodies(rest, envs, globalOverflow, depth+1)...)
			case "if":
				parts := splitMakeTopLevelCommas(rest)
				if len(parts) >= 2 {
					out = append(out, extractUnconditionalMakeEvalBodies(parts[0], envs, globalOverflow, depth+1)...)
					canBeTruthy, canBeEmpty := evalMakeCondTruthiness(parts[0], envs, globalOverflow)
					switch {
					case canBeTruthy && !canBeEmpty:
						out = append(out, extractUnconditionalMakeEvalBodies(parts[1], envs, globalOverflow, depth+1)...)
					case !canBeTruthy && canBeEmpty && len(parts) >= 3:
						out = append(out, extractUnconditionalMakeEvalBodies(parts[2], envs, globalOverflow, depth+1)...)
					}
				}
			case "and":
				for _, p := range splitMakeTopLevelCommas(rest) {
					out = append(out, extractUnconditionalMakeEvalBodies(p, envs, globalOverflow, depth+1)...)
					canBeTruthy, canBeEmpty := evalMakeCondTruthiness(p, envs, globalOverflow)
					if !canBeTruthy || canBeEmpty {
						break
					}
				}
			case "or":
				for _, p := range splitMakeTopLevelCommas(rest) {
					out = append(out, extractUnconditionalMakeEvalBodies(p, envs, globalOverflow, depth+1)...)
					canBeTruthy, canBeEmpty := evalMakeCondTruthiness(p, envs, globalOverflow)
					if canBeTruthy || !canBeEmpty {
						break
					}
				}
			}
		}
		i = j
	}
	return out
}

// evalMakeCondTruthiness reports whether a GNU Make condition expression expr
// (for `$(if ...)`, `$(and ...)`, `$(or ...)`) can evaluate to non-empty
// (`canBeTruthy`) and/or empty (`canBeEmpty`) across envs while respecting
// command-line overridability of non-`override` variables. Per GNU Make §8.4,
// leading/trailing whitespace is stripped ONLY from the unexpanded condition
// text; a variable that expands to whitespace (e.g. `SPACE := $(EMPTY) $(EMPTY)`)
// is non-empty (truthy).
func evalMakeCondTruthiness(expr string, envs []makeVarEnv, globalOverflow bool) (canBeTruthy, canBeEmpty bool) {
	trimmed := strings.TrimSpace(expr)
	if !strings.Contains(trimmed, "$") {
		if trimmed != "" {
			return true, false
		}
		return false, true
	}
	if globalOverflow || len(envs) == 0 {
		return true, true
	}
	for _, env := range envs {
		if hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(trimmed, env)) {
			return true, true
		}
		exp, u, ov := expandMakeVarsChecked(trimmed, env, 0, false)
		if u || ov {
			return true, true
		}
		if exp != "" {
			canBeTruthy = true
		} else {
			canBeEmpty = true
		}
	}
	return canBeTruthy, canBeEmpty
}

// substituteSingleDollarMakeCallArgs substitutes single-dollar positional
// `$(1)`..`$(9)` / `${1}`..`${9}` / `$1`..`$9` parameters with callArgs while
// leaving `$$` sequences untouched (so `$$(1)` or `$$(LATE)` is preserved for
// the caller's single-pass `$$` -> `$` unescaping).
func substituteSingleDollarMakeCallArgs(s string, callArgs []string) string {
	if len(callArgs) == 0 || !strings.Contains(s, "$") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		next := s[i+1]
		if next == '$' {
			b.WriteString("$$")
			i++
			continue
		}
		if next == '(' || next == '{' {
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			end := strings.IndexByte(s[i+2:], closeCh)
			if end > 0 {
				key := strings.TrimSpace(s[i+2 : i+2+end])
				if idx, err := strconv.Atoi(key); err == nil && idx >= 1 && idx <= len(callArgs) {
					b.WriteString(strings.TrimSpace(callArgs[idx-1]))
					i += 2 + end
					continue
				}
			}
		} else if next >= '1' && next <= '9' {
			idx := int(next - '0')
			if idx <= len(callArgs) {
				b.WriteString(strings.TrimSpace(callArgs[idx-1]))
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// substituteSingleDollarNamedMakeVar replaces single-dollar references to
// varName (`$(varName)`, `${varName}`, or `$x` when len(varName)==1) in s with
// val while leaving `$$` sequences untouched.
func substituteSingleDollarNamedMakeVar(s, varName, val string) string {
	if varName == "" || !strings.Contains(s, "$") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		next := s[i+1]
		if next == '$' {
			b.WriteString("$$")
			i++
			continue
		}
		if next == '(' || next == '{' {
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			end := strings.IndexByte(s[i+2:], closeCh)
			if end > 0 && strings.TrimSpace(s[i+2:i+2+end]) == varName {
				b.WriteString(val)
				i += 2 + end
				continue
			}
		} else if len(varName) == 1 && next == varName[0] {
			b.WriteString(val)
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// makeSubst implements GNU Make §8.2 `$(subst from,to,text)`: when from is
// empty, GNU Make appends to once at the end of text rather than inserting
// between every byte like strings.ReplaceAll.
func makeSubst(from, to, text string) string {
	if from == "" {
		return text + to
	}
	return strings.ReplaceAll(text, from, to)
}

// evalMakeBuiltinCall evaluates GNU Make §8.6 built-in function invocations
// through `$(call func,arg1,arg2,...)` (e.g. `$(call addprefix,te,st)` -> `test`,
// `$(call filter,test%,test lint)` -> `test`, `$(call subst,foo,test,foo)` -> `test`).
// Per GNU Make's function table, `call` has `expand_args=1` (it expands all
// arguments once before dispatching to the built-in):
//   - For `expand_args=1` built-ins (`subst`, `strip`, `addprefix`, `addsuffix`,
//     `filter`, `filter-out`, `patsubst`), GNU Make passes the already-expanded
//     arguments directly with NO second expansion pass and NO comma re-splitting
//     (so `$$(LATE)` stays `$(LATE)` for later eval, and an expanded comma in
//     `a$(COMMA)b` stays part of the single argument).
//   - For `expand_args=0` built-ins (`if`, `and`, `or`), GNU Make strips
//     leading/trailing whitespace on the post-`call` condition and performs a
//     second expansion pass (`$(call if,$(SPACE),T,F)` trims post-`call` `" "`
//     to empty -> F, while `$(call if,$$(SPACE),T,F)` passes `"$(SPACE)"` ->
//     expands to `" "` -> T). When checkCLI is true, any re-expanded argument
//     referencing a command-line-overridable variable fails closed (`"", false`)
//     so callers emit `$(__FROZEN_CLI__)`.
func evalMakeBuiltinCall(callee string, rawArgs []string, env makeVarEnv, checkCLI bool, depth int) (string, bool) {
	if depth > 12 {
		return "", false
	}
	expandBuiltinArg := func(raw string) (string, bool) {
		if checkCLI && strings.Contains(raw, "$") {
			if env == nil || hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(raw, env)) {
				return "", false
			}
		}
		v, u, ov := expandMakeVarsChecked(raw, env, depth+1, false)
		if u || ov {
			return "", false
		}
		return v, true
	}
	switch callee {
	case "strip":
		if len(rawArgs) < 1 {
			return "", false
		}
		return strings.Join(strings.Fields(rawArgs[0]), " "), true
	case "addprefix", "addsuffix":
		if len(rawArgs) < 2 {
			return "", false
		}
		affix := rawArgs[0]
		words := strings.Fields(rawArgs[1])
		out := make([]string, len(words))
		for idx, w := range words {
			if callee == "addprefix" {
				out[idx] = affix + w
			} else {
				out[idx] = w + affix
			}
		}
		return strings.Join(out, " "), true
	case "firstword", "lastword":
		if len(rawArgs) < 1 {
			return "", false
		}
		return evalMakeFirstOrLastWord(rawArgs[0], callee == "firstword"), true
	case "sort":
		if len(rawArgs) < 1 {
			return "", false
		}
		return evalMakeSortWords(rawArgs[0]), true
	case "dir":
		if len(rawArgs) < 1 {
			return "", false
		}
		return evalMakeDirWords(rawArgs[0]), true
	case "notdir":
		if len(rawArgs) < 1 {
			return "", false
		}
		return evalMakeNotdirWords(rawArgs[0]), true
	case "basename":
		if len(rawArgs) < 1 {
			return "", false
		}
		return evalMakeBasenameWords(rawArgs[0]), true
	case "suffix":
		if len(rawArgs) < 1 {
			return "", false
		}
		return evalMakeSuffixWords(rawArgs[0]), true
	case "filter", "filter-out":
		if len(rawArgs) < 2 {
			return "", false
		}
		pats := strings.Fields(rawArgs[0])
		var out []string
		for _, w := range strings.Fields(rawArgs[1]) {
			matched := false
			for _, p := range pats {
				if makeWordPatternMatches(p, w) {
					matched = true
					break
				}
			}
			if (callee == "filter" && matched) || (callee == "filter-out" && !matched) {
				out = append(out, w)
			}
		}
		return strings.Join(out, " "), true
	case "patsubst":
		if len(rawArgs) < 3 {
			return "", false
		}
		pat, repl := rawArgs[0], rawArgs[1]
		words := strings.Fields(rawArgs[2])
		out := make([]string, len(words))
		for idx, w := range words {
			out[idx], _ = makeWordPatternReplace(pat, repl, w)
		}
		return strings.Join(out, " "), true
	case "subst":
		if len(rawArgs) < 3 {
			return "", false
		}
		return makeSubst(rawArgs[0], rawArgs[1], rawArgs[2]), true
	case "if":
		if len(rawArgs) < 2 {
			return "", false
		}
		c, okc := expandBuiltinArg(strings.TrimSpace(rawArgs[0]))
		if !okc {
			return "", false
		}
		if c != "" {
			return expandBuiltinArg(rawArgs[1])
		}
		if len(rawArgs) >= 3 {
			return expandBuiltinArg(rawArgs[2])
		}
		return "", true
	case "and":
		last := ""
		for _, a := range rawArgs {
			v, okv := expandBuiltinArg(strings.TrimSpace(a))
			if !okv {
				return "", false
			}
			if v == "" {
				return "", true
			}
			last = v
		}
		return last, true
	case "or":
		for _, a := range rawArgs {
			v, okv := expandBuiltinArg(strings.TrimSpace(a))
			if !okv {
				return "", false
			}
			if v != "" {
				return v, true
			}
		}
		return "", true
	default:
		return "", false
	}
}

// evalMakeBuiltinCallCandidates evaluates a `$(call builtin,args...)`
// invocation against already-expanded `call` arguments (`rawArgs`), returning
// all reachable candidate expansions without widening the entire call to
// `$(__FROZEN_CLI__)` when a conditional guard is unknown/CLI-overridable but
// all reachable branch payloads are concrete (e.g. `$(call if,$(UNDEF),fmt-check,fmt-apply)`
// yields `["fmt-check", "fmt-apply"]` rather than `["$(__FROZEN_CLI__)"]`).
func evalMakeBuiltinCallCandidates(callee string, rawArgs []string, env makeVarEnv, checkCLI bool, depth int) ([]string, bool) {
	const frozenCLIPlaceholder = "$(__FROZEN_CLI__)"
	if depth > 12 {
		return nil, false
	}
	addUnique := func(dst []string, v string) []string {
		if !slices.Contains(dst, v) {
			dst = append(dst, v)
		}
		return dst
	}
	evalCondTruthiness := func(raw string) (canBeTruthy, canBeEmpty bool) {
		trimmed := strings.TrimSpace(raw)
		if strings.Contains(trimmed, frozenCLIPlaceholder) {
			return true, true
		}
		if checkCLI && strings.Contains(trimmed, "$") {
			if env == nil || hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(trimmed, env)) {
				return true, true
			}
		}
		v, u, ov := expandMakeVarsChecked(trimmed, env, depth+1, false)
		if u || ov {
			return true, true
		}
		if v != "" {
			return true, false
		}
		return false, true
	}
	evalBranchValue := func(raw string) string {
		if strings.Contains(raw, frozenCLIPlaceholder) {
			if checkCLI {
				return frozenCLIPlaceholder
			}
			return raw
		}
		if checkCLI && strings.Contains(raw, "$") {
			if env == nil || hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(raw, env)) {
				return frozenCLIPlaceholder
			}
		}
		v, u, ov := expandMakeVarsChecked(raw, env, depth+1, false)
		if u || ov {
			if checkCLI {
				return frozenCLIPlaceholder
			}
			return ""
		}
		return v
	}
	switch callee {
	case "if":
		if len(rawArgs) < 2 {
			return nil, false
		}
		canBeTruthy, canBeEmpty := evalCondTruthiness(rawArgs[0])
		var out []string
		if canBeTruthy {
			out = addUnique(out, evalBranchValue(rawArgs[1]))
		}
		if canBeEmpty {
			if len(rawArgs) >= 3 {
				out = addUnique(out, evalBranchValue(rawArgs[2]))
			} else {
				out = addUnique(out, "")
			}
		}
		return out, true
	case "and":
		if len(rawArgs) == 0 {
			return []string{""}, true
		}
		canBeEmptyResult := false
		for idx := 0; idx < len(rawArgs)-1; idx++ {
			canBeTruthy, canBeEmpty := evalCondTruthiness(rawArgs[idx])
			if !canBeTruthy {
				return []string{""}, true
			}
			if canBeEmpty {
				canBeEmptyResult = true
			}
		}
		var out []string
		if canBeEmptyResult {
			out = addUnique(out, "")
		}
		out = addUnique(out, evalBranchValue(rawArgs[len(rawArgs)-1]))
		return out, true
	case "or":
		var out []string
		for _, a := range rawArgs {
			trimmed := strings.TrimSpace(a)
			if strings.Contains(trimmed, frozenCLIPlaceholder) {
				if checkCLI {
					out = addUnique(out, frozenCLIPlaceholder)
				}
				return out, true
			}
			if checkCLI && strings.Contains(trimmed, "$") {
				if env == nil || hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(trimmed, env)) {
					out = addUnique(out, frozenCLIPlaceholder)
					return out, true
				}
			}
			v, u, ov := expandMakeVarsChecked(trimmed, env, depth+1, false)
			if u || ov {
				if checkCLI {
					out = addUnique(out, frozenCLIPlaceholder)
				}
				return out, true
			}
			if v != "" {
				out = addUnique(out, v)
				return out, true
			}
		}
		return []string{""}, true
	default:
		if checkCLI {
			for _, a := range rawArgs {
				if strings.Contains(a, frozenCLIPlaceholder) {
					return []string{frozenCLIPlaceholder}, true
				}
			}
		}
		if res, ok := evalMakeBuiltinCall(callee, rawArgs, env, checkCLI, depth); ok {
			return []string{res}, true
		}
		return nil, false
	}
}

func isKnownMakeBuiltinCallName(name string) bool {
	switch name {
	case "addprefix", "addsuffix", "filter", "filter-out", "patsubst", "strip",
		"subst", "if", "and", "or", "foreach", "call", "eval", "value", "shell",
		"wildcard", "dir", "notdir", "suffix", "basename", "join", "word",
		"wordlist", "words", "firstword", "lastword", "sort", "realpath",
		"abspath", "origin", "flavor", "error", "warning", "info":
		return true
	default:
		return false
	}
}

// substituteFrozenSingleDollarVars models one immediate GNU Make expansion pass
// (`:=`/`::=`/`:::=`) against a single freeze-time variable environment:
//   - `$$` unescapes once to `$` (preserving deferred `$$(LATE)` / `$$(eval ...)`).
//   - Single-dollar positional `$(1)`..`$(9)` substitute callArgs with one
//     immediate `$$` unescape pass.
//   - Single-dollar simple variable refs `$(VAR)` expand to their freeze-time
//     value in env (or `""` if undefined/empty, dropping stale late-bound refs;
//     or `$(__FROZEN_CLI__)` when useCLIPlaceholder is true and VAR is
//     CLI-overridable in env).
//   - `$(call ...)`, `$(value ...)`, and `$(eval ...)` are omitted because they
//     are resolved by freezeImmediateTemplateDef's queue/recordEvalSite.
//   - Other Make built-in functions preserve their arguments with callArgs
//     substituted and `$$` unescaped.
func substituteFrozenSingleDollarVarsMulti(line string, callArgs []string, env makeVarEnv, prevDefs map[string]makeTemplateDef, useCLIPlaceholder bool, depth int) []string {
	cands, _ := substituteFrozenSingleDollarVarsMultiWithOverflow(line, callArgs, env, prevDefs, useCLIPlaceholder, depth)
	return cands
}

func substituteFrozenSingleDollarVarsMultiWithOverflow(line string, callArgs []string, env makeVarEnv, prevDefs map[string]makeTemplateDef, useCLIPlaceholder bool, depth int) ([]string, bool) {
	if depth > 8 {
		return []string{strings.ReplaceAll(line, "$$", "$")}, true
	}
	const frozenCLIPlaceholder = "$(__FROZEN_CLI__)"
	trimmedWhole := strings.TrimSpace(line)
	bareSimpleRef := false
	if depth == 0 {
		if innerWhole, ok := unwrapSingleMakeVarExpr(trimmedWhole); ok {
			tiWhole := strings.TrimSpace(innerWhole)
			if tiWhole != "" && !strings.ContainsAny(tiWhole, " \t,:$") {
				bareSimpleRef = true
			}
		}
	}
	expandVarInFreezeEnv := func(name, rawTok string) ([]string, bool) {
		if name == "__FROZEN_CLI__" {
			return []string{rawTok}, false
		}
		if env == nil {
			if useCLIPlaceholder && !bareSimpleRef {
				return []string{frozenCLIPlaceholder}, false
			}
			return nil, false
		}
		st, exists := env[name]
		if !exists {
			if useCLIPlaceholder && !bareSimpleRef {
				return []string{frozenCLIPlaceholder}, false
			}
			return nil, false
		}
		if useCLIPlaceholder {
			if !bareSimpleRef {
				if cliPat := makeCommandLineOverridablePattern(rawTok, env); hasUnescapedMakeVarRef(cliPat) {
					return []string{frozenCLIPlaceholder}, false
				}
			}
			exp, u, ov := expandMakeVarsChecked(rawTok, env, 0, false)
			if !u && !ov {
				return []string{exp}, false
			}
			if !bareSimpleRef && st.unresolved {
				return []string{frozenCLIPlaceholder}, false
			}
			return nil, false
		}
		exp, u, ov := expandMakeVarsChecked(rawTok, env, 0, false)
		if !u && !ov {
			return []string{exp}, false
		}
		if defExp, defU, defOv := expandMakeVarsChecked(rawTok, env, 0, true); !defU && !defOv {
			return []string{defExp}, false
		}
		if prevDefs != nil && depth < 6 {
			if def, okDef := prevDefs[name]; okDef && !def.freezeOverflow && len(def.rawLines) > 0 {
				return expandMakeDefRawLinesMulti(def.rawLines, env, prevDefs, depth+1)
			}
		}
		return nil, false
	}
	cands := [][]byte{nil}
	overflowed := false
	candsStrings := func() []string {
		out := make([]string, len(cands))
		for idx := range cands {
			out[idx] = string(cands[idx])
		}
		return out
	}
	stickyOverflowResult := func(remIdx int) []string {
		if !useCLIPlaceholder {
			return candsStrings()
		}
		if depth > 0 {
			return []string{frozenCLIPlaceholder}
		}
		if remIdx < len(line) {
			rest := line[remIdx:]
			if colonIdx := findUnescapedMakeColon(rest); colonIdx >= 0 {
				return []string{frozenCLIPlaceholder + rest[colonIdx:]}
			}
		}
		if len(cands) > 0 {
			first := string(cands[0])
			if colonIdx := findUnescapedMakeColon(first); colonIdx >= 0 {
				end := colonIdx + 1
				for end < len(first) && (first[end] == ':' || first[end] == '=') {
					end++
				}
				return []string{first[:end] + " " + frozenCLIPlaceholder}
			}
		}
		return []string{frozenCLIPlaceholder}
	}
	appendStr := func(s string) {
		if s == "" || overflowed {
			return
		}
		for idx := range cands {
			cands[idx] = append(cands[idx], s...)
		}
	}
	appendChoices := func(choices []string) {
		if len(choices) == 0 || overflowed {
			return
		}
		if len(choices) == 1 {
			appendStr(choices[0])
			return
		}
		var next [][]byte
		seen := make(map[string]bool, min(len(cands)*len(choices), maxMakeCandidates))
		for _, base := range cands {
			for _, ch := range choices {
				buf := make([]byte, 0, len(base)+len(ch))
				buf = append(buf, base...)
				buf = append(buf, ch...)
				combined := string(buf)
				if !seen[combined] {
					if len(next) >= maxMakeCandidates {
						overflowed = true
						return
					}
					seen[combined] = true
					next = append(next, buf)
				}
			}
		}
		cands = next
	}
	var envSlice []makeVarEnv
	if env != nil {
		envSlice = []makeVarEnv{env}
	}
	for i := 0; i < len(line); i++ {
		if overflowed {
			return stickyOverflowResult(i), true
		}
		if line[i] != '$' {
			litStart := i
			for i < len(line) && line[i] != '$' {
				i++
			}
			appendStr(line[litStart:i])
			i--
			continue
		}
		if i+1 >= len(line) {
			appendStr("$")
			continue
		}
		next := line[i+1]
		if next == '$' {
			appendStr("$")
			i++
			continue
		}
		if next == '(' || next == '{' {
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(line) && nest > 0 {
				if line[j] == next {
					nest++
				} else if line[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest != 0 {
				appendStr(line[i:])
				break
			}
			inner := line[i+2 : j]
			trimmedInner := strings.TrimSpace(inner)
			if len(callArgs) > 0 {
				if idx, err := strconv.Atoi(trimmedInner); err == nil && idx >= 1 && idx <= len(callArgs) {
					appendStr(stripExpandedMakeCallsAndUnescapeDouble(strings.TrimSpace(callArgs[idx-1]), nil, depth+1))
					i = j
					continue
				}
			}
			head := makeExprHeadToken(trimmedInner)
			hasArgs := len(head) < len(trimmedInner) && (trimmedInner[len(head)] == ' ' || trimmedInner[len(head)] == '\t')
			switch {
			case !hasArgs && !strings.ContainsAny(trimmedInner, " \t,:$"):
				choices, ovDef := expandVarInFreezeEnv(trimmedInner, line[i:j+1])
				if ovDef {
					overflowed = true
					return stickyOverflowResult(j + 1), true
				}
				appendChoices(choices)
			case !hasArgs && !strings.ContainsAny(trimmedInner, " \t,:"):
				// Computed `$($(V))` inline inside a rule/assignment line (or
				// nested at depth > 0): resolve the inner var name against env
				// while leaving top-level standalone `$($(PROFILE)_FLAGS)` to
				// freezeImmediateTemplateDef's queue/dynamic scan.
				if !bareSimpleRef && (depth > 0 || trimmedWhole != line[i:j+1]) {
					rawName := strings.TrimSpace(substituteSingleDollarMakeCallArgs(trimmedInner, callArgs))
					switch {
					case env == nil:
						if useCLIPlaceholder {
							appendStr(frozenCLIPlaceholder)
						}
					case useCLIPlaceholder && hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(rawName, env)):
						appendStr(frozenCLIPlaceholder)
					default:
						expName, uN, ovN := expandMakeVarsChecked(rawName, env, depth+1, false)
						if uN || ovN {
							if useCLIPlaceholder {
								appendStr(frozenCLIPlaceholder)
							} else if defN, defU, defOv := expandMakeVarsChecked(rawName, env, depth+1, true); !defU && !defOv {
								expName = strings.TrimSpace(defN)
								if expName != "" && !strings.ContainsAny(expName, " \t,:$") {
									choices, ovDef := expandVarInFreezeEnv(expName, "$("+expName+")")
									if ovDef {
										overflowed = true
										return stickyOverflowResult(j + 1), true
									}
									appendChoices(choices)
								}
							}
						} else {
							expName = strings.TrimSpace(expName)
							if expName != "" && !strings.ContainsAny(expName, " \t,:$") {
								choices, ovDef := expandVarInFreezeEnv(expName, "$("+expName+")")
								if ovDef {
									overflowed = true
									return stickyOverflowResult(j + 1), true
								}
								appendChoices(choices)
							}
						}
					}
				}
			case hasArgs && head == "eval":
				// Already evaluated at freeze time.
			case hasArgs && head == "call":
				// Splice inline `$(call fn,args...)` (and nested `$(call ...)`
				// inside call arguments at depth > 0) back into the surrounding
				// line while leaving top-level standalone `$(call ...)` to
				// freezeImmediateTemplateDef's queue.
				if !bareSimpleRef && (depth > 0 || trimmedWhole != line[i:j+1]) {
					argRest := strings.TrimLeft(trimmedInner[len("call"):], " \t")
					parts := splitMakeTopLevelCommas(argRest)
					rawCallee := strings.TrimSpace(substituteSingleDollarMakeCallArgs(parts[0], callArgs))
					callee := rawCallee
					calleeOverridable := false
					if strings.Contains(callee, "$") && env != nil {
						if hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(callee, env)) {
							calleeOverridable = true
						}
						if expC, uC, ovC := expandMakeVarsChecked(callee, env, depth+1, false); !uC && !ovC {
							callee = strings.TrimSpace(expC)
						} else if defC, defU, defOv := expandMakeVarsChecked(callee, env, depth+1, true); !defU && !defOv {
							callee = strings.TrimSpace(defC)
							calleeOverridable = true
						} else {
							calleeOverridable = true
						}
					}
					if useCLIPlaceholder && (calleeOverridable || strings.Contains(callee, "$")) {
						appendStr(frozenCLIPlaceholder)
					} else if callee != "" && !strings.ContainsAny(callee, " \t,$") {
						argTuples := [][]string{{}}
						argTupleOverflow := false
						for _, p := range parts[1:] {
							pCands, pOv := substituteFrozenSingleDollarVarsMultiWithOverflow(p, callArgs, env, prevDefs, useCLIPlaceholder, depth+1)
							if pOv {
								argTupleOverflow = true
								break
							}
							if len(pCands) == 0 {
								pCands = []string{""}
							}
							var nextTuples [][]string
							for _, tup := range argTuples {
								for _, pc := range pCands {
									if len(nextTuples) >= maxMakeCandidates {
										argTupleOverflow = true
										break
									}
									nt := make([]string, len(tup)+1)
									copy(nt, tup)
									nt[len(tup)] = pc
									nextTuples = append(nextTuples, nt)
								}
								if argTupleOverflow {
									break
								}
							}
							if argTupleOverflow {
								break
							}
							argTuples = nextTuples
						}
						if argTupleOverflow {
							overflowed = true
							return stickyOverflowResult(j + 1), true
						}
						def, exists := makeTemplateDef{}, false
						if prevDefs != nil {
							def, exists = prevDefs[callee]
						}
						var callChoices []string
						callOverflow := false
						addCallChoice := func(v string) {
							if !slices.Contains(callChoices, v) {
								if len(callChoices) >= maxMakeCandidates {
									callOverflow = true
									return
								}
								callChoices = append(callChoices, v)
							}
						}
						switch {
						case isKnownMakeBuiltinCallName(callee):
							// Per GNU Make §8.6, `$(call builtin,args...)`
							// ALWAYS invokes the built-in function even when a
							// user variable of the same name exists.
							for _, cArgs := range argTuples {
								if resCands, ok := evalMakeBuiltinCallCandidates(callee, cArgs, env, useCLIPlaceholder, depth+1); ok {
									for _, rc := range resCands {
										addCallChoice(rc)
									}
								} else if useCLIPlaceholder {
									addCallChoice(frozenCLIPlaceholder)
								}
								if callOverflow {
									break
								}
							}
						case exists:
							if useCLIPlaceholder && !def.override && (env == nil || !env[callee].override) {
								addCallChoice(frozenCLIPlaceholder)
							} else if len(def.rawLines) > 0 {
								for _, cArgs := range argTuples {
									if len(def.rawLines) == 1 {
										scCands, scOv := substituteFrozenSingleDollarVarsMultiWithOverflow(def.rawLines[0], cArgs, env, prevDefs, useCLIPlaceholder, depth+1)
										if scOv {
											callOverflow = true
											break
										}
										for _, sc := range scCands {
											addCallChoice(sc)
										}
									} else {
										joined := []string{""}
										for lineIdx, rl := range def.rawLines {
											rlCands, rlOv := substituteFrozenSingleDollarVarsMultiWithOverflow(rl, cArgs, env, prevDefs, useCLIPlaceholder, depth+1)
											if rlOv {
												callOverflow = true
												break
											}
											if len(rlCands) == 0 {
												rlCands = []string{""}
											}
											var nextJoined []string
											for _, base := range joined {
												for _, rc := range rlCands {
													comb := rc
													if lineIdx > 0 {
														comb = base + "\n" + rc
													}
													if !slices.Contains(nextJoined, comb) {
														if len(nextJoined) >= maxMakeCandidates {
															callOverflow = true
															break
														}
														nextJoined = append(nextJoined, comb)
													}
												}
												if callOverflow {
													break
												}
											}
											if callOverflow {
												break
											}
											joined = nextJoined
										}
										if !callOverflow {
											for _, jc := range joined {
												addCallChoice(jc)
											}
										}
									}
									if callOverflow {
										break
									}
								}
							}
						default:
							// Undefined callee can be supplied via CLI
							// (`make unknown='$(1)' test`) unless explicitly
							// `override`-defined empty in env.
							isOverrideEmpty := env != nil && env[callee].override && env[callee].val == "" && !env[callee].unresolved
							if useCLIPlaceholder && !isOverrideEmpty {
								addCallChoice(frozenCLIPlaceholder)
							}
						}
						if callOverflow {
							overflowed = true
							return stickyOverflowResult(j + 1), true
						}
						appendChoices(callChoices)
						if overflowed {
							return stickyOverflowResult(j + 1), true
						}
					}
				}
			case hasArgs && (head == "if" || head == "and" || head == "or"):
				rest := strings.TrimLeft(trimmedInner[len(head):], " \t")
				parts := splitMakeTopLevelCommas(rest)
				switch head {
				case "if":
					if len(parts) >= 2 {
						cond := substituteSingleDollarMakeCallArgs(parts[0], callArgs)
						canBeTruthy, canBeEmpty := evalMakeCondTruthiness(cond, envSlice, env == nil)
						var branchChoices []string
						if canBeTruthy {
							bCands, bOv := substituteFrozenSingleDollarVarsMultiWithOverflow(parts[1], callArgs, env, prevDefs, useCLIPlaceholder, depth+1)
							if bOv {
								overflowed = true
								return stickyOverflowResult(j + 1), true
							}
							for _, v := range bCands {
								if !slices.Contains(branchChoices, v) {
									branchChoices = append(branchChoices, v)
								}
							}
						}
						if canBeEmpty {
							if len(parts) >= 3 {
								bCands, bOv := substituteFrozenSingleDollarVarsMultiWithOverflow(parts[2], callArgs, env, prevDefs, useCLIPlaceholder, depth+1)
								if bOv {
									overflowed = true
									return stickyOverflowResult(j + 1), true
								}
								for _, v := range bCands {
									if !slices.Contains(branchChoices, v) {
										branchChoices = append(branchChoices, v)
									}
								}
							} else if !slices.Contains(branchChoices, "") {
								branchChoices = append(branchChoices, "")
							}
						}
						appendChoices(branchChoices)
						if overflowed {
							return stickyOverflowResult(j + 1), true
						}
					}
				case "and":
					if len(parts) == 0 {
						appendStr("")
					} else {
						canShortEmpty := false
						shortAlwaysEmpty := false
						for idx := 0; idx < len(parts)-1; idx++ {
							cond := substituteSingleDollarMakeCallArgs(parts[idx], callArgs)
							canBeTruthy, canBeEmpty := evalMakeCondTruthiness(cond, envSlice, env == nil)
							if !canBeTruthy {
								shortAlwaysEmpty = true
								break
							}
							if canBeEmpty {
								canShortEmpty = true
							}
						}
						if shortAlwaysEmpty {
							appendStr("")
						} else {
							var branchChoices []string
							if canShortEmpty {
								branchChoices = append(branchChoices, "")
							}
							bCands, bOv := substituteFrozenSingleDollarVarsMultiWithOverflow(parts[len(parts)-1], callArgs, env, prevDefs, useCLIPlaceholder, depth+1)
							if bOv {
								overflowed = true
								return stickyOverflowResult(j + 1), true
							}
							for _, v := range bCands {
								if !slices.Contains(branchChoices, v) {
									branchChoices = append(branchChoices, v)
								}
							}
							appendChoices(branchChoices)
							if overflowed {
								return stickyOverflowResult(j + 1), true
							}
						}
					}
				case "or":
					var branchChoices []string
					for _, p := range parts {
						cond := substituteSingleDollarMakeCallArgs(p, callArgs)
						canBeTruthy, canBeEmpty := evalMakeCondTruthiness(cond, envSlice, env == nil)
						if canBeTruthy {
							bCands, bOv := substituteFrozenSingleDollarVarsMultiWithOverflow(p, callArgs, env, prevDefs, useCLIPlaceholder, depth+1)
							if bOv {
								overflowed = true
								return stickyOverflowResult(j + 1), true
							}
							for _, v := range bCands {
								if !slices.Contains(branchChoices, v) {
									branchChoices = append(branchChoices, v)
								}
							}
						}
						if !canBeEmpty {
							break
						}
					}
					if len(branchChoices) == 0 {
						branchChoices = []string{""}
					}
					appendChoices(branchChoices)
					if overflowed {
						return stickyOverflowResult(j + 1), true
					}
				}
			case hasArgs && head == "value":
				if !bareSimpleRef && (depth > 0 || trimmedWhole != line[i:j+1]) {
					rawVName := strings.TrimSpace(substituteSingleDollarMakeCallArgs(strings.TrimLeft(trimmedInner[len("value"):], " \t"), callArgs))
					vName := rawVName
					vNameOverridable := false
					if strings.Contains(vName, "$") && env != nil {
						if hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(vName, env)) {
							vNameOverridable = true
						}
						if expV, uV, ovV := expandMakeVarsChecked(vName, env, depth+1, false); !uV && !ovV {
							vName = strings.TrimSpace(expV)
						} else if defV, defU, defOv := expandMakeVarsChecked(vName, env, depth+1, true); !defU && !defOv {
							vName = strings.TrimSpace(defV)
							vNameOverridable = true
						} else {
							vNameOverridable = true
						}
					}
					if useCLIPlaceholder && (vNameOverridable || strings.Contains(vName, "$")) {
						appendStr(frozenCLIPlaceholder)
					} else if vName != "" && !strings.ContainsAny(vName, " \t,$") {
						var valLiteral string
						hasLiteral := false
						if env != nil {
							if st, ex := env[vName]; ex && !st.unresolved {
								valLiteral = st.val
								hasLiteral = true
							} else if prevDefs != nil {
								if def, okDef := prevDefs[vName]; okDef && len(def.rawLines) > 0 {
									valLiteral = strings.Join(def.rawLines, "\n")
									hasLiteral = true
								}
							}
						}
						if useCLIPlaceholder && env != nil {
							if _, ex := env[vName]; !ex || !env[vName].override {
								if hasLiteral && valLiteral != "" {
									appendChoices([]string{valLiteral, frozenCLIPlaceholder})
									if overflowed {
										return stickyOverflowResult(j + 1), true
									}
								} else {
									appendStr(frozenCLIPlaceholder)
								}
								i = j
								continue
							}
						}
						if hasLiteral {
							appendStr(valLiteral)
						}
					}
				}
			case hasArgs:
				substExpr := head + " " + substituteSingleDollarMakeCallArgs(strings.TrimLeft(trimmedInner[len(head):], " \t"), callArgs)
				if env != nil {
					if evalRes, evalOK := evalPureMakeWordFunc(substExpr, env, depth+1, false); evalOK {
						if useCLIPlaceholder && hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(line[i:j+1], env)) {
							placeholder := frozenCLIPlaceholder
							if head == "addprefix" || head == "addsuffix" {
								parts := splitMakeTopLevelCommas(strings.TrimLeft(substExpr[len(head):], " \t"))
								if len(parts) >= 2 && !hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(parts[0], env)) {
									if affix, uA, ovA := expandMakeVarsChecked(parts[0], env, depth+1, false); !uA && !ovA && affix != "" && !strings.ContainsAny(affix, ":= \t\n\r") {
										if head == "addprefix" {
											placeholder = affix + frozenCLIPlaceholder
										} else {
											placeholder = frozenCLIPlaceholder + affix
										}
									}
								}
							}
							if placeholder != frozenCLIPlaceholder {
								choices := []string{placeholder, ""}
								if evalRes != "" && !slices.Contains(choices, evalRes) {
									choices = append(choices, evalRes)
								}
								appendChoices(choices)
								if overflowed {
									return stickyOverflowResult(j + 1), true
								}
							} else {
								appendStr(placeholder)
							}
						} else {
							appendStr(evalRes)
						}
						i = j
						continue
					}
				}
				substArgs := strings.ReplaceAll(substituteSingleDollarMakeCallArgs(strings.TrimLeft(trimmedInner[len(head):], " \t"), callArgs), "$$", "$")
				appendStr("$" + string(next) + head + " " + substArgs + string(closeCh))
			default:
				// Substitution reference `$(VAR:a=b)` / `$(VAR:%a=%b)` (including
				// computed base `$($(V):%.mk=%)`): splice freeze-time evaluation
				// back into the surrounding line, honoring CLI-overridability
				// across computed base var, base VAR (including undefined
				// CLI-supplied VAR), and any `$` vars in `:PAT=REPL`.
				substExpr := substituteSingleDollarMakeCallArgs(trimmedInner, callArgs)
				colonIdx := findUnescapedMakeColon(substExpr)
				if colonIdx > 0 && env != nil {
					rawVName := strings.TrimSpace(substExpr[:colonIdx])
					patRepl := substExpr[colonIdx+1:]
					vName := rawVName
					vNameCLI := false
					if strings.Contains(vName, "$") {
						if hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(vName, env)) {
							vNameCLI = true
						}
						if expV, uV, ovV := expandMakeVarsChecked(vName, env, depth+1, false); !uV && !ovV {
							vName = strings.TrimSpace(expV)
						} else if defV, defU, defOv := expandMakeVarsChecked(vName, env, depth+1, true); !defU && !defOv {
							vName = strings.TrimSpace(defV)
							vNameCLI = true
						} else {
							vNameCLI = true
						}
					}
					st, exists := env[vName]
					resolvedSubstExpr := vName + ":" + patRepl
					patReplCLI := strings.Contains(patRepl, "$") && hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(patRepl, env))
					varCLI := vNameCLI || !exists || st.unresolved || hasUnescapedMakeVarRef(makeCommandLineOverridablePattern("$("+vName+")", env))
					isMaskedForeachVar := vName == "__FOREACH_VAR__"
					needCLIOrMaskedSubst := !bareSimpleRef && (isMaskedForeachVar ||
						(useCLIPlaceholder && (varCLI || patReplCLI || hasUnescapedMakeVarRef(makeCommandLineOverridablePattern("$("+resolvedSubstExpr+")", env)))))
					switch {
					case needCLIOrMaskedSubst:
						var choices []string
						addSubstChoice := func(v string) {
							if !slices.Contains(choices, v) {
								choices = append(choices, v)
							}
						}
						if useCLIPlaceholder || isMaskedForeachVar {
							addSubstChoice(frozenCLIPlaceholder)
						}
						if _, pat, repl, okSubst := splitMakeSubstRefParts(resolvedSubstExpr); okSubst {
							var replCands []string
							addReplCand := func(rc string) {
								if !slices.Contains(replCands, rc) {
									replCands = append(replCands, rc)
								}
							}
							rc0, ov0 := substituteFrozenSingleDollarVarsMultiWithOverflow(repl, callArgs, env, prevDefs, false, depth+1)
							if ov0 {
								overflowed = true
								return stickyOverflowResult(j + 1), true
							}
							for _, rc := range rc0 {
								addReplCand(rc)
							}
							if useCLIPlaceholder {
								rc1, ov1 := substituteFrozenSingleDollarVarsMultiWithOverflow(repl, callArgs, env, prevDefs, true, depth+1)
								if ov1 {
									overflowed = true
									return stickyOverflowResult(j + 1), true
								}
								for _, rc := range rc1 {
									addReplCand(rc)
								}
							}
							patHasPct := firstUnescapedMakePercent(pat) >= 0
							for _, rc := range replCands {
								if patHasPct {
									if pctIdx := firstUnescapedMakePercent(rc); pctIdx >= 0 {
										pre := unescapeMakePercentWithTrailing(rc[:pctIdx], true)
										suf := rc[pctIdx+1:]
										addSubstChoice(pre + suf)
										if useCLIPlaceholder || isMaskedForeachVar {
											addSubstChoice(pre + frozenCLIPlaceholder + suf)
										}
									} else {
										addSubstChoice(unescapeMakePercent(rc))
									}
								} else {
									addSubstChoice(rc)
									if (useCLIPlaceholder || isMaskedForeachVar) && rc != "" {
										addSubstChoice(frozenCLIPlaceholder + rc)
									}
								}
							}
						}
						appendChoices(choices)
						if overflowed {
							return stickyOverflowResult(j + 1), true
						}
					case exists:
						if res, ok := evalMakeSubstRef(resolvedSubstExpr, env, depth+1, false); ok {
							appendStr(res)
						} else if res, ok := evalMakeSubstRef(resolvedSubstExpr, env, depth+1, true); ok {
							appendStr(res)
						}
					}
				}
			}
			i = j
			continue
		}
		if next >= '1' && next <= '9' && len(callArgs) >= int(next-'0') {
			appendStr(stripExpandedMakeCallsAndUnescapeDouble(strings.TrimSpace(callArgs[int(next-'0')-1]), nil, depth+1))
			i++
			continue
		}
		if next == ' ' || next == '\t' {
			appendStr("$")
			continue
		}
		choices, ovDef := expandVarInFreezeEnv(string(next), line[i:i+2])
		if ovDef {
			overflowed = true
			return stickyOverflowResult(i + 2), true
		}
		appendChoices(choices)
		i++
	}
	if overflowed {
		return stickyOverflowResult(len(line)), true
	}
	return candsStrings(), false
}

// expandEvalTemplatePrePassLine models GNU Make's first expansion pass over a
// raw `define` template line passed to `$(eval $(TPL))` / `$(eval $(call TPL,...))`:
// single-dollar `$(VAR)` / `$(1)` references are expanded against the pre-`eval`
// environment `preEnvs` (before any assignments inside `TPL` execute), while
// `$$(...)` is unescaped once to `$(...)` for the subsequent parse pass against
// `localVT`.
func expandEvalTemplatePrePassLine(rawLine string, callArgs []string, preEnvs []makeVarEnv, preDefs map[string]makeTemplateDef, preOv bool) []string {
	return expandEvalTemplatePrePassLineFromBranches(rawLine, callArgs, nil, preEnvs, preDefs, preOv)
}

func expandEvalTemplatePrePassLineFromBranches(rawLine string, callArgs []string, siteBranches []evalBranchSnapshot, preEnvs []makeVarEnv, preDefs map[string]makeTemplateDef, preOv bool) []string {
	lines, _ := expandEvalTemplatePrePassLineFromBranchesWithOverflow(rawLine, callArgs, siteBranches, preEnvs, preDefs, preOv)
	return lines
}

func expandEvalTemplatePrePassLineFromBranchesWithOverflow(rawLine string, callArgs []string, siteBranches []evalBranchSnapshot, preEnvs []makeVarEnv, preDefs map[string]makeTemplateDef, preOv bool) ([]string, bool) {
	if !hasUnescapedMakeVarRef(rawLine) {
		return []string{strings.ReplaceAll(rawLine, "$$", "$")}, false
	}
	const frozenCLIPlaceholder = "$(__FROZEN_CLI__)"
	expandOnce := func(env makeVarEnv, defs map[string]makeTemplateDef, useCLI bool) ([]string, bool) {
		cands := [][]byte{nil}
		overflowed := false
		candsStrings := func() []string {
			out := make([]string, len(cands))
			for idx := range cands {
				out[idx] = string(cands[idx])
			}
			return out
		}
		stickyOverflow := func(remIdx int) []string {
			if !useCLI {
				return candsStrings()
			}
			if remIdx < len(rawLine) {
				rest := rawLine[remIdx:]
				if colonIdx := findUnescapedMakeColon(rest); colonIdx >= 0 {
					return []string{frozenCLIPlaceholder + rest[colonIdx:]}
				}
			}
			if len(cands) > 0 {
				first := string(cands[0])
				if colonIdx := findUnescapedMakeColon(first); colonIdx >= 0 {
					end := colonIdx + 1
					for end < len(first) && (first[end] == ':' || first[end] == '=') {
						end++
					}
					return []string{first[:end] + " " + frozenCLIPlaceholder}
				}
			}
			return []string{frozenCLIPlaceholder}
		}
		appendStr := func(s string) {
			if s == "" || overflowed {
				return
			}
			for idx := range cands {
				cands[idx] = append(cands[idx], s...)
			}
		}
		appendChoices := func(choices []string) {
			if len(choices) == 0 || overflowed {
				return
			}
			if len(choices) == 1 {
				appendStr(choices[0])
				return
			}
			var next [][]byte
			seen := make(map[string]bool, min(len(cands)*len(choices), maxMakeCandidates))
			for _, base := range cands {
				for _, ch := range choices {
					buf := make([]byte, 0, len(base)+len(ch))
					buf = append(buf, base...)
					buf = append(buf, ch...)
					comb := string(buf)
					if !seen[comb] {
						if len(next) >= maxMakeCandidates {
							overflowed = true
							return
						}
						seen[comb] = true
						next = append(next, buf)
					}
				}
			}
			cands = next
		}
		for i := 0; i < len(rawLine); i++ {
			if overflowed {
				return stickyOverflow(i), true
			}
			if rawLine[i] != '$' {
				litStart := i
				for i < len(rawLine) && rawLine[i] != '$' {
					i++
				}
				appendStr(rawLine[litStart:i])
				i--
				continue
			}
			if i+1 >= len(rawLine) {
				appendStr("$")
				continue
			}
			next := rawLine[i+1]
			if next == '$' {
				appendStr("$")
				i++
				continue
			}
			if next == '(' || next == '{' {
				closeCh := byte(')')
				if next == '{' {
					closeCh = '}'
				}
				nest := 1
				j := i + 2
				for j < len(rawLine) && nest > 0 {
					if rawLine[j] == next {
						nest++
					} else if rawLine[j] == closeCh {
						nest--
						if nest == 0 {
							break
						}
					}
					j++
				}
				if nest != 0 {
					appendStr(rawLine[i:])
					break
				}
				rawTok := rawLine[i : j+1]
				trimmedInner := strings.TrimSpace(rawLine[i+2 : j])
				if len(callArgs) > 0 {
					if idx, err := strconv.Atoi(trimmedInner); err == nil && idx >= 1 && idx <= len(callArgs) {
						appendStr(strings.TrimSpace(callArgs[idx-1]))
						i = j
						continue
					}
				}
				switch {
				case env != nil && trimmedInner != "" && !strings.ContainsAny(trimmedInner, " \t,:$"):
					st, exists := env[trimmedInner]
					switch {
					case useCLI && (!exists || st.unresolved || hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(rawTok, env))):
						appendStr(frozenCLIPlaceholder)
					case exists:
						if exp, u, ov := expandMakeVarsChecked(rawTok, env, 0, false); !u && !ov {
							appendStr(exp)
						} else if defExp, defU, defOv := expandMakeVarsChecked(rawTok, env, 0, true); !defU && !defOv {
							appendStr(defExp)
						} else if defs != nil && !useCLI {
							if def, okDef := defs[trimmedInner]; okDef && !def.freezeOverflow && len(def.rawLines) > 0 {
								choices, ovDef := expandMakeDefRawLinesMulti(def.rawLines, env, defs, 1)
								if ovDef {
									overflowed = true
									return stickyOverflow(j + 1), true
								}
								appendChoices(choices)
								if overflowed {
									return stickyOverflow(j + 1), true
								}
							} else {
								appendStr(frozenCLIPlaceholder)
							}
						} else {
							appendStr(frozenCLIPlaceholder)
						}
					default:
						appendStr(rawTok)
					}
				case env != nil:
					// Expand non-simple single-dollar expressions (`$(TARGET:.mk=)`,
					// `$(strip $(TARGET))`, `$(call ...)`, `$(if ...)`, etc.)
					// against pre-eval env before local template assignments execute,
					// preserving all reachable multi-branch candidates.
					subCands, subOv := substituteFrozenSingleDollarVarsMultiWithOverflow(rawTok, callArgs, env, defs, useCLI, 1)
					if subOv {
						overflowed = true
						return stickyOverflow(j + 1), true
					}
					appendChoices(subCands)
					if overflowed {
						return stickyOverflow(j + 1), true
					}
				default:
					appendStr(strings.ReplaceAll(substituteSingleDollarMakeCallArgs(rawTok, callArgs), "$$", "$"))
				}
				i = j
				continue
			}
			if next >= '1' && next <= '9' && len(callArgs) >= int(next-'0') {
				appendStr(strings.TrimSpace(callArgs[int(next-'0')-1]))
				i++
				continue
			}
			if next == ' ' || next == '\t' {
				appendStr("$")
				continue
			}
			rawTok := rawLine[i : i+2]
			name := string(next)
			if env != nil {
				st, exists := env[name]
				switch {
				case useCLI && (!exists || st.unresolved || hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(rawTok, env))):
					appendStr(frozenCLIPlaceholder)
				case exists:
					if exp, u, ov := expandMakeVarsChecked(rawTok, env, 0, false); !u && !ov {
						appendStr(exp)
					} else if defExp, defU, defOv := expandMakeVarsChecked(rawTok, env, 0, true); !defU && !defOv {
						appendStr(defExp)
					} else {
						appendStr(frozenCLIPlaceholder)
					}
				default:
					appendStr(rawTok)
				}
			} else {
				appendStr(rawTok)
			}
			i++
		}
		if overflowed {
			return stickyOverflow(len(rawLine)), true
		}
		return candsStrings(), false
	}
	if (len(siteBranches) == 0 && len(preEnvs) == 0) || preOv {
		return []string{strings.ReplaceAll(substituteSingleDollarMakeCallArgs(rawLine, callArgs), "$$", "$")}, preOv
	}
	var out []string
	anyOverflow := false
	if len(siteBranches) > 0 {
		for _, br := range siteBranches {
			lines0, ov0 := expandOnce(br.env, br.defs, false)
			if ov0 {
				anyOverflow = true
			}
			for _, s := range lines0 {
				if s != "" && !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
			lines1, ov1 := expandOnce(br.env, br.defs, true)
			if ov1 {
				anyOverflow = true
			}
			for _, s := range lines1 {
				if s != "" && !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
		}
	} else {
		for _, env := range preEnvs {
			lines0, ov0 := expandOnce(env, preDefs, false)
			if ov0 {
				anyOverflow = true
			}
			for _, s := range lines0 {
				if s != "" && !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
			lines1, ov1 := expandOnce(env, preDefs, true)
			if ov1 {
				anyOverflow = true
			}
			for _, s := range lines1 {
				if s != "" && !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
		}
	}
	if len(out) == 0 {
		return []string{strings.ReplaceAll(substituteSingleDollarMakeCallArgs(rawLine, callArgs), "$$", "$")}, anyOverflow
	}
	return mergeFrozenRuleHeaderCandidates(out), anyOverflow
}

func expandEvalTemplatePrePassForBranchWithOverflow(rawLine string, callArgs []string, env makeVarEnv, defs map[string]makeTemplateDef, preOv bool) ([]string, bool) {
	if preOv {
		return []string{strings.ReplaceAll(substituteSingleDollarMakeCallArgs(rawLine, callArgs), "$$", "$")}, true
	}
	return expandEvalTemplatePrePassLineFromBranchesWithOverflow(rawLine, callArgs, []evalBranchSnapshot{{env: env, defs: defs}}, nil, nil, false)
}

func expandEvalTemplatePrePassForBranch(rawLine string, callArgs []string, env makeVarEnv, defs map[string]makeTemplateDef, preOv bool) []string {
	lines, _ := expandEvalTemplatePrePassForBranchWithOverflow(rawLine, callArgs, env, defs, preOv)
	return lines
}

// evalBranchSnapshot pairs one consistent branch variable environment with its
// matching helper template definitions so conditional branches never cross-pair
// one branch's variable value with another branch's helper definition.
type evalBranchSnapshot struct {
	env                     makeVarEnv
	defs                    map[string]makeTemplateDef
	defsShared              bool // true while defs aliases an immutable snapshot (copy-on-write on mutation)
	preEnv                  makeVarEnv
	preDefs                 map[string]makeTemplateDef
	hasUnresolvedDefine     bool
	hasUnresolvedEvalDefine bool
}

type evalBranchCondFrame struct {
	entry             []evalBranchSnapshot
	remaining         []evalBranchSnapshot
	completed         []evalBranchSnapshot
	completedOverflow bool
	parentDead        bool
	curDead           bool
	mustSkipElse      bool
	sawPlainElse      bool
}

// evalBranchTracker maintains bounded, structurally-deduplicated paired
// `(env, defs)` branch snapshots inside an evaluated template across
// conditionals and multi-candidate pre-pass assignments:
//   - Branches never cross-pair one arm's env with another arm's helper defs.
//   - Unchanged helper maps are shared by pointer (copy-on-write on mutation).
//   - Reachable arms are deduplicated and capped at maxMakeCandidates (64)
//     during `else if` accumulation, at `endif`, and on multi-candidate writes.
type evalBranchTracker struct {
	branches  []evalBranchSnapshot
	overflow  bool
	steps     int
	condStack []evalBranchCondFrame
}

func newEvalBranchTracker(siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool) evalBranchTracker {
	if len(siteEnvs) == 0 {
		siteEnvs = []makeVarEnv{{}}
	}
	branches := make([]evalBranchSnapshot, len(siteEnvs))
	for i, e := range siteEnvs {
		branches[i] = evalBranchSnapshot{
			env:        maps.Clone(e),
			defs:       siteDefs,
			defsShared: true,
		}
	}
	return evalBranchTracker{
		branches: branches,
		overflow: siteOv,
	}
}

func newEvalBranchTrackerFromBranches(siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool) evalBranchTracker {
	if len(siteBranches) > 0 {
		return evalBranchTracker{
			branches: cloneEvalBranchSnapshots(siteBranches),
			overflow: siteOv,
		}
	}
	return newEvalBranchTracker(siteEnvs, siteDefs, siteOv)
}

func makeTemplateCallEqual(a, b makeTemplateCall) bool {
	return a.name == b.name &&
		a.inEval == b.inEval &&
		a.fromOneShell == b.fromOneShell &&
		a.fromValue == b.fromValue &&
		a.isPattern == b.isPattern &&
		slices.Equal(a.args, b.args)
}

func makeTemplateDefEqual(a, b makeTemplateDef) bool {
	if a.dynamic != b.dynamic ||
		a.unresolvedDynamic != b.unresolvedDynamic ||
		a.maybeUnresolvedDefine != b.maybeUnresolvedDefine ||
		a.freezeOverflow != b.freezeOverflow ||
		a.override != b.override ||
		a.partialOverride != b.partialOverride {
		return false
	}
	if !slices.Equal(a.rawLines, b.rawLines) ||
		!slices.Equal(a.singleEvalBodies, b.singleEvalBodies) ||
		!slices.Equal(a.doubleEvalBodies, b.doubleEvalBodies) ||
		len(a.calls) != len(b.calls) {
		return false
	}
	for i := range a.calls {
		if !makeTemplateCallEqual(a.calls[i], b.calls[i]) {
			return false
		}
	}
	return true
}

func makeTemplateDefsEqual(a, b map[string]makeTemplateDef) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	if reflect.ValueOf(a).Pointer() == reflect.ValueOf(b).Pointer() {
		return true
	}
	for k, av := range a {
		bv, ok := b[k]
		if !ok || !makeTemplateDefEqual(av, bv) {
			return false
		}
	}
	return true
}

func evalBranchSnapshotEqual(a, b evalBranchSnapshot) bool {
	return a.hasUnresolvedDefine == b.hasUnresolvedDefine &&
		a.hasUnresolvedEvalDefine == b.hasUnresolvedEvalDefine &&
		maps.Equal(a.env, b.env) &&
		makeTemplateDefsEqual(a.defs, b.defs) &&
		maps.Equal(a.preEnv, b.preEnv) &&
		makeTemplateDefsEqual(a.preDefs, b.preDefs)
}

func cloneEvalBranchSnapshot(src evalBranchSnapshot) evalBranchSnapshot {
	return evalBranchSnapshot{
		env:                     maps.Clone(src.env),
		defs:                    src.defs,
		defsShared:              true,
		preEnv:                  src.preEnv,
		preDefs:                 src.preDefs,
		hasUnresolvedDefine:     src.hasUnresolvedDefine,
		hasUnresolvedEvalDefine: src.hasUnresolvedEvalDefine,
	}
}

func (bt *evalBranchTracker) bindEntryPreState() {
	for i := range bt.branches {
		bt.branches[i].defsShared = true
		bt.branches[i].preEnv = maps.Clone(bt.branches[i].env)
		bt.branches[i].preDefs = bt.branches[i].defs
	}
}

func (bt *evalBranchTracker) prePassLinesPerBranch(rawLine string, callArgs []string, fromValue bool, siteOv bool) ([][]string, bool) {
	if len(bt.branches) == 0 {
		return [][]string{{rawLine}}, false
	}
	perBranch := make([][]string, len(bt.branches))
	anyOverflow := false
	for i, br := range bt.branches {
		if fromValue {
			perBranch[i] = []string{rawLine}
			continue
		}
		pEnv := br.preEnv
		pDefs := br.preDefs
		if pEnv == nil && pDefs == nil {
			pEnv = br.env
			pDefs = br.defs
		}
		lines, ov := expandEvalTemplatePrePassForBranchWithOverflow(rawLine, callArgs, pEnv, pDefs, siteOv)
		perBranch[i] = lines
		if ov {
			anyOverflow = true
		}
	}
	return perBranch, anyOverflow
}

func flattenEvalBranchPreLines(perBranch [][]string) []string {
	var out []string
	for _, lines := range perBranch {
		for _, pl := range lines {
			if !slices.Contains(out, pl) {
				out = append(out, pl)
			}
		}
	}
	return out
}

func cloneEvalBranchSnapshots(src []evalBranchSnapshot) []evalBranchSnapshot {
	out := make([]evalBranchSnapshot, len(src))
	for i := range src {
		src[i].defsShared = true
		out[i] = cloneEvalBranchSnapshot(src[i])
	}
	return out
}

func (br *evalBranchSnapshot) ensureOwnedDefs() {
	if br.defsShared {
		br.defs = cloneMakeTemplateDefs(br.defs)
		br.defsShared = false
	}
	if br.defs == nil {
		br.defs = map[string]makeTemplateDef{}
	}
}

func appendUniqueEvalBranch(dst []evalBranchSnapshot, cand evalBranchSnapshot, steps *int) ([]evalBranchSnapshot, bool) {
	for _, existing := range dst {
		if steps != nil {
			*steps++
		}
		if evalBranchSnapshotEqual(existing, cand) {
			return dst, false
		}
	}
	if len(dst) >= maxMakeCandidates {
		return dst, true
	}
	return append(dst, cand), false
}

func (bt *evalBranchTracker) inDeadBranch() bool {
	if len(bt.condStack) == 0 {
		return false
	}
	return bt.condStack[len(bt.condStack)-1].curDead
}

func (bt *evalBranchTracker) envs() []makeVarEnv {
	out := make([]makeVarEnv, 0, len(bt.branches))
	for _, br := range bt.branches {
		out, _ = appendUniqueMakeVarEnv(out, br.env, &bt.steps)
	}
	if len(out) == 0 {
		return []makeVarEnv{{}}
	}
	return out
}

func (bt *evalBranchTracker) evalCondAcrossPreLines(preLines []string) (known, truthy bool) {
	if len(preLines) == 0 {
		return false, false
	}
	envs := bt.envs()
	firstTrim := strings.TrimSpace(preLines[0])
	if len(preLines) == 1 {
		return evalMakeCondDirective(firstTrim, envs, bt.overflow)
	}
	firstKnown := false
	firstVal := false
	for idx, pl := range preLines {
		k, tr := evalMakeCondDirective(strings.TrimSpace(pl), envs, bt.overflow)
		if !k {
			return false, false
		}
		if idx == 0 {
			firstKnown = true
			firstVal = tr
		} else if tr != firstVal {
			return false, false
		}
	}
	return firstKnown, firstVal
}

func (bt *evalBranchTracker) evalCondForSingleBranch(br evalBranchSnapshot, preLines []string) (known, truthy bool) {
	if bt.overflow || len(preLines) == 0 {
		return false, false
	}
	brEnvs := []makeVarEnv{br.env}
	firstKnown := false
	firstVal := false
	for _, pl := range preLines {
		plTrim := strings.TrimSpace(pl)
		var k, tr bool
		if isPlainMakeElse(plTrim) {
			k, tr = true, true
		} else {
			k, tr = evalMakeCondDirective(plTrim, brEnvs, bt.overflow)
		}
		if !k {
			return false, false
		}
		if !firstKnown {
			firstKnown = true
			firstVal = tr
		} else if tr != firstVal {
			return false, false
		}
	}
	return firstKnown, firstVal
}

// partitionBranchesByGuard partitions src snapshots by evaluating rawLine's
// Make conditional guard independently on each snapshot `br` (expanding
// pre-pass single-dollar refs against `br`'s own `(preEnv, preDefs)` when
// `!fromValue`). Snapshots evaluating true go only to active; false go only to
// remaining; unknown/overflow go to BOTH active and remaining (fail-closed).
func (bt *evalBranchTracker) partitionBranchesByGuard(src []evalBranchSnapshot, rawLine string, callArgs []string, fromValue bool, siteOv bool) (active, remaining []evalBranchSnapshot) {
	if bt.overflow || siteOv {
		return cloneEvalBranchSnapshots(src), cloneEvalBranchSnapshots(src)
	}
	for _, br := range src {
		var lines []string
		if fromValue {
			lines = []string{rawLine}
		} else {
			pEnv := br.preEnv
			pDefs := br.preDefs
			if pEnv == nil && pDefs == nil {
				pEnv = br.env
				pDefs = br.defs
			}
			lines = expandEvalTemplatePrePassForBranch(rawLine, callArgs, pEnv, pDefs, false)
		}
		known, truthy := bt.evalCondForSingleBranch(br, lines)
		switch {
		case known && truthy:
			var ov bool
			active, ov = appendUniqueEvalBranch(active, cloneEvalBranchSnapshot(br), &bt.steps)
			if ov {
				bt.overflow = true
			}
		case known && !truthy:
			var ov bool
			remaining, ov = appendUniqueEvalBranch(remaining, cloneEvalBranchSnapshot(br), &bt.steps)
			if ov {
				bt.overflow = true
			}
		default:
			var ov1, ov2 bool
			active, ov1 = appendUniqueEvalBranch(active, cloneEvalBranchSnapshot(br), &bt.steps)
			remaining, ov2 = appendUniqueEvalBranch(remaining, cloneEvalBranchSnapshot(br), &bt.steps)
			if ov1 || ov2 {
				bt.overflow = true
			}
		}
	}
	return active, remaining
}

// handleCondLineForRawLine applies a conditional directive (`ifeq`/`ifneq`/
// `ifdef`/`ifndef`/`else`/`endif`) with per-snapshot guard partitioning:
//   - On `open`, each snapshot is routed strictly to `active` (true),
//     `remaining` (false), or both (unknown/overflow), preventing mutually
//     exclusive paired snapshots from cross-contaminating guarded bodies.
//   - On `else if...`, predicates are expanded directly against the restored
//     `frame.remaining` snapshots (never the preceding arm's grown slice), so
//     reachable `else ifeq` arms after branch growth stay live.
//   - When `!fromValue` and `rawLine` contains `$` (e.g. `$(COND_OPEN)`
//     expanding to `ifdef UNSET_FLAG`), peeks at the pre-pass expansion across
//     all candidate snapshots, returns the resolved conditional header string,
//     and also returns any non-directive expansions produced by sibling
//     snapshots (`mixedNonCondLines`) so generated lines that expand to a guard
//     on one arm and an assignment/export/rule on another are never dropped.
func (bt *evalBranchTracker) handleCondLineForRawLine(rawLine string, callArgs []string, fromValue bool, siteOv bool) (string, bool, []string) {
	trimmedRaw := strings.TrimSpace(rawLine)
	cond := classifyMakefileConditionalLine(trimmedRaw)
	condHeader := trimmedRaw
	allPlainElse := isPlainMakeElse(trimmedRaw)
	var mixedNonCondLines []string
	if cond == makeCondNone && !fromValue && strings.Contains(rawLine, "$") {
		var samples []evalBranchSnapshot
		samples = append(samples, bt.branches...)
		if len(bt.condStack) > 0 {
			top := bt.condStack[len(bt.condStack)-1]
			samples = append(samples, top.remaining...)
			if len(samples) == 0 {
				samples = append(samples, top.entry...)
			}
		}
		scanCondSamples := func(src []evalBranchSnapshot) (makefileCondKind, string, bool, []string) {
			foundCond := makeCondNone
			foundHeader := ""
			allPlain := len(src) > 0
			var nonCond []string
			for i := range src {
				pEnv := src[i].preEnv
				pDefs := src[i].preDefs
				if pEnv == nil && pDefs == nil {
					pEnv = src[i].env
					pDefs = src[i].defs
				}
				for _, exp := range expandEvalTemplatePrePassForBranch(rawLine, callArgs, pEnv, pDefs, siteOv) {
					expTrim := strings.TrimSpace(exp)
					if !isPlainMakeElse(expTrim) {
						allPlain = false
					}
					if c := classifyMakefileConditionalLine(expTrim); c != makeCondNone {
						if foundCond == makeCondNone {
							foundCond = c
							foundHeader = expTrim
						} else if foundCond == makeCondElse && c == makeCondElse && isPlainMakeElse(foundHeader) && !isPlainMakeElse(expTrim) {
							foundHeader = expTrim
						}
					} else if expTrim != "" && !slices.Contains(nonCond, expTrim) {
						nonCond = append(nonCond, expTrim)
					}
				}
			}
			return foundCond, foundHeader, allPlain, nonCond
		}
		cond, condHeader, allPlainElse, _ = scanCondSamples(samples)
		// Compute `mixedNonCondLines` strictly from snapshots that are actually
		// live for this conditional kind so outer `top.remaining` branches never
		// leak into an inner `makeCondOpen` directive.
		switch cond {
		case makeCondOpen:
			if !bt.inDeadBranch() {
				_, _, _, mixedNonCondLines = scanCondSamples(bt.branches)
			}
		case makeCondElse:
			if len(bt.condStack) > 0 {
				top := bt.condStack[len(bt.condStack)-1]
				if len(top.remaining) > 0 {
					remCond, remHeader, remAllPlain, _ := scanCondSamples(top.remaining)
					if remCond == makeCondElse {
						condHeader = remHeader
						allPlainElse = remAllPlain
					} else {
						allPlainElse = false
					}
				}
				if !top.parentDead {
					var liveElseSamples []evalBranchSnapshot
					if !top.curDead {
						liveElseSamples = append(liveElseSamples, bt.branches...)
					}
					if !top.mustSkipElse {
						liveElseSamples = append(liveElseSamples, top.remaining...)
					}
					_, _, _, mixedNonCondLines = scanCondSamples(liveElseSamples)
				}
			} else {
				_, _, _, mixedNonCondLines = scanCondSamples(bt.branches)
			}
		case makeCondClose:
			if len(bt.condStack) > 0 {
				top := bt.condStack[len(bt.condStack)-1]
				if !top.parentDead {
					var liveCloseSamples []evalBranchSnapshot
					if !top.curDead {
						liveCloseSamples = append(liveCloseSamples, bt.branches...)
					}
					if !top.sawPlainElse {
						liveCloseSamples = append(liveCloseSamples, top.remaining...)
					}
					_, _, _, mixedNonCondLines = scanCondSamples(liveCloseSamples)
				}
			} else {
				_, _, _, mixedNonCondLines = scanCondSamples(bt.branches)
			}
		case makeCondNone:
		}
	}
	if cond == makeCondNone {
		return "", false, nil
	}
	switch cond {
	case makeCondOpen:
		parentDead := bt.inDeadBranch()
		for i := range bt.branches {
			bt.branches[i].defsShared = true
		}
		entry := cloneEvalBranchSnapshots(bt.branches)
		if parentDead {
			bt.condStack = append(bt.condStack, evalBranchCondFrame{
				entry:        entry,
				parentDead:   true,
				curDead:      true,
				mustSkipElse: true,
			})
			return condHeader, true, nil
		}
		active, remaining := bt.partitionBranchesByGuard(entry, rawLine, callArgs, fromValue, siteOv)
		bt.branches = active
		bt.condStack = append(bt.condStack, evalBranchCondFrame{
			entry:        entry,
			remaining:    remaining,
			parentDead:   false,
			curDead:      len(active) == 0,
			mustSkipElse: len(remaining) == 0,
		})
	case makeCondElse:
		if len(bt.condStack) == 0 {
			return condHeader, true, mixedNonCondLines
		}
		frame := &bt.condStack[len(bt.condStack)-1]
		if !frame.curDead {
			for i := range bt.branches {
				bt.branches[i].defsShared = true
				var ov bool
				frame.completed, ov = appendUniqueEvalBranch(frame.completed, cloneEvalBranchSnapshot(bt.branches[i]), &bt.steps)
				if ov {
					frame.completedOverflow = true
				}
			}
		}
		if frame.parentDead || frame.mustSkipElse || len(frame.remaining) == 0 {
			bt.branches = nil
			frame.curDead = true
			if isPlainMakeElse(condHeader) && allPlainElse {
				frame.sawPlainElse = true
			}
			if frame.parentDead {
				return condHeader, true, nil
			}
			return condHeader, true, mixedNonCondLines
		}
		if isPlainMakeElse(condHeader) && allPlainElse {
			frame.sawPlainElse = true
			bt.branches = cloneEvalBranchSnapshots(frame.remaining)
			frame.remaining = nil
			frame.mustSkipElse = true
			frame.curDead = len(bt.branches) == 0
			return condHeader, true, mixedNonCondLines
		}
		active, nextRemaining := bt.partitionBranchesByGuard(frame.remaining, rawLine, callArgs, fromValue, siteOv)
		bt.branches = active
		frame.remaining = nextRemaining
		frame.curDead = len(active) == 0
		frame.mustSkipElse = len(nextRemaining) == 0
	case makeCondClose:
		if len(bt.condStack) == 0 {
			return condHeader, true, mixedNonCondLines
		}
		frame := bt.condStack[len(bt.condStack)-1]
		bt.condStack = bt.condStack[:len(bt.condStack)-1]
		if frame.parentDead {
			bt.branches = frame.entry
			return condHeader, true, nil
		}
		merged := make([]evalBranchSnapshot, 0, min(len(frame.completed)+len(bt.branches)+len(frame.remaining), maxMakeCandidates))
		exceeded := frame.completedOverflow
		addAll := func(src []evalBranchSnapshot) {
			for _, br := range src {
				var ov bool
				merged, ov = appendUniqueEvalBranch(merged, br, &bt.steps)
				if ov {
					exceeded = true
				}
			}
		}
		addAll(frame.completed)
		if !frame.curDead {
			addAll(bt.branches)
		}
		if !frame.sawPlainElse && len(frame.remaining) > 0 {
			addAll(frame.remaining)
		}
		if len(merged) == 0 {
			merged = frame.entry
		}
		if exceeded {
			bt.overflow = true
		}
		bt.branches = merged
	case makeCondNone:
	}
	return condHeader, true, mixedNonCondLines
}

// invalidateAllVars marks every tracked variable across active paired branches
// as unresolved after an `include` or opaque `$(eval ...)`.
func (bt *evalBranchTracker) invalidateAllVars() {
	if bt.inDeadBranch() {
		return
	}
	for i := range bt.branches {
		for k, st := range bt.branches[i].env {
			st.unresolved = true
			bt.branches[i].env[k] = st
		}
	}
}

// handleIncludeOrEvalSideEffects mirrors makeVarTracker's include/eval
// side-effect handling on paired evalBranchTracker snapshots so top-level or
// nested `include`/`$(eval ...)` mutations invalidate guarded variables.
func (bt *evalBranchTracker) handleIncludeOrEvalSideEffects(line string) bool {
	if bt.inDeadBranch() {
		return false
	}
	if strings.Contains(line, "\n") {
		anySideEffect := false
		for _, sub := range strings.Split(line, "\n") {
			if bt.handleIncludeOrEvalSideEffects(sub) {
				anySideEffect = true
			}
		}
		return anySideEffect
	}
	trimmed := stripUnescapedMakeComment(line)
	if trimmed == "" {
		return false
	}
	if isMakeIncludeLine(trimmed) {
		bt.invalidateAllVars()
		return true
	}
	if !strings.Contains(trimmed, "$") {
		return false
	}
	if aName, aOp, _, _, isAssign := parseMakeGlobalVarAssign(trimmed); isAssign {
		if aOp == "=" || aOp == "?=" || (aOp == "+=" && !makeVarCanBeSimple(bt.envs(), aName)) {
			return false
		}
	}
	if expandedBodies, okForeach := expandConcreteMakeForeach(trimmed, bt.envs(), bt.overflow); okForeach {
		anyEval := false
		for _, eb := range expandedBodies {
			if bt.handleIncludeOrEvalSideEffects(eb) {
				anyEval = true
			}
		}
		return anyEval
	}
	calls, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmed, false, true, false, bt.envs(), bt.overflow, &bt.steps)
	if dyn {
		bt.invalidateAllVars()
	}
	applyEvalBody := func(eb string) {
		ebTrim := strings.TrimSpace(eb)
		if ebTrim == "" {
			return
		}
		if !strings.Contains(ebTrim, "$") {
			allHandled := true
			for _, subLine := range strings.Split(ebTrim, "\n") {
				if strings.HasPrefix(subLine, "\t") {
					continue
				}
				lt := stripUnescapedMakeComment(subLine)
				if lt == "" {
					continue
				}
				if bt.applyVarMutation([]string{lt}) {
					continue
				}
				if _, _, _, _, _, _, okHdr := parseMakefileTargetHeaderWithState(lt); okHdr {
					continue
				}
				allHandled = false
				break
			}
			if allHandled {
				return
			}
		}
		bt.invalidateAllVars()
	}
	for _, eb := range evalBodies {
		applyEvalBody(eb)
	}
	if len(calls) > 0 {
		for brIdx := range bt.branches {
			defs := bt.branches[brIdx].defs
			if len(defs) == 0 && !bt.branches[brIdx].hasUnresolvedEvalDefine {
				continue
			}
			visited := map[string]bool{}
			queue := slices.Clone(calls)
			for len(queue) > 0 {
				c := queue[0]
				queue = queue[1:]
				if c.fromValue {
					continue
				}
				if c.isPattern {
					bt.invalidateAllVars()
					break
				}
				if visited[c.name] {
					continue
				}
				visited[c.name] = true
				def, ok := defs[c.name]
				if !ok {
					if bt.branches[brIdx].hasUnresolvedEvalDefine {
						if st, inEnv := bt.branches[brIdx].env[c.name]; !inEnv || st.unresolved {
							bt.invalidateAllVars()
							break
						}
					}
					continue
				}
				if def.unresolvedDynamic || def.freezeOverflow || (def.maybeUnresolvedDefine && bt.branches[brIdx].hasUnresolvedEvalDefine) {
					bt.invalidateAllVars()
					break
				}
				if def.dynamic {
					if len(def.rawLines) == 0 {
						bt.invalidateAllVars()
						break
					}
					brEnv := []makeVarEnv{bt.branches[brIdx].env}
					stillDyn := false
					for _, rl := range def.rawLines {
						rt := stripUnescapedMakeComment(rl)
						if rt == "" {
							continue
						}
						substRL := substituteMakeCallArgs(strings.ReplaceAll(rt, "$$", "$"), c.args)
						subCalls, subEvals, subDyn := scanMakeTemplateInvocationsEx(substRL, false, true, false, brEnv, bt.overflow, &bt.steps)
						if subDyn {
							stillDyn = true
							break
						}
						for _, eb := range subEvals {
							applyEvalBody(eb)
						}
						for _, sub := range subCalls {
							if !sub.fromValue {
								queue = append(queue, sub)
							}
						}
					}
					if stillDyn {
						bt.invalidateAllVars()
						break
					}
					continue
				}
				for _, eb := range def.singleEvalBodies {
					applyEvalBody(eb)
				}
				for _, sub := range def.calls {
					if !sub.fromValue {
						queue = append(queue, sub)
					}
				}
			}
		}
	}
	return strings.HasPrefix(trimmed, "$(eval") || strings.HasPrefix(trimmed, "${eval")
}

// applyPass1EvalSideEffects propagates variable mutations (or conservative
// invalidation) from Pass-1 eager `evalBodies`, `calls`, `directRefs`, and
// `dyn` discovered by `extractEagerPass1MakeInvocations` onto a single branch
// snapshot's Pass-2 `env` (and invalidates affected entries in `preEnv` when
// non-nil so Pass-1-expanded guards after a mutating call stay fail-closed).
// Returns true if any mutation or invalidation occurred.
func (br *evalBranchSnapshot) applyPass1EvalSideEffects(
	evalBodies []string,
	calls []makeTemplateCall,
	directRefs []string,
	dyn bool,
	overflow bool,
	steps *int,
) bool {
	if !dyn && len(evalBodies) == 0 && len(calls) == 0 && len(directRefs) == 0 {
		return false
	}
	mutated := false
	preEnvCloned := false
	invalidatePreVar := func(name string) {
		if br.preEnv == nil || name == "" {
			return
		}
		st, ok := br.preEnv[name]
		if !ok {
			return
		}
		if !preEnvCloned {
			br.preEnv = maps.Clone(br.preEnv)
			preEnvCloned = true
		}
		st.unresolved = true
		br.preEnv[name] = st
	}
	invalidateBranch := func() {
		mutated = true
		for k, st := range br.env {
			st.unresolved = true
			br.env[k] = st
		}
		if br.preEnv != nil {
			if !preEnvCloned {
				br.preEnv = maps.Clone(br.preEnv)
				preEnvCloned = true
			}
			for k, st := range br.preEnv {
				st.unresolved = true
				br.preEnv[k] = st
			}
		}
	}
	var applyEvalBody func(eb string, depth int)
	applyEvalBody = func(eb string, depth int) {
		if depth > 6 {
			invalidateBranch()
			return
		}
		ebTrim := strings.TrimSpace(eb)
		if ebTrim == "" {
			return
		}
		if !strings.Contains(ebTrim, "$") {
			allHandled := true
			for _, subLine := range strings.Split(ebTrim, "\n") {
				if strings.HasPrefix(subLine, "\t") {
					continue
				}
				lt := stripUnescapedMakeComment(subLine)
				if lt == "" {
					continue
				}
				if uName, _, isUndef := parseMakeUndefine(lt); isUndef {
					applySingleBranchMutation(br, lt, overflow, steps)
					invalidatePreVar(uName)
					mutated = true
					continue
				}
				if aName, _, _, _, isAssign := parseMakeGlobalVarAssign(lt); isAssign {
					applySingleBranchMutation(br, lt, overflow, steps)
					invalidatePreVar(aName)
					mutated = true
					continue
				}
				if _, _, _, _, _, _, okHdr := parseMakefileTargetHeaderWithState(lt); okHdr {
					continue
				}
				allHandled = false
				break
			}
			if allHandled {
				return
			}
		}
		// If ebTrim is a concrete single variable/template expansion (such as
		// `$($(PROFILE)_FLAGS)` with `override PROFILE := FULL`), resolve it
		// against br.env and br.defs before falling back to full invalidation.
		if !overflow && br.env != nil && !strings.Contains(ebTrim, "\n") {
			if inner, ok := unwrapSingleMakeVarExpr(ebTrim); ok {
				refName := strings.TrimSpace(inner)
				if strings.Contains(refName, "$") {
					if !hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(refName, br.env)) {
						if expName, u, ov := expandMakeVarsChecked(refName, br.env, 0, false); !u && !ov {
							refName = strings.TrimSpace(expName)
						}
					}
				}
				if refName != "" && !strings.ContainsAny(refName, " \t,:$") {
					if def, okDef := br.defs[refName]; okDef && !def.dynamic && !def.unresolvedDynamic && !def.freezeOverflow && len(def.rawLines) > 0 {
						for _, rl := range def.rawLines {
							applyEvalBody(rl, depth+1)
						}
						return
					}
				}
			}
		}
		invalidateBranch()
	}
	anyDefHasEval := br.hasUnresolvedEvalDefine
	for _, d := range br.defs {
		if len(d.singleEvalBodies) > 0 || d.freezeOverflow {
			anyDefHasEval = true
			break
		}
	}
	if dyn {
		if anyDefHasEval {
			invalidateBranch()
			return true
		}
		return false
	}
	for _, eb := range evalBodies {
		applyEvalBody(eb, 0)
	}
	if (len(br.defs) > 0 || br.hasUnresolvedEvalDefine) && (len(calls) > 0 || len(directRefs) > 0) {
		visited := map[string]bool{}
		queue := make([]makeTemplateCall, 0, len(calls)+len(directRefs))
		queue = append(queue, calls...)
		for _, ref := range directRefs {
			queue = append(queue, makeTemplateCall{name: ref})
		}
		for len(queue) > 0 {
			c := queue[0]
			queue = queue[1:]
			if c.fromValue {
				continue
			}
			if c.isPattern {
				if anyDefHasEval {
					invalidateBranch()
				}
				break
			}
			if visited[c.name] {
				continue
			}
			visited[c.name] = true
			def, ok := br.defs[c.name]
			if !ok {
				if br.hasUnresolvedEvalDefine {
					if st, inEnv := br.env[c.name]; !inEnv || st.unresolved {
						invalidateBranch()
						break
					}
				}
				continue
			}
			if def.freezeOverflow || ((def.dynamic || def.unresolvedDynamic || def.maybeUnresolvedDefine) && anyDefHasEval) {
				invalidateBranch()
				break
			}
			for _, eb := range def.singleEvalBodies {
				applyEvalBody(eb, 0)
			}
			for _, sub := range def.calls {
				if !sub.fromValue {
					queue = append(queue, sub)
				}
			}
		}
	}
	return mutated
}

// joinMakeDefineBackslashContinuations joins backslash-newline continuations
// across raw `define` body lines per GNU Make §3.1.1 so multiline wrapped
// eager calls such as `$(call \\\nsmoke_mode)` are seen as one expression
// during Pass-1 expansion.
func joinMakeDefineBackslashContinuations(lines []string) []string {
	var out []string
	var buf strings.Builder
	inCont := false
	for _, line := range lines {
		if inCont {
			part := strings.TrimLeft(line, " \t")
			if endsWithUnescapedBackslash(part) {
				buf.WriteByte(' ')
				buf.WriteString(strings.TrimRight(part[:len(part)-1], " \t"))
				continue
			}
			buf.WriteByte(' ')
			buf.WriteString(part)
			out = append(out, buf.String())
			buf.Reset()
			inCont = false
			continue
		}
		if endsWithUnescapedBackslash(line) {
			buf.WriteString(strings.TrimRight(line[:len(line)-1], " \t"))
			inCont = true
			continue
		}
		out = append(out, line)
	}
	if inCont {
		out = append(out, buf.String())
	}
	return out
}

func collectUnresolvedBodyEvalDef(ub []string, steps *int) makeTemplateDef {
	var d makeTemplateDef
	for _, rl := range ub {
		collectTemplateDefLine(&d, rl, true, steps)
	}
	return d
}

// pass1LineActiveInEval reports whether single-dollar expansions on rawBodyLine
// inside a non-`$(value ...)` evaluated template produce active Pass-2 Make
// syntax on line 0 (rather than sitting inside a `\t` recipe, inline `;`
// recipe, `#` comment, or non-GOFLAGS global assignment RHS).
func pass1LineActiveInEval(rawBodyLine string) bool {
	if strings.HasPrefix(rawBodyLine, "\t") {
		return false
	}
	trimmed := strings.TrimSpace(stripUnescapedMakeComment(rawBodyLine))
	if trimmed == "" || !strings.Contains(trimmed, "$") {
		return false
	}
	if hdrPart, inlineRec, okInline := splitMakeInlineRecipeHeader(trimmed); okInline {
		if !strings.Contains(hdrPart, "$") && strings.Contains(inlineRec, "$") {
			return false
		}
	}
	if aName, _, _, _, isAssign := parseMakeGlobalVarAssign(trimmed); isAssign &&
		aName != "GOFLAGS" && !strings.Contains(aName, "$") && !makeVarHasModifier(trimmed, "export") {
		return false
	}
	return true
}

// pass1SplicedTemplateLines returns the effective Pass-2 Make lines produced
// when a Pass-1 expansion of `tplLines` is spliced into `rawBodyLine` inside
// `$(eval $(BODY))` / `$(eval $(call BODY,...))`.
func pass1SplicedTemplateLines(rawBodyLine string, tplLines []string) ([]string, bool) {
	if len(tplLines) == 0 {
		return nil, false
	}
	isRecipeCtx := strings.HasPrefix(rawBodyLine, "\t")
	if !isRecipeCtx {
		trimmed := strings.TrimSpace(stripUnescapedMakeComment(rawBodyLine))
		if hdrPart, inlineRec, okInline := splitMakeInlineRecipeHeader(trimmed); okInline &&
			!strings.Contains(hdrPart, "$") && strings.Contains(inlineRec, "$") {
			isRecipeCtx = true
		}
	}
	if isRecipeCtx {
		if len(tplLines) == 1 {
			return nil, false
		}
		breaksOut := false
		for _, l := range tplLines[1:] {
			if strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "\t") {
				breaksOut = true
				break
			}
		}
		if !breaksOut {
			return nil, false
		}
		out := make([]string, 0, len(tplLines)+1)
		out = append(out, "__repocheck_pass1_unused__:", "\t"+tplLines[0])
		out = append(out, tplLines[1:]...)
		return out, true
	}
	if !pass1LineActiveInEval(rawBodyLine) {
		if len(tplLines) == 1 {
			return nil, false
		}
		return tplLines[1:], true
	}
	return tplLines, true
}

func preparePass1SplicedLines(lines, args []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = strings.ReplaceAll(substituteMakeCallArgs(l, args), "$$", "$")
	}
	return out
}

type pass1CallBucket struct {
	ctxLine      string
	activeInEval bool
	calls        []makeTemplateCall
	refs         []string
}

// extractPass1CallBuckets extracts eager Pass-1 invocations from rawBodyLine
// and, for non-tab inline-recipe rules (`hdr: ; rec`), splits header calls
// (active Make syntax) from inline-recipe calls (recipe context) so
// parameterized rules such as `lint-$(1): ; @$(call helper)` never mistake
// inline-recipe helpers for top-level Make directives.
func extractPass1CallBuckets(rawBodyLine string, callArgs []string, env makeVarEnv, overflow bool, steps *int) (buckets []pass1CallBucket, allCalls []makeTemplateCall, allEvals []string, allDyn bool, allRefs []string) {
	allCalls, allEvals, allDyn, allRefs = extractEagerPass1MakeInvocations(rawBodyLine, callArgs, env, overflow, steps)
	if !strings.HasPrefix(rawBodyLine, "\t") {
		if hdrPart, inlineRec, okInline := splitMakeInlineRecipeHeader(strings.TrimSpace(rawBodyLine)); okInline {
			if strings.Contains(hdrPart, "$") {
				hCalls, _, _, hRefs := extractEagerPass1MakeInvocations(hdrPart, callArgs, env, overflow, steps)
				if len(hCalls) > 0 || len(hRefs) > 0 {
					buckets = append(buckets, pass1CallBucket{
						ctxLine:      hdrPart,
						activeInEval: pass1LineActiveInEval(hdrPart),
						calls:        hCalls,
						refs:         hRefs,
					})
				}
			}
			if strings.Contains(inlineRec, "$") {
				rCalls, _, _, rRefs := extractEagerPass1MakeInvocations(inlineRec, callArgs, env, overflow, steps)
				if len(rCalls) > 0 || len(rRefs) > 0 {
					buckets = append(buckets, pass1CallBucket{
						ctxLine:      "\t" + inlineRec,
						activeInEval: false,
						calls:        rCalls,
						refs:         rRefs,
					})
				}
			}
			return buckets, allCalls, allEvals, allDyn, allRefs
		}
		beforeComment := stripUnescapedMakeCommentKeepTrailing(rawBodyLine)
		if len(beforeComment) < len(rawBodyLine) {
			commentPart := rawBodyLine[len(beforeComment):]
			if strings.Contains(beforeComment, "$") {
				bCalls, _, _, bRefs := extractEagerPass1MakeInvocations(beforeComment, callArgs, env, overflow, steps)
				if len(bCalls) > 0 || len(bRefs) > 0 {
					buckets = append(buckets, pass1CallBucket{
						ctxLine:      beforeComment,
						activeInEval: pass1LineActiveInEval(beforeComment),
						calls:        bCalls,
						refs:         bRefs,
					})
				}
			}
			if strings.Contains(commentPart, "$") {
				cCalls, _, _, cRefs := extractEagerPass1MakeInvocations(commentPart, callArgs, env, overflow, steps)
				if len(cCalls) > 0 || len(cRefs) > 0 {
					buckets = append(buckets, pass1CallBucket{
						ctxLine:      commentPart,
						activeInEval: false,
						calls:        cCalls,
						refs:         cRefs,
					})
				}
			}
			return buckets, allCalls, allEvals, allDyn, allRefs
		}
	}
	if len(allCalls) > 0 || len(allRefs) > 0 {
		buckets = append(buckets, pass1CallBucket{
			ctxLine:      rawBodyLine,
			activeInEval: pass1LineActiveInEval(rawBodyLine),
			calls:        allCalls,
			refs:         allRefs,
		})
	}
	return buckets, allCalls, allEvals, allDyn, allRefs
}

// evalMakeIfCondKnown evaluates a Make `$(if cond,...)` / `$(or ...)` /
// `$(and ...)` condition expression against a single branch snapshot `env`.
// Any CLI-overridable, unresolved, or non-pure function expression (such as
// `$(value ...)`, `$(call ...)`, `$(shell ...)`) fails closed (`known=false`).
func evalMakeIfCondKnown(condExpr string, env makeVarEnv, overflow bool) (known, truthy bool) {
	if overflow {
		return false, false
	}
	trimmed := strings.TrimSpace(condExpr)
	if !strings.Contains(trimmed, "$") {
		return true, trimmed != ""
	}
	if env == nil {
		return false, false
	}
	if cliPat := makeCommandLineOverridablePattern(trimmed, env); hasUnescapedMakeVarRef(cliPat) {
		return false, false
	}
	exp, hasUnresolved, hasOverflow := expandMakeVarsChecked(trimmed, env, 0, false)
	if hasUnresolved || hasOverflow || hasUnescapedMakeVarRef(exp) {
		return false, false
	}
	// Per GNU Make §8.4, whitespace is stripped only from the unexpanded
	// condition text, NOT after variable expansion (e.g. `SPACE := $(E) $(E)`
	// expands to `" "` which is truthy).
	return true, exp != ""
}

// extractEagerPass1MakeInvocations scans a single-dollar Pass-1 template text
// (with `callArgs` substituted and `$$` left escaped) for eager Make helper
// calls, `$(eval ...)` bodies, direct variable refs, and dynamic invocations
// against ONE branch snapshot `env`, honoring GNU Make's lazy
// short-circuiting for `$(if ...)`, `$(or ...)`, `$(and ...)` and literal
// no-eval semantics for `$(value ...)`.
func extractEagerPass1MakeInvocations(rawText string, callArgs []string, env makeVarEnv, overflow bool, steps *int) (calls []makeTemplateCall, evalBodies []string, dynamic bool, directRefs []string) {
	if !strings.Contains(rawText, "$") {
		return nil, nil, false, nil
	}
	eagerText := substituteSingleDollarMakeCallArgs(rawText, callArgs)
	singleEnvs := []makeVarEnv{env}
	addDirectRef := func(name string) {
		if name != "" && !slices.Contains(directRefs, name) {
			directRefs = append(directRefs, name)
		}
	}
	addCall := func(name string, args []string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if strings.Contains(name, "$") {
			cands, ov := expandMakeTargetCandidatesInEnvs(name, singleEnvs, overflow, steps)
			if ov || len(cands) == 0 {
				dynamic = true
				return
			}
			for _, c := range cands {
				if hasUnescapedMakeVarRef(c) {
					calls = append(calls, makeTemplateCall{name: c, args: args, isPattern: true})
				} else {
					calls = append(calls, makeTemplateCall{name: c, args: args})
				}
			}
			if cliPat := makeCommandLineOverridablePattern(name, env); hasUnescapedMakeVarRef(cliPat) {
				calls = append(calls, makeTemplateCall{name: cliPat, args: args, isPattern: true})
			}
			return
		}
		calls = append(calls, makeTemplateCall{name: name, args: args})
	}
	var scan func(expr string, depth int)
	scan = func(expr string, depth int) {
		if depth > 12 {
			dynamic = true
			return
		}
		for i := 0; i < len(expr); i++ {
			if expr[i] != '$' || i+1 >= len(expr) {
				continue
			}
			next := expr[i+1]
			if next == '$' {
				i++
				continue
			}
			if next != '(' && next != '{' {
				if next != ' ' && next != '\t' && next != '\n' {
					addDirectRef(string(next))
				}
				i++
				continue
			}
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(expr) && nest > 0 {
				if expr[j] == next {
					nest++
				} else if expr[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest != 0 {
				return
			}
			inner := expr[i+2 : j]
			trimmed := strings.TrimSpace(inner)
			head := makeExprHeadToken(trimmed)
			hasArgs := len(head) < len(trimmed) && (trimmed[len(head)] == ' ' || trimmed[len(head)] == '\t')
			switch {
			case !hasArgs:
				switch {
				case strings.Contains(trimmed, ":"):
					// Substitution reference `$(VAR:a=b)`: scan VAR and pattern parts.
					colonIdx := strings.IndexByte(trimmed, ':')
					varPart := strings.TrimSpace(trimmed[:colonIdx])
					if varPart != "" {
						if strings.Contains(varPart, "$") {
							scan(varPart, depth+1)
							addCall(varPart, nil)
						} else if !strings.ContainsAny(varPart, " \t,") {
							addCall(varPart, nil)
							addDirectRef(varPart)
						}
					}
					scan(trimmed[colonIdx+1:], depth+1)
				case strings.Contains(trimmed, "$"):
					scan(trimmed, depth+1)
					addCall(trimmed, nil)
				case trimmed != "" && !strings.ContainsAny(trimmed, " \t,"):
					addCall(trimmed, nil)
					addDirectRef(trimmed)
				}
			case head == "value":
				// `$(value VAR)` returns VAR's literal unexpanded text without
				// executing any `$(eval ...)` inside VAR; only scan dynamic
				// variable-name expressions if VAR itself contains `$`.
				arg := strings.TrimSpace(trimmed[len("value"):])
				if strings.Contains(arg, "$") {
					scan(arg, depth+1)
				}
			case head == "if":
				argRest := strings.TrimLeft(trimmed[len("if"):], " \t")
				parts := splitMakeTopLevelCommas(argRest)
				if len(parts) > 0 {
					scan(parts[0], depth+1)
					known, truthy := evalMakeIfCondKnown(parts[0], env, overflow)
					switch {
					case known && truthy:
						if len(parts) > 1 {
							scan(parts[1], depth+1)
						}
					case known && !truthy:
						if len(parts) > 2 {
							scan(strings.Join(parts[2:], ","), depth+1)
						}
					default:
						if len(parts) > 1 {
							scan(parts[1], depth+1)
						}
						if len(parts) > 2 {
							scan(strings.Join(parts[2:], ","), depth+1)
						}
					}
				}
			case head == "or":
				argRest := strings.TrimLeft(trimmed[len("or"):], " \t")
				for _, p := range splitMakeTopLevelCommas(argRest) {
					scan(p, depth+1)
					if known, truthy := evalMakeIfCondKnown(p, env, overflow); known && truthy {
						break
					}
				}
			case head == "and":
				argRest := strings.TrimLeft(trimmed[len("and"):], " \t")
				for _, p := range splitMakeTopLevelCommas(argRest) {
					scan(p, depth+1)
					if known, truthy := evalMakeIfCondKnown(p, env, overflow); known && !truthy {
						break
					}
				}
			case head == "foreach":
				argRest := strings.TrimLeft(trimmed[len("foreach"):], " \t")
				parts := splitMakeTopLevelCommas(argRest)
				if len(parts) >= 3 {
					scan(parts[0], depth+1)
					scan(parts[1], depth+1)
					if expandedBodies, okForeach := expandConcreteMakeForeach("$"+string(next)+trimmed+string(closeCh), singleEnvs, overflow); okForeach {
						for _, eb := range expandedBodies {
							scan(eb, depth+1)
						}
					} else {
						vName := strings.TrimSpace(parts[0])
						bodyExpr := strings.Join(parts[2:], ",")
						if vName != "" && !strings.ContainsAny(vName, " \t,$") {
							scan(substituteSingleMakeLoopVar(bodyExpr, vName, "$(__FOREACH_VAR__)"), depth+1)
						} else {
							dynamic = true
							scan(bodyExpr, depth+1)
						}
					}
				}
			case head == "eval":
				eb := strings.TrimLeft(trimmed[len("eval"):], " \t")
				scan(eb, depth+1)
				if strings.TrimSpace(eb) != "" && !slices.Contains(evalBodies, eb) {
					evalBodies = append(evalBodies, eb)
				}
			case head == "call":
				argRest := strings.TrimLeft(trimmed[len("call"):], " \t")
				parts := splitMakeTopLevelCommas(argRest)
				if len(parts) > 0 {
					callee := strings.TrimSpace(parts[0])
					if strings.Contains(callee, "$") {
						scan(callee, depth+1)
					}
					calleeIsEval := callee == "eval"
					if !calleeIsEval && strings.Contains(callee, "$") && len(parts) > 1 {
						if env == nil || overflow || hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(callee, env)) {
							calleeIsEval = true
						} else if expC, uC, ovC := expandMakeVarsChecked(callee, env, 0, false); uC || ovC || strings.TrimSpace(expC) == "eval" {
							calleeIsEval = true
						} else if defC, uD, ovD := expandMakeVarsChecked(callee, env, 0, true); uD || ovD || strings.TrimSpace(defC) == "eval" {
							calleeIsEval = true
						}
					}
					if calleeIsEval && len(parts) > 1 {
						eb := parts[1]
						scan(eb, depth+1)
						if strings.TrimSpace(eb) != "" && !slices.Contains(evalBodies, eb) {
							evalBodies = append(evalBodies, eb)
						}
						if callee == "eval" {
							for _, extra := range parts[2:] {
								scan(extra, depth+1)
							}
							break
						}
					}
					cArgs := make([]string, len(parts)-1)
					for idx, p := range parts[1:] {
						scan(p, depth+1)
						cArgs[idx] = strings.TrimSpace(p)
					}
					if !isKnownMakeBuiltinCallName(callee) {
						addCall(callee, cArgs)
					}
				}
			default:
				argRest := strings.TrimLeft(trimmed[len(head):], " \t")
				scan(argRest, depth+1)
			}
			i = j
		}
	}
	scan(eagerText, 0)
	return calls, evalBodies, dynamic, directRefs
}

func (bt *evalBranchTracker) evalCondAcrossPreLinesPaired(perBranch [][]string) (known, truthy bool) {
	firstKnown := false
	firstVal := false
	for i, lines := range perBranch {
		if i >= len(bt.branches) {
			break
		}
		brEnvs := []makeVarEnv{bt.branches[i].env}
		for _, pl := range lines {
			k, tr := evalMakeCondDirective(strings.TrimSpace(pl), brEnvs, bt.overflow)
			if !k {
				return false, false
			}
			if !firstKnown {
				firstKnown = true
				firstVal = tr
			} else if tr != firstVal {
				return false, false
			}
		}
	}
	return firstKnown, firstVal
}

func (bt *evalBranchTracker) handleCondLinePaired(perBranch [][]string) bool {
	firstTrim := ""
	for _, lines := range perBranch {
		if len(lines) > 0 {
			firstTrim = strings.TrimSpace(lines[0])
			break
		}
	}
	if firstTrim == "" {
		return false
	}
	cond := classifyMakefileConditionalLine(firstTrim)
	if cond == makeCondNone {
		return false
	}
	switch cond {
	case makeCondOpen:
		parentDead := bt.inDeadBranch()
		curDead := parentDead
		mustSkipElse := parentDead
		if !parentDead {
			if known, truthy := bt.evalCondAcrossPreLinesPaired(perBranch); known {
				if truthy {
					mustSkipElse = true
				} else {
					curDead = true
				}
			}
		}
		for i := range bt.branches {
			bt.branches[i].defsShared = true
		}
		entry := cloneEvalBranchSnapshots(bt.branches)
		var remaining []evalBranchSnapshot
		if !parentDead && !mustSkipElse {
			remaining = cloneEvalBranchSnapshots(entry)
		}
		bt.condStack = append(bt.condStack, evalBranchCondFrame{
			entry:        entry,
			remaining:    remaining,
			parentDead:   parentDead,
			curDead:      curDead,
			mustSkipElse: mustSkipElse,
		})
	case makeCondElse:
		if len(bt.condStack) == 0 {
			return true
		}
		frame := &bt.condStack[len(bt.condStack)-1]
		if !frame.curDead {
			for i := range bt.branches {
				bt.branches[i].defsShared = true
				var ov bool
				frame.completed, ov = appendUniqueEvalBranch(frame.completed, cloneEvalBranchSnapshot(bt.branches[i]), &bt.steps)
				if ov {
					frame.completedOverflow = true
				}
			}
		}
		if len(frame.remaining) > 0 {
			bt.branches = cloneEvalBranchSnapshots(frame.remaining)
		} else {
			bt.branches = cloneEvalBranchSnapshots(frame.entry)
		}
		if frame.parentDead || frame.mustSkipElse {
			frame.curDead = true
			if isPlainMakeElse(firstTrim) {
				frame.sawPlainElse = true
				frame.remaining = nil
			}
			return true
		}
		if isPlainMakeElse(firstTrim) {
			frame.sawPlainElse = true
			frame.remaining = nil
			frame.mustSkipElse = true
			frame.curDead = false
			return true
		}
		if known, truthy := bt.evalCondAcrossPreLinesPaired(perBranch); known {
			if truthy {
				frame.curDead = false
				frame.mustSkipElse = true
				frame.remaining = nil
			} else {
				frame.curDead = true
			}
		} else {
			frame.curDead = false
		}
	case makeCondClose:
		if len(bt.condStack) == 0 {
			return true
		}
		frame := bt.condStack[len(bt.condStack)-1]
		bt.condStack = bt.condStack[:len(bt.condStack)-1]
		if frame.parentDead {
			bt.branches = frame.entry
			return true
		}
		merged := make([]evalBranchSnapshot, 0, min(len(frame.completed)+len(bt.branches)+len(frame.entry), maxMakeCandidates))
		exceeded := frame.completedOverflow
		addAll := func(src []evalBranchSnapshot) {
			for _, br := range src {
				var ov bool
				merged, ov = appendUniqueEvalBranch(merged, br, &bt.steps)
				if ov {
					exceeded = true
				}
			}
		}
		addAll(frame.completed)
		if !frame.curDead {
			addAll(bt.branches)
		}
		if !frame.sawPlainElse && !frame.mustSkipElse {
			addAll(frame.entry)
		}
		if len(merged) == 0 {
			merged = frame.entry
		}
		if exceeded {
			bt.overflow = true
		}
		bt.branches = merged
	case makeCondNone:
	}
	return true
}

// handleCondLine applies a conditional directive (`ifeq`/`ifneq`/`ifdef`/
// `ifndef`/`else`/`endif`) across preLines on bt, sharing unchanged helper
// snapshots, deduplicating completed arms during accumulation, and enforcing
// maxMakeCandidates (64) incrementally.
func (bt *evalBranchTracker) handleCondLine(preLines []string) bool {
	if len(preLines) == 0 {
		return false
	}
	firstTrim := strings.TrimSpace(preLines[0])
	cond := classifyMakefileConditionalLine(firstTrim)
	if cond == makeCondNone {
		return false
	}
	switch cond {
	case makeCondOpen:
		parentDead := bt.inDeadBranch()
		curDead := parentDead
		mustSkipElse := parentDead
		if !parentDead {
			if known, truthy := bt.evalCondAcrossPreLines(preLines); known {
				if truthy {
					mustSkipElse = true
				} else {
					curDead = true
				}
			}
		}
		for i := range bt.branches {
			bt.branches[i].defsShared = true
		}
		entry := cloneEvalBranchSnapshots(bt.branches)
		var remaining []evalBranchSnapshot
		if !parentDead && !mustSkipElse {
			remaining = cloneEvalBranchSnapshots(entry)
		}
		bt.condStack = append(bt.condStack, evalBranchCondFrame{
			entry:        entry,
			remaining:    remaining,
			parentDead:   parentDead,
			curDead:      curDead,
			mustSkipElse: mustSkipElse,
		})
	case makeCondElse:
		if len(bt.condStack) == 0 {
			return true
		}
		frame := &bt.condStack[len(bt.condStack)-1]
		if !frame.curDead {
			for i := range bt.branches {
				bt.branches[i].defsShared = true
				var ov bool
				frame.completed, ov = appendUniqueEvalBranch(frame.completed, cloneEvalBranchSnapshot(bt.branches[i]), &bt.steps)
				if ov {
					frame.completedOverflow = true
				}
			}
		}
		if len(frame.remaining) > 0 {
			bt.branches = cloneEvalBranchSnapshots(frame.remaining)
		} else {
			bt.branches = cloneEvalBranchSnapshots(frame.entry)
		}
		if frame.parentDead || frame.mustSkipElse {
			frame.curDead = true
			if isPlainMakeElse(firstTrim) {
				frame.sawPlainElse = true
				frame.remaining = nil
			}
			return true
		}
		if isPlainMakeElse(firstTrim) {
			frame.sawPlainElse = true
			frame.remaining = nil
			frame.mustSkipElse = true
			frame.curDead = false
			return true
		}
		if known, truthy := bt.evalCondAcrossPreLines(preLines); known {
			if truthy {
				frame.curDead = false
				frame.mustSkipElse = true
				frame.remaining = nil
			} else {
				frame.curDead = true
			}
		} else {
			frame.curDead = false
		}
	case makeCondClose:
		if len(bt.condStack) == 0 {
			return true
		}
		frame := bt.condStack[len(bt.condStack)-1]
		bt.condStack = bt.condStack[:len(bt.condStack)-1]
		if frame.parentDead {
			bt.branches = frame.entry
			return true
		}
		merged := make([]evalBranchSnapshot, 0, min(len(frame.completed)+len(bt.branches)+len(frame.entry), maxMakeCandidates))
		exceeded := frame.completedOverflow
		addAll := func(src []evalBranchSnapshot) {
			for _, br := range src {
				var ov bool
				merged, ov = appendUniqueEvalBranch(merged, br, &bt.steps)
				if ov {
					exceeded = true
				}
			}
		}
		addAll(frame.completed)
		if !frame.curDead {
			addAll(bt.branches)
		}
		if !frame.sawPlainElse && !frame.mustSkipElse {
			addAll(frame.entry)
		}
		if len(merged) == 0 {
			merged = frame.entry
		}
		if exceeded {
			bt.overflow = true
		}
		bt.branches = merged
	case makeCondNone:
	}
	return true
}

func applySingleBranchMutation(br *evalBranchSnapshot, pl string, overflow bool, steps *int) {
	if strings.Contains(pl, "\n") {
		for _, subLine := range strings.Split(pl, "\n") {
			if strings.TrimSpace(subLine) != "" {
				applySingleBranchMutation(br, subLine, overflow, steps)
			}
		}
		return
	}
	tmpVT := makeVarTracker{
		envs:     []makeVarEnv{br.env},
		overflow: overflow,
	}
	if uName, uOv, isUndef := parseMakeUndefine(pl); isUndef {
		tmpVT.handleUndefine(pl)
		if steps != nil {
			*steps += tmpVT.steps
		}
		if prev, ok := br.defs[uName]; ok && (uOv || !prev.override) {
			br.ensureOwnedDefs()
			delete(br.defs, uName)
		}
		return
	}
	if vName, vOp, vVal, vOv, isAssign := parseMakeGlobalVarAssign(pl); isAssign {
		prevEnv, envExists := br.env[vName]
		prevDef, defExists := br.defs[vName]
		envAlreadyDefined := envExists && (!prevEnv.cliCleared || prevEnv.val != "" || prevEnv.unresolved)
		defAlreadyDefined := defExists && (len(prevDef.rawLines) > 0 || prevDef.override || prevDef.partialOverride)
		alreadyDefined := envAlreadyDefined || defAlreadyDefined
		isProtected := (envExists && prevEnv.override) || (defExists && prevDef.override)

		// Snapshot pre-assignment env and defs before tmpVT mutates br.env so
		// immediate (`:=`/`::=`/`:::=`) and simple `+=` assignments expand
		// against pre-assignment state per GNU Make §6.2 and §6.6.
		preEnv := maps.Clone(br.env)
		preDefs := br.defs

		tmpVT.handleGlobalVarAssign(pl)
		if steps != nil {
			*steps += tmpVT.steps
		}
		if isProtected && !vOv {
			return
		}
		switch vOp {
		case "=":
			br.ensureOwnedDefs()
			d := makeTemplateDef{override: prevDef.override || vOv}
			collectTemplateDefLine(&d, vVal, true, steps)
			br.defs[vName] = d
		case ":=", "::=", ":::=":
			br.ensureOwnedDefs()
			d := freezeImmediateTemplateDef([]string{vVal}, preDefs, []makeVarEnv{preEnv}, overflow, steps)
			d.override = prevDef.override || vOv
			br.defs[vName] = d
		case "?=":
			// Per GNU Make §6.5, `?=` keeps any existing definition (including
			// an existing helper definition or defined-as-empty variable) intact.
			// When undefined, record the default body while keeping override=false
			// so CLI/environment overrides remain fail-closed.
			if !alreadyDefined {
				br.ensureOwnedDefs()
				d := makeTemplateDef{override: false}
				collectTemplateDefLine(&d, vVal, true, steps)
				br.defs[vName] = d
			}
		case "+=":
			br.ensureOwnedDefs()
			switch {
			case envExists && prevEnv.simple:
				// Per GNU Make §6.6, appending to a simply-expanded (`:=`/`::=`)
				// variable expands the appended text immediately at assignment time.
				frozen := freezeImmediateTemplateDef([]string{vVal}, preDefs, []makeVarEnv{preEnv}, overflow, steps)
				nextDef := prevDef
				nextDef.override = prevDef.override || vOv
				if len(frozen.rawLines) > 0 {
					if len(nextDef.rawLines) > 0 {
						nextLines := slices.Clone(nextDef.rawLines)
						last := len(nextLines) - 1
						nextLines[last] = joinMakeSpace(nextLines[last], frozen.rawLines[0])
						if len(frozen.rawLines) > 1 {
							nextLines = append(nextLines, frozen.rawLines[1:]...)
						}
						nextDef.rawLines = nextLines
					} else {
						nextDef.rawLines = slices.Clone(frozen.rawLines)
					}
				}
				frozenMeta := frozen
				frozenMeta.rawLines = nil
				mergeMakeTemplateDef(&nextDef, frozenMeta)
				br.defs[vName] = nextDef
				if curSt, ok := br.env[vName]; ok && curSt.unresolved && !prevEnv.unresolved &&
					!frozen.unresolvedDynamic && !frozen.freezeOverflow &&
					len(frozen.rawLines) == 1 && !strings.Contains(frozen.rawLines[0], "$") {
					curSt.val = joinMakeSpace(prevEnv.val, frozen.rawLines[0])
					curSt.unresolved = false
					br.env[vName] = curSt
				}
			case defAlreadyDefined && len(prevDef.rawLines) > 0:
				nextLines := slices.Clone(prevDef.rawLines)
				last := len(nextLines) - 1
				nextLines[last] = joinMakeSpace(nextLines[last], vVal)
				nextDef := prevDef
				nextDef.rawLines = nextLines
				nextDef.override = prevDef.override || vOv
				var tmpDef makeTemplateDef
				collectTemplateDefLine(&tmpDef, vVal, true, steps)
				tmpDef.rawLines = nil
				mergeMakeTemplateDef(&nextDef, tmpDef)
				br.defs[vName] = nextDef
			default:
				d := makeTemplateDef{override: prevDef.override || vOv}
				collectTemplateDefLine(&d, vVal, true, steps)
				br.defs[vName] = d
			}
		case "!=":
			if makeShellBangRHSMayEmitEval(vVal) {
				br.ensureOwnedDefs()
				br.defs[vName] = makeTemplateDef{freezeOverflow: true, override: prevDef.override || vOv}
			} else if defExists {
				br.ensureOwnedDefs()
				delete(br.defs, vName)
			}
		default:
			if defExists {
				br.ensureOwnedDefs()
				delete(br.defs, vName)
			}
		}
	}
}

func makeDefineBodyMayInvokeEval(rawLines []string) bool {
	for _, rl := range rawLines {
		if strings.Contains(rl, "$(eval") || strings.Contains(rl, "${eval") ||
			strings.Contains(rl, "$(call") || strings.Contains(rl, "${call") ||
			strings.Contains(rl, "$(shell") || strings.Contains(rl, "${shell") ||
			strings.Contains(rl, "$($") || strings.Contains(rl, "${$") {
			return true
		}
	}
	return false
}

// applyDefineBlock applies a top-level `define ... endef` block across every
// active paired `(env, defs)` branch while preserving branch-local helper
// existence and `:=` / `+=` / `?=` / `override` semantics.
func (bt *evalBranchTracker) applyDefineBlock(defNameExpr, defOp string, defIsOverride bool, rawLines []string) {
	if bt.inDeadBranch() {
		return
	}
	isSimpleOp := defOp == ":=" || defOp == "::=" || defOp == ":::="
	bodyMayEval := (defOp == "!=" && makeShellBangLinesMayEmitEval(rawLines)) || makeDefineBodyMayInvokeEval(rawLines)
	var deduped []evalBranchSnapshot
	for i := range bt.branches {
		br := &bt.branches[i]
		preEnv := maps.Clone(br.env)
		preDefs := br.defs
		expName, u, ov := expandMakeVarsChecked(defNameExpr, preEnv, 0, false)
		cliOverridableName := strings.Contains(defNameExpr, "$") && hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(defNameExpr, preEnv))
		if u || ov || cliOverridableName {
			br.hasUnresolvedDefine = true
			if bodyMayEval {
				br.hasUnresolvedEvalDefine = true
			}
			if defOp != "?=" {
				for k, st := range br.env {
					if defIsOverride || !st.override {
						st.unresolved = true
						br.env[k] = st
					}
				}
				if len(br.defs) > 0 {
					br.ensureOwnedDefs()
					for k, d := range br.defs {
						if defIsOverride || !d.override {
							d.maybeUnresolvedDefine = true
							br.defs[k] = d
						}
					}
				}
			}
		}
		if !u && !ov {
			if resolved := strings.TrimSpace(expName); resolved != "" {
				prevEnv, envExists := preEnv[resolved]
				prevDef, defExists := preDefs[resolved]
				envAlreadyDefined := envExists && (!prevEnv.cliCleared || prevEnv.val != "" || prevEnv.unresolved)
				defAlreadyDefined := defExists && (len(prevDef.rawLines) > 0 || prevDef.override || prevDef.partialOverride)
				alreadyDefined := envAlreadyDefined || defAlreadyDefined
				isProtected := (envExists && prevEnv.override) || (defExists && prevDef.override)
				if (!isProtected || defIsOverride) && (defOp != "?=" || !alreadyDefined) {
					simple := isSimpleOp || (defOp == "+=" && envExists && prevEnv.simple)
					br.env[resolved] = makeVarState{
						simple:     simple,
						unresolved: true,
						overflow:   prevEnv.overflow,
						override:   prevEnv.override || defIsOverride,
						cliCleared: prevEnv.cliCleared,
					}
					br.ensureOwnedDefs()
					immediate := isSimpleOp || (defOp == "+=" && envExists && prevEnv.simple) || defOp == "!="
					if immediate {
						frozen := freezeImmediateTemplateDef(rawLines, preDefs, []makeVarEnv{preEnv}, bt.overflow, &bt.steps)
						if defOp == "!=" && makeShellBangLinesMayEmitEval(rawLines) {
							frozen.freezeOverflow = true
						}
						if defOp != "+=" {
							frozen.override = prevDef.override || defIsOverride
							frozen.partialOverride = false
							br.defs[resolved] = frozen
						} else {
							nextDef := prevDef
							mergeMakeTemplateDef(&nextDef, frozen)
							nextDef.override = prevDef.override || defIsOverride
							nextDef.partialOverride = false
							br.defs[resolved] = nextDef
						}
					} else {
						var nextDef makeTemplateDef
						if defOp == "+=" {
							nextDef = prevDef
							nextDef.override = prevDef.override || defIsOverride
						} else {
							nextDef = makeTemplateDef{override: prevDef.override || defIsOverride}
						}
						for _, dl := range rawLines {
							collectTemplateDefLine(&nextDef, dl, true, &bt.steps)
						}
						br.defs[resolved] = nextDef
					}
				}
			}
		}
		var dupOv bool
		deduped, dupOv = appendUniqueEvalBranch(deduped, *br, &bt.steps)
		if dupOv {
			bt.overflow = true
		}
	}
	if len(deduped) > 0 {
		bt.branches = deduped
	}
}

// applyVarMutation applies an `undefine` or global variable assignment across
// all pre-pass candidate lines to every active paired `(env, defs)` branch,
// deduplicating and enforcing maxMakeCandidates during accumulation.
func (bt *evalBranchTracker) applyVarMutation(preLines []string) bool {
	if len(preLines) == 0 {
		return false
	}
	_, _, isUndef := parseMakeUndefine(preLines[0])
	_, _, _, _, isAssign := parseMakeGlobalVarAssign(preLines[0])
	if !isUndef && !isAssign {
		return false
	}
	if len(preLines) == 1 {
		var deduped []evalBranchSnapshot
		for i := range bt.branches {
			applySingleBranchMutation(&bt.branches[i], preLines[0], bt.overflow, &bt.steps)
			var ov bool
			deduped, ov = appendUniqueEvalBranch(deduped, bt.branches[i], &bt.steps)
			if ov {
				bt.overflow = true
			}
		}
		if len(deduped) > 0 {
			bt.branches = deduped
		}
		return true
	}
	var merged []evalBranchSnapshot
	for _, pl := range preLines {
		for _, base := range bt.branches {
			cand := cloneEvalBranchSnapshot(base)
			applySingleBranchMutation(&cand, pl, bt.overflow, &bt.steps)
			var ov bool
			merged, ov = appendUniqueEvalBranch(merged, cand, &bt.steps)
			if ov {
				bt.overflow = true
			}
		}
	}
	if len(merged) > 0 {
		bt.branches = merged
	}
	return true
}

// applyVarMutationPaired applies each branch's own pre-pass candidate line(s)
// strictly to that branch without cross-pairing values from sibling branches.
func (bt *evalBranchTracker) applyVarMutationPaired(perBranch [][]string) bool {
	hasMutation := false
	for _, lines := range perBranch {
		for _, pl := range lines {
			for _, sub := range strings.Split(pl, "\n") {
				_, _, isUndef := parseMakeUndefine(sub)
				_, _, _, _, isAssign := parseMakeGlobalVarAssign(sub)
				if isUndef || isAssign {
					hasMutation = true
					break
				}
			}
			if hasMutation {
				break
			}
		}
		if hasMutation {
			break
		}
	}
	if !hasMutation {
		return false
	}
	var merged []evalBranchSnapshot
	for i := range bt.branches {
		var brLines []string
		if i < len(perBranch) {
			brLines = perBranch[i]
		}
		if len(brLines) == 0 {
			var ov bool
			merged, ov = appendUniqueEvalBranch(merged, bt.branches[i], &bt.steps)
			if ov {
				bt.overflow = true
			}
			continue
		}
		if len(brLines) == 1 {
			applySingleBranchMutation(&bt.branches[i], brLines[0], bt.overflow, &bt.steps)
			var ov bool
			merged, ov = appendUniqueEvalBranch(merged, bt.branches[i], &bt.steps)
			if ov {
				bt.overflow = true
			}
			continue
		}
		for _, pl := range brLines {
			cand := cloneEvalBranchSnapshot(bt.branches[i])
			applySingleBranchMutation(&cand, pl, bt.overflow, &bt.steps)
			var ov bool
			merged, ov = appendUniqueEvalBranch(merged, cand, &bt.steps)
			if ov {
				bt.overflow = true
			}
		}
	}
	if len(merged) > 0 {
		bt.branches = merged
	}
	return true
}

// expandEvalTemplatePostPassLinesPaired expands each branch's pre-pass lines
// strictly against that branch's own `(br.env, br.defs)` snapshot so sibling
// conditional arms never cross-pair variables and helper definitions.
func expandEvalTemplatePostPassLinesPaired(perBranch [][]string, bt *evalBranchTracker) []string {
	if bt.overflow || len(bt.branches) == 0 {
		return flattenEvalBranchPreLines(perBranch)
	}
	var out []string
	for i, br := range bt.branches {
		if i >= len(perBranch) {
			break
		}
		for _, pl := range perBranch[i] {
			if strings.Contains(pl, "$") && !strings.HasPrefix(pl, "\t") {
				expandedAny := false
				for _, expLine := range substituteFrozenSingleDollarVarsMulti(pl, nil, br.env, br.defs, true, 0) {
					if strings.TrimSpace(expLine) != "" {
						expandedAny = true
						if !slices.Contains(out, expLine) {
							out = append(out, expLine)
						}
					}
				}
				if expandedAny {
					continue
				}
			}
			if !slices.Contains(out, pl) {
				out = append(out, pl)
			}
		}
	}
	return out
}

// expandEvalTemplatePostPassLines expands non-recipe lines containing `$`
// against each paired `(br.env, br.defs)` snapshot in bt (with CLI placeholders
// enabled) so helper calls such as `$(call check_target,fmt):` resolve before
// wildcard fallback without cross-pairing unrelated conditional branches.
func expandEvalTemplatePostPassLines(preLines []string, bt *evalBranchTracker) []string {
	var out []string
	for _, pl := range preLines {
		if strings.Contains(pl, "$") && !strings.HasPrefix(pl, "\t") && !bt.overflow && len(bt.branches) > 0 {
			expandedAny := false
			for _, br := range bt.branches {
				for _, expLine := range substituteFrozenSingleDollarVarsMulti(pl, nil, br.env, br.defs, true, 0) {
					if strings.TrimSpace(expLine) != "" {
						expandedAny = true
						if !slices.Contains(out, expLine) {
							out = append(out, expLine)
						}
					}
				}
			}
			if expandedAny {
				continue
			}
		}
		if !slices.Contains(out, pl) {
			out = append(out, pl)
		}
	}
	return out
}

// mergeFrozenRuleHeaderCandidates collapses multiple candidate recipe-less
// target-header expansions of the same source line that share an identical RHS
// (e.g. `foo:` and `test:` from conditional branches or CLI-override
// placeholders) into a single multi-target Make header (`foo test:`) so a
// following tabbed recipe line attaches to every candidate target.
func mergeFrozenRuleHeaderCandidates(cands []string) []string {
	if len(cands) <= 1 {
		return cands
	}
	var mergedLHS []string
	commonRHS := ""
	commonDC := false
	for idx, c := range cands {
		targets, dc, _, hasInline, _, _, ok := parseMakefileTargetHeaderWithState(c)
		if !ok || hasInline {
			return cands
		}
		colonIdx := findUnescapedMakeColon(c)
		if colonIdx <= 0 {
			return cands
		}
		rhs := c[colonIdx:]
		if idx == 0 {
			commonRHS = rhs
			commonDC = dc
		} else if rhs != commonRHS || dc != commonDC {
			return cands
		}
		for _, t := range targets {
			if !slices.Contains(mergedLHS, t) {
				mergedLHS = append(mergedLHS, t)
			}
		}
	}
	if len(mergedLHS) == 0 {
		return cands
	}
	return []string{strings.Join(mergedLHS, " ") + commonRHS}
}

// stripExpandedMakeCallsAndUnescapeDouble models one immediate GNU Make
// expansion pass (`:=`/`::=`/`:::=`) over line while single-dollar variable,
// `$(call ...)`, `$(value ...)`, and `$(eval ...)` expansions are resolved
// separately at freeze time: literal text is preserved, `$$` unescapes to `$`
// (preserving genuinely deferred references such as `$$(LATE)` and
// `$$(eval ...)`), single-dollar positional `$(1)`..`$(9)` substitute callArgs
// with one immediate `$$` unescape pass, and already-expanded single-dollar
// `$(VAR)`/`$(call ...)`/`$(value ...)`/`$(eval ...)` forms outside built-in
// Make function arguments are dropped so `SAVED := $(CURRENT)` does not retain
// a stale late-bound reference to `CURRENT`.
func stripExpandedMakeCallsAndUnescapeDouble(line string, callArgs []string, depth int) string {
	if depth > 8 {
		return strings.ReplaceAll(line, "$$", "$")
	}
	var b strings.Builder
	b.Grow(len(line))
	for i := 0; i < len(line); i++ {
		if line[i] != '$' || i+1 >= len(line) {
			b.WriteByte(line[i])
			continue
		}
		next := line[i+1]
		if next == '$' {
			b.WriteByte('$')
			i++
			continue
		}
		if next == '(' || next == '{' {
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(line) && nest > 0 {
				if line[j] == next {
					nest++
				} else if line[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest != 0 {
				b.WriteString(line[i:])
				break
			}
			inner := line[i+2 : j]
			trimmedInner := strings.TrimSpace(inner)
			if len(callArgs) > 0 {
				if idx, err := strconv.Atoi(trimmedInner); err == nil && idx >= 1 && idx <= len(callArgs) {
					b.WriteString(stripExpandedMakeCallsAndUnescapeDouble(strings.TrimSpace(callArgs[idx-1]), nil, depth+1))
					i = j
					continue
				}
			}
			head := makeExprHeadToken(trimmedInner)
			hasArgs := len(head) < len(trimmedInner) && (trimmedInner[len(head)] == ' ' || trimmedInner[len(head)] == '\t')
			switch {
			case !hasArgs && trimmedInner == "__FROZEN_CLI__":
				b.WriteString(line[i : j+1])
			case !hasArgs && !strings.ContainsAny(trimmedInner, " \t,:"):
				// Direct variable reference `$(VAR)` or computed `$($(X))`:
				// already expanded at freeze time via queue/dynamic scan.
			case hasArgs && (head == "call" || head == "value" || head == "eval"):
				// Already expanded/evaluated at freeze time.
			case hasArgs:
				// Preserve Make built-in function syntax and its condition/argument
				// expressions intact (substituting callArgs and unescaping `$$`
				// without erasing condition variables to empty falsy strings).
				substArgs := strings.ReplaceAll(substituteSingleDollarMakeCallArgs(strings.TrimLeft(trimmedInner[len(head):], " \t"), callArgs), "$$", "$")
				b.WriteByte('$')
				b.WriteByte(next)
				b.WriteString(head)
				b.WriteByte(' ')
				b.WriteString(substArgs)
				b.WriteByte(closeCh)
			default:
				// Substitution reference `$(VAR:a=b)` or similar: already expanded at freeze time.
			}
			i = j
			continue
		}
		if next >= '1' && next <= '9' && len(callArgs) >= int(next-'0') {
			b.WriteString(stripExpandedMakeCallsAndUnescapeDouble(strings.TrimSpace(callArgs[int(next-'0')-1]), nil, depth+1))
			i++
			continue
		}
		if next == ' ' || next == '\t' {
			b.WriteByte('$')
			continue
		}
		// Single-char variable ref `$X`: already expanded at freeze time.
		i++
	}
	return b.String()
}

// expandMakeFreezeLines expands a single line during immediate `:=` freezing,
// unwrapping Make conditional/text built-in functions (`if`, `or`, `and`,
// `strip`, `subst`, `filter`, `filter-out`, `foreach`) against read-time envs
// so reachable branch payloads (e.g. `$(if $(USE_SHORT),export GOFLAGS := -short)`)
// materialize into frozen.rawLines while stale empty variable refs are still
// dropped.
func expandMakeFreezeLines(line string, callArgs []string, envs []makeVarEnv, prevDefs map[string]makeTemplateDef, globalOverflow bool, depth int) []string {
	if depth > 8 {
		if res := stripExpandedMakeCallsAndUnescapeDouble(line, callArgs, depth); strings.TrimSpace(res) != "" {
			return []string{res}
		}
		return nil
	}
	trimmed := strings.TrimSpace(line)
	if inner, ok := unwrapSingleMakeVarExpr(trimmed); ok {
		ti := strings.TrimLeft(inner, " \t")
		head := makeExprHeadToken(ti)
		if len(head) < len(ti) && (ti[len(head)] == ' ' || ti[len(head)] == '\t') {
			rest := strings.TrimLeft(ti[len(head):], " \t")
			switch head {
			case "if":
				parts := splitMakeTopLevelCommas(rest)
				if len(parts) >= 2 {
					cond := substituteSingleDollarMakeCallArgs(parts[0], callArgs)
					canBeTruthy, canBeEmpty := evalMakeCondTruthiness(cond, envs, globalOverflow)
					var out []string
					if canBeTruthy {
						out = append(out, expandMakeFreezeLines(parts[1], callArgs, envs, prevDefs, globalOverflow, depth+1)...)
					}
					if canBeEmpty && len(parts) >= 3 {
						out = append(out, expandMakeFreezeLines(parts[2], callArgs, envs, prevDefs, globalOverflow, depth+1)...)
					}
					return out
				}
			case "and":
				// Per GNU Make §8.4, `$(and c1,...,cn)` short-circuits to "" on
				// the first empty operand and yields ONLY the last operand when
				// all preceding guards are non-empty.
				parts := splitMakeTopLevelCommas(rest)
				for idx, p := range parts {
					if idx == len(parts)-1 {
						return expandMakeFreezeLines(p, callArgs, envs, prevDefs, globalOverflow, depth+1)
					}
					cand := substituteSingleDollarMakeCallArgs(p, callArgs)
					canBeTruthy, _ := evalMakeCondTruthiness(cand, envs, globalOverflow)
					if !canBeTruthy {
						return nil
					}
				}
				return nil
			case "or":
				// Per GNU Make §8.4, `$(or c1,...,cn)` yields the first
				// non-empty operand and short-circuits before subsequent
				// fallback operands.
				var out []string
				for _, p := range splitMakeTopLevelCommas(rest) {
					cand := substituteSingleDollarMakeCallArgs(p, callArgs)
					canBeTruthy, canBeEmpty := evalMakeCondTruthiness(cand, envs, globalOverflow)
					if canBeTruthy {
						for _, res := range expandMakeFreezeLines(p, callArgs, envs, prevDefs, globalOverflow, depth+1) {
							if !slices.Contains(out, res) {
								out = append(out, res)
							}
						}
					}
					if !canBeEmpty {
						break
					}
				}
				return out
			case "strip":
				return expandMakeFreezeLines(rest, callArgs, envs, prevDefs, globalOverflow, depth+1)
			case "subst":
				parts := splitMakeTopLevelCommas(rest)
				if len(parts) == 3 {
					from := substituteSingleDollarMakeCallArgs(parts[0], callArgs)
					to := substituteSingleDollarMakeCallArgs(parts[1], callArgs)
					if !strings.Contains(from, "$") && !strings.Contains(to, "$") {
						replaced := makeSubst(from, to, parts[2])
						return expandMakeFreezeLines(replaced, callArgs, envs, prevDefs, globalOverflow, depth+1)
					}
				}
			case "filter", "filter-out":
				parts := splitMakeTopLevelCommas(rest)
				if len(parts) == 2 {
					out := expandMakeFreezeLines(parts[1], callArgs, envs, prevDefs, globalOverflow, depth+1)
					if res := stripExpandedMakeCallsAndUnescapeDouble(line, callArgs, depth); strings.TrimSpace(res) != "" && !slices.Contains(out, res) {
						out = append(out, res)
					}
					return out
				}
			case "foreach":
				parts := splitMakeTopLevelCommas(rest)
				if len(parts) == 3 {
					varName := strings.TrimSpace(substituteSingleDollarMakeCallArgs(parts[0], callArgs))
					rawList := substituteSingleDollarMakeCallArgs(parts[1], callArgs)
					body := parts[2]
					var loopVals []string
					addVal := func(v string) {
						if v != "" && !slices.Contains(loopVals, v) && len(loopVals) < maxMakeCandidates {
							loopVals = append(loopVals, v)
						}
					}
					needCLIPlaceholder := globalOverflow || len(envs) == 0
					if !strings.Contains(rawList, "$") {
						needCLIPlaceholder = false
						for _, w := range strings.Fields(rawList) {
							addVal(w)
						}
					} else if !needCLIPlaceholder {
						cands, ov := expandMakeTargetCandidatesInEnvs(rawList, envs, globalOverflow, nil)
						if ov {
							needCLIPlaceholder = true
						}
						for _, c := range cands {
							if strings.Contains(c, "$") {
								needCLIPlaceholder = true
							} else {
								addVal(c)
							}
						}
						for _, env := range envs {
							if hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(rawList, env)) {
								needCLIPlaceholder = true
								break
							}
						}
					}
					if needCLIPlaceholder {
						addVal("$(__FROZEN_CLI__)")
					}
					var out []string
					for _, lv := range loopVals {
						instBody := substituteSingleDollarNamedMakeVar(body, varName, lv)
						for _, res := range expandMakeFreezeLines(instBody, callArgs, envs, prevDefs, globalOverflow, depth+1) {
							if !slices.Contains(out, res) {
								out = append(out, res)
							}
						}
					}
					return mergeFrozenRuleHeaderCandidates(out)
				}
			}
		}
	}
	if len(envs) > 0 && strings.Contains(line, "$") {
		var out []string
		for _, env := range envs {
			for _, res := range substituteFrozenSingleDollarVarsMulti(line, callArgs, env, prevDefs, false, depth) {
				if strings.TrimSpace(res) != "" && !slices.Contains(out, res) {
					out = append(out, res)
				}
			}
			for _, res := range substituteFrozenSingleDollarVarsMulti(line, callArgs, env, prevDefs, true, depth) {
				if strings.TrimSpace(res) != "" && !slices.Contains(out, res) {
					out = append(out, res)
				}
			}
		}
		return mergeFrozenRuleHeaderCandidates(out)
	}
	if res := stripExpandedMakeCallsAndUnescapeDouble(line, callArgs, depth); strings.TrimSpace(res) != "" {
		return []string{res}
	}
	return nil
}

// freezeImmediateTemplateDef computes the template definition stored by an
// immediate GNU Make assignment (`:=`, `::=`, `:::=`, simple `+=`, or
// `define X :=`) by eagerly expanding direct variable/template references
// (`$(VAR)`, `${VAR}`, `$(value VAR)`, `$(call ...)`) against prevDefs so
// subsequent redefinitions (e.g. `SAVED_FLAGS := $(CURRENT_FLAGS)` followed by
// `CURRENT_FLAGS =`) do not erase the frozen definition, while dropping stale
// late-bound references to already-expanded variables and failing closed
// deterministically if the freeze state cap is exceeded.
func freezeImmediateTemplateDef(rhsLines []string, prevDefs map[string]makeTemplateDef, envs []makeVarEnv, globalOverflow bool, steps *int) makeTemplateDef {
	var frozen makeTemplateDef
	for _, line := range rhsLines {
		for _, residual := range expandMakeFreezeLines(line, nil, envs, prevDefs, globalOverflow, 0) {
			for _, subLine := range strings.Split(residual, "\n") {
				if strings.TrimSpace(subLine) != "" {
					collectTemplateDefLine(&frozen, subLine, false, steps)
				}
			}
		}
	}
	type freezeFrame struct {
		name      string
		args      []string
		isPattern bool
		fromValue bool
	}
	var queue []freezeFrame
	for _, line := range rhsLines {
		trimmed := stripUnescapedMakeComment(line)
		if trimmed == "" {
			continue
		}
		calls, _, dyn := scanMakeTemplateInvocationsEx(trimmed, false, true, false, envs, globalOverflow, steps)
		if dyn {
			frozen.dynamic = true
			frozen.unresolvedDynamic = true
		}
		for _, c := range calls {
			queue = append(queue, freezeFrame{name: c.name, args: c.args, isPattern: c.isPattern, fromValue: c.fromValue})
		}
	}
	const maxFreezeStates = 32
	visited := map[string]bool{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.isPattern {
			var matched []string
			for defName := range prevDefs {
				if makeUnresolvedTargetCanMatch(cur.name, defName) {
					matched = append(matched, defName)
				}
			}
			slices.Sort(matched)
			for _, defName := range matched {
				queue = append(queue, freezeFrame{name: defName, args: cur.args, fromValue: cur.fromValue})
			}
			continue
		}
		key := cur.name + "\x00" + strings.Join(cur.args, "\x00")
		if cur.fromValue {
			key = "V\x00" + key
		}
		if visited[key] {
			continue
		}
		if len(visited) >= maxFreezeStates {
			frozen.freezeOverflow = true
			break
		}
		visited[key] = true
		refDef, ok := prevDefs[cur.name]
		if !ok {
			continue
		}
		if refDef.unresolvedDynamic || (refDef.dynamic && len(refDef.rawLines) == 0) {
			frozen.dynamic = true
			frozen.unresolvedDynamic = true
		}
		if refDef.freezeOverflow {
			frozen.freezeOverflow = true
		}
		if cur.fromValue {
			// `$(value VAR)` captures VAR's literal unexpanded text, deferring
			// any single-dollar `$(eval ...)` or late-defined `$(PAYLOAD)`
			// references until the saved variable is later expanded/evaluated.
			if refDef.dynamic {
				frozen.dynamic = true
			}
			for _, eb := range refDef.singleEvalBodies {
				if !slices.Contains(frozen.singleEvalBodies, eb) {
					frozen.singleEvalBodies = append(frozen.singleEvalBodies, eb)
				}
			}
			for _, eb := range refDef.doubleEvalBodies {
				if !slices.Contains(frozen.doubleEvalBodies, eb) {
					frozen.doubleEvalBodies = append(frozen.doubleEvalBodies, eb)
				}
			}
			for _, rawLine := range refDef.rawLines {
				if !slices.Contains(frozen.rawLines, rawLine) {
					collectTemplateDefLine(&frozen, rawLine, true, steps)
				}
			}
			continue
		}
		for _, rawLine := range refDef.rawLines {
			// Re-scan refDef.rawLines with read-time envs so indirect computed
			// references (e.g. `CUR = $($(PROFILE)_FLAGS)` frozen by
			// `SAVED := $(CUR)`) expand pattern-matching profiles and hit
			// freezeOverflow / unresolvedDynamic deterministically.
			substRaw := substituteSingleDollarMakeCallArgs(rawLine, cur.args)
			if trimmedRaw := stripUnescapedMakeComment(substRaw); trimmedRaw != "" {
				lineCalls, _, lineDyn := scanMakeTemplateInvocationsEx(trimmedRaw, false, true, false, envs, globalOverflow, steps)
				if lineDyn {
					frozen.dynamic = true
					frozen.unresolvedDynamic = true
				}
				for _, lc := range lineCalls {
					if lc.inEval {
						continue
					}
					queue = append(queue, freezeFrame{name: lc.name, args: lc.args, isPattern: lc.isPattern, fromValue: lc.fromValue})
				}
			}
			for _, expanded := range expandMakeFreezeLines(rawLine, cur.args, envs, prevDefs, globalOverflow, 0) {
				for _, subLine := range strings.Split(expanded, "\n") {
					if strings.TrimSpace(subLine) != "" && !slices.Contains(frozen.rawLines, subLine) {
						collectTemplateDefLine(&frozen, subLine, false, steps)
					}
				}
			}
		}
		for _, eb := range refDef.doubleEvalBodies {
			expanded := substituteMakeCallArgs(strings.ReplaceAll(eb, "$$", "$"), cur.args)
			if !slices.Contains(frozen.singleEvalBodies, expanded) {
				frozen.singleEvalBodies = append(frozen.singleEvalBodies, expanded)
			}
		}
		for _, sub := range refDef.calls {
			if sub.inEval {
				continue
			}
			resolvedArgs := make([]string, len(sub.args))
			for i, a := range sub.args {
				resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), cur.args)
			}
			queue = append(queue, freezeFrame{name: sub.name, args: resolvedArgs, isPattern: sub.isPattern, fromValue: sub.fromValue})
		}
	}
	return frozen
}

// makefileTargetsWithUnconditionalExplicitRecipe returns concrete (non-pattern,
// non-variable) targets that unconditionally declare an explicit recipe (either
// an inline `;` recipe or at least one tab-indented recipe line outside
// conditional directives), expanding target variables in source order as GNU
// Make parses rule headers. Per GNU Make §10.5, targets with an explicit recipe
// do not trigger implicit `%` pattern-rule search.
func makefileTargetsWithUnconditionalExplicitRecipe(makefileText string, steps *int) map[string]bool {
	lines := makefileJoinNonRecipeContinuations(makefileText)
	out := map[string]bool{}
	vt := newMakeVarTracker()
	defineDepth := 0
	condDepth := 0
	ruleState := newMakeRuleStateTracker()
	continuingRecipe := false
	var curTargets []string

	markTargets := func() {
		for _, tgt := range curTargets {
			out[tgt] = true
		}
	}

	for _, line := range lines {
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
			} else if isMakeEndefLine(line) {
				defineDepth--
				if defineDepth == 0 {
					vt.endDefineBlock()
				}
			} else {
				vt.noteDefineBodyLine(line)
			}
			continue
		}
		if continuingRecipe {
			part := strings.TrimPrefix(line, "\t")
			continuingRecipe = endsWithUnescapedBackslash(part)
			continue
		}
		if strings.HasPrefix(line, "\t") && ruleState.canBeInRule && (!ruleState.canBeNonRecipe || !isTabLineMakeNonRecipeSyntax(line)) {
			if condDepth == 0 && !ruleState.canBeNonRecipe {
				markTargets()
			}
			continuingRecipe = endsWithUnescapedBackslash(line[1:])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if cond := classifyMakefileConditionalLine(trimmed); cond != makeCondNone {
			vt.handleCondLine(trimmed)
			ruleState.syncCondFromVarTracker(trimmed, vt)
			switch cond {
			case makeCondOpen:
				condDepth++
			case makeCondClose:
				if condDepth > 0 {
					condDepth--
				}
			case makeCondElse, makeCondNone:
			}
			continue
		}
		if _, _, _, ok := vt.handleDefineHeader(line); ok {
			ruleState.exitRule()
			curTargets = nil
			defineDepth = 1
			continue
		}
		if vt.handleUndefine(line) {
			ruleState.exitRule()
			curTargets = nil
			continue
		}
		if vt.handleGlobalVarAssign(line) {
			ruleState.exitRule()
			curTargets = nil
			continue
		}
		if vt.handleIncludeOrEvalSideEffects(line) {
			ruleState.exitRule()
			curTargets = nil
			continue
		}
		rawTargets, _, inlineRecipe, hasInlineRecipe, _, _, ok := parseMakefileTargetHeaderWithState(line)
		if !ok {
			ruleState.exitRule()
			curTargets = nil
			continue
		}
		ruleState.enterRule()
		if hasInlineRecipe {
			continuingRecipe = endsWithUnescapedBackslash(inlineRecipe)
		}
		curTargets = nil
		if condDepth != 0 {
			continue
		}
		for _, rt := range rawTargets {
			if strings.Contains(rt, "%") {
				continue
			}
			if !strings.Contains(rt, "$") {
				normRT := normalizeMakeTargetName(rt)
				if normRT != "" && !slices.Contains(curTargets, normRT) {
					curTargets = append(curTargets, normRT)
				}
				continue
			}
			// Only mark concrete targets whose name is immune to CLI override
			// and resolves identically across every active branch environment.
			if vt.overflow || len(vt.envs) == 0 {
				continue
			}
			var common map[string]bool
			immune := true
			for _, env := range vt.envs {
				if hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(rt, env)) {
					immune = false
					break
				}
				vt.steps++
				exp, u, ov := expandMakeVarsChecked(rt, env, 0, false)
				if u || ov {
					immune = false
					break
				}
				envSet := map[string]bool{}
				for _, c := range splitMakeWords(exp) {
					c = normalizeMakeTargetName(c)
					if c != "" && !strings.Contains(c, "%") && !strings.Contains(c, "$") {
						envSet[c] = true
					}
				}
				if common == nil {
					common = envSet
				} else {
					for k := range common {
						if !envSet[k] {
							delete(common, k)
						}
					}
				}
			}
			if immune {
				for c := range common {
					if !slices.Contains(curTargets, c) {
						curTargets = append(curTargets, c)
					}
				}
			}
		}
		if hasInlineRecipe {
			markTargets()
		}
	}
	if steps != nil {
		*steps += vt.steps
	}
	return out
}

func makeVarCanBeSimple(envs []makeVarEnv, name string) bool {
	for _, env := range envs {
		if st, ok := env[name]; ok && st.simple {
			return true
		}
	}
	return false
}

func makeVarCanBeRecursive(envs []makeVarEnv, name string) bool {
	if len(envs) == 0 {
		return true
	}
	for _, env := range envs {
		st, ok := env[name]
		if !ok || !st.simple {
			return true
		}
	}
	return false
}

func isMakeImmediateAssignOp(op string, envs []makeVarEnv, name string) bool {
	switch op {
	case ":=", "::=", ":::=", "!=":
		return true
	case "+=":
		return makeVarCanBeSimple(envs, name)
	default:
		return false
	}
}

func makeTokenLiteralPrefixSuffix(tok string) (prefix, suffix string, hasWild bool) {
	firstWild := -1
	lastWildEnd := -1
	for i := 0; i < len(tok); i++ {
		if tok[i] == '\\' && i+1 < len(tok) {
			i++
			continue
		}
		if tok[i] == '%' {
			if firstWild < 0 {
				firstWild = i
			}
			lastWildEnd = i + 1
			continue
		}
		if tok[i] != '$' {
			continue
		}
		if i+1 < len(tok) && tok[i+1] == '$' {
			i++
			continue
		}
		if firstWild < 0 {
			firstWild = i
		}
		if i+1 < len(tok) && (tok[i+1] == '(' || tok[i+1] == '{') {
			openCh := tok[i+1]
			closeCh := byte(')')
			if openCh == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(tok) && nest > 0 {
				if tok[j] == openCh {
					nest++
				} else if tok[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest == 0 {
				lastWildEnd = j + 1
				i = j
				continue
			}
			lastWildEnd = len(tok)
			break
		}
		if i+1 < len(tok) {
			lastWildEnd = i + 2
			i++
		} else {
			lastWildEnd = len(tok)
		}
	}
	if firstWild < 0 {
		return tok, tok, false
	}
	prefix = unescapeMakePercent(strings.ReplaceAll(tok[:firstWild], "$$", "$"))
	if lastWildEnd < len(tok) {
		suffix = unescapeMakePercent(strings.ReplaceAll(tok[lastWildEnd:], "$$", "$"))
	}
	if firstWild == 0 && lastWildEnd == len(tok) {
		if fp, fs, ok := makeFuncLiteralBounds(tok); ok {
			return fp, fs, true
		}
	}
	return prefix, suffix, true
}

// unwrapSingleMakeVarExpr reports whether tok is a single balanced GNU Make
// `$(...)` or `${...}` expression whose opening delimiter at tok[1] closes at
// the final byte of tok (rejecting concatenated tokens such as
// `$(addprefix bin/,$(A))$(X)`).
func unwrapSingleMakeVarExpr(tok string) (string, bool) {
	if len(tok) < 4 || tok[0] != '$' {
		return "", false
	}
	openCh := tok[1]
	var closeCh byte
	switch openCh {
	case '(':
		closeCh = ')'
	case '{':
		closeCh = '}'
	default:
		return "", false
	}
	nest := 1
	for i := 2; i < len(tok); i++ {
		switch tok[i] {
		case openCh:
			nest++
		case closeCh:
			nest--
			if nest == 0 {
				if i == len(tok)-1 {
					return tok[2:i], true
				}
				return "", false
			}
		}
	}
	return "", false
}

// makeFuncLiteralBounds extracts guaranteed literal word prefix/suffix bounds
// from a single whole-token GNU Make `$(addprefix P,L)` or `$(addsuffix S,L)`
// call when the affix argument is static (no `$`) and contains no whitespace
// (so every expanded output word necessarily begins with P's literal prefix or
// ends with S's literal suffix).
func makeFuncLiteralBounds(tok string) (prefix, suffix string, ok bool) {
	rawInner, single := unwrapSingleMakeVarExpr(tok)
	if !single {
		return "", "", false
	}
	inner := strings.TrimLeft(rawInner, " \t")
	head := makeExprHeadToken(inner)
	if len(head) >= len(inner) || (inner[len(head)] != ' ' && inner[len(head)] != '\t') {
		return "", "", false
	}
	rest := strings.TrimLeft(inner[len(head):], " \t")
	parts := splitMakeTopLevelCommas(rest)
	if len(parts) != 2 || strings.Contains(parts[0], "$") || strings.ContainsAny(parts[0], " \t\r\n") {
		return "", "", false
	}
	switch head {
	case "addprefix":
		p, _, _ := makeTokenLiteralPrefixSuffix(parts[0])
		return p, "", p != ""
	case "addsuffix":
		_, s, _ := makeTokenLiteralPrefixSuffix(parts[0])
		return "", s, s != ""
	default:
		return "", "", false
	}
}

// makeFilterOutExcludesTarget reports whether a single whole-token
// `$(filter-out E,L)` call provably excludes target (including GNU Make `./`
// path aliases such as `./test` which Make canonicalizes to `test`) via a
// static, `$`-free pattern in E.
func makeFilterOutExcludesTarget(tok, target string) bool {
	rawInner, single := unwrapSingleMakeVarExpr(tok)
	if !single {
		return false
	}
	inner := strings.TrimLeft(rawInner, " \t")
	head := makeExprHeadToken(inner)
	if head != "filter-out" || len(head) >= len(inner) || (inner[len(head)] != ' ' && inner[len(head)] != '\t') {
		return false
	}
	rest := strings.TrimLeft(inner[len(head):], " \t")
	parts := splitMakeTopLevelCommas(rest)
	if len(parts) != 2 || strings.Contains(parts[0], "$") {
		return false
	}
	normTarget := normalizeMakeTargetName(target)
	if !strings.Contains(parts[1], "$") {
		pats := strings.Fields(parts[0])
		for _, w := range strings.Fields(parts[1]) {
			filteredOut := false
			for _, p := range pats {
				if makeWordPatternMatches(p, w) {
					filteredOut = true
					break
				}
			}
			if !filteredOut && normalizeMakeTargetName(w) == normTarget {
				return false
			}
		}
		return true
	}
	excludesPlain := false
	excludesAllDotAliases := false
	for _, pat := range strings.Fields(parts[0]) {
		if makeWordPatternMatches(pat, normTarget) {
			excludesPlain = true
		}
		// Because `(./ | .//+)+<target>` is an infinite GNU Make alias family,
		// only a `%`-wildcard pattern matching `./<t>`, `././<t>`, and `.//<t>`
		// simultaneously (such as `%test` or `./%`) can exclude every alias.
		hasUnescapedPct := false
		for k := 0; k < len(pat); k++ {
			if pat[k] == '\\' && k+1 < len(pat) {
				k++
				continue
			}
			if pat[k] == '%' {
				hasUnescapedPct = true
				break
			}
		}
		if hasUnescapedPct &&
			makeWordPatternMatches(pat, "./"+normTarget) &&
			makeWordPatternMatches(pat, "././"+normTarget) &&
			makeWordPatternMatches(pat, ".//"+normTarget) {
			excludesAllDotAliases = true
		}
	}
	return excludesPlain && excludesAllDotAliases
}

// makeTargetsCanMatch reports whether two Make target tokens (either or both
// possibly containing command-line-overridable `$` variable references or `%`
// pattern stems) can match a common concrete target name.
// extractMakePatternStem matches concrete against a single-`%` GNU Make
// pattern (e.g. `step-%` against `step-smoke`) and returns the nonempty stem
// (`smoke`).
func extractMakePatternStem(pattern, concrete string) (string, bool) {
	if strings.Contains(pattern, "$") || strings.Contains(concrete, "$") || strings.Contains(concrete, "%") {
		return "", false
	}
	pctIdx := firstUnescapedMakePercent(pattern)
	if pctIdx < 0 {
		return "", false
	}
	prefix := unescapeMakePercentWithTrailing(pattern[:pctIdx], true)
	suffix := pattern[pctIdx+1:]
	if len(concrete) <= len(prefix)+len(suffix) ||
		!strings.HasPrefix(concrete, prefix) ||
		!strings.HasSuffix(concrete, suffix) {
		return "", false
	}
	return concrete[len(prefix) : len(concrete)-len(suffix)], true
}

// instantiateMakePatternStem replaces the first unescaped `%` in pattern with
// stem (e.g. `ci-%` + `smoke` -> `ci-smoke`).
func instantiateMakePatternStem(pattern, stem string) (string, bool) {
	pctIdx := firstUnescapedMakePercent(pattern)
	if pctIdx < 0 {
		return "", false
	}
	return unescapeMakePercentWithTrailing(pattern[:pctIdx], true) + stem + pattern[pctIdx+1:], true
}

func makeTargetsCanMatch(a, b string) bool {
	aVar := strings.Contains(a, "$")
	bVar := strings.Contains(b, "$")
	aPct := strings.Contains(a, "%")
	bPct := strings.Contains(b, "%")
	switch {
	case !aVar && !bVar && (!aPct || !bPct):
		return makeTargetOrPatternMatches(a, b) || makeTargetOrPatternMatches(b, a)
	case aVar && !bVar && !bPct:
		return makeUnresolvedTargetCanMatch(a, b)
	case bVar && !aVar && !aPct:
		return makeUnresolvedTargetCanMatch(b, a)
	default:
		pa, sa, _ := makeTokenLiteralPrefixSuffix(a)
		pb, sb, _ := makeTokenLiteralPrefixSuffix(b)
		if pa != "" && pb != "" && !strings.HasPrefix(pa, pb) && !strings.HasPrefix(pb, pa) {
			return false
		}
		if sa != "" && sb != "" && !strings.HasSuffix(sa, sb) && !strings.HasSuffix(sb, sa) {
			return false
		}
		return true
	}
}

// isMakeTopLevelDirective reports whether a trimmed non-assignment,
// non-rule-header Make line begins with a file-inclusion or search-path
// directive whose variable expansions are filenames/flags rather than
// top-level Makefile syntax (such as `-include $(LOCAL_MK)`).
func isMakeTopLevelDirective(trimmed string) bool {
	tok := trimmed
	if idx := strings.IndexAny(tok, " \t"); idx >= 0 {
		tok = tok[:idx]
	}
	switch tok {
	case "include", "-include", "sinclude", "vpath", "unexport":
		return true
	default:
		return false
	}
}

// makeCommandLineOverridablePattern expands only `override` variables in
// rawPat within env, leaving non-`override` Make variable references (`:=`, `=`,
// `?=`) unexpanded — including through `override` simple variables that eagerly
// captured a non-`override` variable (`override TARGET := integration-$(SUITE)`)
// — because GNU Make allows overriding non-`override` variables on the command
// line (e.g. `make SUITE=test integration-test`).
func makeCommandLineOverridablePattern(rawPat string, env makeVarEnv) string {
	if !strings.Contains(rawPat, "$") {
		return rawPat
	}
	overrideOnly := make(makeVarEnv, len(env))
	for k, st := range env {
		if st.override || st.cliCleared {
			if st.cliPattern != "" {
				overrideOnly[k] = makeVarState{val: st.cliPattern, simple: true, override: true, cliCleared: st.cliCleared}
			} else {
				overrideOnly[k] = st
			}
		}
	}
	exp, _, _ := expandMakeVarsChecked(rawPat, overrideOnly, 0, false)
	return exp
}

// computeTemplatesReachingEval computes the transitive closure of templates
// that invoke `$(eval ...)` (directly in their body, via dynamic call, or
// transitively through `calls`). Pure value-returning helpers such as recursive
// `find-root` are excluded so they consume zero BFS budget.
func computeTemplatesReachingEval(defs map[string]makeTemplateDef) map[string]bool {
	canEval := map[string]bool{}
	for name, def := range defs {
		if def.dynamic || def.unresolvedDynamic || def.freezeOverflow || len(def.singleEvalBodies) > 0 || len(def.doubleEvalBodies) > 0 {
			canEval[name] = true
			continue
		}
		for _, l := range def.rawLines {
			if strings.Contains(l, "eval") {
				canEval[name] = true
				break
			}
		}
	}
	changed := true
	for changed {
		changed = false
		for caller, def := range defs {
			if canEval[caller] {
				continue
			}
			for _, sc := range def.calls {
				if sc.inEval || canEval[sc.name] {
					canEval[caller] = true
					changed = true
					break
				}
			}
		}
	}
	return canEval
}

// collectTemplateDefLine updates def for a single line inside a `define` body
// or global variable RHS, separating single-dollar `$(eval ...)` bodies (which
// execute on first/immediate expansion) from double-dollar `$$(eval ...)` bodies
// (which execute only when the template itself is passed to `$(eval ...)`).
func collectTemplateDefLine(def *makeTemplateDef, rawLine string, inDefineBody bool, steps *int) {
	def.rawLines = append(def.rawLines, rawLine)
	trimmed := stripUnescapedMakeComment(rawLine)
	if trimmed == "" {
		return
	}
	_, singleEvals, _ := scanMakeTemplateInvocationsEx(trimmed, false, true, false, nil, false, steps)
	for _, eb := range singleEvals {
		if !slices.Contains(def.singleEvalBodies, eb) {
			def.singleEvalBodies = append(def.singleEvalBodies, eb)
		}
	}
	calls, allEvals, dynOutsideEval, _ := scanMakeTemplateInvocationsDetailed(trimmed, inDefineBody, true, false, nil, false, steps)
	if dynOutsideEval {
		def.dynamic = true
	}
	if len(calls) > 0 {
		seenCalls := make(map[string]bool, len(def.calls)+len(calls))
		for _, c := range def.calls {
			seenCalls[makeTemplateCallKey(c)] = true
		}
		for _, c := range calls {
			k := makeTemplateCallKey(c)
			if !seenCalls[k] {
				seenCalls[k] = true
				def.calls = append(def.calls, c)
			}
		}
	}
	for _, eb := range allEvals {
		if !slices.Contains(def.singleEvalBodies, eb) && !slices.Contains(def.doubleEvalBodies, eb) {
			def.doubleEvalBodies = append(def.doubleEvalBodies, eb)
		}
	}
}

// isSingleLineNonGOFLAGSAssign reports whether s is a single-line GNU Make
// global variable assignment to a concrete non-GOFLAGS variable (such as
// `TOOL_BINS := $(addprefix bin/,$(TOOLS))`), which neither sets GOFLAGS nor
// defines a target rule.
func isSingleLineNonGOFLAGSAssign(s string) bool {
	if strings.Contains(s, "\n") {
		return false
	}
	name, _, val, _, ok := parseMakeGlobalVarAssign(s)
	return ok && name != "GOFLAGS" && !strings.Contains(name, "$") && !strings.Contains(val, "$")
}

// makeRecipeDirectVarRefs returns unescaped Make variable names (`$(VAR)`,
// `${VAR}`, `$X`, skipping `$$`) directly referenced in a recipe line so
// `.ONESHELL` recipes expanding `define` blocks (e.g. `$(FLAGS)`) are tracked
// even without `$(eval ...)` or `$(call ...)`.
func makeRecipeDirectVarRefs(recipeLine string) []string {
	var refs []string
	var scan func(expr string)
	scan = func(expr string) {
		for i := 0; i < len(expr); i++ {
			if expr[i] != '$' || i+1 >= len(expr) {
				continue
			}
			next := expr[i+1]
			if next == '$' {
				i++
				continue
			}
			if next != '(' && next != '{' {
				if next != ' ' && next != '\t' && !slices.Contains(refs, string(next)) {
					refs = append(refs, string(next))
				}
				i++
				continue
			}
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(expr) && nest > 0 {
				if expr[j] == next {
					nest++
				} else if expr[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest != 0 {
				break
			}
			inner := strings.TrimSpace(expr[i+2 : j])
			switch {
			case strings.HasPrefix(inner, "value ") || strings.HasPrefix(inner, "value\t"):
				if name := strings.TrimSpace(inner[len("value"):]); name != "" && !strings.ContainsAny(name, " \t,:$") {
					if !slices.Contains(refs, name) {
						refs = append(refs, name)
					}
				}
			case inner != "" && !strings.ContainsAny(inner, " \t,:$"):
				if !slices.Contains(refs, inner) {
					refs = append(refs, inner)
				}
			default:
				scan(inner)
			}
			i = j
		}
	}
	scan(recipeLine)
	return refs
}

// splitMakeTopLevelCommas splits s on top-level commas (outside nested `$(...)`
// and `${...}` Make expressions).
func splitMakeTopLevelCommas(s string) []string {
	var parts []string
	start := 0
	varDepth := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '$' && i+1 < len(s) {
			if s[i+1] == '$' {
				i++
				continue
			}
			if s[i+1] == '(' || s[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if s[i] == ')' || s[i] == '}' {
				varDepth--
			}
			continue
		}
		if s[i] == ',' {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

// extractMakeEvalCandidateTexts returns candidate Make text fragments from an
// `$(eval ...)` argument (recursively unwrapping `$(if ...)`, `$(or ...)`,
// `$(and ...)`, `$(strip ...)`, and evaluating literal `$(subst from,to,text)`)
// alongside any unresolved generative Make function expressions (`subst`,
// `patsubst`, `shell`, `join`, `addprefix`, `addsuffix`, `filter`,
// `filter-out`, `word`, `wordlist`, `firstword`, `lastword`, `sort`, `strip`,
// `dir`, `notdir`, `suffix`, `basename`, `realpath`, `abspath`, and
// `$(call <builtin>,...)`) so callers can fail closed when an `$(eval ...)`
// synthesizes a rule or GOFLAGS assignment.
func isMakeGenerativeFuncName(fn string) bool {
	switch fn {
	case "subst", "patsubst", "shell", "join", "addprefix", "addsuffix",
		"filter", "filter-out", "word", "wordlist", "firstword", "lastword",
		"sort", "dir", "notdir", "suffix", "basename", "realpath", "abspath":
		return true
	default:
		return false
	}
}

// makeBuiltinCallMaxArgs returns the maximum number of parameters accepted by a
// built-in Make function when invoked via `$(call <builtin>,arg1,arg2,...)`.
// Per GNU Make's function table, extra trailing parameters passed through `call`
// are ignored by fixed-arity built-ins. Returns 0 for variadic built-ins.
func makeBuiltinCallMaxArgs(fn string) int {
	switch fn {
	case "eval", "strip", "firstword", "lastword", "sort", "dir", "notdir",
		"basename", "suffix", "realpath", "abspath", "shell":
		return 1
	case "addprefix", "addsuffix", "filter", "filter-out", "join", "word", "findstring":
		return 2
	case "subst", "patsubst", "wordlist", "if":
		return 3
	default:
		return 0
	}
}

func makeBuiltinCallTruncatedArgs(fn string, callArgs []string) []string {
	if maxArgs := makeBuiltinCallMaxArgs(fn); maxArgs > 0 && len(callArgs) > maxArgs {
		return callArgs[:maxArgs]
	}
	return callArgs
}

func extractMakeEvalCandidateTexts(evalBody string) (candidates, generativeExprs []string) {
	hasColonlessDynamicBranch := func(branches []string) bool {
		for _, br := range branches {
			if strings.Contains(br, "$") && !makeEvalTextAllGenSublinesHaveOuterRuleColon(br) {
				return true
			}
		}
		return false
	}
	var collect func(expr string, depth int)
	collect = func(expr string, depth int) {
		expr = strings.TrimSpace(expr)
		if expr == "" {
			return
		}
		if depth > 8 {
			generativeExprs = append(generativeExprs, "shell depth-overflow")
			return
		}
		if !slices.Contains(candidates, expr) {
			candidates = append(candidates, expr)
		}
		for i := 0; i < len(expr); i++ {
			if expr[i] != '$' || i+1 >= len(expr) {
				continue
			}
			next := expr[i+1]
			if next == '$' {
				i++
				continue
			}
			if next != '(' && next != '{' {
				continue
			}
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(expr) && nest > 0 {
				if expr[j] == next {
					nest++
				} else if expr[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest != 0 {
				break
			}
			inner := strings.TrimSpace(expr[i+2 : j])
			head := makeExprHeadToken(inner)
			rest := ""
			if len(head) < len(inner) && (inner[len(head)] == ' ' || inner[len(head)] == '\t') {
				rest = strings.TrimLeft(inner[len(head):], " \t")
			}
			switch {
			case head == "if" && rest != "":
				args := splitMakeTopLevelCommas(rest)
				for _, branch := range args[1:] {
					collect(branch, depth+1)
				}
				if hasColonlessDynamicBranch(args[1:]) {
					generativeExprs = append(generativeExprs, inner)
				}
			case (head == "or" || head == "and") && rest != "":
				args := splitMakeTopLevelCommas(rest)
				for _, arg := range args {
					collect(arg, depth+1)
				}
				if hasColonlessDynamicBranch(args) {
					generativeExprs = append(generativeExprs, inner)
				}
			case head == "strip" && rest != "":
				collect(rest, depth+1)
				if strings.Contains(rest, "$") {
					generativeExprs = append(generativeExprs, inner)
				}
			case head == "call" && rest != "":
				args := splitMakeTopLevelCommas(rest)
				if len(args) >= 2 {
					callee := strings.TrimSpace(args[0])
					switch {
					case callee == "eval":
						evalArg := args[1]
						collect(evalArg, depth+1)
						if strings.Contains(evalArg, "$") {
							generativeExprs = append(generativeExprs, "call eval,"+evalArg)
						}
					case callee == "if":
						ifArgs := makeBuiltinCallTruncatedArgs("if", args[1:])
						for _, branch := range ifArgs[1:] {
							collect(branch, depth+1)
						}
						if hasColonlessDynamicBranch(ifArgs[1:]) {
							generativeExprs = append(generativeExprs, callee+" "+strings.Join(ifArgs, ","))
						}
					case callee == "or" || callee == "and":
						for _, arg := range args[1:] {
							collect(arg, depth+1)
						}
						if hasColonlessDynamicBranch(args[1:]) {
							generativeExprs = append(generativeExprs, callee+" "+strings.Join(args[1:], ","))
						}
					case callee == "strip" || isMakeGenerativeFuncName(callee):
						truncArgs := makeBuiltinCallTruncatedArgs(callee, args[1:])
						generativeExprs = append(generativeExprs, callee+" "+strings.Join(truncArgs, ","))
					case strings.Contains(callee, "$"):
						generativeExprs = append(generativeExprs, "call "+rest)
					}
				}
			case head == "subst" && rest != "":
				args := splitMakeTopLevelCommas(rest)
				if len(args) >= 3 {
					replaced := makeSubst(args[0], args[1], strings.Join(args[2:], ","))
					collect(replaced, depth+1)
					if strings.Contains(args[0], "$") || strings.Contains(args[1], "$") {
						generativeExprs = append(generativeExprs, inner)
					}
				} else {
					generativeExprs = append(generativeExprs, inner)
				}
			case isMakeGenerativeFuncName(head) && rest != "":
				generativeExprs = append(generativeExprs, inner)
			}
			i = j
		}
	}
	collect(evalBody, 0)
	return candidates, generativeExprs
}

// makeEvalTextAllGenSublinesHaveOuterRuleColon reports whether eb contains at
// least one non-recipe, non-assignment subline with a Make variable/function
// reference AND every such subline has a genuine outer rule-header colon
// (outside `#` comments, `;` inline recipes, and `:=`/`::=`/`=` assignments).
func makeEvalTextAllGenSublinesHaveOuterRuleColon(eb string) bool {
	sawGenSubline := false
	for _, rawSub := range strings.Split(eb, "\n") {
		if strings.HasPrefix(rawSub, "\t") {
			continue
		}
		sub := stripUnescapedMakeComment(rawSub)
		if sub == "" || (!strings.Contains(sub, "$(") && !strings.Contains(sub, "${")) {
			continue
		}
		if aName, _, _, _, isAssign := parseMakeGlobalVarAssign(sub); isAssign && aName != "GOFLAGS" && !strings.Contains(aName, "$") {
			sawGenSubline = true
			continue
		}
		sawGenSubline = true
		cIdx := findUnescapedMakeColon(sub)
		hasRuleColon := cIdx > 0 &&
			!containsUnescapedCharOutsideMakeVars(sub[:cIdx], '=') &&
			!containsUnescapedCharOutsideMakeVars(sub[:cIdx], ';') &&
			!strings.HasPrefix(sub[cIdx+1:], "=") &&
			!strings.HasPrefix(sub[cIdx+1:], ":=")
		if !hasRuleColon {
			return false
		}
	}
	return sawGenSubline
}

// makeGenExprMayEmitRuleSyntax reports whether a generative Make expression
// from `extractMakeEvalCandidateTexts` (e.g. `shell ...`, `join ...`, `subst ...`)
// may synthesize rule syntax (`:`) or, when `checkGOFLAGS` is true, GOFLAGS /
// assignment syntax after expanding Make variables against active branch
// environments and template definitions.
func makeGenExprMayEmitRuleSyntax(gen string, branches []evalBranchSnapshot, envs []makeVarEnv, defs map[string]makeTemplateDef, overflow bool, checkGOFLAGS bool, outerHasRuleColon bool) bool {
	return makeGenExprMayEmitRuleSyntaxDepth(gen, branches, envs, defs, overflow, checkGOFLAGS, outerHasRuleColon, 0)
}

func makeGenExprMayEmitRuleSyntaxDepth(gen string, branches []evalBranchSnapshot, envs []makeVarEnv, defs map[string]makeTemplateDef, overflow bool, checkGOFLAGS bool, outerHasRuleColon bool, depth int) bool {
	if depth > 8 {
		return true
	}
	if strings.HasPrefix(gen, "shell ") || strings.HasPrefix(gen, "shell\t") {
		return true
	}
	matchesText := func(s string, hadDollar bool) bool {
		if checkGOFLAGS {
			return strings.Contains(s, "GOFLAGS") ||
				((strings.Contains(s, "=") || strings.Contains(s, ":")) && hadDollar)
		}
		return strings.Contains(s, ":")
	}
	hasDollar := strings.Contains(gen, "$")
	trimmedGen := strings.TrimSpace(gen)
	fnName := makeExprHeadToken(trimmedGen)
	isConditionalFunc := fnName == "if" || fnName == "or" || fnName == "and"
	if !isConditionalFunc && fnName != "call" && matchesText(gen, hasDollar) {
		return true
	}
	if !hasDollar {
		return false
	}
	if overflow {
		return true
	}
	isWordSelector := fnName == "filter" || fnName == "filter-out" || fnName == "word" ||
		fnName == "wordlist" || fnName == "firstword" || fnName == "lastword" ||
		fnName == "sort" || fnName == "strip" || isConditionalFunc ||
		fnName == "dir" || fnName == "notdir" || fnName == "suffix" ||
		fnName == "basename" || fnName == "realpath" || fnName == "abspath"
	checkCLIPlaceholder := fnName == "join" || fnName == "subst" || fnName == "patsubst" ||
		((isWordSelector || fnName == "addprefix" || fnName == "addsuffix") && !outerHasRuleColon) ||
		(isWordSelector && checkGOFLAGS && (fnName == "filter" || fnName == "filter-out" || fnName == "wordlist" || fnName == "sort" || fnName == "strip"))
	checkInEnv := func(env makeVarEnv, brDefs map[string]makeTemplateDef) bool {
		if fnName == "call" {
			rest := strings.TrimLeft(trimmedGen[len("call"):], " \t")
			args := splitMakeTopLevelCommas(rest)
			if len(args) < 2 {
				return false
			}
			var calleeCands []string
			for _, useCLI := range []bool{false, true} {
				cands, ov := substituteFrozenSingleDollarVarsMultiWithOverflow(args[0], nil, env, brDefs, useCLI, 0)
				if ov {
					return true
				}
				for _, c := range cands {
					rc := strings.TrimSpace(c)
					if rc == "eval" || rc == "shell" || strings.Contains(rc, "$(__FROZEN_CLI__)") {
						return true
					}
					if rc != "" && !slices.Contains(calleeCands, rc) {
						calleeCands = append(calleeCands, rc)
					}
				}
			}
			singleBranch := []evalBranchSnapshot{{env: env, defs: brDefs}}
			for _, rc := range calleeCands {
				if rc == "strip" || rc == "if" || rc == "or" || rc == "and" || isMakeGenerativeFuncName(rc) {
					truncArgs := makeBuiltinCallTruncatedArgs(rc, args[1:])
					if makeGenExprMayEmitRuleSyntaxDepth(rc+" "+strings.Join(truncArgs, ","), singleBranch, nil, brDefs, false, checkGOFLAGS, outerHasRuleColon, depth+1) {
						return true
					}
				}
			}
			return false
		}
		exprToExpand := gen
		if isConditionalFunc {
			// Wrap `if`/`or`/`and` in `$(...)` so lazy short-circuiting skips dead branches.
			exprToExpand = "$(" + trimmedGen + ")"
		}
		cands, ov := substituteFrozenSingleDollarVarsMultiWithOverflow(exprToExpand, nil, env, brDefs, false, 0)
		if ov {
			return true
		}
		for _, cand := range cands {
			if matchesText(cand, true) {
				return true
			}
		}
		if checkCLIPlaceholder {
			cliCands, cliOv := substituteFrozenSingleDollarVarsMultiWithOverflow(exprToExpand, nil, env, brDefs, true, 0)
			if cliOv {
				return true
			}
			for _, cand := range cliCands {
				if strings.Contains(cand, "$(__FROZEN_CLI__)") || hasUnescapedMakeVarRef(cand) || matchesText(cand, true) {
					return true
				}
			}
		}
		return false
	}
	if len(branches) > 0 {
		for _, br := range branches {
			brDefs := br.defs
			if len(brDefs) == 0 {
				brDefs = defs
			}
			if checkInEnv(br.env, brDefs) {
				return true
			}
		}
		return false
	}
	if len(envs) == 0 {
		return true
	}
	for _, env := range envs {
		if checkInEnv(env, defs) {
			return true
		}
	}
	return false
}

// substituteMakeCallArgs substitutes positional `$(1)`/`${1}`/`$1`..`$(9)`
// parameters (after `$$` -> `$` normalization inside a `define` body) with the
// corresponding arguments from a `$(call NAME,arg1,...)` invocation.
func substituteMakeCallArgs(s string, args []string) string {
	if len(args) == 0 || !strings.Contains(s, "$") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		next := s[i+1]
		if next == '(' || next == '{' {
			closeCh := byte(')')
			if next == '{' {
				closeCh = '}'
			}
			end := strings.IndexByte(s[i+2:], closeCh)
			if end > 0 {
				key := s[i+2 : i+2+end]
				if idx, err := strconv.Atoi(key); err == nil && idx >= 1 && idx <= len(args) {
					b.WriteString(strings.TrimSpace(args[idx-1]))
					i += 2 + end
					continue
				}
			}
		} else if next >= '1' && next <= '9' {
			idx := int(next - '0')
			if idx <= len(args) {
				b.WriteString(strings.TrimSpace(args[idx-1]))
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// makeUnresolvedTargetCanMatch reports whether an unresolved Make target token
// containing `$` (e.g. `bin/$(c)`, `$(1)`, `integration-$(S)`) can match target
// under a single-word substitution by verifying its literal prefix and suffix.
func makeUnresolvedTargetCanMatch(pattern, target string) bool {
	pattern = normalizeMakeTargetName(pattern)
	target = normalizeMakeTargetName(target)
	firstDollar := -1
	lastVarEnd := -1
	for i := 0; i < len(pattern); i++ {
		if pattern[i] != '$' {
			continue
		}
		if i+1 < len(pattern) && pattern[i+1] == '$' {
			i++
			continue
		}
		if firstDollar < 0 {
			firstDollar = i
		}
		if i+1 < len(pattern) && (pattern[i+1] == '(' || pattern[i+1] == '{') {
			openCh := pattern[i+1]
			closeCh := byte(')')
			if openCh == '{' {
				closeCh = '}'
			}
			nest := 1
			j := i + 2
			for j < len(pattern) && nest > 0 {
				if pattern[j] == openCh {
					nest++
				} else if pattern[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest == 0 {
				lastVarEnd = j + 1
				i = j
				continue
			}
			lastVarEnd = len(pattern)
			break
		}
		if i+1 < len(pattern) {
			lastVarEnd = i + 2
			i++
		} else {
			lastVarEnd = len(pattern)
		}
	}
	if firstDollar < 0 {
		return pattern == target
	}
	litPrefix := strings.ReplaceAll(pattern[:firstDollar], "$$", "$")
	litSuffix := ""
	if lastVarEnd < len(pattern) {
		litSuffix = strings.ReplaceAll(pattern[lastVarEnd:], "$$", "$")
	}
	if firstDollar == 0 && lastVarEnd == len(pattern) {
		if makeFilterOutExcludesTarget(pattern, target) {
			return false
		}
		if fp, fs, ok := makeFuncLiteralBounds(pattern); ok {
			litPrefix = fp
			litSuffix = fs
		}
	}
	if len(target) < len(litPrefix)+len(litSuffix) {
		return false
	}
	if litPrefix != "" && !strings.HasPrefix(target, litPrefix) {
		return false
	}
	if litSuffix != "" && !strings.HasSuffix(target, litSuffix) {
		return false
	}
	return true
}
