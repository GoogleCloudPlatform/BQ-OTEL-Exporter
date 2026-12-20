// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"maps"
	"slices"
	"strings"
)

func endsWithUnescapedBackslash(s string) bool {
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

type makefileCondKind int

const (
	makeCondNone makefileCondKind = iota
	makeCondOpen
	makeCondElse
	makeCondClose
)

func classifyMakefileConditionalLine(trimmed string) makefileCondKind {
	matchesKW := func(kw string) bool {
		if trimmed == kw {
			return true
		}
		if strings.HasPrefix(trimmed, kw) && len(trimmed) > len(kw) {
			switch trimmed[len(kw)] {
			case ' ', '\t', '(', '#':
				return true
			}
		}
		return false
	}
	for _, kw := range []string{"ifdef", "ifndef", "ifeq", "ifneq"} {
		if matchesKW(kw) {
			return makeCondOpen
		}
	}
	if matchesKW("else") {
		return makeCondElse
	}
	if matchesKW("endif") {
		return makeCondClose
	}
	return makeCondNone
}

func containsUnescapedCharOutsideMakeVars(s string, target byte) bool {
	varDepth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if c == '$' && i+1 < len(s) && (s[i+1] == '(' || s[i+1] == '{') {
			varDepth++
			i++
			continue
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == target {
			return true
		}
	}
	return false
}

// parseMakefileTargetHeader parses a non-indented GNU Make rule header line.
// It returns the declared target names, whether the rule uses double-colon
// (`::`) syntax, any inline recipe following `;`, whether `;` introduced an
// inline recipe (even an empty one like `test: ;`), and ok=true when the line
// is a rule header rather than a variable assignment or target-specific
// variable.
// scanMakefileRuleHeaderChunk scans a physical line belonging to a Make rule
// header (either the rhs after `:`/`::` on the opening line or a subsequent
// backslash-continuation line), carrying varDepth and inComment across lines so
// a `#` comment continued with a trailing `\` prevents `;` on subsequent lines
// from starting an inline recipe.
func scanMakefileRuleHeaderChunk(chunk string, varDepth int, inComment bool) (headerPart, inlineRecipe string, hasInline bool, nextVarDepth int, nextInComment bool) {
	if inComment {
		return chunk, "", false, varDepth, true
	}
	for i := 0; i < len(chunk); i++ {
		c := chunk[i]
		if c == '\\' && i+1 < len(chunk) {
			i++
			continue
		}
		if c == '$' && i+1 < len(chunk) {
			if chunk[i+1] == '$' {
				i++
				continue
			}
			if chunk[i+1] == '(' || chunk[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == '#' {
			return chunk[:i], "", false, varDepth, true
		}
		if c == ';' {
			return chunk[:i], chunk[i+1:], true, varDepth, false
		}
	}
	return chunk, "", false, varDepth, false
}

// parseMakefileTargetHeaderWithState parses a single physical Make rule header
// line and returns its target names, double-colon flag, inline recipe (if any),
// whether `;` introduced an inline recipe, the carried variable-nesting depth
// and comment state at end-of-line (for backslash-continued headers), and ok.
// splitMakeWords splits s on ASCII whitespace outside balanced GNU Make
// `$(...)` and `${...}` expressions (skipping `$$` and `\` escapes) so
// function calls with internal spaces such as `$(addprefix bin/,$(TOOLS))` or
// `$(filter-out a, $(B))` remain intact as single target/prerequisite tokens.
func splitMakeWords(s string) []string {
	var words []string
	var stack []byte
	start := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if len(stack) > 0 {
			if c == '$' && i+1 < len(s) {
				if s[i+1] == '$' {
					i++
					continue
				}
				if s[i+1] == '(' {
					stack = append(stack, ')')
					i++
					continue
				}
				if s[i+1] == '{' {
					stack = append(stack, '}')
					i++
					continue
				}
			}
			if c == stack[len(stack)-1] {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			if start >= 0 {
				words = append(words, s[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
		if c == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if c == '$' && i+1 < len(s) {
			if s[i+1] == '$' {
				i++
				continue
			}
			if s[i+1] == '(' {
				stack = append(stack, ')')
				i++
				continue
			}
			if s[i+1] == '{' {
				stack = append(stack, '}')
				i++
				continue
			}
		}
	}
	if start >= 0 {
		words = append(words, s[start:])
	}
	return words
}

// normalizeMakeTargetName strips repeated leading `./` and `.//+` path prefixes
// from a concrete GNU Make target or prerequisite name (matching GNU Make's
// `file.c:lookup_file` canonicalization where `./test`, `././test`, `.//test`,
// and `.///./test` all refer to `test`, while preserving `.`, `./`, `.//`, and
// special dot-targets like `.PHONY`).
func normalizeMakeTargetName(tok string) string {
	for strings.HasPrefix(tok, "./") {
		i := 2
		for i < len(tok) && tok[i] == '/' {
			i++
		}
		if i >= len(tok) {
			break
		}
		tok = tok[i:]
	}
	return tok
}

func parseMakefileTargetHeaderWithState(line string) (targets []string, doubleColon bool, inlineRecipe string, hasInlineRecipe bool, rhsVarDepth int, rhsInComment bool, ok bool) {
	if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '#' {
		return nil, false, "", false, 0, false, false
	}
	// Find the first ':' outside Make variable references $(...) / ${...} and
	// before any unescaped '#' comment.
	colonIdx := -1
	varDepth := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if c == '$' && i+1 < len(line) && (line[i+1] == '(' || line[i+1] == '{') {
			varDepth++
			i++
			continue
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == '#' {
			break
		}
		if c == ':' {
			colonIdx = i
			break
		}
	}
	if colonIdx <= 0 {
		return nil, false, "", false, 0, false, false
	}
	lhs := line[:colonIdx]
	if containsUnescapedCharOutsideMakeVars(lhs, '=') {
		return nil, false, "", false, 0, false, false
	}
	rhs := line[colonIdx+1:]
	if strings.HasPrefix(rhs, "=") || strings.HasPrefix(rhs, ":=") || strings.HasPrefix(rhs, "::=") {
		return nil, false, "", false, 0, false, false
	}
	if strings.HasPrefix(rhs, ":") {
		doubleColon = true
		rhs = rhs[1:]
	}
	prereqs, rawInline, hasInline, nextVarDepth, nextInComment := scanMakefileRuleHeaderChunk(rhs, 0, false)
	if hasInline {
		inlineRecipe = strings.TrimSpace(rawInline)
		hasInlineRecipe = true
	}
	// Reject target-specific variable assignments (`target: VAR = val`) even
	// when the assigned value contains `;` or `#`.
	if containsUnescapedCharOutsideMakeVars(prereqs, '=') {
		return nil, false, "", false, 0, false, false
	}
	targets = splitMakeWords(lhs)
	if len(targets) == 0 {
		return nil, false, "", false, 0, false, false
	}
	for i, tgt := range targets {
		targets[i] = normalizeMakeTargetName(tgt)
	}
	return targets, doubleColon, inlineRecipe, hasInlineRecipe, nextVarDepth, nextInComment, true
}

// splitMakeInlineRecipeHeader splits a single-line Make rule with an inline
// `;` recipe (e.g. `unused: $(call helper) ; @echo ok`) into its parse-time
// target+prerequisite header (`unused: $(call helper)`) and its deferred
// inline recipe (`@echo ok`), so parse-time expansions in the prerequisite
// field are always evaluated even when the rule's recipe is unreachable.
func splitMakeInlineRecipeHeader(line string) (headerPart, inlineRecipe string, ok bool) {
	_, doubleColon, inlineRec, hasInline, _, _, isHdr := parseMakefileTargetHeaderWithState(line)
	if !isHdr || !hasInline {
		return "", "", false
	}
	colonIdx := findUnescapedMakeColon(line)
	if colonIdx <= 0 {
		return "", "", false
	}
	rhsStart := colonIdx + 1
	if doubleColon && rhsStart < len(line) && line[rhsStart] == ':' {
		rhsStart++
	}
	prereqs, _, _, _, _ := scanMakefileRuleHeaderChunk(line[rhsStart:], 0, false)
	return strings.TrimSpace(line[:rhsStart] + prereqs), inlineRec, true
}

func parseMakefileTargetHeader(line string) ([]string, bool, string, bool, bool) {
	targets, doubleColon, inlineRecipe, hasInlineRecipe, _, _, ok := parseMakefileTargetHeaderWithState(line)
	return targets, doubleColon, inlineRecipe, hasInlineRecipe, ok
}

type makeRuleActiveMode uint8

const (
	makeRuleInactive makeRuleActiveMode = iota
	makeRuleCondActive
	makeRuleUncondActive
)

type makeRuleStateFrame struct {
	entryInRule          bool
	entryCanBeNonRec     bool
	completedInRule      bool
	completedCanBeNonRec bool
	parentDead           bool
	curDead              bool
	mustSkipElse         bool
	sawPlainElse         bool
}

// makeRuleStateTracker tracks both whether a rule header may be active on some
// branch (`canBeInRule`) and whether no rule header may be active on some
// branch (`canBeNonRecipe`) across GNU Make `ifdef`/`ifndef`/`ifeq`/`ifneq`/
// `else`/`endif` conditionals, honoring known-true and known-false guards so a
// known-active conditional rule (`override ENABLE_QUICK := yes\nifdef ENABLE_QUICK\nquick-check:\nendif`)
// does not merge the untaken no-rule path.
type makeRuleStateTracker struct {
	canBeInRule    bool
	canBeNonRecipe bool
	stack          []makeRuleStateFrame
}

func newMakeRuleStateTracker() makeRuleStateTracker {
	return makeRuleStateTracker{canBeInRule: false, canBeNonRecipe: true}
}

func (r *makeRuleStateTracker) inDeadBranch() bool {
	if len(r.stack) == 0 {
		return false
	}
	return r.stack[len(r.stack)-1].curDead
}

func (r *makeRuleStateTracker) enterRule() {
	if r.inDeadBranch() {
		return
	}
	r.canBeInRule = true
	r.canBeNonRecipe = false
}

func (r *makeRuleStateTracker) exitRule() {
	if r.inDeadBranch() {
		return
	}
	r.canBeInRule = false
	r.canBeNonRecipe = true
}

func (r *makeRuleStateTracker) handleCondLine(trimmedLine string) bool {
	return r.handleCondLineWithResult(trimmedLine, false, false)
}

func (r *makeRuleStateTracker) handleCondLineWithResult(trimmedLine string, known, truthy bool) bool {
	cond := classifyMakefileConditionalLine(trimmedLine)
	if cond == makeCondNone {
		return false
	}
	switch cond {
	case makeCondOpen:
		parentDead := r.inDeadBranch()
		curDead := parentDead
		mustSkipElse := parentDead
		if !parentDead && known {
			if truthy {
				mustSkipElse = true
			} else {
				curDead = true
			}
		}
		r.stack = append(r.stack, makeRuleStateFrame{
			entryInRule:      r.canBeInRule,
			entryCanBeNonRec: r.canBeNonRecipe,
			parentDead:       parentDead,
			curDead:          curDead,
			mustSkipElse:     mustSkipElse,
		})
	case makeCondElse:
		if len(r.stack) == 0 {
			return true
		}
		f := &r.stack[len(r.stack)-1]
		if !f.curDead {
			f.completedInRule = f.completedInRule || r.canBeInRule
			f.completedCanBeNonRec = f.completedCanBeNonRec || r.canBeNonRecipe
		}
		r.canBeInRule = f.entryInRule
		r.canBeNonRecipe = f.entryCanBeNonRec
		if f.parentDead || f.mustSkipElse {
			f.curDead = true
			if isPlainMakeElse(trimmedLine) {
				f.sawPlainElse = true
			}
			return true
		}
		if isPlainMakeElse(trimmedLine) {
			f.sawPlainElse = true
			f.curDead = false
			return true
		}
		if known {
			if truthy {
				f.curDead = false
				f.mustSkipElse = true
			} else {
				f.curDead = true
			}
		} else {
			f.curDead = false
		}
	case makeCondClose:
		if len(r.stack) == 0 {
			return true
		}
		f := r.stack[len(r.stack)-1]
		r.stack = r.stack[:len(r.stack)-1]
		if f.parentDead {
			r.canBeInRule = f.entryInRule
			r.canBeNonRecipe = f.entryCanBeNonRec
			return true
		}
		inRule := f.completedInRule
		canBeNonRec := f.completedCanBeNonRec
		if !f.curDead {
			inRule = inRule || r.canBeInRule
			canBeNonRec = canBeNonRec || r.canBeNonRecipe
		}
		if !f.sawPlainElse && !f.mustSkipElse {
			inRule = inRule || f.entryInRule
			canBeNonRec = canBeNonRec || f.entryCanBeNonRec
		}
		r.canBeInRule = inRule
		r.canBeNonRecipe = canBeNonRec
	case makeCondNone:
	}
	return true
}

// syncCondFromVarTracker mirrors the already-evaluated conditional decision on
// vt.condStack into r after vt.handleCondLine(trimmedLine) has run.
func (r *makeRuleStateTracker) syncCondFromVarTracker(trimmedLine string, vt *makeVarTracker) bool {
	cond := classifyMakefileConditionalLine(trimmedLine)
	if cond == makeCondNone {
		return false
	}
	known, truthy := false, false
	if (cond == makeCondOpen || (cond == makeCondElse && !isPlainMakeElse(trimmedLine))) && len(vt.condStack) > 0 {
		vf := vt.condStack[len(vt.condStack)-1]
		switch {
		case vf.curDead:
			known, truthy = true, false
		case vf.mustSkipElse:
			known, truthy = true, true
		}
	}
	return r.handleCondLineWithResult(trimmedLine, known, truthy)
}

// syncCondFromEvalBranchTracker mirrors the already-evaluated conditional
// decision on bt.condStack into r after bt.handleCondLine* has run.
func (r *makeRuleStateTracker) syncCondFromEvalBranchTracker(trimmedLine string, bt *evalBranchTracker) bool {
	cond := classifyMakefileConditionalLine(trimmedLine)
	if cond == makeCondNone {
		return false
	}
	known, truthy := false, false
	if (cond == makeCondOpen || (cond == makeCondElse && !isPlainMakeElse(trimmedLine))) && len(bt.condStack) > 0 {
		vf := bt.condStack[len(bt.condStack)-1]
		switch {
		case vf.curDead:
			known, truthy = true, false
		case vf.mustSkipElse:
			known, truthy = true, true
		}
	}
	return r.handleCondLineWithResult(trimmedLine, known, truthy)
}

// isTabLineMakeNonRecipeSyntax reports whether a tab-indented line in an
// ambiguous conditional position (`canBeInRule && canBeNonRecipe`) looks like
// non-recipe GNU Make syntax (`export`, variable assignment, `define`,
// `undefine`, conditional, directive, or `$(eval ...)`) rather than a pure
// shell recipe command.
func isTabLineMakeNonRecipeSyntax(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	if classifyMakefileConditionalLine(trimmed) != makeCondNone {
		return true
	}
	if _, _, ok := parseMakeDefineHeader(trimmed); ok {
		return true
	}
	if _, _, ok := parseMakeUndefine(trimmed); ok {
		return true
	}
	if _, _, _, _, ok := parseMakeGlobalVarAssign(trimmed); ok {
		return true
	}
	if isMakeGOFLAGSAssignment(trimmed) || isMakeTopLevelDirective(trimmed) {
		return true
	}
	return strings.Contains(trimmed, "$(eval") || strings.Contains(trimmed, "${eval")
}

func isPlainMakeElse(trimmed string) bool {
	return stripUnescapedMakeComment(trimmed) == "else"
}

type makeRuleCondFrame struct {
	entryMode            makeRuleActiveMode
	entryDoubleColon     bool
	entryOverridesPrior  bool
	entryHasRecipe       bool
	entryRuleRecipes     []string
	entryRuleLastLineIdx int
	entryCommitted       bool
	sawPlainElse         bool
	curBranchChanged     bool
	anyBranchChanged     bool
	anyBranchRecipe      bool
	anyBranchActive      bool
	allBranchesActive    bool
	anyBranchOverrides   bool
	allBranchesDC        bool
	anyBranchDC          bool
	anyBranchSingle      bool
}

// makefileTargetRecipeLines extracts the effective unconditional logical recipe
// commands declared for target in makefileText. It joins GNU Make
// backslash-newline continuations (`\` at EOL, stripping at most one leading
// tab from each continuation line per GNU Make §5.1.1) into single logical
// commands, honors `# comment \` line continuations (§3.1.1), tolerates
// optional spaces before `:` (`test :`), prerequisites immediately after `:`
// (`test:fmt`), Make conditional directives (`ifdef`/`ifndef`/`ifeq`/`ifneq`/
// `else`/`endif`) — including shared tabbed recipes attached after an
// exhaustive conditional target header (`ifeq ... / test: vet / else / test:
// fmt / endif`) while failing closed when a conditional branch omits the target
// or overrides an earlier single-colon recipe — and handles duplicate target
// rules (preserving earlier recipes across prerequisite-only rules, replacing
// on overriding single-colon rules including empty overrides such as `test: ;`,
// and appending on double-colon `::` rules).
func makefileTargetRecipeLines(makefileText, target string) ([]string, bool) {
	target = normalizeMakeTargetName(target)
	lines := makefileJoinNonRecipeContinuations(makefileText)
	var recipes []string
	var ruleRecipes []string
	var currentRecipe strings.Builder
	found := false
	activeMode := makeRuleInactive
	inDoubleColon := false
	overridesPrior := false
	hasRecipe := false
	continuingRecipe := false
	continuingHeader := false
	inTargetHeaderCont := false
	headerContVarDepth := 0
	headerContInComment := false
	currentRecipeUncond := false
	defineDepth := 0
	ruleState := newMakeRuleStateTracker()
	ruleLastLineIdx := -1
	lastCommittedRuleLineIdx := -1
	lastCommittedDoubleColon := false
	sawSingleColonRule := false
	sawDoubleColonRule := false
	mixedColonConflict := false
	var condStack []makeRuleCondFrame
	vt := newMakeVarTracker()

	flushCurrentRecipe := func() {
		defer func() {
			currentRecipe.Reset()
			continuingRecipe = false
			currentRecipeUncond = false
		}()
		if currentRecipe.Len() == 0 {
			return
		}
		if cmd := strings.TrimSpace(currentRecipe.String()); cmd != "" && currentRecipeUncond {
			ruleRecipes = append(ruleRecipes, cmd)
		}
	}
	commitRule := func() {
		flushCurrentRecipe()
		if !hasRecipe {
			return
		}
		switch {
		case lastCommittedRuleLineIdx >= 0 && inDoubleColon != lastCommittedDoubleColon:
			mixedColonConflict = true
			recipes = nil
		case inDoubleColon || !overridesPrior:
			recipes = append(recipes, ruleRecipes...)
		default:
			recipes = slices.Clone(ruleRecipes)
		}
		lastCommittedRuleLineIdx = ruleLastLineIdx
		lastCommittedDoubleColon = inDoubleColon
		ruleRecipes = nil
		hasRecipe = false
		overridesPrior = false
		ruleLastLineIdx = -1
	}
	noteCondBranchRuleChange := func() {
		if len(condStack) == 0 {
			return
		}
		committedNow := false
		for idx := range condStack {
			f := &condStack[idx]
			if !f.anyBranchChanged && !f.entryCommitted && f.entryMode != makeRuleInactive && f.entryHasRecipe {
				if !committedNow {
					if f.entryDoubleColon || !f.entryOverridesPrior {
						recipes = append(recipes, f.entryRuleRecipes...)
					} else {
						recipes = slices.Clone(f.entryRuleRecipes)
					}
					lastCommittedRuleLineIdx = f.entryRuleLastLineIdx
					lastCommittedDoubleColon = f.entryDoubleColon
					committedNow = true
				}
				f.entryCommitted = true
			}
			f.curBranchChanged = true
			f.anyBranchChanged = true
		}
		if committedNow {
			// Current branch still held the pre-conditional rule; drop it so
			// the branch's new rule/end does not re-commit entryRuleRecipes.
			ruleRecipes = nil
			hasRecipe = false
			overridesPrior = false
			ruleLastLineIdx = -1
		}
	}
	foldCondBranch := func(frame *makeRuleCondFrame, mode makeRuleActiveMode, dc, ov bool) {
		if mode != makeRuleInactive {
			frame.anyBranchActive = true
			if mode != makeRuleUncondActive {
				frame.allBranchesActive = false
			}
			if ov {
				frame.anyBranchOverrides = true
			}
			if dc {
				frame.anyBranchDC = true
			} else {
				frame.anyBranchSingle = true
				frame.allBranchesDC = false
			}
		} else {
			frame.allBranchesActive = false
			frame.allBranchesDC = false
		}
	}
	finishCondBranch := func(frame *makeRuleCondFrame) {
		flushCurrentRecipe()
		if frame.curBranchChanged && activeMode != makeRuleInactive && hasRecipe {
			commitRule()
		}
		if hasRecipe {
			frame.anyBranchRecipe = true
		}
		foldCondBranch(frame, activeMode, inDoubleColon, overridesPrior)
	}
	handleCondLine := func(cond makefileCondKind, trimmed string) {
		vt.handleCondLine(trimmed)
		switch cond {
		case makeCondOpen:
			condStack = append(condStack, makeRuleCondFrame{
				entryMode:            activeMode,
				entryDoubleColon:     inDoubleColon,
				entryOverridesPrior:  overridesPrior,
				entryHasRecipe:       hasRecipe,
				entryRuleRecipes:     slices.Clone(ruleRecipes),
				entryRuleLastLineIdx: ruleLastLineIdx,
				allBranchesActive:    true,
				allBranchesDC:        true,
			})
		case makeCondElse:
			if len(condStack) == 0 {
				return
			}
			frame := &condStack[len(condStack)-1]
			finishCondBranch(frame)
			if isPlainMakeElse(trimmed) {
				frame.sawPlainElse = true
			}
			activeMode = frame.entryMode
			inDoubleColon = frame.entryDoubleColon
			frame.curBranchChanged = false
			if frame.entryCommitted {
				overridesPrior = false
				hasRecipe = false
				ruleRecipes = nil
				ruleLastLineIdx = -1
			} else {
				overridesPrior = frame.entryOverridesPrior
				hasRecipe = frame.entryHasRecipe
				ruleRecipes = slices.Clone(frame.entryRuleRecipes)
				ruleLastLineIdx = frame.entryRuleLastLineIdx
			}
		case makeCondClose:
			if len(condStack) == 0 {
				return
			}
			frame := condStack[len(condStack)-1]
			finishCondBranch(&frame)
			condStack = condStack[:len(condStack)-1]
			if !frame.anyBranchChanged {
				activeMode = frame.entryMode
				inDoubleColon = frame.entryDoubleColon
				overridesPrior = frame.entryOverridesPrior
				hasRecipe = frame.entryHasRecipe || frame.anyBranchRecipe
				ruleRecipes = frame.entryRuleRecipes
				ruleLastLineIdx = frame.entryRuleLastLineIdx
				return
			}
			if !frame.sawPlainElse {
				entryOv := frame.entryOverridesPrior && !frame.entryCommitted
				foldCondBranch(&frame, frame.entryMode, frame.entryDoubleColon, entryOv)
			}
			mixedColons := frame.anyBranchDC && frame.anyBranchSingle
			switch {
			case !frame.anyBranchActive:
				activeMode = makeRuleInactive
				inDoubleColon = false
				overridesPrior = false
			case frame.allBranchesActive && !mixedColons:
				activeMode = makeRuleUncondActive
				inDoubleColon = frame.allBranchesDC
				overridesPrior = frame.anyBranchOverrides
			default:
				activeMode = makeRuleCondActive
				inDoubleColon = frame.allBranchesDC && !frame.anyBranchSingle
				overridesPrior = frame.anyBranchOverrides
			}
			hasRecipe = false
			ruleRecipes = nil
			if len(condStack) > 0 {
				condStack[len(condStack)-1].curBranchChanged = true
				condStack[len(condStack)-1].anyBranchChanged = true
			}
		case makeCondNone:
		}
	}

	for lineIdx, line := range lines {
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
			if activeMode != makeRuleInactive {
				ruleLastLineIdx = lineIdx
			}
			part := strings.TrimPrefix(line, "\t")
			if endsWithUnescapedBackslash(part) {
				currentRecipe.WriteString(part[:len(part)-1])
				continue
			}
			currentRecipe.WriteString(part)
			flushCurrentRecipe()
			continue
		}
		if continuingHeader {
			if inTargetHeaderCont {
				_, rawInline, inlineOK, nextVarDepth, nextInComment := scanMakefileRuleHeaderChunk(line, headerContVarDepth, headerContInComment)
				headerContVarDepth = nextVarDepth
				headerContInComment = nextInComment
				if inlineOK {
					inlineCmd := strings.TrimSpace(rawInline)
					hasRecipe = true
					ruleLastLineIdx = lineIdx
					continuingHeader = false
					inTargetHeaderCont = false
					headerContVarDepth = 0
					headerContInComment = false
					isUncond := len(condStack) == 0 && activeMode == makeRuleUncondActive
					if endsWithUnescapedBackslash(inlineCmd) {
						currentRecipe.WriteString(inlineCmd[:len(inlineCmd)-1])
						currentRecipeUncond = isUncond
						continuingRecipe = true
					} else if inlineCmd != "" && isUncond {
						ruleRecipes = append(ruleRecipes, inlineCmd)
					}
					continue
				}
			}
			continuingHeader = endsWithUnescapedBackslash(line)
			if !continuingHeader {
				inTargetHeaderCont = false
				headerContVarDepth = 0
				headerContInComment = false
			}
			continue
		}
		if activeMode != makeRuleInactive {
			if strings.HasPrefix(line, "\t") {
				hasRecipe = true
				ruleLastLineIdx = lineIdx
				part := line[1:]
				isUncond := len(condStack) == 0 && activeMode == makeRuleUncondActive
				if endsWithUnescapedBackslash(part) {
					currentRecipe.WriteString(part[:len(part)-1])
					currentRecipeUncond = isUncond
					continuingRecipe = true
					continue
				}
				if cmd := strings.TrimSpace(part); cmd != "" && isUncond {
					ruleRecipes = append(ruleRecipes, cmd)
				}
				continue
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if strings.HasPrefix(trimmed, "#") {
				continuingHeader = endsWithUnescapedBackslash(line)
				continue
			}
			if cond := classifyMakefileConditionalLine(trimmed); cond != makeCondNone {
				handleCondLine(cond, trimmed)
				ruleState.syncCondFromVarTracker(trimmed, vt)
				continuingHeader = endsWithUnescapedBackslash(line)
				continue
			}
			noteCondBranchRuleChange()
			commitRule()
			activeMode = makeRuleInactive
			inDoubleColon = false
			overridesPrior = false
		}
		if strings.HasPrefix(line, "\t") && ruleState.canBeInRule && (!ruleState.canBeNonRecipe || !isTabLineMakeNonRecipeSyntax(line)) {
			continuingRecipe = endsWithUnescapedBackslash(line[1:])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		if cond := classifyMakefileConditionalLine(trimmed); cond != makeCondNone {
			handleCondLine(cond, trimmed)
			ruleState.syncCondFromVarTracker(trimmed, vt)
			continuingHeader = endsWithUnescapedBackslash(line)
			continue
		}
		if _, _, _, ok := vt.handleDefineHeader(line); ok {
			ruleState.exitRule()
			defineDepth = 1
			continue
		}
		if vt.handleUndefine(line) {
			ruleState.exitRule()
			continue
		}
		if vt.handleGlobalVarAssign(line) {
			ruleState.exitRule()
			continue
		}
		if vt.handleIncludeOrEvalSideEffects(line) {
			ruleState.exitRule()
			if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		targets, doubleColon, inlineRecipe, hasInlineRecipe, rhsVarDepth, rhsInComment, ok := parseMakefileTargetHeaderWithState(line)
		if !ok {
			ruleState.exitRule()
			if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		ruleState.enterRule()
		exactMatch := slices.Contains(targets, target)
		possibleOverrideMatch := false
		if !exactMatch {
			for _, rt := range targets {
				if !strings.Contains(rt, "$") {
					continue
				}
				cands, ov := expandMakeTargetCandidatesInEnvs(rt, vt.envs, vt.overflow, &vt.steps)
				if ov {
					possibleOverrideMatch = true
					break
				}
				for _, c := range cands {
					if c == target || (hasUnescapedMakeVarRef(c) && makeUnresolvedTargetCanMatch(c, target)) {
						possibleOverrideMatch = true
						break
					}
				}
				if possibleOverrideMatch {
					break
				}
				for _, env := range vt.envs {
					cliPat := makeCommandLineOverridablePattern(rt, env)
					if hasUnescapedMakeVarRef(cliPat) && makeUnresolvedTargetCanMatch(cliPat, target) {
						possibleOverrideMatch = true
						break
					}
				}
				if possibleOverrideMatch {
					break
				}
			}
		}
		if !exactMatch && !possibleOverrideMatch {
			if hasInlineRecipe {
				continuingRecipe = endsWithUnescapedBackslash(inlineRecipe)
			} else if endsWithUnescapedBackslash(line) {
				continuingHeader = true
			}
			continue
		}
		noteCondBranchRuleChange()
		if lastCommittedRuleLineIdx >= 0 && doubleColon != lastCommittedDoubleColon {
			mixedColonConflict = true
			recipes = nil
		}
		if exactMatch {
			found = true
			activeMode = makeRuleUncondActive
			if doubleColon {
				sawDoubleColonRule = true
			} else {
				sawSingleColonRule = true
			}
		} else {
			activeMode = makeRuleCondActive
		}
		inDoubleColon = doubleColon
		overridesPrior = !doubleColon
		ruleRecipes = nil
		hasRecipe = hasInlineRecipe
		ruleLastLineIdx = lineIdx
		if hasInlineRecipe {
			isUncond := len(condStack) == 0 && activeMode == makeRuleUncondActive
			if endsWithUnescapedBackslash(inlineRecipe) {
				currentRecipe.WriteString(inlineRecipe[:len(inlineRecipe)-1])
				currentRecipeUncond = isUncond
				continuingRecipe = true
			} else if inlineRecipe != "" && isUncond {
				ruleRecipes = append(ruleRecipes, inlineRecipe)
			}
		} else if endsWithUnescapedBackslash(line) {
			continuingHeader = true
			inTargetHeaderCont = true
			headerContVarDepth = rhsVarDepth
			headerContInComment = rhsInComment
		}
	}
	if activeMode != makeRuleInactive {
		commitRule()
	}
	if mixedColonConflict {
		return nil, found
	}
	afterLineIdx := lastCommittedRuleLineIdx
	if lastCommittedDoubleColon || len(recipes) == 0 {
		afterLineIdx = -1
	}
	if makefileEvaluatedDefineOverridesTargetAfter(makefileText, target, afterLineIdx, sawSingleColonRule, sawDoubleColonRule) {
		return nil, found
	}
	return recipes, found
}

// stripMakeRecipePrefixes strips leading `@` and `+` recipe prefixes from a
// logical Make command and reports ignoresErrors=true if a `-` prefix is seen.
func stripMakeRecipePrefixes(cmd string) (string, bool) {
	s := strings.TrimLeft(cmd, " \t")
	ignoresErrors := false
	for len(s) > 0 {
		switch s[0] {
		case '@', '+':
			s = strings.TrimLeft(s[1:], " \t")
		case '-':
			ignoresErrors = true
			s = strings.TrimLeft(s[1:], " \t")
		default:
			return s, ignoresErrors
		}
	}
	return s, ignoresErrors
}

type shellSimpleCommand struct {
	cmd    string
	prevOp string
	nextOp string
}

func stripMakeVarModifiers(s string) string {
	for {
		changed := false
		for _, kw := range []string{"export", "override", "private"} {
			if strings.HasPrefix(s, kw) && len(s) > len(kw) && (s[len(kw)] == ' ' || s[len(kw)] == '\t') {
				s = strings.TrimLeft(s[len(kw):], " \t")
				changed = true
				break
			}
		}
		if !changed {
			return s
		}
	}
}

func makeVarHasModifier(s, targetMod string) bool {
	s = strings.TrimSpace(s)
	for {
		matched := false
		for _, kw := range []string{"export", "override", "private"} {
			if strings.HasPrefix(s, kw) && len(s) > len(kw) && (s[len(kw)] == ' ' || s[len(kw)] == '\t') {
				if kw == targetMod {
					return true
				}
				s = strings.TrimLeft(s[len(kw):], " \t")
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
}

func makeVarHasPrivateModifier(s string) bool {
	return makeVarHasModifier(s, "private")
}

func makeVarHasOverrideModifier(s string) bool {
	return makeVarHasModifier(s, "override")
}

func isMakeAssignOpPrefix(s string) bool {
	return strings.HasPrefix(s, "=") || strings.HasPrefix(s, ":=") ||
		strings.HasPrefix(s, "::=") || strings.HasPrefix(s, ":::=") ||
		strings.HasPrefix(s, "?=") || strings.HasPrefix(s, "+=") ||
		strings.HasPrefix(s, "!=")
}

func isMakeGOFLAGSAssignment(s string) bool {
	s = stripMakeVarModifiers(strings.TrimSpace(s))
	if strings.HasPrefix(s, "define") && len(s) > len("define") && (s[len("define")] == ' ' || s[len("define")] == '\t') {
		rest := strings.TrimLeft(s[len("define"):], " \t")
		if strings.HasPrefix(rest, "GOFLAGS") {
			after := strings.TrimLeft(rest[len("GOFLAGS"):], " \t")
			if after == "" || isMakeAssignOpPrefix(after) {
				return true
			}
		}
	}
	if strings.HasPrefix(s, "GOFLAGS") {
		rest := strings.TrimLeft(s[len("GOFLAGS"):], " \t")
		if isMakeAssignOpPrefix(rest) {
			return true
		}
	}
	return false
}

// unescapeMakePercent unescapes GNU Make `\%` and `\\` sequences in a target
// or pattern-specific variable pattern.
// unescapeMakePercent unescapes GNU Make `%` escapes (`\%` -> `%` and even
// backslash runs immediately preceding `%` halved) matching GNU Make's
// `find_percent` rules without altering backslashes not preceding `%`.
func unescapeMakePercent(s string) string {
	return unescapeMakePercentWithTrailing(s, false)
}

func unescapeMakePercentWithTrailing(s string, followedByPct bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && s[j] == '\\' {
			j++
		}
		bsCount := j - i
		if j < len(s) && s[j] == '%' {
			for k := 0; k < bsCount/2; k++ {
				b.WriteByte('\\')
			}
			if bsCount%2 == 1 {
				b.WriteByte('%')
				i = j + 1
				continue
			}
			i = j
			continue
		}
		if j == len(s) && followedByPct {
			for k := 0; k < bsCount/2; k++ {
				b.WriteByte('\\')
			}
			if bsCount%2 == 1 {
				b.WriteByte('\\')
			}
			i = j
			continue
		}
		b.WriteString(s[i:j])
		i = j
	}
	return b.String()
}

// makeTargetOrPatternMatches reports whether a GNU Make target or pattern token
// (e.g. `test`, `%`, `%test`, `%-test`, `t%st`) matches target. Per GNU Make
// §10.5.4, `%` matches any nonempty stem. Patterns containing Make variable
// expansions (`$(...)`, `${...}`, or `$x`) fail closed.
// makeWordPatternMatches reports whether a GNU Make word pattern (as used by
// `$(filter ...)`, `$(filter-out ...)`, `$(patsubst ...)`, and substitution
// references) matches word. Unlike implicit rule patterns, `%` in word
// functions matches ZERO or more characters (so `test%` matches both `test`
// and `test-unit`).
func makeWordPatternMatches(pattern, word string) bool {
	pctIdx := firstUnescapedMakePercent(pattern)
	if pctIdx < 0 {
		return unescapeMakePercent(pattern) == word
	}
	prefix := unescapeMakePercentWithTrailing(pattern[:pctIdx], true)
	suffix := pattern[pctIdx+1:]
	return len(word) >= len(prefix)+len(suffix) &&
		strings.HasPrefix(word, prefix) &&
		strings.HasSuffix(word, suffix)
}

// makeWordPatternReplace applies GNU Make `$(patsubst pattern,repl,word)`
// matching (empty `%` stem allowed) to a single word.
func makeWordPatternReplace(pattern, repl, word string) (string, bool) {
	pctIdx := firstUnescapedMakePercent(pattern)
	if pctIdx < 0 {
		if unescapeMakePercent(pattern) == word {
			return unescapeMakePercent(repl), true
		}
		return word, false
	}
	prefix := unescapeMakePercentWithTrailing(pattern[:pctIdx], true)
	suffix := pattern[pctIdx+1:]
	if len(word) < len(prefix)+len(suffix) || !strings.HasPrefix(word, prefix) || !strings.HasSuffix(word, suffix) {
		return word, false
	}
	stem := word[len(prefix) : len(word)-len(suffix)]
	replPct := firstUnescapedMakePercent(repl)
	if replPct < 0 {
		return unescapeMakePercent(repl), true
	}
	return unescapeMakePercentWithTrailing(repl[:replPct], true) + stem + repl[replPct+1:], true
}

func makeTargetOrPatternMatches(pattern, target string) bool {
	pattern = normalizeMakeTargetName(pattern)
	target = normalizeMakeTargetName(target)
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '$' {
			if i+1 < len(pattern) && pattern[i+1] == '$' {
				i++
				continue
			}
			return true
		}
	}
	pctIdx := firstUnescapedMakePercent(pattern)
	if pctIdx < 0 {
		return unescapeMakePercent(pattern) == target
	}
	prefix := unescapeMakePercentWithTrailing(pattern[:pctIdx], true)
	suffix := pattern[pctIdx+1:]
	return len(target) > len(prefix)+len(suffix) &&
		strings.HasPrefix(target, prefix) &&
		strings.HasSuffix(target, suffix)
}

func stripUnescapedMakeCommentKeepTrailing(line string) string {
	varDepth := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if c == '$' && i+1 < len(line) {
			if line[i+1] == '$' {
				i++
				continue
			}
			if line[i+1] == '(' || line[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

func stripUnescapedMakeComment(line string) string {
	return strings.TrimSpace(stripUnescapedMakeCommentKeepTrailing(line))
}

// stripMakeCommentsMultiline strips unescaped `#` comments from each newline-
// delimited subline independently and returns the non-empty trimmed sublines
// joined by `"\n"`. Unlike `stripUnescapedMakeComment`, a leading `#` comment
// on an earlier line of a multi-line `define` expansion cannot erase following
// lines.
func stripMakeCommentsMultiline(s string) string {
	if !strings.Contains(s, "\n") {
		return stripUnescapedMakeComment(s)
	}
	var kept []string
	for _, sub := range strings.Split(s, "\n") {
		if trimmed := stripUnescapedMakeComment(sub); trimmed != "" {
			kept = append(kept, trimmed)
		}
	}
	return strings.Join(kept, "\n")
}

// anyMakeSublineIsInclude reports whether any newline-delimited subline of s
// (after stripping unescaped `#` comments on that subline) is a Make `include`
// directive.
func anyMakeSublineIsInclude(s string) bool {
	if !strings.Contains(s, "\n") {
		return isMakeIncludeLine(stripUnescapedMakeComment(s))
	}
	for _, sub := range strings.Split(s, "\n") {
		if isMakeIncludeLine(stripUnescapedMakeComment(sub)) {
			return true
		}
	}
	return false
}

// expandMakeDefRawLinesMulti expands each raw line of a `define` body against
// `(env, defs)` and combines the per-line candidate sets via Cartesian newline
// join, capped at `maxMakeCandidates`. Returns `(candidates, overflowed)`.
func expandMakeDefRawLinesMulti(rawLines []string, env makeVarEnv, defs map[string]makeTemplateDef, depth int) ([]string, bool) {
	if len(rawLines) == 0 {
		return nil, false
	}
	joined := []string{""}
	for idx, rl := range rawLines {
		lineCands, lineOv := substituteFrozenSingleDollarVarsMultiWithOverflow(rl, nil, env, defs, false, depth)
		if lineOv {
			return nil, true
		}
		if len(lineCands) == 0 {
			lineCands = []string{rl}
		}
		if len(lineCands) == 1 {
			cand := lineCands[0]
			for j := range joined {
				if idx > 0 {
					joined[j] += "\n" + cand
				} else {
					joined[j] = cand
				}
			}
			continue
		}
		capHint := min(len(joined)*len(lineCands), maxMakeCandidates)
		next := make([]string, 0, capHint)
		seen := make(map[string]bool, capHint)
		for _, prefix := range joined {
			for _, cand := range lineCands {
				combined := cand
				if idx > 0 {
					combined = prefix + "\n" + cand
				}
				if !seen[combined] {
					if len(next) >= maxMakeCandidates {
						return nil, true
					}
					seen[combined] = true
					next = append(next, combined)
				}
			}
		}
		joined = next
	}
	return joined, false
}

// resolveTopLevelDynamicTemplateDef resolves a `def.dynamic` template against
// every active top-level environment in envs. It returns concrete downstream
// calls and direct `$(eval ...)` bodies across envs, plus `stillDynamic=true`
// if any environment leaves a dynamic call unresolved (e.g. CLI-overridable or
// conditional selector, overflow, or empty `rawLines`).
func resolveTopLevelDynamicTemplateDef(def makeTemplateDef, args []string, envs []makeVarEnv, overflow bool, steps *int) (subCalls []makeTemplateCall, subEvals []string, stillDynamic bool) {
	if len(def.rawLines) == 0 || overflow || len(envs) == 0 {
		return nil, nil, true
	}
	for _, rl := range def.rawLines {
		rt := stripUnescapedMakeComment(rl)
		if rt == "" {
			continue
		}
		substRL := substituteMakeCallArgs(strings.ReplaceAll(rt, "$$", "$"), args)
		for _, env := range envs {
			calls, evals, dyn := scanMakeTemplateInvocationsEx(substRL, false, true, false, []makeVarEnv{env}, false, steps)
			if dyn {
				return nil, nil, true
			}
			for _, eb := range evals {
				if !slices.Contains(subEvals, eb) {
					subEvals = append(subEvals, eb)
				}
			}
			for _, sc := range calls {
				if !sc.fromValue {
					subCalls = append(subCalls, sc)
				}
			}
		}
	}
	return subCalls, subEvals, false
}

func findUnescapedMakeColon(line string) int {
	varDepth := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && i+1 < len(line) {
			i++
			continue
		}
		if c == '$' && i+1 < len(line) {
			if line[i+1] == '$' {
				i++
				continue
			}
			if line[i+1] == '(' || line[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == '#' {
			return -1
		}
		if c == ':' {
			return i
		}
	}
	return -1
}

// makefileLogicalNonRecipeLines returns logical non-recipe lines from
// makefileText with backslash-newline continuations joined and `# comment \`
// continuations and tab-indented recipe blocks skipped.
func makefileLogicalNonRecipeLines(makefileText string) []string {
	lines := strings.Split(docsNormalizeEOL(makefileText), "\n")
	var out []string
	var cur strings.Builder
	vt := newMakeVarTracker()
	ruleState := newMakeRuleStateTracker()
	defineDepth := 0
	inRecipeCont := false
	inCommentCont := false
	inLogicalCont := false

	flushLogical := func() {
		if !inLogicalCont {
			return
		}
		joined := strings.TrimLeft(cur.String(), " \t")
		cur.Reset()
		inLogicalCont = false
		if joined == "" {
			return
		}
		trimmedJoined := strings.TrimSpace(joined)
		if vt.handleCondLine(trimmedJoined) {
			ruleState.syncCondFromVarTracker(trimmedJoined, vt)
		} else {
			switch {
			case vt.handleIncludeOrEvalSideEffects(joined):
				ruleState.exitRule()
			default:
				if _, _, _, ok := vt.handleDefineHeader(joined); ok {
					ruleState.exitRule()
				} else if vt.handleUndefine(joined) || vt.handleGlobalVarAssign(joined) {
					ruleState.exitRule()
				} else if _, _, _, _, _, _, ok := parseMakefileTargetHeaderWithState(joined); ok {
					ruleState.enterRule()
				} else {
					ruleState.exitRule()
				}
			}
		}
		out = append(out, joined)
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
			out = append(out, strings.TrimLeft(line, " \t"))
			continue
		}
		if inRecipeCont {
			part := strings.TrimPrefix(line, "\t")
			inRecipeCont = endsWithUnescapedBackslash(part)
			continue
		}
		if inCommentCont {
			inCommentCont = endsWithUnescapedBackslash(line)
			continue
		}
		if inLogicalCont {
			part := strings.TrimLeft(line, " \t")
			if endsWithUnescapedBackslash(part) {
				cur.WriteByte(' ')
				cur.WriteString(strings.TrimRight(part[:len(part)-1], " \t"))
				continue
			}
			cur.WriteByte(' ')
			cur.WriteString(part)
			flushLogical()
			continue
		}
		if strings.HasPrefix(line, "\t") && ruleState.canBeInRule && (!ruleState.canBeNonRecipe || !isTabLineMakeNonRecipeSyntax(line)) {
			inRecipeCont = endsWithUnescapedBackslash(line[1:])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			inCommentCont = endsWithUnescapedBackslash(line)
			continue
		}
		if classifyMakefileConditionalLine(trimmed) != makeCondNone {
			if endsWithUnescapedBackslash(line) {
				cur.WriteString(strings.TrimRight(line[:len(line)-1], " \t"))
				inLogicalCont = true
				continue
			}
			vt.handleCondLine(trimmed)
			ruleState.syncCondFromVarTracker(trimmed, vt)
			out = append(out, strings.TrimLeft(line, " \t"))
			continue
		}
		if _, _, _, ok := vt.handleDefineHeader(line); ok {
			ruleState.exitRule()
			defineDepth = 1
			out = append(out, strings.TrimLeft(line, " \t"))
			continue
		}
		if endsWithUnescapedBackslash(line) {
			cur.WriteString(strings.TrimRight(line[:len(line)-1], " \t"))
			inLogicalCont = true
			continue
		}
		nonTab := strings.TrimLeft(line, " \t")
		switch {
		case vt.handleUndefine(nonTab) || vt.handleGlobalVarAssign(nonTab) || vt.handleIncludeOrEvalSideEffects(nonTab):
			ruleState.exitRule()
		default:
			if _, _, _, _, _, _, ok := parseMakefileTargetHeaderWithState(nonTab); ok {
				ruleState.enterRule()
			} else {
				ruleState.exitRule()
			}
		}
		out = append(out, nonTab)
	}
	flushLogical()
	return out
}

func parseMakefileRulePrereqs(line string) ([]string, []string, bool) {
	targets, _, _, _, ok := parseMakefileTargetHeader(line)
	if !ok {
		return nil, nil, false
	}
	colonIdx := findUnescapedMakeColon(line)
	if colonIdx <= 0 {
		return nil, nil, false
	}
	rhs := line[colonIdx+1:]
	rhs = strings.TrimPrefix(rhs, ":")
	varDepth := 0
	for i := 0; i < len(rhs); i++ {
		c := rhs[i]
		if c == '\\' && i+1 < len(rhs) {
			i++
			continue
		}
		if c == '$' && i+1 < len(rhs) {
			if rhs[i+1] == '$' {
				i++
				continue
			}
			if rhs[i+1] == '(' || rhs[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			continue
		}
		if c == '#' || c == ';' {
			rhs = rhs[:i]
			break
		}
	}
	var prereqs []string
	for _, tok := range splitMakeWords(rhs) {
		if tok == "|" {
			continue
		}
		prereqs = append(prereqs, normalizeMakeTargetName(tok))
	}
	return targets, prereqs, true
}

// parseMakeGlobalVarAssign parses a global GNU Make variable assignment
// (`VAR = val`, `VAR := val`, `VAR ::= val`, `VAR :::= val`, `VAR ?= val`,
// `VAR += val`, `VAR != cmd`, with optional leading `export`/`override`/
// `private` modifiers) and reports whether `override` was present.
// Target-specific assignments (`target: VAR = val`) return ok=false.
func parseMakeGlobalVarAssign(line string) (name, op, val string, isOverride, ok bool) {
	// Per GNU Make §6.2, strip leading whitespace after the assignment operator
	// while preserving trailing whitespace before an inline `#` comment or EOL
	// (e.g. `override MODE := ci # default` yields `"ci "`, NOT `"ci"`).
	rawNoComment := strings.TrimLeft(stripUnescapedMakeCommentKeepTrailing(line), " \t")
	isOverride = makeVarHasOverrideModifier(rawNoComment)
	s := stripMakeVarModifiers(rawNoComment)
	if s == "" {
		return "", "", "", false, false
	}
	nameEnd := 0
	for nameEnd < len(s) {
		c := s[nameEnd]
		if c == ' ' || c == '\t' || c == '=' || c == ':' || c == '?' || c == '+' || c == '!' || c == '#' || c == '$' {
			break
		}
		nameEnd++
	}
	if nameEnd == 0 {
		return "", "", "", false, false
	}
	name = s[:nameEnd]
	rest := strings.TrimLeft(s[nameEnd:], " \t")
	for _, candidate := range []string{":::=", "::=", ":=", "?=", "+=", "!=", "="} {
		if after, found := strings.CutPrefix(rest, candidate); found {
			return name, candidate, strings.TrimLeft(after, " \t"), isOverride, true
		}
	}
	return "", "", "", false, false
}

type makeVarState struct {
	val        string
	cliPattern string
	simple     bool
	unresolved bool
	overflow   bool
	override   bool
	cliCleared bool
}

type makeVarEnv map[string]makeVarState

const (
	maxMakeCandidateDepth      = 8
	maxMakeCandidates          = 64
	makeTargetOverflowSentinel = "\x00make_target_overflow"
)

func cloneMakeVarEnvs(envs []makeVarEnv) []makeVarEnv {
	out := make([]makeVarEnv, len(envs))
	for i, e := range envs {
		out[i] = maps.Clone(e)
	}
	return out
}

func makeVarEnvEqual(a, b makeVarEnv) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || va != vb {
			return false
		}
	}
	return true
}

func appendUniqueMakeVarEnv(envs []makeVarEnv, candidate makeVarEnv, steps *int) ([]makeVarEnv, bool) {
	if steps != nil {
		*steps++
	}
	for _, existing := range envs {
		if makeVarEnvEqual(existing, candidate) {
			return envs, false
		}
	}
	if len(envs) >= maxMakeCandidates {
		return envs, true
	}
	return append(envs, candidate), false
}

// expandMakeVarsChecked recursively expands simple Make variable references
// (`$(VAR)`, `${VAR}`, `$X`, skipping escaped `$$`) within a single branch
// environment. When useUnresolvedDefaults is true, `?=` variables that retained
// a default value (`st.unresolved && st.val != ""`) are expanded using that
// default so default target names (e.g. `integration-smoke` from `SUITE ?= smoke`)
// are also discovered alongside the unresolved token.
func expandMakeVarsChecked(s string, vars makeVarEnv, depth int, useUnresolvedDefaults bool) (exp string, hasUnresolved, hasOverflow bool) {
	if depth > 16 {
		return s, true, false
	}
	var b strings.Builder
	expandRef := func(key, raw string) {
		st, ok := vars[key]
		if !ok {
			b.WriteString(raw)
			hasUnresolved = true
			return
		}
		if st.overflow {
			hasOverflow = true
		}
		if st.unresolved {
			if useUnresolvedDefaults && st.val != "" {
				subExp, subU, subOv := expandMakeVarsChecked(st.val, vars, depth+1, useUnresolvedDefaults)
				b.WriteString(subExp)
				hasUnresolved = hasUnresolved || subU
				hasOverflow = hasOverflow || subOv
				return
			}
			b.WriteString(raw)
			hasUnresolved = true
			return
		}
		if st.simple {
			b.WriteString(st.val)
			return
		}
		subExp, subU, subOv := expandMakeVarsChecked(st.val, vars, depth+1, useUnresolvedDefaults)
		b.WriteString(subExp)
		hasUnresolved = hasUnresolved || subU
		hasOverflow = hasOverflow || subOv
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			b.WriteByte('$')
			continue
		}
		next := s[i+1]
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
			for j < len(s) && nest > 0 {
				if s[j] == next {
					nest++
				} else if s[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest != 0 {
				b.WriteString(s[i:])
				return b.String(), true, hasOverflow
			}
			expr := s[i+2 : j]
			if expr == "" || strings.ContainsAny(expr, " \t,:$") {
				if evalRes, evalOK := evalPureMakeWordFunc(expr, vars, depth+1, useUnresolvedDefaults); evalOK {
					b.WriteString(evalRes)
				} else if substRes, substOK := evalMakeSubstRef(expr, vars, depth+1, useUnresolvedDefaults); substOK {
					b.WriteString(substRes)
				} else {
					b.WriteString(s[i : j+1])
					hasUnresolved = true
				}
			} else {
				expandRef(expr, s[i:j+1])
			}
			i = j
			continue
		}
		if next == ' ' || next == '\t' {
			b.WriteByte('$')
			continue
		}
		expandRef(string(next), s[i:i+2])
		i++
	}
	return b.String(), hasUnresolved, hasOverflow
}

func evalMakeFirstOrLastWord(val string, first bool) string {
	words := strings.Fields(val)
	if len(words) == 0 {
		return ""
	}
	if first {
		return words[0]
	}
	return words[len(words)-1]
}

func evalMakeSortWords(val string) string {
	words := strings.Fields(val)
	slices.Sort(words)
	words = slices.Compact(words)
	return strings.Join(words, " ")
}

func evalMakeDirWords(val string) string {
	words := strings.Fields(val)
	out := make([]string, len(words))
	for idx, w := range words {
		if slash := strings.LastIndexByte(w, '/'); slash >= 0 {
			out[idx] = w[:slash+1]
		} else {
			out[idx] = "./"
		}
	}
	return strings.Join(out, " ")
}

func evalMakeNotdirWords(val string) string {
	words := strings.Fields(val)
	out := make([]string, len(words))
	for idx, w := range words {
		if slash := strings.LastIndexByte(w, '/'); slash >= 0 {
			out[idx] = w[slash+1:]
		} else {
			out[idx] = w
		}
	}
	return strings.Join(out, " ")
}

func evalMakeBasenameWords(val string) string {
	words := strings.Fields(val)
	out := make([]string, len(words))
	for idx, w := range words {
		slash := strings.LastIndexByte(w, '/')
		dot := strings.LastIndexByte(w, '.')
		if dot > slash {
			out[idx] = w[:dot]
		} else {
			out[idx] = w
		}
	}
	return strings.Join(out, " ")
}

func evalMakeSuffixWords(val string) string {
	var out []string
	for _, w := range strings.Fields(val) {
		slash := strings.LastIndexByte(w, '/')
		dot := strings.LastIndexByte(w, '.')
		if dot > slash {
			out = append(out, w[dot:])
		}
	}
	return strings.Join(out, " ")
}

// evalPureMakeWordFunc evaluates pure, side-effect-free GNU Make word
// functions (`strip`, `addprefix`, `addsuffix`, `firstword`, `lastword`,
// `sort`, `dir`, `notdir`, `basename`, `suffix`, `filter`, `filter-out`,
// `subst`, `patsubst`) when all arguments expand cleanly against vars without
// unresolved variables or overflow.
func evalPureMakeWordFunc(expr string, vars makeVarEnv, depth int, useUnresolvedDefaults bool) (string, bool) {
	if depth > 12 {
		return "", false
	}
	trimmed := strings.TrimLeft(expr, " \t")
	head := makeExprHeadToken(trimmed)
	if len(head) >= len(trimmed) || (trimmed[len(head)] != ' ' && trimmed[len(head)] != '\t') {
		return "", false
	}
	rest := strings.TrimLeft(trimmed[len(head):], " \t")
	expandArg := func(raw string) (string, bool) {
		exp, u, ov := expandMakeVarsChecked(raw, vars, depth+1, useUnresolvedDefaults)
		if u || ov {
			return "", false
		}
		return exp, true
	}
	switch head {
	case "strip":
		val, ok := expandArg(rest)
		if !ok {
			return "", false
		}
		return strings.Join(strings.Fields(val), " "), true
	case "addprefix", "addsuffix":
		parts := splitMakeTopLevelCommas(rest)
		if len(parts) < 2 {
			return "", false
		}
		affix, ok1 := expandArg(parts[0])
		list, ok2 := expandArg(strings.Join(parts[1:], ","))
		if !ok1 || !ok2 {
			return "", false
		}
		words := strings.Fields(list)
		out := make([]string, len(words))
		for idx, w := range words {
			if head == "addprefix" {
				out[idx] = affix + w
			} else {
				out[idx] = w + affix
			}
		}
		return strings.Join(out, " "), true
	case "firstword", "lastword":
		val, ok := expandArg(rest)
		if !ok {
			return "", false
		}
		return evalMakeFirstOrLastWord(val, head == "firstword"), true
	case "sort":
		val, ok := expandArg(rest)
		if !ok {
			return "", false
		}
		return evalMakeSortWords(val), true
	case "dir":
		val, ok := expandArg(rest)
		if !ok {
			return "", false
		}
		return evalMakeDirWords(val), true
	case "notdir":
		val, ok := expandArg(rest)
		if !ok {
			return "", false
		}
		return evalMakeNotdirWords(val), true
	case "basename":
		val, ok := expandArg(rest)
		if !ok {
			return "", false
		}
		return evalMakeBasenameWords(val), true
	case "suffix":
		val, ok := expandArg(rest)
		if !ok {
			return "", false
		}
		return evalMakeSuffixWords(val), true
	case "filter", "filter-out":
		parts := splitMakeTopLevelCommas(rest)
		if len(parts) < 2 {
			return "", false
		}
		patsStr, ok1 := expandArg(parts[0])
		listStr, ok2 := expandArg(strings.Join(parts[1:], ","))
		if !ok1 || !ok2 {
			return "", false
		}
		pats := strings.Fields(patsStr)
		var out []string
		for _, w := range strings.Fields(listStr) {
			matched := false
			for _, p := range pats {
				if makeWordPatternMatches(p, w) {
					matched = true
					break
				}
			}
			if (head == "filter" && matched) || (head == "filter-out" && !matched) {
				out = append(out, w)
			}
		}
		return strings.Join(out, " "), true
	case "subst":
		parts := splitMakeTopLevelCommas(rest)
		if len(parts) < 3 {
			return "", false
		}
		from, ok1 := expandArg(parts[0])
		to, ok2 := expandArg(parts[1])
		text, ok3 := expandArg(strings.Join(parts[2:], ","))
		if !ok1 || !ok2 || !ok3 {
			return "", false
		}
		return makeSubst(from, to, text), true
	case "patsubst":
		parts := splitMakeTopLevelCommas(rest)
		if len(parts) < 3 {
			return "", false
		}
		pat, ok1 := expandArg(parts[0])
		repl, ok2 := expandArg(parts[1])
		text, ok3 := expandArg(strings.Join(parts[2:], ","))
		if !ok1 || !ok2 || !ok3 {
			return "", false
		}
		words := strings.Fields(text)
		out := make([]string, len(words))
		for idx, w := range words {
			out[idx], _ = makeWordPatternReplace(pat, repl, w)
		}
		return strings.Join(out, " "), true
	default:
		return "", false
	}
}

// evalMakeSubstRef evaluates a GNU Make substitution reference `$(VAR:a=b)` or
// `$(VAR:%a=%b)` against vars when VAR, pat, and repl all expand cleanly.
func evalMakeSubstRef(expr string, vars makeVarEnv, depth int, useUnresolvedDefaults bool) (string, bool) {
	if depth > 12 || expr == "" || vars == nil {
		return "", false
	}
	colonIdx := findUnescapedMakeColon(expr)
	if colonIdx <= 0 {
		return "", false
	}
	varName := strings.TrimSpace(expr[:colonIdx])
	if strings.Contains(varName, "$") {
		expName, uName, ovName := expandMakeVarsChecked(varName, vars, depth+1, useUnresolvedDefaults)
		if uName || ovName {
			return "", false
		}
		varName = strings.TrimSpace(expName)
	}
	if varName == "" || strings.ContainsAny(varName, " \t,$") {
		return "", false
	}
	rest := expr[colonIdx+1:]
	eqIdx := -1
	varDepth := 0
	for i := 0; i < len(rest); i++ {
		if rest[i] == '$' && i+1 < len(rest) {
			if rest[i+1] == '$' {
				i++
				continue
			}
			if rest[i+1] == '(' || rest[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if rest[i] == ')' || rest[i] == '}' {
				varDepth--
			}
			continue
		}
		if rest[i] == '=' {
			eqIdx = i
			break
		}
	}
	if eqIdx < 0 {
		return "", false
	}
	val, uVal, ovVal := expandMakeVarsChecked("$("+varName+")", vars, depth+1, useUnresolvedDefaults)
	if uVal || ovVal {
		return "", false
	}
	pat, uPat, ovPat := expandMakeVarsChecked(rest[:eqIdx], vars, depth+1, useUnresolvedDefaults)
	if uPat || ovPat {
		return "", false
	}
	repl, uRepl, ovRepl := expandMakeVarsChecked(rest[eqIdx+1:], vars, depth+1, useUnresolvedDefaults)
	if uRepl || ovRepl {
		return "", false
	}
	words := strings.Fields(val)
	if len(words) == 0 {
		return "", true
	}
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = applyMakeSubstRefToWord(w, pat, repl)
	}
	return strings.Join(out, " "), true
}

// expandMakeTargetCandidatesInEnvs expands rawTgt across each consistent branch
// environment in envs (keeping correlated variables like OS and ARCH paired
// within each branch rather than taking an unrelated Cartesian product). It
// propagates overflow=true whenever any referenced variable or candidate set
// exceeds maxMakeCandidates so callers fail closed.
func expandMakeTargetCandidatesInEnvs(rawTgt string, envs []makeVarEnv, globalOverflow bool, steps *int) ([]string, bool) {
	if !strings.Contains(rawTgt, "$") {
		fields := strings.Fields(rawTgt)
		for i, f := range fields {
			fields[i] = normalizeMakeTargetName(f)
		}
		return fields, false
	}
	var out []string
	overflow := globalOverflow
	addField := func(f string) {
		f = normalizeMakeTargetName(f)
		if f == "" || slices.Contains(out, f) {
			return
		}
		if len(out) >= maxMakeCandidates {
			overflow = true
			return
		}
		out = append(out, f)
	}
	for _, env := range envs {
		if steps != nil {
			*steps++
		}
		exp, u, ov := expandMakeVarsChecked(rawTgt, env, 0, false)
		if ov {
			overflow = true
		}
		if !u {
			for _, f := range strings.Fields(exp) {
				addField(f)
			}
			continue
		}
		addField(rawTgt)
		// Also emit any concrete default expansion (e.g. from `SUITE ?= smoke`)
		// alongside rawTgt so both default and environment-overridden target
		// names are checked.
		defExp, defU, defOv := expandMakeVarsChecked(rawTgt, env, 0, true)
		if defOv {
			overflow = true
		}
		if !defU {
			for _, f := range strings.Fields(defExp) {
				addField(f)
			}
		}
	}
	if len(out) == 0 {
		out = []string{rawTgt}
	}
	return out, overflow
}

func joinMakeSpace(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	default:
		return a + " " + b
	}
}

func isMakeEndefLine(line string) bool {
	return stripUnescapedMakeComment(line) == "endef"
}

func parseMakeDefineHeader(line string) (name string, isOverride, ok bool) {
	name, _, isOverride, ok = parseMakeDefineHeaderWithOp(line)
	return name, isOverride, ok
}

// parseMakeDefineHeaderWithOp parses a GNU Make `define NAME [op]` header
// (with optional leading `export`/`override`/`private` modifiers) and returns
// the variable name, assignment operator (`=`, `:=`, `::=`, `:::=`, `?=`, `+=`,
// `!=`; defaulting to `=` when omitted), whether `override` was present, and ok.
func parseMakeDefineHeaderWithOp(line string) (name, op string, isOverride, ok bool) {
	clean := stripUnescapedMakeComment(line)
	isOverride = makeVarHasOverrideModifier(clean)
	s := stripMakeVarModifiers(clean)
	if !strings.HasPrefix(s, "define") || len(s) <= len("define") || (s[len("define")] != ' ' && s[len("define")] != '\t') {
		return "", "", false, false
	}
	rest := strings.TrimLeft(s[len("define"):], " \t")
	nameEnd := 0
	varDepth := 0
	for nameEnd < len(rest) {
		c := rest[nameEnd]
		if c == '$' && nameEnd+1 < len(rest) {
			if rest[nameEnd+1] == '$' {
				nameEnd += 2
				continue
			}
			if rest[nameEnd+1] == '(' || rest[nameEnd+1] == '{' {
				varDepth++
				nameEnd += 2
				continue
			}
		}
		if varDepth > 0 {
			if c == ')' || c == '}' {
				varDepth--
			}
			nameEnd++
			continue
		}
		if c == ' ' || c == '\t' || c == '=' || c == ':' || c == '?' || c == '+' || c == '!' || c == '#' {
			break
		}
		nameEnd++
	}
	if nameEnd == 0 {
		return "", "", false, false
	}
	afterName := strings.TrimLeft(rest[nameEnd:], " \t")
	op = "="
	for _, cand := range []string{":::=", "::=", ":=", "?=", "+=", "!=", "="} {
		if strings.HasPrefix(afterName, cand) {
			op = cand
			break
		}
	}
	return rest[:nameEnd], op, isOverride, true
}

func parseMakeUndefine(line string) (name string, isOverride, ok bool) {
	clean := stripUnescapedMakeComment(line)
	isOverride = makeVarHasOverrideModifier(clean)
	s := stripMakeVarModifiers(clean)
	if !strings.HasPrefix(s, "undefine") || len(s) <= len("undefine") || (s[len("undefine")] != ' ' && s[len("undefine")] != '\t') {
		return "", false, false
	}
	rest := strings.TrimSpace(s[len("undefine"):])
	if rest == "" || strings.ContainsAny(rest, " \t=:") {
		return "", false, false
	}
	return rest, isOverride, true
}

// hasSecondExpansionVarRef reports whether rawPr contains a GNU Make
// secondary-expansion variable reference (`$$(...)`, `$${...}`, or `$$x`).
func hasSecondExpansionVarRef(rawPr string) bool {
	for i := 0; i+2 < len(rawPr); i++ {
		if rawPr[i] == '$' && rawPr[i+1] == '$' {
			next := rawPr[i+2]
			if next != '$' && next != ' ' && next != '\t' {
				return true
			}
			i++
		}
	}
	return false
}

// hasUnescapedMakeVarRef reports whether s contains an unescaped Make variable
// reference (`$(...)`, `${...}`, or `$x`, skipping `$$`). Under
// `.SECONDEXPANSION:`, any such reference remaining in the first-expansion
// result of a prerequisite (including one produced by expanding a variable
// whose value was `$$(TARGET)`) is expanded during GNU Make's second pass.
func hasUnescapedMakeVarRef(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		next := s[i+1]
		if next == '$' {
			i++
			continue
		}
		if next != ' ' && next != '\t' {
			return true
		}
	}
	return false
}

// expandMakeVars recursively expands simple Make variable references (`$(VAR)`,
// `${VAR}`, `$X`, skipping escaped `$$`) using vars. It reports
// hasUnresolved=true if any reference is undefined, marked unresolved (e.g.
// shell `!=`, `?=` env-overridable default, or `define`), cyclic/too deep, or
// uses a Make function / computed name / substitution reference.
func expandMakeVars(s string, vars makeVarEnv, depth int) (string, bool) {
	exp, u, _ := expandMakeVarsChecked(s, vars, depth, false)
	return exp, u
}

type makeVarCondFrame struct {
	entryEnvs         []makeVarEnv
	completedEnvs     []makeVarEnv
	completedOverflow bool
	modifiedVars      map[string]bool
	sawPlainElse      bool
	parentDead        bool
	curDead           bool
	mustSkipElse      bool
}

// evalMakeCondDirective evaluates a GNU Make conditional directive
// (`ifeq`/`ifneq`/`ifdef`/`ifndef`, with optional leading `else`) against envs
// when all operands are concrete and CLI-immune, returning (true, truthy) if
// the outcome is provably constant across every active branch environment.
func evalMakeCondDirective(trimmedLine string, envs []makeVarEnv, overflow bool) (known, truthy bool) {
	s := stripUnescapedMakeComment(trimmedLine)
	if after, found := strings.CutPrefix(s, "else"); found && (after == "" || after[0] == ' ' || after[0] == '\t') {
		s = strings.TrimLeft(after, " \t")
	}
	if s == "" {
		return false, false
	}
	var kw, rest string
	for _, cand := range []string{"ifeq", "ifneq", "ifdef", "ifndef"} {
		if after, found := strings.CutPrefix(s, cand); found && len(after) > 0 && (after[0] == ' ' || after[0] == '\t' || after[0] == '(') {
			kw = cand
			rest = strings.TrimSpace(after)
			break
		}
	}
	if kw == "" || overflow || len(envs) == 0 {
		return false, false
	}
	switch kw {
	case "ifdef", "ifndef":
		if rest == "" || strings.ContainsAny(rest, " \t$") {
			return false, false
		}
		firstSet := false
		wantVal := false
		for _, env := range envs {
			st, exists := env[rest]
			if !exists || (!st.override && !st.cliCleared) || st.unresolved || st.overflow || hasUnescapedMakeVarRef(st.cliPattern) {
				return false, false
			}
			defined := st.val != ""
			res := defined
			if kw == "ifndef" {
				res = !defined
			}
			if !firstSet {
				wantVal = res
				firstSet = true
			} else if res != wantVal {
				return false, false
			}
		}
		return firstSet, wantVal
	case "ifeq", "ifneq":
		var arg1, arg2 string
		switch {
		case strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")"):
			parts := splitMakeTopLevelCommas(rest[1 : len(rest)-1])
			if len(parts) != 2 {
				return false, false
			}
			// Per GNU Make `conditional_line`, parenthesized `ifeq (a,b)` strips
			// ONLY trailing whitespace before `,` on arg1 and ONLY leading
			// whitespace after `,` on arg2; leading spaces after `(` and trailing
			// spaces before `)` are preserved verbatim.
			arg1 = strings.TrimRight(parts[0], " \t")
			arg2 = strings.TrimLeft(parts[1], " \t")
		case len(rest) >= 4 && (rest[0] == '\'' || rest[0] == '"'):
			q1 := rest[0]
			end1 := strings.IndexByte(rest[1:], q1)
			if end1 < 0 {
				return false, false
			}
			arg1 = rest[1 : 1+end1]
			rem := strings.TrimSpace(rest[2+end1:])
			if len(rem) < 2 || (rem[0] != '\'' && rem[0] != '"') || rem[len(rem)-1] != rem[0] {
				return false, false
			}
			arg2 = rem[1 : len(rem)-1]
		default:
			return false, false
		}
		firstSet := false
		wantVal := false
		for _, env := range envs {
			if (strings.Contains(arg1, "$") && hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(arg1, env))) ||
				(strings.Contains(arg2, "$") && hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(arg2, env))) {
				return false, false
			}
			e1, u1, ov1 := expandMakeVarsChecked(arg1, env, 0, false)
			e2, u2, ov2 := expandMakeVarsChecked(arg2, env, 0, false)
			if u1 || ov1 || u2 || ov2 {
				return false, false
			}
			res := e1 == e2
			if kw == "ifneq" {
				res = !res
			}
			if !firstSet {
				wantVal = res
				firstSet = true
			} else if res != wantVal {
				return false, false
			}
		}
		return firstSet, wantVal
	}
	return false, false
}

func (vt *makeVarTracker) inDeadBranch() bool {
	if len(vt.condStack) == 0 {
		return false
	}
	return vt.condStack[len(vt.condStack)-1].curDead
}

// makeVarTracker maintains bounded sets of consistent per-branch GNU Make
// variable environments across `ifeq`/`else ifeq`/`else`/`endif` blocks so
// correlated assignments (e.g. `OS := darwin; ARCH := arm64` vs
// `OS := linux; ARCH := amd64`) stay paired without inventing cross-branch
// combinations, while capping state at maxMakeCandidates (64) and marking
// overflowing variables fail-closed.
type makeVarTracker struct {
	envs                    []makeVarEnv
	condStack               []makeVarCondFrame
	overflow                bool
	steps                   int
	hasDirectEval           map[string]bool
	evalRefGraph            map[string][]string
	dynamicVarExprs         map[string][]string
	dynamicCallMutatingBody map[string]bool
	activeDefines           []string
	activeDefineOp          string
}

func newMakeVarTracker() *makeVarTracker {
	return &makeVarTracker{envs: []makeVarEnv{{}}}
}

func (vt *makeVarTracker) markModifiedVar(name string) {
	if name == "" {
		return
	}
	for i := range vt.condStack {
		if vt.condStack[i].modifiedVars == nil {
			vt.condStack[i].modifiedVars = map[string]bool{}
		}
		vt.condStack[i].modifiedVars[name] = true
	}
}

func (vt *makeVarTracker) mergeEnvsBounded(raw []makeVarEnv, modifiedVars map[string]bool) []makeVarEnv {
	var merged []makeVarEnv
	exceeded := false
	for _, e := range raw {
		var ov bool
		merged, ov = appendUniqueMakeVarEnv(merged, e, &vt.steps)
		if ov {
			exceeded = true
			break
		}
	}
	if !exceeded {
		if len(merged) == 0 {
			return []makeVarEnv{{}}
		}
		return merged
	}
	// Collapse variables mutated inside the overflowing conditional block to
	// `{unresolved: true, overflow: true}` and re-deduplicate so subsequent
	// unrelated conditionals stay bounded and correlated.
	if len(modifiedVars) > 0 {
		collapsed := make([]makeVarEnv, 0, min(len(raw), maxMakeCandidates))
		stillExceeded := false
		for _, e := range raw {
			ce := maps.Clone(e)
			for v := range modifiedVars {
				prev := ce[v]
				ce[v] = makeVarState{
					unresolved: true,
					overflow:   true,
					override:   prev.override,
				}
			}
			var ov bool
			collapsed, ov = appendUniqueMakeVarEnv(collapsed, ce, &vt.steps)
			if ov {
				stillExceeded = true
				break
			}
		}
		if stillExceeded {
			vt.overflow = true
		}
		if len(collapsed) == 0 {
			return []makeVarEnv{{}}
		}
		return collapsed
	}
	vt.overflow = true
	return merged
}

func (vt *makeVarTracker) handleCondLine(trimmedLine string) bool {
	cond := classifyMakefileConditionalLine(trimmedLine)
	if cond == makeCondNone {
		return false
	}
	switch cond {
	case makeCondOpen:
		parentDead := vt.inDeadBranch()
		curDead := parentDead
		mustSkipElse := parentDead
		if !parentDead {
			if known, truthy := evalMakeCondDirective(trimmedLine, vt.envs, vt.overflow); known {
				if truthy {
					mustSkipElse = true
				} else {
					curDead = true
				}
			}
		}
		vt.condStack = append(vt.condStack, makeVarCondFrame{
			entryEnvs:    cloneMakeVarEnvs(vt.envs),
			modifiedVars: map[string]bool{},
			parentDead:   parentDead,
			curDead:      curDead,
			mustSkipElse: mustSkipElse,
		})
	case makeCondElse:
		if len(vt.condStack) == 0 {
			return true
		}
		frame := &vt.condStack[len(vt.condStack)-1]
		if !frame.curDead {
			for _, e := range vt.envs {
				var ov bool
				frame.completedEnvs, ov = appendUniqueMakeVarEnv(frame.completedEnvs, e, &vt.steps)
				if ov {
					frame.completedOverflow = true
				}
			}
		}
		vt.envs = cloneMakeVarEnvs(frame.entryEnvs)
		if frame.parentDead || frame.mustSkipElse {
			frame.curDead = true
			if isPlainMakeElse(trimmedLine) {
				frame.sawPlainElse = true
			}
			return true
		}
		if isPlainMakeElse(trimmedLine) {
			frame.sawPlainElse = true
			frame.curDead = false
			return true
		}
		if known, truthy := evalMakeCondDirective(trimmedLine, vt.envs, vt.overflow); known {
			if truthy {
				frame.curDead = false
				frame.mustSkipElse = true
			} else {
				frame.curDead = true
			}
		} else {
			frame.curDead = false
		}
	case makeCondClose:
		if len(vt.condStack) == 0 {
			return true
		}
		frame := vt.condStack[len(vt.condStack)-1]
		vt.condStack = vt.condStack[:len(vt.condStack)-1]
		if frame.parentDead {
			vt.envs = frame.entryEnvs
			return true
		}
		all := make([]makeVarEnv, 0, len(frame.completedEnvs)+len(vt.envs)+len(frame.entryEnvs))
		all = append(all, frame.completedEnvs...)
		if !frame.curDead {
			all = append(all, vt.envs...)
		}
		if !frame.sawPlainElse && !frame.mustSkipElse {
			all = append(all, frame.entryEnvs...)
		}
		if len(all) == 0 {
			all = frame.entryEnvs
		}
		if frame.completedOverflow {
			if len(frame.modifiedVars) > 0 {
				collapsed := make([]makeVarEnv, 0, min(len(all), maxMakeCandidates))
				stillExceeded := false
				for _, e := range all {
					ce := maps.Clone(e)
					for v := range frame.modifiedVars {
						prev := ce[v]
						ce[v] = makeVarState{
							unresolved: true,
							overflow:   true,
							override:   prev.override,
						}
					}
					var ov bool
					collapsed, ov = appendUniqueMakeVarEnv(collapsed, ce, &vt.steps)
					if ov {
						stillExceeded = true
						break
					}
				}
				if stillExceeded {
					vt.overflow = true
				}
				if len(collapsed) == 0 {
					collapsed = []makeVarEnv{{}}
				}
				vt.envs = collapsed
			} else {
				vt.overflow = true
				vt.envs = vt.mergeEnvsBounded(all, nil)
			}
		} else {
			vt.envs = vt.mergeEnvsBounded(all, frame.modifiedVars)
		}
	case makeCondNone:
	}
	return true
}

func (vt *makeVarTracker) handleDefineHeader(line string) (defName string, cands []string, overflow bool, ok bool) {
	defName, _, cands, overflow, ok = vt.handleDefineHeaderWithOp(line)
	return defName, cands, overflow, ok
}

func (vt *makeVarTracker) handleDefineHeaderWithOp(line string) (defName, op string, cands []string, overflow bool, ok bool) {
	defName, op, isOverride, ok := parseMakeDefineHeaderWithOp(line)
	if !ok {
		return "", "", nil, false, false
	}
	cands, overflow = expandMakeTargetCandidatesInEnvs(defName, vt.envs, vt.overflow, &vt.steps)
	isSimpleOp := op == ":=" || op == "::=" || op == ":::="
	for _, env := range vt.envs {
		vt.steps++
		expName, u, ov := expandMakeVarsChecked(defName, env, 0, false)
		if ov {
			overflow = true
		}
		cliOverridableName := strings.Contains(defName, "$") && hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(defName, env))
		if u || ov || cliOverridableName {
			if op != "?=" && !vt.inDeadBranch() {
				for k, st := range env {
					if isOverride || !st.override {
						st.unresolved = true
						env[k] = st
						vt.markModifiedVar(k)
					}
				}
			}
			if u {
				continue
			}
		}
		resolved := strings.TrimSpace(expName)
		if resolved == "" {
			continue
		}
		prev, exists := env[resolved]
		if op == "?=" && exists && (!prev.cliCleared || prev.val != "" || prev.unresolved) {
			continue
		}
		if !prev.override || isOverride {
			simple := isSimpleOp || (op == "+=" && exists && prev.simple)
			env[resolved] = makeVarState{
				simple:     simple,
				unresolved: true,
				overflow:   prev.overflow,
				override:   prev.override || isOverride,
				cliCleared: prev.cliCleared,
			}
			vt.markModifiedVar(resolved)
			if len(vt.condStack) == 0 && op != "+=" && op != "?=" {
				delete(vt.dynamicVarExprs, resolved)
				delete(vt.dynamicCallMutatingBody, resolved)
			}
		}
	}
	if !vt.inDeadBranch() {
		vt.activeDefines = slices.Clone(cands)
		vt.activeDefineOp = op
	}
	return defName, op, cands, overflow, true
}

func (vt *makeVarTracker) noteDefineBodyLine(line string) {
	if vt.inDeadBranch() || len(vt.activeDefines) == 0 {
		return
	}
	if vt.activeDefineOp == "!=" && strings.TrimSpace(line) != "" && makeShellBangRHSMayEmitEval(line) {
		if vt.hasDirectEval == nil {
			vt.hasDirectEval = map[string]bool{}
		}
		for _, name := range vt.activeDefines {
			if name == "" {
				continue
			}
			if strings.Contains(name, "$") {
				vt.hasDirectEval["*"] = true
			} else {
				vt.hasDirectEval[name] = true
			}
		}
	}
	if !strings.Contains(line, "$") {
		return
	}
	for _, name := range vt.activeDefines {
		if name == "" {
			continue
		}
		if strings.Contains(name, "$") {
			if strings.Contains(line, "$(eval") || strings.Contains(line, "${eval") ||
				strings.Contains(line, "$(call") || strings.Contains(line, "${call") ||
				strings.Contains(line, "$(shell") || strings.Contains(line, "${shell") {
				if vt.hasDirectEval == nil {
					vt.hasDirectEval = map[string]bool{}
				}
				vt.hasDirectEval["*"] = true
			}
			continue
		}
		vt.recordVarEvalDeps(name, line)
	}
}

func (vt *makeVarTracker) endDefineBlock() {
	vt.activeDefines = nil
	vt.activeDefineOp = ""
}

func (vt *makeVarTracker) recordVarEvalDeps(name, val string) {
	if name == "" || val == "" || !strings.Contains(val, "$") {
		return
	}
	if strings.Contains(val, "$(eval") || strings.Contains(val, "${eval") {
		if vt.hasDirectEval == nil {
			vt.hasDirectEval = map[string]bool{}
		}
		vt.hasDirectEval[name] = true
	}
	var scanDeps func(expr string, depth int)
	addRef := func(ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" || ref == name {
			return
		}
		if vt.evalRefGraph == nil {
			vt.evalRefGraph = map[string][]string{}
		}
		if !slices.Contains(vt.evalRefGraph[name], ref) {
			vt.evalRefGraph[name] = append(vt.evalRefGraph[name], ref)
		}
	}
	addDynExpr := func(dynExpr string) {
		dynExpr = strings.TrimSpace(dynExpr)
		if dynExpr == "" {
			return
		}
		if vt.dynamicVarExprs == nil {
			vt.dynamicVarExprs = map[string][]string{}
		}
		if !slices.Contains(vt.dynamicVarExprs[name], dynExpr) {
			vt.dynamicVarExprs[name] = append(vt.dynamicVarExprs[name], dynExpr)
		}
	}
	scanDeps = func(expr string, depth int) {
		if depth > 8 {
			if vt.hasDirectEval == nil {
				vt.hasDirectEval = map[string]bool{}
			}
			vt.hasDirectEval[name] = true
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
					addRef(string(next))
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
			inner := strings.TrimSpace(expr[i+2 : j])
			head := makeExprHeadToken(inner)
			hasArgs := len(head) < len(inner) && (inner[len(head)] == ' ' || inner[len(head)] == '\t')
			switch {
			case !hasArgs && strings.Contains(inner, ":") && strings.Contains(inner[strings.IndexByte(inner, ':')+1:], "="):
				colonIdx := strings.IndexByte(inner, ':')
				varPart := strings.TrimSpace(inner[:colonIdx])
				if varPart != "" {
					if strings.Contains(varPart, "$") {
						addDynExpr(varPart)
						scanDeps(varPart, depth+1)
					} else if !strings.ContainsAny(varPart, " \t,") {
						addRef(varPart)
					}
				}
				scanDeps(inner[colonIdx+1:], depth+1)
			case !hasArgs:
				if inner != "" && !strings.ContainsAny(inner, " \t,:$") {
					addRef(inner)
				} else if strings.Contains(inner, "$") {
					addDynExpr(inner)
					scanDeps(inner, depth+1)
				}
			case head == "value":
				// `$(value VAR)` returns VAR's literal text without expanding VAR,
				// but GNU Make still expands VAR's name expression when it contains `$`.
				arg := strings.TrimSpace(inner[len("value"):])
				if strings.Contains(arg, "$") {
					scanDeps(arg, depth+1)
				}
			case head == "call":
				rest := strings.TrimLeft(inner[len("call"):], " \t")
				parts := splitMakeTopLevelCommas(rest)
				if len(parts) > 0 {
					callee := strings.TrimSpace(parts[0])
					switch {
					case callee == "eval":
						if vt.hasDirectEval == nil {
							vt.hasDirectEval = map[string]bool{}
						}
						vt.hasDirectEval[name] = true
					case callee != "" && !strings.ContainsAny(callee, " \t,$") && !isKnownMakeBuiltinCallName(callee):
						addRef(callee)
					case strings.Contains(callee, "$"):
						addDynExpr(callee)
						if len(parts) > 1 {
							bodyArg := parts[1]
							if strings.ContainsAny(bodyArg, "=:$") || strings.Contains(bodyArg, "undefine") || strings.Contains(bodyArg, "include") {
								if vt.dynamicCallMutatingBody == nil {
									vt.dynamicCallMutatingBody = map[string]bool{}
								}
								vt.dynamicCallMutatingBody[name] = true
							}
						}
						scanDeps(callee, depth+1)
					}
					for _, p := range parts[1:] {
						scanDeps(p, depth+1)
					}
				}
			default:
				scanDeps(strings.TrimLeft(inner[len(head):], " \t"), depth+1)
			}
			i = j
		}
	}
	scanDeps(val, 0)
}

func (vt *makeVarTracker) resolveDynamicVarExprTargets(dynExpr string) (targets []string, conservativeTrue bool) {
	if vt.overflow || len(vt.envs) == 0 {
		return nil, true
	}
	for _, env := range vt.envs {
		if hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(dynExpr, env)) {
			return nil, true
		}
		expName, u, ov := expandMakeVarsChecked(dynExpr, env, 0, false)
		if u || ov || hasUnescapedMakeVarRef(expName) {
			return nil, true
		}
		tgt := strings.TrimSpace(expName)
		if tgt != "" && !slices.Contains(targets, tgt) {
			targets = append(targets, tgt)
		}
	}
	return targets, false
}

func (vt *makeVarTracker) varMayReachEval(name string) bool {
	if (len(vt.hasDirectEval) == 0 && len(vt.dynamicVarExprs) == 0) || name == "" {
		return false
	}
	if vt.hasDirectEval[name] {
		return true
	}
	if vt.hasDirectEval["*"] && !makeVarAlwaysResolved(vt.envs, name) {
		return true
	}
	visited := map[string]bool{name: true}
	queue := []string{name}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nxt := range vt.evalRefGraph[cur] {
			if vt.hasDirectEval[nxt] || (vt.hasDirectEval["*"] && !makeVarAlwaysResolved(vt.envs, nxt)) {
				return true
			}
			if !visited[nxt] {
				visited[nxt] = true
				queue = append(queue, nxt)
			}
		}
		for _, dynExpr := range vt.dynamicVarExprs[cur] {
			targets, conservative := vt.resolveDynamicVarExprTargets(dynExpr)
			if conservative {
				if len(vt.hasDirectEval) > 0 || vt.dynamicCallMutatingBody[cur] {
					return true
				}
				continue
			}
			for _, tgt := range targets {
				if tgt == "eval" || vt.hasDirectEval[tgt] || (vt.hasDirectEval["*"] && !makeVarAlwaysResolved(vt.envs, tgt)) {
					return true
				}
				if !visited[tgt] {
					visited[tgt] = true
					queue = append(queue, tgt)
				}
			}
		}
	}
	return false
}

func (vt *makeVarTracker) evalCondKnown(condExpr string) (known, truthy bool) {
	if vt.overflow || len(vt.envs) == 0 {
		return false, false
	}
	firstSet := false
	want := false
	for _, env := range vt.envs {
		k, tr := evalMakeIfCondKnown(condExpr, env, vt.overflow)
		if !k {
			return false, false
		}
		if !firstSet {
			firstSet = true
			want = tr
		} else if tr != want {
			return false, false
		}
	}
	return firstSet, want
}

func (vt *makeVarTracker) textMayReachEval(text string) bool {
	if strings.Contains(text, "$(eval") || strings.Contains(text, "${eval") {
		return true
	}
	if len(vt.hasDirectEval) == 0 && len(vt.dynamicVarExprs) == 0 && !strings.Contains(text, "eval") && !strings.Contains(text, "$(call") && !strings.Contains(text, "${call") {
		return false
	}
	if !strings.Contains(text, "$") {
		return false
	}
	found := false
	var scan func(expr string, depth int)
	scan = func(expr string, depth int) {
		if found {
			return
		}
		if depth > 8 {
			found = true
			return
		}
		for i := 0; i < len(expr) && !found; i++ {
			if expr[i] != '$' || i+1 >= len(expr) {
				continue
			}
			next := expr[i+1]
			if next == '$' {
				i++
				continue
			}
			if next != '(' && next != '{' {
				if vt.varMayReachEval(string(next)) {
					found = true
					return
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
			inner := strings.TrimSpace(expr[i+2 : j])
			head := makeExprHeadToken(inner)
			hasArgs := len(head) < len(inner) && (inner[len(head)] == ' ' || inner[len(head)] == '\t')
			switch {
			case !hasArgs && strings.Contains(inner, ":") && strings.Contains(inner[strings.IndexByte(inner, ':')+1:], "="):
				colonIdx := strings.IndexByte(inner, ':')
				varPart := strings.TrimSpace(inner[:colonIdx])
				if varPart != "" {
					if strings.Contains(varPart, "$") {
						targets, conservative := vt.resolveDynamicVarExprTargets(varPart)
						if conservative && (len(vt.hasDirectEval) > 0 || len(vt.dynamicCallMutatingBody) > 0) {
							found = true
							return
						}
						for _, tgt := range targets {
							if vt.varMayReachEval(tgt) {
								found = true
								return
							}
						}
						scan(varPart, depth+1)
					} else if !strings.ContainsAny(varPart, " \t,") && vt.varMayReachEval(varPart) {
						found = true
						return
					}
				}
				scan(inner[colonIdx+1:], depth+1)
			case !hasArgs:
				if strings.Contains(inner, "$") {
					targets, conservative := vt.resolveDynamicVarExprTargets(inner)
					if conservative && (len(vt.hasDirectEval) > 0 || len(vt.dynamicCallMutatingBody) > 0) {
						found = true
						return
					}
					for _, tgt := range targets {
						if vt.varMayReachEval(tgt) {
							found = true
							return
						}
					}
					scan(inner, depth+1)
					break
				}
				if inner != "" && !strings.ContainsAny(inner, " \t,:") && vt.varMayReachEval(inner) {
					found = true
					return
				}
			case head == "value":
				// `$(value VAR)` returns VAR's literal text without expanding VAR,
				// but GNU Make still expands VAR's name expression when it contains `$`.
				arg := strings.TrimSpace(inner[len("value"):])
				if strings.Contains(arg, "$") {
					scan(arg, depth+1)
				}
			case head == "if":
				argRest := strings.TrimLeft(inner[len("if"):], " \t")
				parts := splitMakeTopLevelCommas(argRest)
				if len(parts) > 0 {
					scan(parts[0], depth+1)
					known, truthy := vt.evalCondKnown(parts[0])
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
				argRest := strings.TrimLeft(inner[len("or"):], " \t")
				for _, p := range splitMakeTopLevelCommas(argRest) {
					scan(p, depth+1)
					if known, truthy := vt.evalCondKnown(p); known && truthy {
						break
					}
				}
			case head == "and":
				argRest := strings.TrimLeft(inner[len("and"):], " \t")
				for _, p := range splitMakeTopLevelCommas(argRest) {
					scan(p, depth+1)
					if known, truthy := vt.evalCondKnown(p); known && !truthy {
						break
					}
				}
			case head == "call":
				rest := strings.TrimLeft(inner[len("call"):], " \t")
				parts := splitMakeTopLevelCommas(rest)
				if len(parts) > 0 {
					callee := strings.TrimSpace(parts[0])
					if callee == "eval" {
						found = true
						return
					}
					if strings.Contains(callee, "$") {
						targets, conservative := vt.resolveDynamicVarExprTargets(callee)
						if conservative {
							if len(vt.hasDirectEval) > 0 {
								found = true
								return
							}
							if len(parts) > 1 {
								bodyArg := parts[1]
								if strings.ContainsAny(bodyArg, "=:$") || strings.Contains(bodyArg, "undefine") || strings.Contains(bodyArg, "include") {
									found = true
									return
								}
							}
						}
						for _, tgt := range targets {
							if tgt == "eval" || (!isKnownMakeBuiltinCallName(tgt) && vt.varMayReachEval(tgt)) {
								found = true
								return
							}
						}
						scan(callee, depth+1)
					} else if vt.varMayReachEval(callee) {
						found = true
						return
					}
					for _, p := range parts[1:] {
						scan(p, depth+1)
					}
				}
			default:
				scan(strings.TrimLeft(inner[len(head):], " \t"), depth+1)
			}
			i = j
		}
	}
	scan(text, 0)
	return found
}

func (vt *makeVarTracker) handleUndefine(line string) bool {
	undefName, isOverride, ok := parseMakeUndefine(line)
	if !ok {
		return false
	}
	if vt.inDeadBranch() {
		return true
	}
	for _, env := range vt.envs {
		vt.steps++
		resolvedName := undefName
		if strings.Contains(undefName, "$") {
			expName, unresolvedName := expandMakeVars(undefName, env, 0)
			if !unresolvedName {
				resolvedName = strings.TrimSpace(expName)
			} else {
				resolvedName = ""
			}
		}
		if resolvedName == "" {
			continue
		}
		prev, exists := env[resolvedName]
		// Per GNU Make §6.9, plain `undefine` cannot undefine an
		// `override` variable, while `override undefine` clears it
		// (including any command-line definition of that variable, so
		// subsequent plain Makefile assignments are no longer shadowed
		// by `make VAR=...`).
		if !exists || !prev.override || isOverride {
			if isOverride {
				env[resolvedName] = makeVarState{val: "", simple: true, cliCleared: true}
			} else {
				delete(env, resolvedName)
			}
			vt.markModifiedVar(resolvedName)
			if len(vt.condStack) == 0 {
				delete(vt.dynamicVarExprs, resolvedName)
				delete(vt.dynamicCallMutatingBody, resolvedName)
			}
		}
	}
	return true
}

func (vt *makeVarTracker) handleGlobalVarAssign(line string) bool {
	name, op, val, isOverride, ok := parseMakeGlobalVarAssign(line)
	if !ok {
		return false
	}
	if vt.inDeadBranch() {
		return true
	}
	vt.markModifiedVar(name)
	allCanOverwrite := true
	for _, env := range vt.envs {
		vt.steps++
		prev, exists := env[name]
		// Per GNU Make §6.7, non-override assignments cannot modify a
		// variable previously set with an unconditional `override`.
		if exists && prev.override && !isOverride {
			allCanOverwrite = false
			continue
		}
		definiteOverride := prev.override || isOverride
		cliCleared := prev.cliCleared
		switch op {
		case "!=":
			env[name] = makeVarState{unresolved: true, overflow: prev.overflow, override: definiteOverride, cliCleared: cliCleared}
		case ":=", "::=", ":::=":
			exp, u, ov := expandMakeVarsChecked(val, env, 0, false)
			cliPat := ""
			if cliExp := makeCommandLineOverridablePattern(val, env); strings.Contains(cliExp, "$") {
				cliPat = cliExp
			}
			env[name] = makeVarState{val: exp, cliPattern: cliPat, simple: true, unresolved: u, overflow: ov, override: definiteOverride, cliCleared: cliCleared}
		case "=":
			env[name] = makeVarState{val: val, simple: false, unresolved: false, override: definiteOverride, cliCleared: cliCleared}
		case "?=":
			// Per GNU Make §6.5, `?=` assigns only if the variable is undefined
			// in both the Makefile and the external environment. Mark unresolved
			// while retaining val as the default candidate so both default and
			// environment-overridden target names are covered.
			if !exists || (prev.cliCleared && prev.val == "" && !prev.unresolved) {
				env[name] = makeVarState{val: val, simple: false, unresolved: true, override: isOverride, cliCleared: cliCleared}
			}
		case "+=":
			switch {
			case !exists:
				env[name] = makeVarState{val: val, simple: false, unresolved: false, override: isOverride, cliCleared: cliCleared}
			case prev.simple:
				if prev.overflow {
					env[name] = makeVarState{simple: true, unresolved: true, overflow: true, override: definiteOverride, cliCleared: cliCleared}
				} else {
					exp, u, ov := expandMakeVarsChecked(val, env, 0, false)
					cliPat := prev.cliPattern
					if addCLI := makeCommandLineOverridablePattern(val, env); strings.Contains(addCLI, "$") || cliPat != "" {
						base := cliPat
						if base == "" {
							base = prev.val
						}
						cliPat = joinMakeSpace(base, addCLI)
					}
					env[name] = makeVarState{val: joinMakeSpace(prev.val, exp), cliPattern: cliPat, simple: true, unresolved: prev.unresolved || u, overflow: prev.overflow || ov, override: definiteOverride, cliCleared: cliCleared}
				}
			case prev.unresolved:
				if prev.overflow {
					env[name] = makeVarState{unresolved: true, overflow: true, override: definiteOverride, cliCleared: cliCleared}
				} else {
					_, _, ov := expandMakeVarsChecked(val, env, 0, false)
					env[name] = makeVarState{val: joinMakeSpace(prev.val, val), unresolved: true, overflow: ov, override: definiteOverride, cliCleared: cliCleared}
				}
			default:
				env[name] = makeVarState{val: joinMakeSpace(prev.val, val), simple: false, unresolved: false, override: definiteOverride, cliCleared: cliCleared}
			}
		default:
			exp, u, ov := expandMakeVarsChecked(val, env, 0, false)
			env[name] = makeVarState{val: exp, simple: true, unresolved: u, overflow: ov, override: definiteOverride, cliCleared: cliCleared}
		}
	}
	if op == "!=" && makeShellBangRHSMayEmitEval(val) {
		if vt.hasDirectEval == nil {
			vt.hasDirectEval = map[string]bool{}
		}
		vt.hasDirectEval[name] = true
	}
	if len(vt.condStack) == 0 && allCanOverwrite && op != "+=" && op != "?=" {
		delete(vt.dynamicVarExprs, name)
		delete(vt.dynamicCallMutatingBody, name)
	}
	vt.recordVarEvalDeps(name, val)
	if val != "" && (op == ":=" || op == "::=" || op == ":::=" || op == "!=" || (op == "+=" && makeVarCanBeSimple(vt.envs, name))) {
		vt.applyEvalSideEffectsFromText(val)
	}
	return true
}

// isKnownHarmlessMakeShellBangRHS reports whether a GNU Make `!=` shell RHS is
// strictly one of a small allowlist of fixed-format read-only metadata commands
// containing no shell metacharacters, quotes, escapes, or Make `$` references.
// Anything outside this allowlist fails closed as potentially emitting Make
// `$(eval ...)` syntax when the resulting recursive variable is later expanded.
func isKnownHarmlessMakeShellBangRHS(rhs string) bool {
	trimmed := strings.TrimSpace(rhs)
	if trimmed == "" || strings.ContainsAny(trimmed, "$\x60\\'\"|;&<>(){}[]*?\n\r") {
		return false
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false
	}
	isSafeMetaToken := func(tok string) bool {
		if tok == "" || tok == "-c" || strings.HasPrefix(tok, "--format") {
			return false
		}
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
				c == '.' || c == '_' || c == '/' || c == '@' || c == '~' || c == '^' || c == '-'
			if !ok {
				return false
			}
		}
		return true
	}
	isShortAlphaFlags := func(tok string) bool {
		if len(tok) < 2 || tok[0] != '-' {
			return false
		}
		for i := 1; i < len(tok); i++ {
			c := tok[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
				return false
			}
		}
		return true
	}
	isSafeGitPathToken := func(tok string) bool {
		if tok == "" || tok[0] == '-' {
			return false
		}
		for i := 0; i < len(tok); i++ {
			c := tok[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
				c == '.' || c == '_' || c == '/' || c == '-'
			if !ok {
				return false
			}
		}
		return true
	}
	switch fields[0] {
	case "git":
		idx := 1
		for idx < len(fields) {
			switch fields[idx] {
			case "-C":
				if idx+1 >= len(fields) || !isSafeGitPathToken(fields[idx+1]) {
					return false
				}
				idx += 2
			case "--no-pager", "--literal-pathspecs", "--no-optional-locks":
				idx++
			default:
				goto gitSubcmd
			}
		}
	gitSubcmd:
		if idx >= len(fields) {
			return false
		}
		switch fields[idx] {
		case "rev-parse":
			for _, arg := range fields[idx+1:] {
				if !isSafeMetaToken(arg) {
					return false
				}
			}
			return len(fields) >= idx+2
		case "describe":
			for _, arg := range fields[idx+1:] {
				if !isSafeMetaToken(arg) || strings.HasPrefix(arg, "--match") || strings.HasPrefix(arg, "--exclude") {
					return false
				}
			}
			return true
		case "branch":
			return len(fields) == idx+2 && fields[idx+1] == "--show-current"
		default:
			return false
		}
	case "uname":
		for _, arg := range fields[1:] {
			if !isShortAlphaFlags(arg) {
				return false
			}
		}
		return true
	case "hostname":
		return len(fields) == 1 || (len(fields) == 2 && (fields[1] == "-s" || fields[1] == "-f"))
	case "pwd":
		return len(fields) == 1 || (len(fields) == 2 && (fields[1] == "-P" || fields[1] == "-L"))
	case "whoami", "nproc":
		return len(fields) == 1
	case "id":
		return len(fields) == 2 && (fields[1] == "-u" || fields[1] == "-g" || fields[1] == "-un" || fields[1] == "-gn")
	case "go":
		if len(fields) == 2 && fields[1] == "version" {
			return true
		}
		if len(fields) >= 3 && fields[1] == "env" {
			for _, arg := range fields[2:] {
				switch arg {
				case "GOOS", "GOARCH", "GOHOSTOS", "GOHOSTARCH", "GOVERSION", "GOROOT", "GOPATH", "GOMOD", "GOMODCACHE", "GOCACHE", "GOTOOLDIR", "CGO_ENABLED":
				default:
					return false
				}
			}
			return true
		}
		return false
	case "date":
		sawUTC := false
		sawFmt := false
		for _, arg := range fields[1:] {
			switch arg {
			case "-u", "--utc", "--universal":
				if sawUTC {
					return false
				}
				sawUTC = true
			case "-I", "-Idate", "-Ihours", "-Iminutes", "-Iseconds", "-Ins",
				"--iso-8601", "--iso-8601=date", "--iso-8601=hours", "--iso-8601=minutes", "--iso-8601=seconds", "--iso-8601=ns",
				"-R", "--rfc-email", "--rfc-2822",
				"--rfc-3339=date", "--rfc-3339=seconds", "--rfc-3339=ns":
				if sawFmt {
					return false
				}
				sawFmt = true
			default:
				if sawFmt || !strings.HasPrefix(arg, "+") {
					return false
				}
				for i := 1; i < len(arg); i++ {
					c := arg[i]
					ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
						c == '+' || c == '%' || c == '.' || c == '_' || c == ':' || c == '/' || c == '-'
					if !ok {
						return false
					}
				}
				sawFmt = true
			}
		}
		return true
	default:
		return false
	}
}

// makeShellBangRHSMayEmitEval fails closed on any GNU Make `!=` shell RHS that
// is not in the strict read-only metadata allowlist.
func makeShellBangRHSMayEmitEval(rhs string) bool {
	return !isKnownHarmlessMakeShellBangRHS(rhs)
}

func makeShellBangLinesMayEmitEval(rawLines []string) bool {
	var nonEmpty []string
	for _, rl := range rawLines {
		if tr := strings.TrimSpace(rl); tr != "" {
			nonEmpty = append(nonEmpty, tr)
		}
	}
	if len(nonEmpty) != 1 {
		return true
	}
	return makeShellBangRHSMayEmitEval(nonEmpty[0])
}

// splitMakeSubstRefParts splits a GNU Make substitution reference body
// `VAR:pat=repl` into `(varName, pat, repl, true)` when `:` and `=` appear at
// top-level variable nesting depth 0.
func splitMakeSubstRefParts(inner string) (varName, pat, repl string, ok bool) {
	colonIdx := findUnescapedMakeColon(inner)
	if colonIdx <= 0 {
		return "", "", "", false
	}
	rest := inner[colonIdx+1:]
	eqIdx := -1
	varDepth := 0
	for i := 0; i < len(rest); i++ {
		if rest[i] == '$' && i+1 < len(rest) {
			if rest[i+1] == '$' {
				i++
				continue
			}
			if rest[i+1] == '(' || rest[i+1] == '{' {
				varDepth++
				i++
				continue
			}
		}
		if varDepth > 0 {
			if rest[i] == ')' || rest[i] == '}' {
				varDepth--
			}
			continue
		}
		if rest[i] == '=' {
			eqIdx = i
			break
		}
	}
	if eqIdx < 0 {
		return "", "", "", false
	}
	return inner[:colonIdx], rest[:eqIdx], rest[eqIdx+1:], true
}

func firstUnescapedMakePercent(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '%' {
			return i
		}
	}
	return -1
}

// applyMakeSubstRefToWord applies GNU Make `$(VAR:pat=repl)` semantics to a
// single word: when `pat` contains an unescaped `%`, delegates to
// `makeWordPatternReplace` (`patsubst`, unescaping `\%` in both `pat` and
// `repl`); otherwise unescapes `\%` in `pat` (per GNU Make `find_percent`) and
// replaces a matching suffix with verbatim `repl`.
func applyMakeSubstRefToWord(word, pat, repl string) string {
	if word == "" {
		return ""
	}
	if firstUnescapedMakePercent(pat) >= 0 {
		out, _ := makeWordPatternReplace(pat, repl, word)
		return out
	}
	suffix := unescapeMakePercent(pat)
	if strings.HasSuffix(word, suffix) {
		return word[:len(word)-len(suffix)] + repl
	}
	return word
}

// substituteSingleMakeLoopVar substitutes unescaped `$(varName)` / `${varName}`
// (including substitution references `$(varName:pat=repl)` / `${varName:pat=repl}`
// and `$v` for 1-byte varName) with replacement while leaving `$$` untouched
// and respecting inner `$(foreach ...)` shadowing of `varName`.
func substituteSingleMakeLoopVar(s, varName, replacement string) string {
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
			nest := 1
			j := i + 2
			for j < len(s) && nest > 0 {
				if s[j] == next {
					nest++
				} else if s[j] == closeCh {
					nest--
					if nest == 0 {
						break
					}
				}
				j++
			}
			if nest == 0 {
				inner := s[i+2 : j]
				if inner == varName {
					b.WriteString(replacement)
					i = j
					continue
				}
				if refVar, refPat, refRepl, isSubst := splitMakeSubstRefParts(inner); isSubst && refVar == varName {
					subPat := substituteSingleMakeLoopVar(refPat, varName, replacement)
					subRepl := substituteSingleMakeLoopVar(refRepl, varName, replacement)
					if !strings.Contains(replacement, "$") && !strings.Contains(subPat, "$") && !strings.Contains(subRepl, "$") {
						b.WriteString(applyMakeSubstRefToWord(replacement, subPat, subRepl))
					} else {
						// Either masking a non-concrete loop var (`$(__FOREACH_VAR__)`)
						// or evaluating a substitution ref with dynamic pat/repl:
						// mask the variable name so it cannot collide with an outer
						// variable of the same name while keeping pat/repl intact for
						// downstream scanning.
						b.WriteByte('$')
						b.WriteByte(next)
						b.WriteString("__FOREACH_VAR__:")
						b.WriteString(subPat)
						b.WriteByte('=')
						b.WriteString(subRepl)
						b.WriteByte(closeCh)
					}
					i = j
					continue
				}
				ti := strings.TrimSpace(inner)
				head := makeExprHeadToken(ti)
				if head == "foreach" && len(ti) > len(head) && (ti[len(head)] == ' ' || ti[len(head)] == '\t') {
					parts := splitMakeTopLevelCommas(strings.TrimLeft(ti[len(head):], " \t"))
					if len(parts) >= 3 {
						subVar := substituteSingleMakeLoopVar(parts[0], varName, replacement)
						subList := substituteSingleMakeLoopVar(parts[1], varName, replacement)
						innerBody := strings.Join(parts[2:], ",")
						if strings.TrimSpace(subVar) != varName && !strings.Contains(subVar, "$") {
							innerBody = substituteSingleMakeLoopVar(innerBody, varName, replacement)
						}
						b.WriteByte('$')
						b.WriteByte(next)
						b.WriteString("foreach ")
						b.WriteString(subVar)
						b.WriteByte(',')
						b.WriteString(subList)
						b.WriteByte(',')
						b.WriteString(innerBody)
						b.WriteByte(closeCh)
						i = j
						continue
					}
				}
				b.WriteByte('$')
				b.WriteByte(next)
				b.WriteString(substituteSingleMakeLoopVar(inner, varName, replacement))
				b.WriteByte(closeCh)
				i = j
				continue
			}
		} else if len(varName) == 1 && next == varName[0] {
			b.WriteString(replacement)
			i++
			continue
		}
		b.WriteByte('$')
	}
	return b.String()
}

// expandConcreteMakeForeach expands top-level `$(foreach var,list,body)` calls
// whose list resolves concretely and identically across all active envs
// (without command-line-overridable variables) into individual instantiated
// body strings (capped at 32 words) so benign rule generators such as
// `$(foreach t,lint fmt,$(eval $(t): ; @true))` do not invalidate tracked guards.
func expandConcreteMakeForeach(text string, envs []makeVarEnv, overflow bool) ([]string, bool) {
	if !strings.Contains(text, "$(foreach") && !strings.Contains(text, "${foreach") {
		return nil, false
	}
	trimmed := strings.TrimSpace(text)
	inner, ok := unwrapSingleMakeVarExpr(trimmed)
	if !ok {
		return nil, false
	}
	ti := strings.TrimSpace(inner)
	head := makeExprHeadToken(ti)
	if head != "foreach" || len(ti) <= len(head) || (ti[len(head)] != ' ' && ti[len(head)] != '\t') {
		return nil, false
	}
	parts := splitMakeTopLevelCommas(strings.TrimLeft(ti[len(head):], " \t"))
	if len(parts) < 3 {
		return nil, false
	}
	varName := strings.TrimSpace(parts[0])
	if varName == "" || strings.ContainsAny(varName, " \t,$") {
		return nil, false
	}
	listExpr := strings.TrimSpace(parts[1])
	bodyExpr := strings.Join(parts[2:], ",")
	var words []string
	if !strings.Contains(listExpr, "$") {
		words = strings.Fields(listExpr)
	} else {
		if overflow || len(envs) == 0 {
			return nil, false
		}
		for envIdx, env := range envs {
			if hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(listExpr, env)) {
				return nil, false
			}
			expList, u, ov := expandMakeVarsChecked(listExpr, env, 0, false)
			if u || ov || hasUnescapedMakeVarRef(expList) {
				return nil, false
			}
			envWords := strings.Fields(expList)
			if envIdx == 0 {
				words = envWords
			} else if !slices.Equal(words, envWords) {
				return nil, false
			}
		}
	}
	if len(words) > 32 {
		return nil, false
	}
	out := make([]string, 0, len(words))
	for _, w := range words {
		out = append(out, substituteSingleMakeLoopVar(bodyExpr, varName, w))
	}
	return out, true
}

func isMakeIncludeLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	for _, kw := range []string{"include", "-include", "sinclude"} {
		if strings.HasPrefix(trimmed, kw) && len(trimmed) > len(kw) && (trimmed[len(kw)] == ' ' || trimmed[len(kw)] == '\t') {
			return true
		}
	}
	return false
}

// invalidateAllVars marks every currently tracked variable as unresolved across
// all active branch environments so a prior `override VAR := yes` is never
// trusted as known-true after an `include` or opaque `$(eval ...)` that may
// have reassigned or undefined it.
func (vt *makeVarTracker) invalidateAllVars() {
	if vt.inDeadBranch() {
		return
	}
	for _, env := range vt.envs {
		for k, st := range env {
			st.unresolved = true
			env[k] = st
			vt.markModifiedVar(k)
		}
	}
}

func (vt *makeVarTracker) applyEvalSideEffectsFromText(text string) {
	if vt.inDeadBranch() || !strings.Contains(text, "$") {
		return
	}
	if expandedBodies, okForeach := expandConcreteMakeForeach(text, vt.envs, vt.overflow); okForeach {
		for _, eb := range expandedBodies {
			vt.applyEvalSideEffectsFromText(eb)
		}
		return
	}
	if strings.Contains(text, "$(eval") || strings.Contains(text, "${eval") ||
		(strings.Contains(text, "eval") && (strings.Contains(text, "$(call") || strings.Contains(text, "${call"))) {
		_, evalBodies, dyn := scanMakeTemplateInvocationsEx(text, false, false, false, vt.envs, vt.overflow, &vt.steps)
		if dyn {
			vt.invalidateAllVars()
		}
		if len(evalBodies) > 0 {
			for _, eb := range evalBodies {
				ebTrim := strings.TrimSpace(eb)
				if ebTrim == "" {
					continue
				}
				if !strings.Contains(ebTrim, "$") {
					allHandled := true
					for _, line := range strings.Split(ebTrim, "\n") {
						if strings.HasPrefix(line, "\t") {
							continue
						}
						lt := stripUnescapedMakeComment(line)
						if lt == "" {
							continue
						}
						if vt.handleUndefine(lt) || vt.handleGlobalVarAssign(lt) {
							continue
						}
						if _, _, _, _, _, _, okHdr := parseMakefileTargetHeaderWithState(lt); okHdr {
							continue
						}
						allHandled = false
						break
					}
					if allHandled {
						continue
					}
				}
				vt.invalidateAllVars()
			}
			return
		}
	}
	if vt.textMayReachEval(text) {
		vt.invalidateAllVars()
	}
}

// handleIncludeOrEvalSideEffects applies concrete variable mutations from
// top-level `$(eval ...)` lines or conservatively invalidates tracked variables
// on `include`/`-include`/`sinclude`, eval-reaching helper calls, and opaque
// `$(eval ...)` expressions. Returns true only when the line is a standalone
// `include`, `$(eval ...)`, or eval-reaching helper invocation (not a rule
// header or normal assignment).
func (vt *makeVarTracker) handleIncludeOrEvalSideEffects(line string) bool {
	if vt.inDeadBranch() {
		return false
	}
	trimmed := stripUnescapedMakeComment(line)
	if trimmed == "" {
		return false
	}
	if isMakeIncludeLine(trimmed) {
		vt.invalidateAllVars()
		return true
	}
	if !strings.Contains(trimmed, "$") {
		return false
	}
	if aName, aOp, _, _, isAssign := parseMakeGlobalVarAssign(trimmed); isAssign {
		if aOp == "=" || aOp == "?=" || (aOp == "+=" && !makeVarCanBeSimple(vt.envs, aName)) {
			return false
		}
		vt.applyEvalSideEffectsFromText(trimmed)
		return false
	}
	if strings.Contains(trimmed, "$(eval") || strings.Contains(trimmed, "${eval") {
		vt.applyEvalSideEffectsFromText(trimmed)
		return strings.HasPrefix(trimmed, "$(eval") || strings.HasPrefix(trimmed, "${eval")
	}
	if vt.textMayReachEval(trimmed) {
		vt.invalidateAllVars()
		_, _, _, _, _, _, isRuleHdr := parseMakefileTargetHeaderWithState(trimmed)
		return !isRuleHdr && !isMakeTopLevelDirective(trimmed)
	}
	return false
}

type makefileTargetRecipeEntry struct {
	targets    []string
	unresolved bool
	overflow   bool
	recipeLine string
}

// makefileJoinNonRecipeContinuations joins GNU Make backslash-continued
// non-recipe lines (outside `define...endef` bodies and outside open rule
// tabbed recipes) into single logical lines while preserving tabbed recipe
// lines, recipe backslash continuations, `# comment \` swallowing, and
// `define...endef` raw bodies verbatim.
func makefileJoinNonRecipeContinuations(makefileText string) []string {
	rawLines := strings.Split(docsNormalizeEOL(makefileText), "\n")
	out := make([]string, 0, len(rawLines))
	vt := newMakeVarTracker()
	defineDepth := 0
	ruleState := newMakeRuleStateTracker()
	inRecipeCont := false
	inCommentCont := false
	inLogicalCont := false
	var logicalBuf strings.Builder

	flushLogical := func() {
		if !inLogicalCont {
			return
		}
		joined := logicalBuf.String()
		logicalBuf.Reset()
		inLogicalCont = false
		trimmedJoined := strings.TrimSpace(joined)
		if vt.handleCondLine(trimmedJoined) {
			ruleState.syncCondFromVarTracker(trimmedJoined, vt)
		} else {
			nonTab := strings.TrimLeft(joined, "\t")
			switch {
			case vt.handleUndefine(nonTab) || vt.handleGlobalVarAssign(nonTab) || vt.handleIncludeOrEvalSideEffects(nonTab):
				if !strings.HasPrefix(joined, "\t") || !ruleState.canBeInRule {
					ruleState.exitRule()
				}
			default:
				if _, _, _, _, _, _, ok := parseMakefileTargetHeaderWithState(joined); ok {
					ruleState.enterRule()
				} else if !strings.HasPrefix(joined, "\t") || !ruleState.canBeInRule {
					ruleState.exitRule()
				}
			}
		}
		out = append(out, joined)
	}

	for _, line := range rawLines {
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
			out = append(out, line)
			continue
		}
		if inRecipeCont {
			out = append(out, line)
			part := strings.TrimPrefix(line, "\t")
			inRecipeCont = endsWithUnescapedBackslash(part)
			continue
		}
		if inCommentCont {
			inCommentCont = endsWithUnescapedBackslash(line)
			continue
		}
		if inLogicalCont {
			part := strings.TrimLeft(line, " \t")
			candidate := logicalBuf.String() + " " + part
			if _, _, inlineRecipe, hasInline, _, _, isHdr := parseMakefileTargetHeaderWithState(candidate); isHdr && hasInline {
				// Inline `;` recipe reached on a genuine rule-header
				// continuation line: emit joined line and hand any trailing `\`
				// to recipe continuation mode.
				logicalBuf.Reset()
				inLogicalCont = false
				ruleState.enterRule()
				out = append(out, candidate)
				inRecipeCont = endsWithUnescapedBackslash(inlineRecipe)
				continue
			}
			if endsWithUnescapedBackslash(part) {
				logicalBuf.WriteByte(' ')
				logicalBuf.WriteString(strings.TrimRight(part[:len(part)-1], " \t"))
				continue
			}
			logicalBuf.WriteByte(' ')
			logicalBuf.WriteString(part)
			flushLogical()
			continue
		}
		if strings.HasPrefix(line, "\t") && ruleState.canBeInRule && (!ruleState.canBeNonRecipe || !isTabLineMakeNonRecipeSyntax(line)) {
			out = append(out, line)
			inRecipeCont = endsWithUnescapedBackslash(line[1:])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			out = append(out, line)
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			inCommentCont = endsWithUnescapedBackslash(line)
			continue
		}
		if classifyMakefileConditionalLine(trimmed) != makeCondNone {
			if endsWithUnescapedBackslash(line) {
				logicalBuf.WriteString(strings.TrimRight(line[:len(line)-1], " \t"))
				inLogicalCont = true
				continue
			}
			vt.handleCondLine(trimmed)
			ruleState.syncCondFromVarTracker(trimmed, vt)
			out = append(out, line)
			continue
		}
		if _, _, _, ok := vt.handleDefineHeader(line); ok {
			ruleState.exitRule()
			defineDepth = 1
			out = append(out, line)
			continue
		}
		_, _, inlineRecipe, hasInlineRecipe, _, _, isHeader := parseMakefileTargetHeaderWithState(line)
		if isHeader && hasInlineRecipe {
			ruleState.enterRule()
			out = append(out, line)
			inRecipeCont = endsWithUnescapedBackslash(inlineRecipe)
			continue
		}
		if endsWithUnescapedBackslash(line) {
			logicalBuf.WriteString(strings.TrimRight(line[:len(line)-1], " \t"))
			inLogicalCont = true
			continue
		}
		nonTab := strings.TrimLeft(line, "\t")
		switch {
		case vt.handleUndefine(nonTab) || vt.handleGlobalVarAssign(nonTab) || vt.handleIncludeOrEvalSideEffects(nonTab):
			if !strings.HasPrefix(line, "\t") || !ruleState.canBeInRule {
				ruleState.exitRule()
			}
		case isHeader:
			ruleState.enterRule()
		case !strings.HasPrefix(line, "\t") || !ruleState.canBeInRule:
			ruleState.exitRule()
		}
		out = append(out, line)
	}
	flushLogical()
	return out
}

// extractMakefileRecipeLinesByTarget extracts all logical recipe lines (tabbed
// and inline `;`) outside `define...endef` blocks, annotated with their rule's
// expanded target names (accumulating targets across conditional `ifeq`/`else`
// header branches that share a trailing recipe), so recipe-time Make
// `$(eval ...)` / `$(call ...)` expansions cannot hide GOFLAGS or target
// overrides.
func extractMakefileRecipeLinesByTarget(makefileText string, steps *int) []makefileTargetRecipeEntry {
	lines := makefileJoinNonRecipeContinuations(makefileText)
	var out []makefileTargetRecipeEntry
	vt := newMakeVarTracker()
	defineDepth := 0
	ruleState := newMakeRuleStateTracker()
	continuingRecipe := false
	var curRecipe strings.Builder
	var curTargets []string
	curUnresolved := false
	curOverflow := false
	type recipeTargetCondFrame struct {
		entryTargets        []string
		entryUnresolved     bool
		entryOverflow       bool
		completedTargets    []string
		completedUnresolved bool
		completedOverflow   bool
		parentDead          bool
		curDead             bool
		mustSkipElse        bool
		sawPlainElse        bool
	}
	var targetCondStack []recipeTargetCondFrame
	mergeTargetSet := func(dst *[]string, dstU, dstOv *bool, src []string, srcU, srcOv bool) {
		for _, t := range src {
			if !slices.Contains(*dst, t) {
				*dst = append(*dst, t)
			}
		}
		if srcU {
			*dstU = true
		}
		if srcOv {
			*dstOv = true
		}
	}
	clearCurTargets := func() {
		curTargets = nil
		curUnresolved = false
		curOverflow = false
	}

	emitRecipe := func(cmd string) {
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			return
		}
		out = append(out, makefileTargetRecipeEntry{
			targets:    slices.Clone(curTargets),
			unresolved: curUnresolved,
			overflow:   curOverflow,
			recipeLine: cmd,
		})
	}
	flushRecipe := func() {
		if curRecipe.Len() > 0 {
			emitRecipe(curRecipe.String())
			curRecipe.Reset()
		}
		continuingRecipe = false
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
			if endsWithUnescapedBackslash(part) {
				curRecipe.WriteString(part[:len(part)-1])
				continue
			}
			curRecipe.WriteString(part)
			flushRecipe()
			continue
		}
		if strings.HasPrefix(line, "\t") && ruleState.canBeInRule {
			part := line[1:]
			if endsWithUnescapedBackslash(part) {
				curRecipe.WriteString(part[:len(part)-1])
				continuingRecipe = true
				continue
			}
			emitRecipe(part)
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if cond := classifyMakefileConditionalLine(trimmed); cond != makeCondNone {
			vt.handleCondLine(trimmed)
			ruleState.syncCondFromVarTracker(trimmed, vt)
			switch cond {
			case makeCondOpen:
				var parentDead, curDead, mustSkipElse bool
				if len(vt.condStack) > 0 {
					vf := vt.condStack[len(vt.condStack)-1]
					parentDead = vf.parentDead
					curDead = vf.curDead
					mustSkipElse = vf.mustSkipElse
				}
				targetCondStack = append(targetCondStack, recipeTargetCondFrame{
					entryTargets:    slices.Clone(curTargets),
					entryUnresolved: curUnresolved,
					entryOverflow:   curOverflow,
					parentDead:      parentDead,
					curDead:         curDead,
					mustSkipElse:    mustSkipElse,
				})
			case makeCondElse:
				if len(targetCondStack) > 0 {
					f := &targetCondStack[len(targetCondStack)-1]
					if !f.curDead {
						mergeTargetSet(&f.completedTargets, &f.completedUnresolved, &f.completedOverflow, curTargets, curUnresolved, curOverflow)
					}
					if isPlainMakeElse(trimmed) {
						f.sawPlainElse = true
					}
					curTargets = slices.Clone(f.entryTargets)
					curUnresolved = f.entryUnresolved
					curOverflow = f.entryOverflow
					if len(vt.condStack) > 0 {
						vf := vt.condStack[len(vt.condStack)-1]
						f.curDead = vf.curDead
						f.mustSkipElse = vf.mustSkipElse
					}
				}
			case makeCondClose:
				if len(targetCondStack) > 0 {
					f := targetCondStack[len(targetCondStack)-1]
					targetCondStack = targetCondStack[:len(targetCondStack)-1]
					if f.parentDead {
						curTargets = slices.Clone(f.entryTargets)
						curUnresolved = f.entryUnresolved
						curOverflow = f.entryOverflow
					} else {
						mergedTargets := slices.Clone(f.completedTargets)
						mergedU := f.completedUnresolved
						mergedOv := f.completedOverflow
						if !f.curDead {
							mergeTargetSet(&mergedTargets, &mergedU, &mergedOv, curTargets, curUnresolved, curOverflow)
						}
						if !f.sawPlainElse && !f.mustSkipElse {
							mergeTargetSet(&mergedTargets, &mergedU, &mergedOv, f.entryTargets, f.entryUnresolved, f.entryOverflow)
						}
						curTargets = mergedTargets
						curUnresolved = mergedU
						curOverflow = mergedOv
					}
				}
			case makeCondNone:
			}
			continue
		}
		if vt.inDeadBranch() {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth = 1
			}
			continue
		}
		if _, _, _, ok := vt.handleDefineHeader(line); ok {
			ruleState.exitRule()
			clearCurTargets()
			defineDepth = 1
			continue
		}
		if vt.handleUndefine(line) {
			ruleState.exitRule()
			clearCurTargets()
			continue
		}
		if vt.handleGlobalVarAssign(line) {
			ruleState.exitRule()
			clearCurTargets()
			continue
		}
		if vt.handleIncludeOrEvalSideEffects(line) {
			ruleState.exitRule()
			clearCurTargets()
			continue
		}
		rawTargets, _, inlineRecipe, hasInlineRecipe, _, _, ok := parseMakefileTargetHeaderWithState(line)
		if !ok {
			ruleState.exitRule()
			clearCurTargets()
			continue
		}
		ruleState.enterRule()
		clearCurTargets()
		for _, rt := range rawTargets {
			cands, ov := expandMakeTargetCandidatesInEnvs(rt, vt.envs, vt.overflow, &vt.steps)
			if ov {
				curOverflow = true
			}
			for _, c := range cands {
				if strings.Contains(c, "$") {
					curUnresolved = true
				}
				if !slices.Contains(curTargets, c) {
					curTargets = append(curTargets, c)
				}
			}
		}
		if hasInlineRecipe {
			if endsWithUnescapedBackslash(inlineRecipe) {
				curRecipe.WriteString(inlineRecipe[:len(inlineRecipe)-1])
				continuingRecipe = true
			} else {
				emitRecipe(inlineRecipe)
			}
		}
	}
	flushRecipe()
	if steps != nil {
		*steps += vt.steps
	}
	return out
}
