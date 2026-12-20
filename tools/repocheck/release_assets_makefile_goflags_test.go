// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"maps"
	"reflect"
	"slices"
	"strings"
)

// makefileEvaluatedDefineOverridesTargetAfter reports whether any evaluated GNU
// Make `$(eval ...)`, `$(call ...)`, or standalone top-level `$(VAR)` template
// executing strictly after afterLineIdx (or at recipe time) defines a
// recipe-bearing single-colon rule that can match or override target. Because
// GNU Make executes the last single-colon recipe in source order, evaluated
// overrides strictly preceding the winning explicit single-colon rule
// (`site.lineIdx <= afterLineIdx`) are ignored. Unused `define` bodies are
// ignored, and parameterized build rules such as `bin/$(1):` are checked with
// concrete `$(call ...)` arguments and literal prefix/suffix matching so
// unrelated build templates do not false-positive.
func makefileEvaluatedDefineOverridesTargetAfter(makefileText, target string, afterLineIdx int, parsedHasSingleColon, parsedHasDoubleColon bool) bool {
	target = normalizeMakeTargetName(target)
	if !strings.Contains(makefileText, "$") {
		return false
	}
	rawLines := makefileJoinNonRecipeContinuations(makefileText)
	type makeEvalSite struct {
		lineIdx          int
		calls            []makeTemplateCall
		evalBodies       []string
		dynamic          bool
		dynamicInEval    bool
		envs             []makeVarEnv
		overflow         bool
		defsSnapshot     map[string]makeTemplateDef
		branches         []evalBranchSnapshot
		branchesOverflow bool
	}
	vt := newMakeVarTracker()
	templateDefs := map[string]makeTemplateDef{}
	var defCondStack makeTemplateDefCondStack
	trackTopBT := strings.Contains(makefileText, "define") || strings.Contains(makefileText, "eval") || strings.Contains(makefileText, "call") || strings.Contains(makefileText, "!=")
	topBT := newEvalBranchTracker(nil, nil, false)
	topBTSnap := func() ([]evalBranchSnapshot, bool) {
		if !trackTopBT || topBT.overflow {
			return nil, trackTopBT && topBT.overflow
		}
		return cloneEvalBranchSnapshots(topBT.branches), false
	}
	var unresolvedRawBodies [][]string
	var evalSites []makeEvalSite
	defineDepth := 0
	ruleState := newMakeRuleStateTracker()
	inRecipeCont := false
	var currentDefineNames []string
	currentDefineRawName := ""
	currentDefineUnresolved := false
	currentDefineImmediate := false
	currentDefineMixedAppend := map[string]bool(nil)
	currentDefineOverride := false
	currentDefineOp := "="
	var currentDefineSkipQmark map[string]bool
	var currentDefineLines []string
	var currentUnresolvedBuf []string

	recordEvalSite := func(lineIdx int, calls []makeTemplateCall, evalBodies []string, dyn, dynInEval bool, snapshot map[string]makeTemplateDef, branches []evalBranchSnapshot, branchesOv bool) {
		if len(calls) == 0 && len(evalBodies) == 0 && !dyn {
			return
		}
		evalSites = append(evalSites, makeEvalSite{
			lineIdx:          lineIdx,
			calls:            slices.Clone(calls),
			evalBodies:       slices.Clone(evalBodies),
			dynamic:          dyn,
			dynamicInEval:    dynInEval,
			envs:             cloneMakeVarEnvs(vt.envs),
			overflow:         vt.overflow,
			defsSnapshot:     snapshot,
			branches:         branches,
			branchesOverflow: branchesOv,
		})
	}

	for lineIdx, line := range rawLines {
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
				continue
			}
			if isMakeEndefLine(line) {
				defineDepth--
				if defineDepth == 0 {
					if currentDefineUnresolved && len(currentUnresolvedBuf) > 0 {
						unresolvedRawBodies = append(unresolvedRawBodies, currentUnresolvedBuf)
					}
					if currentDefineImmediate {
						snap := cloneMakeTemplateDefs(templateDefs)
						branchSnap, branchOv := topBTSnap()
						for _, defLine := range currentDefineLines {
							trimmedDef := stripUnescapedMakeComment(defLine)
							if trimmedDef == "" {
								continue
							}
							calls, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmedDef, false, true, false, vt.envs, vt.overflow, &vt.steps)
							recordEvalSite(lineIdx, calls, evalBodies, dyn, false, snap, branchSnap, branchOv)
						}
						frozen := freezeImmediateTemplateDef(currentDefineLines, snap, vt.envs, vt.overflow, &vt.steps)
						if currentDefineOp == "!=" && makeShellBangLinesMayEmitEval(currentDefineLines) {
							frozen.freezeOverflow = true
							if vt.hasDirectEval == nil {
								vt.hasDirectEval = map[string]bool{}
							}
							for _, name := range currentDefineNames {
								vt.hasDirectEval[name] = true
							}
						}
						for _, name := range currentDefineNames {
							prev := templateDefs[name]
							if prev.override && !currentDefineOverride {
								continue
							}
							if currentDefineOp != "+=" && currentDefineOp != "?=" && (!prev.partialOverride || currentDefineOverride) {
								frozenCopy := frozen
								frozenCopy.override = prev.override || currentDefineOverride
								frozenCopy.partialOverride = false
								templateDefs[name] = frozenCopy
							} else {
								mergeMakeTemplateDef(&prev, frozen)
								if currentDefineOp == "+=" && currentDefineMixedAppend[name] {
									for _, defLine := range currentDefineLines {
										collectTemplateDefLine(&prev, defLine, true, &vt.steps)
									}
								}
								if currentDefineOverride {
									prev.override = true
									prev.partialOverride = false
								}
								templateDefs[name] = prev
							}
						}
					} else if !currentDefineUnresolved {
						for _, name := range currentDefineNames {
							prev := templateDefs[name]
							if prev.override && !currentDefineOverride {
								continue
							}
							if currentDefineOp == "?=" && currentDefineSkipQmark[name] {
								continue
							}
							if currentDefineOp != "+=" && currentDefineOp != "?=" && (!prev.partialOverride || currentDefineOverride) {
								prev = makeTemplateDef{override: prev.override || currentDefineOverride}
							} else if currentDefineOverride {
								prev.override = true
								prev.partialOverride = false
							}
							for _, defLine := range currentDefineLines {
								collectTemplateDefLine(&prev, defLine, true, &vt.steps)
							}
							templateDefs[name] = prev
						}
					}
					if currentDefineUnresolved {
						if makeDefineBodyMayInvokeEval(currentDefineLines) {
							if vt.hasDirectEval == nil {
								vt.hasDirectEval = map[string]bool{}
							}
							vt.hasDirectEval["*"] = true
						}
						if currentDefineOp != "?=" {
							for k, d := range templateDefs {
								if currentDefineOverride || !d.override {
									d.maybeUnresolvedDefine = true
									templateDefs[k] = d
								}
							}
						}
					}
					if trackTopBT && !topBT.overflow {
						topBT.applyDefineBlock(currentDefineRawName, currentDefineOp, currentDefineOverride, currentDefineLines)
					}
					currentDefineNames = nil
					currentDefineRawName = ""
					currentDefineUnresolved = false
					currentDefineImmediate = false
					currentDefineMixedAppend = nil
					currentDefineOverride = false
					currentDefineOp = "="
					currentDefineSkipQmark = nil
					currentDefineLines = nil
					currentUnresolvedBuf = nil
				}
				continue
			}
			currentDefineLines = append(currentDefineLines, line)
			if currentDefineUnresolved {
				currentUnresolvedBuf = append(currentUnresolvedBuf, line)
			}
			continue
		}
		if inRecipeCont {
			inRecipeCont = endsWithUnescapedBackslash(strings.TrimPrefix(line, "\t"))
			continue
		}
		if strings.HasPrefix(line, "\t") && ruleState.canBeInRule && (!ruleState.canBeNonRecipe || !isTabLineMakeNonRecipeSyntax(line)) {
			inRecipeCont = endsWithUnescapedBackslash(line[1:])
			continue
		}
		effectiveLine := line
		if strings.HasPrefix(effectiveLine, "\t") {
			effectiveLine = strings.TrimLeft(effectiveLine, "\t")
		}
		trimmed := stripUnescapedMakeComment(effectiveLine)
		if trimmed == "" {
			continue
		}
		if vt.handleCondLine(strings.TrimSpace(effectiveLine)) {
			defCondStack.handleCondLine(strings.TrimSpace(effectiveLine), &templateDefs)
			ruleState.syncCondFromVarTracker(strings.TrimSpace(effectiveLine), vt)
			if trackTopBT && !topBT.overflow {
				_, _, _ = topBT.handleCondLineForRawLine(effectiveLine, nil, true, topBT.overflow)
			}
			calls, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmed, false, true, false, vt.envs, vt.overflow, &vt.steps)
			branchSnap, branchOv := topBTSnap()
			recordEvalSite(lineIdx, calls, evalBodies, dyn, false, cloneMakeTemplateDefs(templateDefs), branchSnap, branchOv)
			continue
		}
		var preDefineSkipQmark map[string]bool
		if defNamePre, defOpPre, _, okPre := parseMakeDefineHeaderWithOp(effectiveLine); okPre && defOpPre == "?=" {
			preCands, preOv := expandMakeTargetCandidatesInEnvs(defNamePre, vt.envs, vt.overflow, &vt.steps)
			preDefineSkipQmark = map[string]bool{}
			for _, cand := range preCands {
				if !strings.Contains(cand, "$") {
					preDefineSkipQmark[cand] = !vt.overflow && !preOv && makeVarAlwaysDefined(vt.envs, cand)
				}
			}
		}
		if defName, defOp, cands, overflow, ok := vt.handleDefineHeaderWithOp(effectiveLine); ok {
			_, _, defIsOverride, _ := parseMakeDefineHeaderWithOp(effectiveLine)
			ruleState.exitRule()
			var concreteNames []string
			for _, cand := range cands {
				if !strings.Contains(cand, "$") && !slices.Contains(concreteNames, cand) {
					concreteNames = append(concreteNames, cand)
				}
			}
			if strings.Contains(defName, "$") {
				lhsCalls, lhsEvals, lhsDyn := scanMakeTemplateInvocationsEx(defName, false, true, false, vt.envs, vt.overflow, &vt.steps)
				branchSnap, branchOv := topBTSnap()
				recordEvalSite(lineIdx, lhsCalls, lhsEvals, lhsDyn, false, cloneMakeTemplateDefs(templateDefs), branchSnap, branchOv)
			}
			immediate := false
			var mixedAppend map[string]bool
			for _, name := range concreteNames {
				if isMakeImmediateAssignOp(defOp, vt.envs, name) {
					immediate = true
					if defOp == "+=" && makeVarCanBeRecursive(vt.envs, name) {
						if mixedAppend == nil {
							mixedAppend = map[string]bool{}
						}
						mixedAppend[name] = true
					}
				}
			}
			if len(concreteNames) == 0 && (defOp == ":=" || defOp == "::=" || defOp == ":::=" || defOp == "!=") {
				immediate = true
			}
			defineDepth = 1
			currentDefineNames = concreteNames
			currentDefineRawName = defName
			currentDefineUnresolved = overflow || len(concreteNames) == 0
			currentDefineImmediate = immediate
			currentDefineMixedAppend = mixedAppend
			currentDefineOverride = defIsOverride
			currentDefineOp = defOp
			currentDefineSkipQmark = preDefineSkipQmark
			currentDefineLines = nil
			currentUnresolvedBuf = nil
			continue
		}
		if undefName, undefIsOverride, ok := parseMakeUndefine(effectiveLine); ok {
			ruleState.exitRule()
			cands, _ := expandMakeTargetCandidatesInEnvs(undefName, vt.envs, vt.overflow, &vt.steps)
			for _, cand := range cands {
				if prev, exists := templateDefs[cand]; exists {
					if undefIsOverride {
						delete(templateDefs, cand)
					} else if !prev.override && !prev.partialOverride {
						delete(templateDefs, cand)
					}
				}
			}
			vt.handleUndefine(effectiveLine)
			if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
				topBT.applyVarMutation([]string{effectiveLine})
			}
			continue
		}
		varName, varOp, varVal, varIsOverride, isAssign := parseMakeGlobalVarAssign(effectiveLine)
		_, _, inlineRecipe, hasInlineRecipe, _, _, isRuleHeader := parseMakefileTargetHeaderWithState(effectiveLine)
		if isAssign {
			ruleState.exitRule()
			prevDef := templateDefs[varName]
			if prevDef.override && !varIsOverride {
				vt.handleGlobalVarAssign(effectiveLine)
				if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
					topBT.applyVarMutation([]string{effectiveLine})
				}
				continue
			}
			// Per GNU Make §6.5, `?=` is a complete no-op when the variable is
			// already unconditionally defined on the current branch.
			if varOp == "?=" && !vt.overflow && makeVarAlwaysDefined(vt.envs, varName) {
				vt.handleGlobalVarAssign(effectiveLine)
				if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
					topBT.applyVarMutation([]string{effectiveLine})
				}
				continue
			}
			immediate := isMakeImmediateAssignOp(varOp, vt.envs, varName)
			mixedRecursiveAppend := immediate && varOp == "+=" && makeVarCanBeRecursive(vt.envs, varName)
			snap := cloneMakeTemplateDefs(templateDefs)
			var immCalls []makeTemplateCall
			var immDyn bool
			if immediate && varVal != "" {
				var evalBodies []string
				immCalls, evalBodies, immDyn = scanMakeTemplateInvocationsEx(varVal, false, true, false, vt.envs, vt.overflow, &vt.steps)
				branchSnap, branchOv := topBTSnap()
				recordEvalSite(lineIdx, immCalls, evalBodies, immDyn, false, snap, branchSnap, branchOv)
			}
			canReplace := varOp != "+=" && varOp != "?=" && (!prevDef.partialOverride || varIsOverride)
			if canReplace {
				delete(templateDefs, varName)
			}
			if varVal != "" {
				if immediate {
					frozen := freezeImmediateTemplateDef([]string{varVal}, snap, vt.envs, vt.overflow, &vt.steps)
					if varOp == "!=" && makeShellBangRHSMayEmitEval(varVal) {
						frozen.freezeOverflow = true
					}
					if canReplace {
						frozen.override = prevDef.override || varIsOverride
						frozen.partialOverride = false
						templateDefs[varName] = frozen
					} else {
						def := templateDefs[varName]
						if varOp == "+=" && len(def.rawLines) > 0 && len(frozen.rawLines) > 0 {
							nextLines := slices.Clone(def.rawLines)
							last := len(nextLines) - 1
							nextLines[last] = joinMakeSpace(nextLines[last], frozen.rawLines[0])
							if len(frozen.rawLines) > 1 {
								nextLines = append(nextLines, frozen.rawLines[1:]...)
							}
							def.rawLines = nextLines
							frozenMeta := frozen
							frozenMeta.rawLines = nil
							mergeMakeTemplateDef(&def, frozenMeta)
						} else {
							mergeMakeTemplateDef(&def, frozen)
						}
						if mixedRecursiveAppend {
							collectTemplateDefLine(&def, varVal, true, &vt.steps)
						}
						if varIsOverride {
							def.override = true
							def.partialOverride = false
						}
						templateDefs[varName] = def
					}
				} else {
					def := templateDefs[varName]
					if varIsOverride {
						def.override = true
						def.partialOverride = false
					} else {
						def.override = def.override || prevDef.override
					}
					collectTemplateDefLine(&def, varVal, true, &vt.steps)
					templateDefs[varName] = def
				}
			} else if varIsOverride {
				templateDefs[varName] = makeTemplateDef{override: true}
			}
			vt.handleGlobalVarAssign(effectiveLine)
			if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
				topBT.applyVarMutation([]string{effectiveLine})
				topBT.handleIncludeOrEvalSideEffects(effectiveLine)
			}
			if immediate && (len(immCalls) > 0 || immDyn) {
				if immDyn {
					vt.invalidateAllVars()
					if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
						topBT.invalidateAllVars()
					}
				} else {
					visited := map[string]bool{}
					q := slices.Clone(immCalls)
					for len(q) > 0 {
						c := q[0]
						q = q[1:]
						if c.fromValue {
							continue
						}
						if c.isPattern {
							vt.invalidateAllVars()
							if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
								topBT.invalidateAllVars()
							}
							break
						}
						if visited[c.name] {
							continue
						}
						visited[c.name] = true
						def, ok := snap[c.name]
						if !ok {
							if vt.hasDirectEval["*"] && !makeVarAlwaysResolved(vt.envs, c.name) {
								vt.invalidateAllVars()
								if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
									topBT.invalidateAllVars()
								}
								break
							}
							continue
						}
						if def.unresolvedDynamic || def.freezeOverflow || (def.maybeUnresolvedDefine && vt.hasDirectEval["*"]) {
							vt.invalidateAllVars()
							if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
								topBT.invalidateAllVars()
							}
							break
						}
						if def.dynamic {
							subCalls, subEvals, stillDyn := resolveTopLevelDynamicTemplateDef(def, c.args, vt.envs, vt.overflow, &vt.steps)
							if stillDyn {
								vt.invalidateAllVars()
								if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
									topBT.invalidateAllVars()
								}
								break
							}
							for _, eb := range subEvals {
								vt.applyEvalSideEffectsFromText("$(eval " + eb + ")")
								if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
									topBT.handleIncludeOrEvalSideEffects("$(eval " + eb + ")")
								}
							}
							q = append(q, subCalls...)
							continue
						}
						for _, eb := range def.singleEvalBodies {
							vt.applyEvalSideEffectsFromText("$(eval " + eb + ")")
							if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
								topBT.handleIncludeOrEvalSideEffects("$(eval " + eb + ")")
							}
						}
						for _, sub := range def.calls {
							if !sub.fromValue {
								q = append(q, sub)
							}
						}
					}
				}
			}
			continue
		}
		// Standalone top-level `$(call make_rule,test)` or `$(FAST_RULE)`
		// without `$(eval)` expands directly into Makefile syntax; rule headers
		// and directives expand their RHS/targets immediately without evaluating
		// plain variable text as separate rules.
		isStandaloneTopLevel := !isRuleHeader && !isMakeTopLevelDirective(trimmed)
		calls, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmed, false, true, isStandaloneTopLevel, vt.envs, vt.overflow, &vt.steps)
		branchSnap, branchOv := topBTSnap()
		recordEvalSite(lineIdx, calls, evalBodies, dyn, isStandaloneTopLevel, cloneMakeTemplateDefs(templateDefs), branchSnap, branchOv)
		vt.handleIncludeOrEvalSideEffects(effectiveLine)
		if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
			topBT.handleIncludeOrEvalSideEffects(effectiveLine)
		}
		if dyn {
			vt.invalidateAllVars()
			if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
				topBT.invalidateAllVars()
			}
		} else if len(calls) > 0 {
			visited := map[string]bool{}
			q := slices.Clone(calls)
			for len(q) > 0 {
				c := q[0]
				q = q[1:]
				if c.fromValue {
					continue
				}
				if c.isPattern {
					vt.invalidateAllVars()
					if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
						topBT.invalidateAllVars()
					}
					break
				}
				if visited[c.name] {
					continue
				}
				visited[c.name] = true
				def, ok := templateDefs[c.name]
				if !ok {
					if vt.hasDirectEval["*"] && !makeVarAlwaysResolved(vt.envs, c.name) {
						vt.invalidateAllVars()
						if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
							topBT.invalidateAllVars()
						}
						break
					}
					continue
				}
				if def.unresolvedDynamic || def.freezeOverflow || (def.maybeUnresolvedDefine && vt.hasDirectEval["*"]) {
					vt.invalidateAllVars()
					if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
						topBT.invalidateAllVars()
					}
					break
				}
				if def.dynamic {
					subCalls, subEvals, stillDyn := resolveTopLevelDynamicTemplateDef(def, c.args, vt.envs, vt.overflow, &vt.steps)
					if stillDyn {
						vt.invalidateAllVars()
						if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
							topBT.invalidateAllVars()
						}
						break
					}
					for _, eb := range subEvals {
						vt.applyEvalSideEffectsFromText("$(eval " + eb + ")")
						if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
							topBT.handleIncludeOrEvalSideEffects("$(eval " + eb + ")")
						}
					}
					q = append(q, subCalls...)
					continue
				}
				for _, eb := range def.singleEvalBodies {
					vt.applyEvalSideEffectsFromText("$(eval " + eb + ")")
					if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
						topBT.handleIncludeOrEvalSideEffects("$(eval " + eb + ")")
					}
				}
				for _, sub := range def.calls {
					if !sub.fromValue {
						q = append(q, sub)
					}
				}
			}
		}
		if isRuleHeader {
			ruleState.enterRule()
		} else {
			ruleState.exitRule()
		}
		if isRuleHeader && hasInlineRecipe {
			inRecipeCont = endsWithUnescapedBackslash(inlineRecipe)
		}
	}
	vt.steps += topBT.steps

	// Also capture recipe-time `$(eval ...)` / `$(call ...)` / `$(enable_fast)`
	// invocations, which execute after all parsed Makefile rules
	// (`lineIdx = len(rawLines)` and full post-parse templateDefs).
	recipeEvalLineIdx := len(rawLines)
	finalBranches, finalBranchesOv := topBTSnap()
	for _, entry := range extractMakefileRecipeLinesByTarget(makefileText, &vt.steps) {
		calls, evalBodies, dyn := scanMakeTemplateInvocationsEx(entry.recipeLine, false, true, false, vt.envs, vt.overflow, &vt.steps)
		recordEvalSite(recipeEvalLineIdx, calls, evalBodies, dyn, false, nil, finalBranches, finalBranchesOv)
	}

	if len(evalSites) == 0 {
		return false
	}

	var bodyOverridesTargetWithBTDepth func(bodyLines []string, callArgs []string, baseBT *evalBranchTracker, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, checkRecipeOverride, fromValue bool, currentTemplateName string, depth int) bool
	var evalBodyOverridesWithBTDepth func(eb string, baseBT *evalBranchTracker, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, checkRecipeOverride bool, depth int) bool
	var checkBranchCallOverrides func(rc makeTemplateCall, bt *evalBranchTracker, siteDefs map[string]makeTemplateDef, checkRecipeOverride bool, currentTemplateName string, depth int, skipUnchangedOuter bool, visited map[string]bool) bool
	var anyDefineOverridesAtDepth func(defs map[string]makeTemplateDef, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteOv bool, onlyEvalCapable bool, checkRecipeOverride bool, depth int) bool
	anyDefineOverridesAt := func(defs map[string]makeTemplateDef, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteOv bool, onlyEvalCapable bool, checkRecipeOverride bool) bool {
		return anyDefineOverridesAtDepth(defs, siteBranches, siteEnvs, siteOv, onlyEvalCapable, checkRecipeOverride, 0)
	}

	checkBranchCallOverrides = func(rc makeTemplateCall, bt *evalBranchTracker, siteDefs map[string]makeTemplateDef, checkRecipeOverride bool, currentTemplateName string, depth int, skipUnchangedOuter bool, visited map[string]bool) bool {
		if depth > 8 {
			return true
		}
		if rc.fromValue && !rc.inEval {
			return false
		}
		if visited == nil {
			visited = map[string]bool{}
		}
		vKey := makeTemplateCallKey(rc)
		if visited[vKey] {
			return false
		}
		visited[vKey] = true
		checkDef := func(defName string, brDef makeTemplateDef) bool {
			if skipUnchangedOuter {
				if outerDef, inSite := siteDefs[defName]; inSite && makeTemplateDefEqual(outerDef, brDef) {
					return false
				}
			}
			if brDef.freezeOverflow {
				return true
			}
			if !rc.fromValue && (!rc.inEval || len(brDef.rawLines) == 0) {
				for _, eb := range brDef.singleEvalBodies {
					substEB := substituteMakeCallArgs(eb, rc.args)
					if evalBodyOverridesWithBTDepth(substEB, bt, bt.branches, bt.envs(), siteDefs, bt.overflow, checkRecipeOverride, depth+1) {
						return true
					}
				}
			}
			if rc.inEval && !rc.fromValue {
				for _, eb := range brDef.doubleEvalBodies {
					substEB := substituteMakeCallArgs(strings.ReplaceAll(eb, "$$", "$"), rc.args)
					if evalBodyOverridesWithBTDepth(substEB, bt, bt.branches, bt.envs(), siteDefs, bt.overflow, checkRecipeOverride, depth+1) {
						return true
					}
				}
			}
			if rc.inEval && len(brDef.rawLines) > 0 {
				if bodyOverridesTargetWithBTDepth(brDef.rawLines, rc.args, bt, bt.branches, bt.envs(), siteDefs, bt.overflow, checkRecipeOverride, rc.fromValue, defName, depth+1) {
					return true
				}
			}
			if !rc.inEval || len(brDef.rawLines) == 0 {
				for _, sub := range brDef.calls {
					if sub.fromValue && !rc.inEval {
						continue
					}
					resolvedArgs := make([]string, len(sub.args))
					for i, a := range sub.args {
						resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), rc.args)
					}
					if checkBranchCallOverrides(makeTemplateCall{
						name:      sub.name,
						args:      resolvedArgs,
						inEval:    rc.inEval || sub.inEval,
						fromValue: sub.fromValue,
						isPattern: sub.isPattern,
					}, bt, siteDefs, checkRecipeOverride, currentTemplateName, depth+1, false, visited) {
						return true
					}
				}
			}
			return false
		}
		checkUnresolvedDefines := func(br evalBranchSnapshot) bool {
			if currentTemplateName == "__unresolved_define__" || (!br.hasUnresolvedEvalDefine && (!rc.inEval || !br.hasUnresolvedDefine)) {
				return false
			}
			for _, body := range unresolvedRawBodies {
				if rc.inEval {
					if bodyOverridesTargetWithBTDepth(body, rc.args, bt, []evalBranchSnapshot{br}, []makeVarEnv{br.env}, siteDefs, bt.overflow, checkRecipeOverride, rc.fromValue, "__unresolved_define__", depth+1) {
						return true
					}
					continue
				}
				if !rc.fromValue && makeDefineBodyMayInvokeEval(body) {
					ud := collectUnresolvedBodyEvalDef(body, &vt.steps)
					brSlice := []evalBranchSnapshot{br}
					envSlice := []makeVarEnv{br.env}
					for _, eb := range ud.singleEvalBodies {
						substEB := substituteMakeCallArgs(eb, rc.args)
						if evalBodyOverridesWithBTDepth(substEB, bt, brSlice, envSlice, siteDefs, bt.overflow, checkRecipeOverride, depth+1) {
							return true
						}
						ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, envSlice, bt.overflow, &vt.steps)
						for _, neb := range ebNested {
							if evalBodyOverridesWithBTDepth(neb, bt, brSlice, envSlice, siteDefs, bt.overflow, checkRecipeOverride, depth+1) {
								return true
							}
						}
						if ebDyn && anyDefineOverridesAtDepth(siteDefs, brSlice, envSlice, bt.overflow, false, checkRecipeOverride, depth+1) {
							return true
						}
						for _, ec := range ebCalls {
							if checkBranchCallOverrides(makeTemplateCall{
								name:      ec.name,
								args:      ec.args,
								inEval:    true,
								fromValue: ec.fromValue,
								isPattern: ec.isPattern,
							}, bt, siteDefs, checkRecipeOverride, "__unresolved_define__", depth+1, false, visited) {
								return true
							}
						}
					}
					if ud.dynamic && anyDefineOverridesAtDepth(siteDefs, brSlice, envSlice, bt.overflow, true, checkRecipeOverride, depth+1) {
						return true
					}
					for _, sub := range ud.calls {
						if sub.fromValue {
							continue
						}
						resolvedArgs := make([]string, len(sub.args))
						for i, a := range sub.args {
							resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), rc.args)
						}
						if checkBranchCallOverrides(makeTemplateCall{
							name:      sub.name,
							args:      resolvedArgs,
							inEval:    sub.inEval,
							fromValue: sub.fromValue,
							isPattern: sub.isPattern,
						}, bt, siteDefs, checkRecipeOverride, "__unresolved_define__", depth+1, false, visited) {
							return true
						}
					}
				}
			}
			return false
		}
		seenDefMaps := map[uintptr]bool{}
		for _, br := range bt.branches {
			hasUnres := br.hasUnresolvedEvalDefine || (rc.inEval && br.hasUnresolvedDefine)
			if len(br.defs) == 0 && !hasUnres {
				continue
			}
			if len(br.defs) > 0 {
				ptr := reflect.ValueOf(br.defs).Pointer()
				if seenDefMaps[ptr] && !hasUnres {
					continue
				}
				seenDefMaps[ptr] = true
			}
			if rc.isPattern {
				var matched []string
				for defName := range br.defs {
					if makeUnresolvedTargetCanMatch(rc.name, defName) {
						matched = append(matched, defName)
					}
				}
				slices.Sort(matched)
				for _, defName := range matched {
					if checkDef(defName, br.defs[defName]) {
						return true
					}
				}
				if checkUnresolvedDefines(br) {
					return true
				}
				continue
			}
			if brDef, ok := br.defs[rc.name]; ok {
				if checkDef(rc.name, brDef) {
					return true
				}
				if brDef.maybeUnresolvedDefine && hasUnres && checkUnresolvedDefines(br) {
					return true
				}
			} else if hasUnres {
				if siteDef, inSite := siteDefs[rc.name]; !inSite || siteDef.maybeUnresolvedDefine {
					if st, inEnv := br.env[rc.name]; !inEnv || st.unresolved {
						if checkUnresolvedDefines(br) {
							return true
						}
					}
				}
			}
		}
		return false
	}

	bodyOverridesTargetWithBTDepth = func(bodyLines []string, callArgs []string, baseBT *evalBranchTracker, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, checkRecipeOverride, fromValue bool, currentTemplateName string, depth int) bool {
		if depth > 8 {
			return true
		}
		if len(bodyLines) == 0 {
			return false
		}
		var bt evalBranchTracker
		if baseBT != nil {
			bt = evalBranchTracker{
				branches: cloneEvalBranchSnapshots(baseBT.branches),
				overflow: baseBT.overflow,
			}
		} else {
			bt = newEvalBranchTrackerFromBranches(siteBranches, siteEnvs, siteDefs, siteOv)
		}
		if !fromValue {
			bt.bindEntryPreState()
		}
		defer func() { vt.steps += bt.steps }()
		overflowLineCanConflictBeforeTarget := func(plTrim string) bool {
			if checkRecipeOverride || !parsedHasSingleColon || parsedHasDoubleColon {
				return true
			}
			// Before the winning single-colon rule, only a double-colon `::`
			// entry can cause a mixed-colon conflict; if neither plTrim nor any
			// in-scope variable/template value can supply a second `:` (or
			// `eval`/`shell`), no `::` header can be synthesized.
			if strings.Contains(plTrim, "::") || strings.Contains(plTrim, "eval") || strings.Contains(plTrim, "shell") {
				return true
			}
			rawCanSupplyColon := func(raw string) bool {
				rt := stripUnescapedMakeComment(raw)
				return strings.Contains(rt, ":") || strings.Contains(rt, "eval") || strings.Contains(rt, "shell")
			}
			for _, ub := range unresolvedRawBodies {
				for _, ul := range ub {
					if rawCanSupplyColon(ul) {
						return true
					}
				}
			}
			seenDefMaps := map[uintptr]bool{}
			checkDefsMap := func(m map[string]makeTemplateDef) bool {
				if len(m) == 0 {
					return false
				}
				ptr := reflect.ValueOf(m).Pointer()
				if seenDefMaps[ptr] {
					return false
				}
				seenDefMaps[ptr] = true
				for name, d := range m {
					if currentTemplateName != "" && name == currentTemplateName && !strings.Contains(plTrim, currentTemplateName) {
						for _, rl := range d.rawLines {
							rt := stripUnescapedMakeComment(rl)
							if rt == "" || rt == plTrim {
								continue
							}
							if vName, _, vVal, _, isAssign := parseMakeGlobalVarAssign(rl); isAssign && !strings.Contains(vName, "$") {
								if rawCanSupplyColon(vVal) {
									return true
								}
								continue
							}
							if strings.Contains(rt, "::") || strings.Contains(rt, "eval") || strings.Contains(rt, "shell") {
								return true
							}
						}
						continue
					}
					if d.freezeOverflow || d.dynamic || d.unresolvedDynamic || len(d.singleEvalBodies) > 0 || len(d.doubleEvalBodies) > 0 {
						return true
					}
					for _, rl := range d.rawLines {
						if rawCanSupplyColon(rl) {
							return true
						}
					}
				}
				return false
			}
			if checkDefsMap(siteDefs) {
				return true
			}
			for _, br := range bt.branches {
				if checkDefsMap(br.defs) {
					return true
				}
				for _, st := range br.env {
					if rawCanSupplyColon(st.val) || rawCanSupplyColon(st.cliPattern) {
						return true
					}
				}
			}
			return false
		}
		// Pass-1 expansion of `$(eval $(call TPL,...))` / `$(eval $(TPL))`
		// (`!fromValue`) eagerly expands single-dollar `$(...)` / `${...}`
		// references across backslash-joined raw template text per entry
		// snapshot BEFORE `$(eval ...)` strips `#` comments, evaluates
		// `ifeq (1,0)` conditionals, or parses lazy `=`/`?=` assigns, while
		// honoring lazy short-circuiting (`$(if ...)`, `$(or ...)`, `$(and ...)`)
		// and literal `$(value ...)`. Escaped `$$(...)` stay deferred to Pass 2.
		if !fromValue {
			eagerLines := joinMakeDefineBackslashContinuations(bodyLines)
			for brIdx := range bt.branches {
				singleBT := evalBranchTracker{
					branches: []evalBranchSnapshot{cloneEvalBranchSnapshot(bt.branches[brIdx])},
					overflow: bt.overflow,
				}
				singleEnvs := singleBT.envs()
				for _, rawBodyLine := range eagerLines {
					if !strings.Contains(rawBodyLine, "$") {
						continue
					}
					const maxPass1LineFixpointIters = 8
					converged := false
					runEagerCheck := func(buckets []pass1CallBucket, eEvals []string, eDyn bool) bool {
						for _, neb := range eEvals {
							if evalBodyOverridesWithBTDepth(neb, &singleBT, singleBT.branches, singleEnvs, siteDefs, singleBT.overflow, checkRecipeOverride, depth+1) {
								return true
							}
						}
						if eDyn && anyDefineOverridesAtDepth(siteDefs, singleBT.branches, singleEnvs, singleBT.overflow, true, checkRecipeOverride, depth+1) {
							return true
						}
						checkSplicedForCall := func(ctxLine string, callRC makeTemplateCall) bool {
							brSnap := singleBT.branches[0]
							visitedSpl := map[string]bool{}
							q := []makeTemplateCall{callRC}
							for len(q) > 0 && len(visitedSpl) < 32 {
								c := q[0]
								q = q[1:]
								if c.fromValue {
									continue
								}
								ck := makeTemplateCallKey(c)
								if visitedSpl[ck] {
									continue
								}
								visitedSpl[ck] = true
								if c.isPattern {
									var matched []string
									for defName := range brSnap.defs {
										if makeUnresolvedTargetCanMatch(c.name, defName) {
											matched = append(matched, defName)
										}
									}
									slices.Sort(matched)
									for _, defName := range matched {
										q = append(q, makeTemplateCall{
											name:      defName,
											args:      c.args,
											inEval:    c.inEval,
											fromValue: c.fromValue,
										})
									}
									if brSnap.hasUnresolvedDefine {
										for _, ub := range unresolvedRawBodies {
											if spliced, okSpl := pass1SplicedTemplateLines(ctxLine, ub); okSpl {
												if bodyOverridesTargetWithBTDepth(preparePass1SplicedLines(spliced, c.args), nil, &singleBT, singleBT.branches, singleEnvs, siteDefs, singleBT.overflow, checkRecipeOverride, true, "", depth+1) {
													return true
												}
											}
										}
									}
									continue
								}
								if brDef, ok := brSnap.defs[c.name]; ok {
									if len(brDef.rawLines) > 1 {
										if spliced, okSpl := pass1SplicedTemplateLines(ctxLine, brDef.rawLines); okSpl {
											if bodyOverridesTargetWithBTDepth(preparePass1SplicedLines(spliced, c.args), nil, &singleBT, singleBT.branches, singleEnvs, siteDefs, singleBT.overflow, checkRecipeOverride, true, "", depth+1) {
												return true
											}
										}
									}
									if brDef.dynamic {
										for _, rl := range brDef.rawLines {
											dCalls, _, _, dRefs := extractEagerPass1MakeInvocations(rl, c.args, brSnap.env, singleBT.overflow, &vt.steps)
											for _, dc := range dCalls {
												if !dc.fromValue {
													q = append(q, dc)
												}
											}
											for _, dr := range dRefs {
												q = append(q, makeTemplateCall{name: dr})
											}
										}
									}
									for _, sub := range brDef.calls {
										if sub.fromValue {
											continue
										}
										resolvedArgs := make([]string, len(sub.args))
										for idx, a := range sub.args {
											resolvedArgs[idx] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), c.args)
										}
										q = append(q, makeTemplateCall{
											name:      sub.name,
											args:      resolvedArgs,
											inEval:    sub.inEval,
											fromValue: sub.fromValue,
											isPattern: sub.isPattern,
										})
									}
									if !brDef.maybeUnresolvedDefine {
										continue
									}
								} else if st, inEnv := brSnap.env[c.name]; inEnv && !st.unresolved {
									continue
								}
								if brSnap.hasUnresolvedDefine {
									for _, ub := range unresolvedRawBodies {
										if spliced, okSpl := pass1SplicedTemplateLines(ctxLine, ub); okSpl {
											if bodyOverridesTargetWithBTDepth(preparePass1SplicedLines(spliced, c.args), nil, &singleBT, singleBT.branches, singleEnvs, siteDefs, singleBT.overflow, checkRecipeOverride, true, "", depth+1) {
												return true
											}
										}
									}
								}
							}
							return false
						}
						for _, bkt := range buckets {
							for _, rc := range bkt.calls {
								callRC := rc
								if bkt.activeInEval {
									callRC.inEval = true
								}
								if checkBranchCallOverrides(callRC, &singleBT, siteDefs, checkRecipeOverride, currentTemplateName, depth+1, false, nil) {
									return true
								}
								if checkSplicedForCall(bkt.ctxLine, callRC) {
									return true
								}
							}
							for _, ref := range bkt.refs {
								refRC := makeTemplateCall{name: ref, inEval: bkt.activeInEval}
								if checkBranchCallOverrides(refRC, &singleBT, siteDefs, checkRecipeOverride, currentTemplateName, depth+1, false, nil) {
									return true
								}
								if checkSplicedForCall(bkt.ctxLine, refRC) {
									return true
								}
							}
						}
						return false
					}
					for passIter := 0; passIter < maxPass1LineFixpointIters; passIter++ {
						buckets, eCalls, eEvals, eDyn, eRefs := extractPass1CallBuckets(rawBodyLine, callArgs, bt.branches[brIdx].env, bt.overflow, &vt.steps)
						if runEagerCheck(buckets, eEvals, eDyn) {
							vt.steps += singleBT.steps
							return true
						}
						prevSnap := cloneEvalBranchSnapshot(bt.branches[brIdx])
						if !bt.branches[brIdx].applyPass1EvalSideEffects(eEvals, eCalls, eRefs, eDyn, bt.overflow, &vt.steps) {
							converged = true
							break
						}
						singleBT.branches = []evalBranchSnapshot{cloneEvalBranchSnapshot(bt.branches[brIdx])}
						singleEnvs = singleBT.envs()
						if evalBranchSnapshotEqual(prevSnap, bt.branches[brIdx]) {
							if runEagerCheck(buckets, eEvals, eDyn) {
								vt.steps += singleBT.steps
								return true
							}
							converged = true
							break
						}
					}
					if !converged {
						buckets, _, eEvals, eDyn, _ := extractPass1CallBuckets(rawBodyLine, callArgs, bt.branches[brIdx].env, bt.overflow, &vt.steps)
						if runEagerCheck(buckets, eEvals, eDyn) {
							vt.steps += singleBT.steps
							return true
						}
						for k, st := range bt.branches[brIdx].env {
							st.unresolved = true
							bt.branches[brIdx].env[k] = st
						}
						if bt.branches[brIdx].preEnv != nil {
							bt.branches[brIdx].preEnv = maps.Clone(bt.branches[brIdx].preEnv)
							for k, st := range bt.branches[brIdx].preEnv {
								st.unresolved = true
								bt.branches[brIdx].preEnv[k] = st
							}
						}
						singleBT.branches = []evalBranchSnapshot{cloneEvalBranchSnapshot(bt.branches[brIdx])}
						singleEnvs = singleBT.envs()
						buckets, _, eEvals, eDyn, _ = extractPass1CallBuckets(rawBodyLine, callArgs, bt.branches[brIdx].env, bt.overflow, &vt.steps)
						if runEagerCheck(buckets, eEvals, eDyn) {
							vt.steps += singleBT.steps
							return true
						}
					}
				}
				vt.steps += singleBT.steps
			}
		}
		joinedLines := makefileJoinNonRecipeContinuations(strings.Join(bodyLines, "\n"))
		matchingSingleState := newMakeRuleStateTracker()
		bodyRuleState := newMakeRuleStateTracker()
		inBodyRecipeCont := false
		for _, rawLine := range joinedLines {
			if inBodyRecipeCont {
				inBodyRecipeCont = endsWithUnescapedBackslash(strings.TrimPrefix(rawLine, "\t"))
				continue
			}
			if strings.HasPrefix(rawLine, "\t") && bodyRuleState.canBeInRule {
				if !bt.inDeadBranch() && matchingSingleState.canBeInRule {
					return true
				}
				if !bodyRuleState.canBeNonRecipe || !isTabLineMakeNonRecipeSyntax(rawLine) {
					inBodyRecipeCont = endsWithUnescapedBackslash(rawLine[1:])
					continue
				}
			}
			trimmed := strings.TrimSpace(rawLine)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			// Before the first rule header (or when an enclosing conditional
			// left a branch with no active rule), leading tabs are stripped by
			// GNU Make and the line is parsed as non-recipe Makefile syntax.
			effectiveRawLine := rawLine
			if strings.HasPrefix(effectiveRawLine, "\t") {
				effectiveRawLine = strings.TrimLeft(effectiveRawLine, "\t")
			}
			if condHeader, okCond, mixedNonCond := bt.handleCondLineForRawLine(effectiveRawLine, callArgs, fromValue, siteOv); okCond {
				bodyRuleState.syncCondFromEvalBranchTracker(condHeader, &bt)
				matchingSingleState.syncCondFromEvalBranchTracker(condHeader, &bt)
				if len(mixedNonCond) > 0 {
					mEnvs := bt.envs()
					for _, nl := range mixedNonCond {
						nlTrim := stripUnescapedMakeComment(nl)
						if nlTrim == "" {
							continue
						}
						if isMakeIncludeLine(nlTrim) {
							bt.invalidateAllVars()
							continue
						}
						if strings.Contains(nlTrim, "$(") || strings.Contains(nlTrim, "${") {
							_, _, _, _, _, _, isRuleHdr := parseMakefileTargetHeaderWithState(nlTrim)
							_, _, _, _, isA := parseMakeGlobalVarAssign(nlTrim)
							isStandalone := !isA && !isRuleHdr && !isMakeTopLevelDirective(nlTrim)
							mCalls, mEvals, mDyn := scanMakeTemplateInvocationsEx(nlTrim, false, true, isStandalone, mEnvs, bt.overflow, &vt.steps)
							for _, neb := range mEvals {
								if evalBodyOverridesWithBTDepth(neb, &bt, bt.branches, mEnvs, siteDefs, bt.overflow, checkRecipeOverride, depth+1) {
									return true
								}
							}
							if mDyn && anyDefineOverridesAtDepth(siteDefs, bt.branches, mEnvs, bt.overflow, !isStandalone, checkRecipeOverride, depth+1) {
								return true
							}
							for _, rc := range mCalls {
								if checkBranchCallOverrides(rc, &bt, siteDefs, checkRecipeOverride, currentTemplateName, depth+1, false, nil) {
									return true
								}
							}
						}
						for _, expNL := range expandEvalTemplatePostPassLines([]string{nl}, &bt) {
							for _, candLine := range strings.Split(expNL, "\n") {
								targets, doubleColon, inlineRecipe, hasInlineRecipe, _, _, okHdr := parseMakefileTargetHeaderWithState(candLine)
								if !okHdr {
									continue
								}
								bodyRuleState.enterRule()
								if hasInlineRecipe && endsWithUnescapedBackslash(inlineRecipe) {
									inBodyRecipeCont = true
								}
								matchesTarget := false
								for _, rawTgt := range targets {
									cands, ov := expandMakeTargetCandidatesInEnvs(rawTgt, mEnvs, bt.overflow, &vt.steps)
									if ov {
										matchesTarget = true
										break
									}
									for _, c := range cands {
										if c == target || (strings.Contains(c, "$") && makeUnresolvedTargetCanMatch(c, target)) {
											matchesTarget = true
											break
										}
									}
									if matchesTarget {
										break
									}
								}
								if matchesTarget {
									if (doubleColon && parsedHasSingleColon) || (!doubleColon && parsedHasDoubleColon) {
										return true
									}
									if !doubleColon && checkRecipeOverride {
										if hasInlineRecipe {
											return true
										}
										matchingSingleState.enterRule()
									}
								}
							}
						}
						bt.applyVarMutation([]string{nl})
					}
				}
				continue
			}
			// For `$(eval $(value TPL))`, GNU Make parses TPL's literal text
			// directly as Makefile source with no pre-pass expansion. For
			// `$(eval $(TPL))` / `$(eval $(call TPL,...))`, expand single-dollar
			// refs per paired branch snapshot `(br.preEnv, br.preDefs)` without
			// cross-pairing sibling branches.
			perBranchPre, prePassOv := bt.prePassLinesPerBranch(effectiveRawLine, callArgs, fromValue, siteOv)
			if prePassOv && !bt.inDeadBranch() {
				bt.overflow = true
				bt.invalidateAllVars()
			}
			preLines := flattenEvalBranchPreLines(perBranchPre)
			if bt.handleCondLinePaired(perBranchPre) {
				if len(preLines) > 0 {
					condTrim := strings.TrimSpace(preLines[0])
					bodyRuleState.syncCondFromEvalBranchTracker(condTrim, &bt)
					matchingSingleState.syncCondFromEvalBranchTracker(condTrim, &bt)
				}
				continue
			}
			if bt.inDeadBranch() {
				continue
			}
			curEnvsPre := bt.envs()
			// Scan preLines before bt.applyVarMutation continues and before
			// expandEvalTemplatePostPassLines strips `$(eval ...)`, so nested
			// `$(eval ...)` calls (such as `ready := $(eval $S)`, standalone
			// `$(eval $S)`, or prerequisite-field helpers before `;` on inline-
			// recipe rules) and template-local lazy helper expansions are
			// evaluated against live bt.
			scanPreCandidates := preLines
			if !fromValue && strings.Contains(effectiveRawLine, "$") &&
				(strings.Contains(effectiveRawLine, "$$") ||
					(!strings.Contains(effectiveRawLine, "$(if") && !strings.Contains(effectiveRawLine, "${if") &&
						!strings.Contains(effectiveRawLine, "$(or") && !strings.Contains(effectiveRawLine, "${or") &&
						!strings.Contains(effectiveRawLine, "$(and") && !strings.Contains(effectiveRawLine, "${and") &&
						!strings.Contains(effectiveRawLine, "$(value") && !strings.Contains(effectiveRawLine, "${value"))) {
				rawSubst := strings.ReplaceAll(substituteMakeCallArgs(effectiveRawLine, callArgs), "$$", "$")
				if rawSubst != "" && !slices.Contains(scanPreCandidates, rawSubst) {
					scanPreCandidates = append(slices.Clone(scanPreCandidates), rawSubst)
				}
			}
			for _, pl := range scanPreCandidates {
				plSubLines := []string{pl}
				if strings.Contains(pl, "\n") {
					plSubLines = strings.Split(pl, "\n")
				}
				plInRule := false
				for _, plLine := range plSubLines {
					if plInRule && strings.HasPrefix(plLine, "\t") {
						continue
					}
					plTrim := stripUnescapedMakeComment(plLine)
					if plTrim == "" {
						continue
					}
					if isMakeIncludeLine(plTrim) {
						bt.invalidateAllVars()
						plInRule = false
						continue
					}
					aName, aOp, _, _, isAssign := parseMakeGlobalVarAssign(plTrim)
					if isAssign {
						plInRule = false
						if aOp == "=" || aOp == "?=" || (aOp == "+=" && !makeVarCanBeSimple(curEnvsPre, aName)) {
							continue
						}
					}
					scanPart := plTrim
					if hdrPart, _, isInlineHdr := splitMakeInlineRecipeHeader(plTrim); isInlineHdr {
						scanPart = hdrPart
					}
					_, _, _, _, _, _, isRuleHdr := parseMakefileTargetHeaderWithState(scanPart)
					if isRuleHdr {
						plInRule = true
					}
					if strings.Contains(scanPart, "$(") || strings.Contains(scanPart, "${") {
						isStandalone := !isAssign && !isRuleHdr && !isMakeTopLevelDirective(scanPart)
						rCalls, rEvalBodies, rDyn := scanMakeTemplateInvocationsEx(scanPart, false, true, isStandalone, curEnvsPre, bt.overflow, &vt.steps)
						for _, neb := range rEvalBodies {
							if evalBodyOverridesWithBTDepth(neb, &bt, bt.branches, curEnvsPre, siteDefs, bt.overflow, checkRecipeOverride, depth+1) {
								return true
							}
						}
						if rDyn && anyDefineOverridesAtDepth(siteDefs, bt.branches, curEnvsPre, bt.overflow, !isStandalone, checkRecipeOverride, depth+1) {
							return true
						}
						for _, rc := range rCalls {
							if checkBranchCallOverrides(rc, &bt, siteDefs, checkRecipeOverride, currentTemplateName, depth+1, false, nil) {
								return true
							}
						}
					}
				}
			}
			hasMultilinePre := false
			for _, pl := range preLines {
				if strings.Contains(pl, "\n") {
					hasMultilinePre = true
					break
				}
			}
			if bt.applyVarMutationPaired(perBranchPre) {
				for _, pl := range preLines {
					bt.handleIncludeOrEvalSideEffects(pl)
				}
				matchingSingleState.exitRule()
				bodyRuleState.exitRule()
				if !hasMultilinePre {
					continue
				}
			}
			for _, pl := range preLines {
				if bt.handleIncludeOrEvalSideEffects(pl) {
					matchingSingleState.exitRule()
					bodyRuleState.exitRule()
				}
			}
			if bt.overflow {
				for _, pl := range preLines {
					for _, sub := range strings.Split(pl, "\n") {
						plTrim := stripUnescapedMakeComment(sub)
						if !strings.HasPrefix(sub, "\t") && strings.Contains(plTrim, "$") && overflowLineCanConflictBeforeTarget(plTrim) {
							return true
						}
					}
				}
			}
			candLines := expandEvalTemplatePostPassLinesPaired(perBranchPre, &bt)
			curEnvs := bt.envs()
			lineMatchedSingle := false
			sawAnyRuleHeader := false
			for _, rawCand := range candLines {
				for _, candLine := range strings.Split(rawCand, "\n") {
					if strings.HasPrefix(candLine, "\t") {
						if lineMatchedSingle {
							return true
						}
						continue
					}
					targets, doubleColon, inlineRecipe, hasInlineRecipe, _, _, ok := parseMakefileTargetHeaderWithState(candLine)
					if !ok {
						trimmedCand := stripUnescapedMakeComment(candLine)
						if trimmedCand != "" && (strings.Contains(trimmedCand, "$(") || strings.Contains(trimmedCand, "${")) {
							if _, _, _, _, isA := parseMakeGlobalVarAssign(trimmedCand); !isA {
								if _, lineGenExprs := extractMakeEvalCandidateTexts(trimmedCand); len(lineGenExprs) > 0 {
									lineOuterColon := makeEvalTextAllGenSublinesHaveOuterRuleColon(trimmedCand)
									for _, gen := range lineGenExprs {
										if makeGenExprMayEmitRuleSyntax(gen, bt.branches, curEnvs, siteDefs, bt.overflow, false, lineOuterColon) {
											return true
										}
									}
								}
							}
						}
						continue
					}
					sawAnyRuleHeader = true
					if hasInlineRecipe && endsWithUnescapedBackslash(inlineRecipe) {
						inBodyRecipeCont = true
					}
					matchesTarget := false
					for _, rawTgt := range targets {
						cands, ov := expandMakeTargetCandidatesInEnvs(rawTgt, curEnvs, bt.overflow, &vt.steps)
						if ov {
							matchesTarget = true
							break
						}
						for _, c := range cands {
							if c == target || (strings.Contains(c, "$") && makeUnresolvedTargetCanMatch(c, target)) {
								matchesTarget = true
								break
							}
						}
						if !matchesTarget && strings.Contains(rawTgt, "$") {
							for _, env := range curEnvs {
								cliPat := makeCommandLineOverridablePattern(rawTgt, env)
								if hasUnescapedMakeVarRef(cliPat) && makeUnresolvedTargetCanMatch(cliPat, target) {
									matchesTarget = true
									break
								}
							}
						}
						if matchesTarget {
							break
						}
					}
					if matchesTarget {
						// Per GNU Make, mixing single-colon `:` and double-colon `::`
						// entries for the same target anywhere in a Makefile is a fatal
						// parse error (`target file '<t>' has both : and :: entries`).
						if (doubleColon && parsedHasSingleColon) || (!doubleColon && parsedHasDoubleColon) {
							return true
						}
						if !doubleColon && checkRecipeOverride {
							if hasInlineRecipe {
								return true
							}
							lineMatchedSingle = true
						}
					}
				}
			}
			if lineMatchedSingle {
				matchingSingleState.enterRule()
			} else if sawAnyRuleHeader {
				matchingSingleState.exitRule()
			}
			if sawAnyRuleHeader {
				bodyRuleState.enterRule()
			}
		}
		return false
	}

	bodyOverridesTarget := func(bodyLines []string, callArgs []string, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, checkRecipeOverride, fromValue bool, currentTemplateName string) bool {
		return bodyOverridesTargetWithBTDepth(bodyLines, callArgs, nil, siteBranches, siteEnvs, siteDefs, siteOv, checkRecipeOverride, fromValue, currentTemplateName, 0)
	}

	evalBodyOverridesWithBTDepth = func(eb string, baseBT *evalBranchTracker, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, checkRecipeOverride bool, depth int) bool {
		if depth > 8 {
			return true
		}
		if isSingleLineNonGOFLAGSAssign(eb) {
			return false
		}
		candTexts, genExprs := extractMakeEvalCandidateTexts(eb)
		for _, candText := range candTexts {
			if bodyOverridesTargetWithBTDepth(strings.Split(candText, "\n"), nil, baseBT, siteBranches, siteEnvs, siteDefs, siteOv, checkRecipeOverride, baseBT != nil, "", depth+1) {
				return true
			}
		}
		genBranches := siteBranches
		genEnvs := siteEnvs
		genOv := siteOv
		if baseBT != nil {
			genBranches = baseBT.branches
			genEnvs = baseBT.envs()
			genOv = baseBT.overflow
		}
		outerHasRuleColon := makeEvalTextAllGenSublinesHaveOuterRuleColon(eb)
		for _, gen := range genExprs {
			if makeGenExprMayEmitRuleSyntax(gen, genBranches, genEnvs, siteDefs, genOv, false, outerHasRuleColon) {
				return true
			}
		}
		return false
	}

	evalBodyOverrides := func(eb string, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, checkRecipeOverride bool) bool {
		return evalBodyOverridesWithBTDepth(eb, nil, siteBranches, siteEnvs, siteDefs, siteOv, checkRecipeOverride, 0)
	}

	anyDefineOverridesAtDepth = func(defs map[string]makeTemplateDef, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteOv bool, onlyEvalCapable bool, checkRecipeOverride bool, depth int) bool {
		if depth > 8 {
			return true
		}
		for _, body := range unresolvedRawBodies {
			if bodyOverridesTargetWithBTDepth(body, nil, nil, siteBranches, siteEnvs, defs, siteOv, checkRecipeOverride, false, "", depth+1) {
				return true
			}
		}
		for _, def := range defs {
			if def.freezeOverflow {
				return true
			}
			if onlyEvalCapable {
				for _, eb := range def.singleEvalBodies {
					if evalBodyOverridesWithBTDepth(eb, nil, siteBranches, siteEnvs, defs, siteOv, checkRecipeOverride, depth+1) {
						return true
					}
				}
				continue
			}
			if bodyOverridesTargetWithBTDepth(def.rawLines, nil, nil, siteBranches, siteEnvs, defs, siteOv, checkRecipeOverride, false, "", depth+1) {
				return true
			}
		}
		return false
	}

	finalCanReachEval := computeTemplatesReachingEval(templateDefs)

	for _, site := range evalSites {
		checkRecipeOverride := site.lineIdx > afterLineIdx
		needMixedColonCheck := parsedHasSingleColon || parsedHasDoubleColon
		if !checkRecipeOverride && !needMixedColonCheck {
			continue
		}
		siteDefs := site.defsSnapshot
		siteCanReachEval := finalCanReachEval
		if siteDefs == nil {
			siteDefs = templateDefs
		} else {
			siteCanReachEval = computeTemplatesReachingEval(siteDefs)
		}
		siteOv := site.overflow || site.branchesOverflow
		for _, eb := range site.evalBodies {
			if evalBodyOverrides(eb, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride) {
				return true
			}
		}
		if site.dynamic && anyDefineOverridesAt(siteDefs, site.branches, site.envs, siteOv, !site.dynamicInEval, checkRecipeOverride) {
			return true
		}
		maxPerTemplateCalls := 8
		if !checkRecipeOverride {
			maxPerTemplateCalls = 16
		}
		const maxTemplateBFSStates = 128
		visited := map[string]bool{}
		perTemplateCount := map[string]int{}
		queue := slices.Clone(site.calls)
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur.isPattern {
				for _, body := range unresolvedRawBodies {
					if bodyOverridesTarget(body, cur.args, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride, cur.fromValue, "") {
						return true
					}
				}
				var matched []string
				for defName := range siteDefs {
					if makeUnresolvedTargetCanMatch(cur.name, defName) {
						matched = append(matched, defName)
					}
				}
				slices.Sort(matched)
				for _, defName := range matched {
					queue = append(queue, makeTemplateCall{
						name:      defName,
						args:      cur.args,
						inEval:    cur.inEval,
						fromValue: cur.fromValue,
					})
				}
				continue
			}
			// `$(value VAR)` returns VAR's literal unexpanded text without
			// executing any `$(eval ...)` inside VAR unless already inside `eval`.
			if cur.fromValue && !cur.inEval {
				continue
			}
			// Skip pure value-returning helpers (e.g. recursive `find-root`)
			// that are neither inside `$(eval ...)` nor capable of invoking
			// `$(eval ...)` transitively.
			defPre, defPreExists := siteDefs[cur.name]
			mayHitUnresEval := !cur.fromValue && len(unresolvedRawBodies) > 0 && (!defPreExists || defPre.maybeUnresolvedDefine) && !makeVarAlwaysResolved(site.envs, cur.name)
			if mayHitUnresEval {
				hasUnresEval := false
				for _, ub := range unresolvedRawBodies {
					if makeDefineBodyMayInvokeEval(ub) {
						hasUnresEval = true
						break
					}
				}
				mayHitUnresEval = hasUnresEval
			}
			if !cur.inEval && !siteCanReachEval[cur.name] && !mayHitUnresEval {
				continue
			}
			key := cur.name + "\x00" + strings.Join(cur.args, "\x00")
			if cur.inEval {
				key = "E\x00" + key
			}
			if cur.fromValue {
				key = "V\x00" + key
			}
			if visited[key] {
				continue
			}
			if len(visited) >= maxTemplateBFSStates || perTemplateCount[cur.name] >= maxPerTemplateCalls {
				// Fail closed if an eval-capable template exceeds BFS bounds.
				return true
			}
			visited[key] = true
			perTemplateCount[cur.name]++
			def, defExists := siteDefs[cur.name]
			if def.freezeOverflow {
				return true
			}
			if len(unresolvedRawBodies) > 0 && (!defExists || def.maybeUnresolvedDefine) {
				if cur.inEval {
					for _, ub := range unresolvedRawBodies {
						if bodyOverridesTarget(ub, cur.args, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride, cur.fromValue, "") {
							return true
						}
					}
				} else if mayHitUnresEval {
					for _, ub := range unresolvedRawBodies {
						if !makeDefineBodyMayInvokeEval(ub) {
							continue
						}
						ud := collectUnresolvedBodyEvalDef(ub, &vt.steps)
						for _, eb := range ud.singleEvalBodies {
							substEB := substituteMakeCallArgs(eb, cur.args)
							if evalBodyOverrides(substEB, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride) {
								return true
							}
							ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &vt.steps)
							for _, neb := range ebNested {
								if evalBodyOverrides(neb, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride) {
									return true
								}
							}
							if ebDyn && anyDefineOverridesAt(siteDefs, site.branches, site.envs, siteOv, false, checkRecipeOverride) {
								return true
							}
							for _, ec := range ebCalls {
								queue = append(queue, makeTemplateCall{
									name:      ec.name,
									args:      ec.args,
									inEval:    true,
									fromValue: ec.fromValue,
									isPattern: ec.isPattern,
								})
							}
						}
						if ud.dynamic && anyDefineOverridesAt(siteDefs, site.branches, site.envs, siteOv, true, checkRecipeOverride) {
							return true
						}
						for _, sub := range ud.calls {
							if sub.fromValue {
								continue
							}
							resolvedArgs := make([]string, len(sub.args))
							for i, a := range sub.args {
								resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), cur.args)
							}
							queue = append(queue, makeTemplateCall{
								name:      sub.name,
								args:      resolvedArgs,
								inEval:    sub.inEval,
								fromValue: sub.fromValue,
								isPattern: sub.isPattern,
							})
						}
					}
				}
			}
			body := def.rawLines
			if !cur.fromValue && (!cur.inEval || len(body) == 0) {
				for _, eb := range def.singleEvalBodies {
					substEB := substituteMakeCallArgs(eb, cur.args)
					if evalBodyOverrides(substEB, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride) {
						return true
					}
					ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &vt.steps)
					for _, neb := range ebNested {
						if evalBodyOverrides(neb, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride) {
							return true
						}
					}
					if ebDyn && anyDefineOverridesAt(siteDefs, site.branches, site.envs, siteOv, false, checkRecipeOverride) {
						return true
					}
					for _, ec := range ebCalls {
						queue = append(queue, makeTemplateCall{
							name:      ec.name,
							args:      ec.args,
							inEval:    true,
							fromValue: ec.fromValue,
							isPattern: ec.isPattern,
						})
					}
				}
			}
			if cur.inEval {
				if !cur.fromValue {
					for _, eb := range def.doubleEvalBodies {
						substEB := substituteMakeCallArgs(strings.ReplaceAll(eb, "$$", "$"), cur.args)
						if evalBodyOverrides(substEB, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride) {
							return true
						}
						ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &vt.steps)
						for _, neb := range ebNested {
							if evalBodyOverrides(neb, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride) {
								return true
							}
						}
						if ebDyn && anyDefineOverridesAt(siteDefs, site.branches, site.envs, siteOv, false, checkRecipeOverride) {
							return true
						}
						for _, ec := range ebCalls {
							queue = append(queue, makeTemplateCall{
								name:      ec.name,
								args:      ec.args,
								inEval:    true,
								fromValue: ec.fromValue,
								isPattern: ec.isPattern,
							})
						}
					}
				}
				if bodyOverridesTarget(body, cur.args, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride, cur.fromValue, cur.name) {
					return true
				}
			}
			if def.dynamic {
				stillDynamic := len(body) == 0 || def.unresolvedDynamic
				for _, bLine := range body {
					trimmedB := stripUnescapedMakeComment(bLine)
					if trimmedB == "" {
						continue
					}
					substB := substituteMakeCallArgs(strings.ReplaceAll(trimmedB, "$$", "$"), cur.args)
					subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substB, cur.inEval, true, cur.inEval, site.envs, site.overflow, &vt.steps)
					for _, eb := range subEvalBodies {
						if evalBodyOverrides(eb, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride) {
							return true
						}
					}
					if subDyn {
						stillDynamic = true
					}
					for _, sc := range subCalls {
						queue = append(queue, makeTemplateCall{
							name:      sc.name,
							args:      sc.args,
							inEval:    cur.inEval || sc.inEval,
							fromValue: sc.fromValue,
							isPattern: sc.isPattern,
						})
					}
				}
				if stillDynamic && anyDefineOverridesAt(siteDefs, site.branches, site.envs, siteOv, !cur.inEval, checkRecipeOverride) {
					return true
				}
			}
			// If this call carries arguments (e.g. `apply = $(eval $(1))`
			// called as `$(call apply,$(FAST_TEST))`), substitute args into the
			// body and inspect any resulting `$(eval ...)` / nested calls.
			if !cur.inEval && len(cur.args) > 0 && len(body) > 0 {
				for _, bLine := range body {
					trimmedB := stripUnescapedMakeComment(bLine)
					if trimmedB == "" || (!cur.inEval && !strings.Contains(trimmedB, "eval") && !strings.Contains(trimmedB, "call")) {
						continue
					}
					substB := substituteMakeCallArgs(strings.ReplaceAll(trimmedB, "$$", "$"), cur.args)
					subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substB, cur.inEval, true, cur.inEval, site.envs, site.overflow, &vt.steps)
					for _, eb := range subEvalBodies {
						if evalBodyOverrides(eb, site.branches, site.envs, siteDefs, siteOv, checkRecipeOverride) {
							return true
						}
					}
					if subDyn && anyDefineOverridesAt(siteDefs, site.branches, site.envs, siteOv, !cur.inEval, checkRecipeOverride) {
						return true
					}
					for _, sc := range subCalls {
						queue = append(queue, makeTemplateCall{
							name:      sc.name,
							args:      sc.args,
							inEval:    cur.inEval || sc.inEval,
							fromValue: sc.fromValue,
							isPattern: sc.isPattern,
						})
					}
				}
			}
			if !cur.inEval || len(body) == 0 {
				for _, sub := range def.calls {
					resolvedArgs := make([]string, len(sub.args))
					for i, a := range sub.args {
						resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), cur.args)
					}
					queue = append(queue, makeTemplateCall{
						name:      sub.name,
						args:      resolvedArgs,
						inEval:    cur.inEval || sub.inEval,
						fromValue: sub.fromValue,
						isPattern: sub.isPattern,
					})
				}
			}
		}
	}
	return false
}

// makefileSetsGOFLAGSForTarget reports whether makefileText defines or exports
// GOFLAGS in a way that can affect target: globally, via a target-specific or
// pattern-specific assignment matching target, via a non-private
// target-/pattern-specific assignment on a target that transitively depends on
// target (including through expanded Make prerequisite variables such as
// `all: $(TEST_TARGET)` or `ci: $(SUITES)`), via an evaluated `define` template
// (top-level or recipe-time), or via a non-private assignment on a target whose
// prerequisite graph contains an unresolved `$(...)` or `.SECONDEXPANSION:`
// `$$(...)` expansion that could reach target. Unrelated target-specific
// assignments such as `lint: export GOFLAGS := -mod=readonly` return false.
func makefileSetsGOFLAGSForTarget(makefileText, target string) bool {
	sets, _ := makefileSetsGOFLAGSForTargetWithStats(makefileText, target)
	return sets
}

func makefileSetsGOFLAGSForTargetWithStats(makefileText, target string) (bool, int) {
	target = normalizeMakeTargetName(target)
	logicalLines := makefileLogicalNonRecipeLines(makefileText)

	// Pass 1: build reverse prerequisite edges (`prereq -> parents`) and forward
	// prerequisite edges (`parent -> prereqs`) while tracking consistent
	// per-branch Make variable environments at read time.
	t1 := newMakeVarTracker()
	parentsOf := map[string][]string{}
	childrenOf := map[string][]string{}
	hasUnresolvedPrereq := map[string]bool{}
	defineDepth := 0
	secondExpansionSeen := false
	oneShellSeen := false
	includeSeen := false
	addRulePrereqEdges := func(line string, envs []makeVarEnv, ov bool, steps *int) bool {
		rawTargets, rawPrereqs, ok := parseMakefileRulePrereqs(line)
		if !ok {
			return false
		}
		added := false
		// Expand targets and prerequisites together within each consistent
		// branch environment so correlated `ifeq`/`else` pairs (e.g.
		// `SUITE=unit, DEP=test` vs `SUITE=lint, DEP=lint`) never invent
		// cross-branch edges such as `ci-lint -> test`.
		for _, env := range envs {
			envSlice := []makeVarEnv{env}
			var envTargets []string
			for _, rawTgt := range rawTargets {
				cands, overflow := expandMakeTargetCandidatesInEnvs(rawTgt, envSlice, ov, steps)
				for _, c := range cands {
					if !slices.Contains(envTargets, c) {
						envTargets = append(envTargets, c)
					}
				}
				if strings.Contains(rawTgt, "$") {
					cliTgt := makeCommandLineOverridablePattern(rawTgt, env)
					for _, tok := range splitMakeWords(cliTgt) {
						if hasUnescapedMakeVarRef(tok) && !slices.Contains(envTargets, tok) {
							envTargets = append(envTargets, tok)
						}
					}
				}
				if overflow && !slices.Contains(envTargets, makeTargetOverflowSentinel) {
					envTargets = append(envTargets, makeTargetOverflowSentinel)
				}
			}
			if slices.Contains(rawTargets, ".SECONDEXPANSION") || slices.Contains(envTargets, ".SECONDEXPANSION") {
				if !secondExpansionSeen {
					added = true
				}
				secondExpansionSeen = true
			}
			if slices.Contains(rawTargets, ".ONESHELL") || slices.Contains(envTargets, ".ONESHELL") {
				if !oneShellSeen {
					added = true
				}
				oneShellSeen = true
			}
			var envPrereqs []string
			envHasUnresolvedPrereq := false
			for _, rawPr := range rawPrereqs {
				if secondExpansionSeen && hasSecondExpansionVarRef(rawPr) {
					envHasUnresolvedPrereq = true
				}
				if strings.Contains(rawPr, "$") {
					if cliPr := makeCommandLineOverridablePattern(rawPr, env); hasUnescapedMakeVarRef(cliPr) {
						envHasUnresolvedPrereq = true
						for _, tok := range splitMakeWords(cliPr) {
							if tok != "|" && hasUnescapedMakeVarRef(tok) && !slices.Contains(envPrereqs, tok) {
								envPrereqs = append(envPrereqs, tok)
							}
						}
					}
				}
				if steps != nil {
					*steps++
				}
				expPr, unresolvedPr, ovPr := expandMakeVarsChecked(rawPr, env, 0, false)
				if unresolvedPr || ovPr || (secondExpansionSeen && hasUnescapedMakeVarRef(expPr)) {
					envHasUnresolvedPrereq = true
				}
				for _, pr := range splitMakeWords(expPr) {
					if pr == "|" {
						continue
					}
					if !slices.Contains(envPrereqs, pr) {
						envPrereqs = append(envPrereqs, pr)
					}
				}
				if unresolvedPr {
					defPr, defU, _ := expandMakeVarsChecked(rawPr, env, 0, true)
					if !defU {
						for _, pr := range splitMakeWords(defPr) {
							if pr != "|" && !slices.Contains(envPrereqs, pr) {
								envPrereqs = append(envPrereqs, pr)
							}
						}
					}
				}
			}
			for _, tgt := range envTargets {
				if strings.HasPrefix(tgt, ".") {
					continue
				}
				if envHasUnresolvedPrereq {
					if !hasUnresolvedPrereq[tgt] {
						added = true
					}
					hasUnresolvedPrereq[tgt] = true
				}
				for _, pr := range envPrereqs {
					if !slices.Contains(parentsOf[pr], tgt) {
						parentsOf[pr] = append(parentsOf[pr], tgt)
						added = true
					}
					if !slices.Contains(childrenOf[tgt], pr) {
						childrenOf[tgt] = append(childrenOf[tgt], pr)
						added = true
					}
				}
			}
		}
		return added
	}
	for _, line := range logicalLines {
		trimmedLine := strings.TrimSpace(line)
		if defineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				defineDepth++
			} else if isMakeEndefLine(line) {
				defineDepth--
				if defineDepth == 0 {
					t1.endDefineBlock()
				}
			} else {
				t1.noteDefineBodyLine(line)
			}
			continue
		}
		if t1.handleCondLine(trimmedLine) {
			continue
		}
		if _, _, _, ok := t1.handleDefineHeader(line); ok {
			defineDepth = 1
			continue
		}
		if t1.handleUndefine(line) {
			continue
		}
		if t1.handleGlobalVarAssign(line) {
			continue
		}
		if !t1.inDeadBranch() && isMakeIncludeLine(stripUnescapedMakeComment(line)) {
			includeSeen = true
		}
		if t1.handleIncludeOrEvalSideEffects(line) {
			continue
		}
		addRulePrereqEdges(line, t1.envs, t1.overflow, &t1.steps)
	}

	skipsImplicitRules := makefileTargetsWithUnconditionalExplicitRecipe(makefileText, &t1.steps)
	for phonyTgt := range makefileUnconditionalPhonyTargets(logicalLines) {
		skipsImplicitRules[phonyTgt] = true
	}

	const maxCollectGraphNodes = 512
	collectGraph := func(seeds []string, adj map[string][]string, matchWildcards bool, forwardChildren bool) (map[string]bool, bool) {
		type graphNode struct {
			name      string
			usedRules []string
		}
		seen := make(map[string]bool, len(seeds))
		visitedRules := make(map[string][][]string, len(seeds))
		queue := make([]graphNode, 0, len(seeds))
		totalEnqueued := 0
		overflow := false
		isRuleSubset := func(sub, sup []string) bool {
			if len(sub) > len(sup) {
				return false
			}
			for _, r := range sub {
				if !slices.Contains(sup, r) {
					return false
				}
			}
			return true
		}
		enqueue := func(name string, usedRules []string) bool {
			for _, prev := range visitedRules[name] {
				if isRuleSubset(prev, usedRules) {
					return true
				}
			}
			if totalEnqueued >= maxCollectGraphNodes {
				overflow = true
				return false
			}
			totalEnqueued++
			seen[name] = true
			visitedRules[name] = append(visitedRules[name], usedRules)
			queue = append(queue, graphNode{name: name, usedRules: usedRules})
			return true
		}
		for _, s := range seeds {
			if !enqueue(s, nil) {
				return seen, true
			}
		}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, nxt := range adj[cur.name] {
				if !enqueue(nxt, cur.usedRules) {
					return seen, true
				}
			}
			if matchWildcards && cur.name != makeTargetOverflowSentinel {
				curWild := strings.Contains(cur.name, "$") || strings.Contains(cur.name, "%")
				curPct := strings.Contains(cur.name, "%")
				for k, nxts := range adj {
					if k == cur.name || k == makeTargetOverflowSentinel {
						continue
					}
					kPct := strings.Contains(k, "%")
					if !curWild && !strings.Contains(k, "$") && !kPct {
						continue
					}
					if forwardChildren {
						// Forward prerequisite walk (`childrenOf`):
						// (a) A CLI-overridable `$`-bearing prerequisite (e.g.
						// `$(SETUP_TARGET)` or `setup-$(ENV)`) can bind any
						// matching target `k` and pull in its prerequisites `nxts`.
						if strings.Contains(cur.name, "$") {
							if makeTargetsCanMatch(cur.name, k) {
								if !enqueue(k, cur.usedRules) {
									return seen, true
								}
								for _, nxt := range nxts {
									if !enqueue(nxt, cur.usedRules) {
										return seen, true
									}
								}
							}
							continue
						}
						// (b) A `%` pattern prerequisite (`init-%` reached from
						// `setup-$(ENV)` -> `setup-%` -> `init-%`) can bind any
						// matching concrete target `k` (`init-foo`) and pull in
						// its explicit prerequisites (`leaf`), even when `k` has
						// an explicit recipe or `.PHONY` declaration.
						if curPct {
							if !kPct && !strings.Contains(k, "$") && makeTargetOrPatternMatches(cur.name, k) {
								if !enqueue(k, cur.usedRules) {
									return seen, true
								}
								for _, nxt := range nxts {
									if !enqueue(nxt, cur.usedRules) {
										return seen, true
									}
								}
							}
							continue
						}
						// (c) A concrete target `cur` (`setup-ci`) without an
						// explicit recipe or `.PHONY` declaration can match an
						// implicit pattern rule `k` (`setup-%`) and pull in its
						// prerequisites (`init-%` -> `init-ci`). Per GNU Make
						// §10.4, do not reuse the same implicit pattern rule
						// twice in one chain.
						if kPct && !skipsImplicitRules[cur.name] {
							stem, ok := extractMakePatternStem(k, cur.name)
							if !ok {
								continue
							}
							for _, nxt := range nxts {
								ruleKey := k + "\x00" + nxt
								if slices.Contains(cur.usedRules, ruleKey) {
									continue
								}
								targetNode := nxt
								if inst, ok := instantiateMakePatternStem(nxt, stem); ok {
									targetNode = inst
								}
								nextUsed := append(slices.Clone(cur.usedRules), ruleKey)
								if !enqueue(targetNode, nextUsed) {
									return seen, true
								}
							}
						}
						// (d) A `$`-bearing target rule `k` (e.g. `$(TGT): prep`)
						// whose pattern can bind concrete target `cur` pulls in its
						// prerequisites `nxts`.
						if strings.Contains(k, "$") && makeTargetsCanMatch(k, cur.name) {
							if !enqueue(k, cur.usedRules) {
								return seen, true
							}
							for _, nxt := range nxts {
								if !enqueue(nxt, cur.usedRules) {
									return seen, true
								}
							}
						}
						continue
					}
					// Per GNU Make §4.6 and §10.5, a concrete target that is
					// unconditionally `.PHONY` or has an unconditional explicit
					// recipe does not trigger implicit `%` pattern-rule search.
					// Direction 1: `cur` is a pattern ancestor (`ci-%`) and `k`
					// is a concrete target (`ci-smoke`) depended on by `nxts`.
					if curPct && !kPct && !strings.Contains(k, "$") && skipsImplicitRules[k] {
						continue
					}
					// Direction 2: `cur` is a concrete prerequisite (`step-smoke`)
					// matching a pattern prerequisite `k` (`step-%` in `ci-%: step-%`).
					// Whether the implicit rule applies depends on the instantiated
					// parent (`ci-smoke`), NOT on whether `step-smoke` is `.PHONY`.
					// Per GNU Make §10.4, an implicit pattern rule cannot be
					// applied twice in the same chain (prevents `%.gz: %` loops).
					if kPct && !curPct && !strings.Contains(cur.name, "$") {
						stem, ok := extractMakePatternStem(k, cur.name)
						if !ok {
							continue
						}
						for _, nxt := range nxts {
							ruleKey := nxt + "\x00" + k
							if slices.Contains(cur.usedRules, ruleKey) {
								continue
							}
							targetNode := nxt
							if inst, ok := instantiateMakePatternStem(nxt, stem); ok {
								if !strings.Contains(inst, "$") && skipsImplicitRules[inst] {
									continue
								}
								targetNode = inst
							}
							nextUsed := append(slices.Clone(cur.usedRules), ruleKey)
							if !enqueue(targetNode, nextUsed) {
								return seen, true
							}
						}
						continue
					}
					if makeTargetsCanMatch(cur.name, k) {
						for _, nxt := range nxts {
							if !enqueue(nxt, cur.usedRules) {
								return seen, true
							}
						}
					}
				}
			}
		}
		return seen, overflow
	}
	var (
		ancestors                 map[string]bool
		targetsReachingUnresolved map[string]bool
		reachableRecipeTargets    map[string]bool
	)
	rebuildGraphs := func() bool {
		var ancOverflow, unresOverflow, reachOverflow bool
		ancestors, ancOverflow = collectGraph([]string{target}, parentsOf, true, false)
		if ancOverflow {
			return true
		}
		unresolvedSeeds := make([]string, 0, len(hasUnresolvedPrereq))
		for tgt := range hasUnresolvedPrereq {
			unresolvedSeeds = append(unresolvedSeeds, tgt)
		}
		targetsReachingUnresolved, unresOverflow = collectGraph(unresolvedSeeds, parentsOf, true, false)
		if unresOverflow {
			return true
		}
		ancestorList := make([]string, 0, len(ancestors))
		for anc := range ancestors {
			if anc != makeTargetOverflowSentinel {
				ancestorList = append(ancestorList, anc)
			}
		}
		reachableRecipeTargets, reachOverflow = collectGraph(ancestorList, childrenOf, true, true)
		return reachOverflow
	}
	if rebuildGraphs() {
		return true, t1.steps
	}

	t2 := newMakeVarTracker()
	totalSteps := func() int { return t1.steps + t2.steps }

	lineSetsGOFLAGSForTarget := func(trimmed string, lineEnvs []makeVarEnv, lineOv bool, fallbackEnvs []makeVarEnv, fallbackOv bool) bool {
		if isMakeGOFLAGSAssignment(trimmed) {
			return true
		}
		// Target-specific or pattern-specific variable assignment
		// (e.g. `test: override export GOFLAGS = -run=^$`, `%: GOFLAGS = ...`,
		// `all: GOFLAGS += ...`, `ci-$(SUITE): GOFLAGS = ...`).
		colonIdx := findUnescapedMakeColon(trimmed)
		if colonIdx > 0 && !containsUnescapedCharOutsideMakeVars(trimmed[:colonIdx], '=') {
			rhs := strings.TrimLeft(trimmed[colonIdx+1:], ": \t")
			if isMakeGOFLAGSAssignment(rhs) {
				isPrivate := makeVarHasPrivateModifier(rhs)
				if !isPrivate && ancestors[makeTargetOverflowSentinel] {
					return true
				}
				for _, rawPat := range splitMakeWords(trimmed[:colonIdx]) {
					pats, overflow := expandMakeTargetCandidatesInEnvs(rawPat, lineEnvs, lineOv, &t2.steps)
					if overflow {
						return true
					}
					if fallbackEnvs != nil {
						fbPats, fbOverflow := expandMakeTargetCandidatesInEnvs(rawPat, fallbackEnvs, fallbackOv, &t2.steps)
						if fbOverflow {
							return true
						}
						for _, p := range fbPats {
							if !slices.Contains(pats, p) {
								pats = append(pats, p)
							}
						}
					}
					for _, pat := range pats {
						if makeTargetOrPatternMatches(pat, target) {
							return true
						}
						if !isPrivate {
							patConcrete := !strings.Contains(pat, "%") && !strings.Contains(pat, "$")
							for anc := range ancestors {
								if anc == makeTargetOverflowSentinel {
									continue
								}
								if patConcrete && strings.Contains(anc, "%") && skipsImplicitRules[pat] {
									continue
								}
								if makeTargetsCanMatch(pat, anc) {
									return true
								}
							}
							for uTgt := range targetsReachingUnresolved {
								if uTgt == makeTargetOverflowSentinel {
									continue
								}
								if patConcrete && strings.Contains(uTgt, "%") && skipsImplicitRules[pat] {
									continue
								}
								if makeTargetsCanMatch(pat, uTgt) {
									return true
								}
							}
						}
					}
					// Non-`override` variables (`:=`, `=`, `?=`) can be
					// overridden from the `make VAR=...` command line (e.g.
					// `SUITE := smoke` + `make SUITE=test integration-test`),
					// so verify whether the overridable pattern can bind target
					// or any ancestor.
					if strings.Contains(rawPat, "$") {
						for _, env := range lineEnvs {
							cliPat := makeCommandLineOverridablePattern(rawPat, env)
							if !strings.Contains(cliPat, "$") {
								continue
							}
							if makeUnresolvedTargetCanMatch(cliPat, target) {
								return true
							}
							if !isPrivate {
								for anc := range ancestors {
									if anc != makeTargetOverflowSentinel && makeTargetsCanMatch(cliPat, anc) {
										return true
									}
								}
								for uTgt := range targetsReachingUnresolved {
									if uTgt != makeTargetOverflowSentinel && makeTargetsCanMatch(cliPat, uTgt) {
										return true
									}
								}
							}
						}
					}
				}
			}
		}
		return false
	}

	// Pass 2: track consistent branch environments at read time while recording
	// `define` bodies, global wrapper variable references, and top-level +
	// recipe-time `$(eval ...)` / `$(call ...)` / immediate-assignment / direct
	// `define` recipe refs with accurate GNU Make flavor evaluation timing.
	type makeEvalSite struct {
		calls            []makeTemplateCall
		evalBodies       []string
		dynamic          bool
		dynamicInEval    bool
		envs             []makeVarEnv
		overflow         bool
		checkShellExport bool
		defsSnapshot     map[string]makeTemplateDef
		branches         []evalBranchSnapshot
		branchesOverflow bool
	}
	templateDefs := map[string]makeTemplateDef{}
	var defCondStack makeTemplateDefCondStack
	trackTopBT := strings.Contains(makefileText, "define") || strings.Contains(makefileText, "eval") || strings.Contains(makefileText, "call") || strings.Contains(makefileText, "!=")
	topBT := newEvalBranchTracker(nil, nil, false)
	topBTSnap := func() ([]evalBranchSnapshot, bool) {
		if !trackTopBT || topBT.overflow {
			return nil, trackTopBT && topBT.overflow
		}
		return cloneEvalBranchSnapshots(topBT.branches), false
	}
	isDefineTemplate := map[string]bool{}
	var unresolvedDefineLines []string
	var unresolvedDefineBodies [][]string
	var evalSites []makeEvalSite
	type topLevelTargetGOFLAGSLine struct {
		trimmed  string
		envs     []makeVarEnv
		overflow bool
	}
	var topLevelTargetGOFLAGSLines []topLevelTargetGOFLAGSLine
	pass2DefineDepth := 0
	var currentDefineNames []string
	currentDefineRawName := ""
	currentDefineUnresolved := false
	currentDefineImmediate := false
	currentDefineMixedAppend := map[string]bool(nil)
	currentDefineOverride := false
	currentDefineOp := "="
	var currentDefineSkipQmark map[string]bool
	var currentDefineLines []string

	recordEvalSite := func(calls []makeTemplateCall, evalBodies []string, dyn, dynInEval bool, envs []makeVarEnv, ov bool, checkShellExport bool, snapshot map[string]makeTemplateDef, branches []evalBranchSnapshot, branchesOv bool) {
		if len(calls) == 0 && len(evalBodies) == 0 && !dyn {
			return
		}
		evalSites = append(evalSites, makeEvalSite{
			calls:            slices.Clone(calls),
			evalBodies:       slices.Clone(evalBodies),
			dynamic:          dyn,
			dynamicInEval:    dynInEval,
			envs:             cloneMakeVarEnvs(envs),
			overflow:         ov,
			checkShellExport: checkShellExport,
			defsSnapshot:     snapshot,
			branches:         branches,
			branchesOverflow: branchesOv,
		})
	}

	pass2Lines := makefileJoinNonRecipeContinuations(makefileText)
	pass2RuleState := newMakeRuleStateTracker()
	pass2InRecipeCont := false
	for _, line := range pass2Lines {
		trimmed := stripUnescapedMakeComment(line)
		if pass2DefineDepth > 0 {
			if _, _, ok := parseMakeDefineHeader(line); ok {
				pass2DefineDepth++
				continue
			}
			if isMakeEndefLine(line) {
				pass2DefineDepth--
				if pass2DefineDepth == 0 {
					if currentDefineImmediate {
						snap := cloneMakeTemplateDefs(templateDefs)
						branchSnap, branchOv := topBTSnap()
						for _, defLine := range currentDefineLines {
							trimmedDef := stripUnescapedMakeComment(defLine)
							if trimmedDef == "" {
								continue
							}
							called, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmedDef, false, true, false, t2.envs, t2.overflow, &t2.steps)
							recordEvalSite(called, evalBodies, dyn, false, t2.envs, t2.overflow, false, snap, branchSnap, branchOv)
						}
						frozen := freezeImmediateTemplateDef(currentDefineLines, snap, t2.envs, t2.overflow, &t2.steps)
						if currentDefineOp == "!=" && makeShellBangLinesMayEmitEval(currentDefineLines) {
							frozen.freezeOverflow = true
							if t2.hasDirectEval == nil {
								t2.hasDirectEval = map[string]bool{}
							}
							for _, name := range currentDefineNames {
								t2.hasDirectEval[name] = true
							}
						}
						for _, name := range currentDefineNames {
							prev := templateDefs[name]
							if prev.override && !currentDefineOverride {
								continue
							}
							if currentDefineOp != "+=" && currentDefineOp != "?=" && (!prev.partialOverride || currentDefineOverride) {
								frozenCopy := frozen
								frozenCopy.override = prev.override || currentDefineOverride
								frozenCopy.partialOverride = false
								templateDefs[name] = frozenCopy
							} else {
								mergeMakeTemplateDef(&prev, frozen)
								if currentDefineOp == "+=" && currentDefineMixedAppend[name] {
									for _, defLine := range currentDefineLines {
										collectTemplateDefLine(&prev, defLine, true, &t2.steps)
									}
								}
								if currentDefineOverride {
									prev.override = true
									prev.partialOverride = false
								}
								templateDefs[name] = prev
							}
						}
					} else if !currentDefineUnresolved {
						for _, name := range currentDefineNames {
							prev := templateDefs[name]
							if prev.override && !currentDefineOverride {
								continue
							}
							if currentDefineOp == "?=" && currentDefineSkipQmark[name] {
								continue
							}
							if currentDefineOp != "+=" && currentDefineOp != "?=" && (!prev.partialOverride || currentDefineOverride) {
								prev = makeTemplateDef{override: prev.override || currentDefineOverride}
							} else if currentDefineOverride {
								prev.override = true
								prev.partialOverride = false
							}
							for _, defLine := range currentDefineLines {
								collectTemplateDefLine(&prev, defLine, true, &t2.steps)
							}
							templateDefs[name] = prev
						}
					}
					if currentDefineUnresolved {
						if len(currentDefineLines) > 0 {
							unresolvedDefineBodies = append(unresolvedDefineBodies, slices.Clone(currentDefineLines))
						}
						if makeDefineBodyMayInvokeEval(currentDefineLines) {
							if t2.hasDirectEval == nil {
								t2.hasDirectEval = map[string]bool{}
							}
							t2.hasDirectEval["*"] = true
						}
						if currentDefineOp != "?=" {
							for k, d := range templateDefs {
								if currentDefineOverride || !d.override {
									d.maybeUnresolvedDefine = true
									templateDefs[k] = d
								}
							}
						}
					}
					if trackTopBT && !topBT.overflow {
						topBT.applyDefineBlock(currentDefineRawName, currentDefineOp, currentDefineOverride, currentDefineLines)
					}
					currentDefineNames = nil
					currentDefineRawName = ""
					currentDefineUnresolved = false
					currentDefineImmediate = false
					currentDefineMixedAppend = nil
					currentDefineOverride = false
					currentDefineOp = "="
					currentDefineSkipQmark = nil
					currentDefineLines = nil
				}
				continue
			}
			// Preserve blank physical lines inside define bodies so a trailing
			// `\` on a recipe line terminates continuation on the blank line
			// rather than swallowing the following top-level assignment.
			currentDefineLines = append(currentDefineLines, line)
			if currentDefineUnresolved {
				if trimmed != "" && lineSetsGOFLAGSForTarget(trimmed, t2.envs, t2.overflow, t1.envs, t1.overflow) {
					return true, totalSteps()
				}
				unresolvedDefineLines = append(unresolvedDefineLines, line)
			}
			continue
		}
		if pass2InRecipeCont {
			pass2InRecipeCont = endsWithUnescapedBackslash(strings.TrimPrefix(line, "\t"))
			continue
		}
		if strings.HasPrefix(line, "\t") && pass2RuleState.canBeInRule && (!pass2RuleState.canBeNonRecipe || !isTabLineMakeNonRecipeSyntax(line)) {
			pass2InRecipeCont = endsWithUnescapedBackslash(line[1:])
			continue
		}
		effectiveLine := line
		if strings.HasPrefix(effectiveLine, "\t") {
			effectiveLine = strings.TrimLeft(effectiveLine, "\t")
		}
		trimmed = stripUnescapedMakeComment(effectiveLine)
		if trimmed == "" {
			continue
		}
		if t2.handleCondLine(strings.TrimSpace(effectiveLine)) {
			defCondStack.handleCondLine(strings.TrimSpace(effectiveLine), &templateDefs)
			pass2RuleState.syncCondFromVarTracker(strings.TrimSpace(effectiveLine), t2)
			if trackTopBT && !topBT.overflow {
				_, _, _ = topBT.handleCondLineForRawLine(effectiveLine, nil, true, topBT.overflow)
			}
			called, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmed, false, true, false, t2.envs, t2.overflow, &t2.steps)
			branchSnap, branchOv := topBTSnap()
			recordEvalSite(called, evalBodies, dyn, false, t2.envs, t2.overflow, false, cloneMakeTemplateDefs(templateDefs), branchSnap, branchOv)
			continue
		}
		var preDefineSkipQmark map[string]bool
		if defNamePre, defOpPre, _, okPre := parseMakeDefineHeaderWithOp(effectiveLine); okPre && defOpPre == "?=" {
			preCands, preOv := expandMakeTargetCandidatesInEnvs(defNamePre, t2.envs, t2.overflow, &t2.steps)
			preDefineSkipQmark = map[string]bool{}
			for _, cand := range preCands {
				if !strings.Contains(cand, "$") {
					preDefineSkipQmark[cand] = !t2.overflow && !preOv && makeVarAlwaysDefined(t2.envs, cand)
				}
			}
		}
		if defName, defOp, cands, overflow, ok := t2.handleDefineHeaderWithOp(effectiveLine); ok {
			_, _, defIsOverride, _ := parseMakeDefineHeaderWithOp(effectiveLine)
			pass2RuleState.exitRule()
			if isMakeGOFLAGSAssignment(trimmed) || overflow {
				return true, totalSteps()
			}
			if strings.Contains(defName, "$") {
				lhsCalls, lhsEvals, lhsDyn := scanMakeTemplateInvocationsEx(defName, false, true, false, t2.envs, t2.overflow, &t2.steps)
				branchSnap, branchOv := topBTSnap()
				recordEvalSite(lhsCalls, lhsEvals, lhsDyn, false, t2.envs, t2.overflow, false, cloneMakeTemplateDefs(templateDefs), branchSnap, branchOv)
			}
			var concreteNames []string
			immediate := false
			var mixedAppend map[string]bool
			for _, cand := range cands {
				if cand == "GOFLAGS" {
					return true, totalSteps()
				}
				if !strings.Contains(cand, "$") && !slices.Contains(concreteNames, cand) {
					concreteNames = append(concreteNames, cand)
					isDefineTemplate[cand] = true
					if isMakeImmediateAssignOp(defOp, t2.envs, cand) {
						immediate = true
						if defOp == "+=" && makeVarCanBeRecursive(t2.envs, cand) {
							if mixedAppend == nil {
								mixedAppend = map[string]bool{}
							}
							mixedAppend[cand] = true
						}
					}
				}
			}
			if len(concreteNames) == 0 && (defOp == ":=" || defOp == "::=" || defOp == ":::=" || defOp == "!=") {
				immediate = true
			}
			pass2DefineDepth = 1
			currentDefineNames = concreteNames
			currentDefineRawName = defName
			currentDefineUnresolved = len(concreteNames) == 0
			currentDefineImmediate = immediate
			currentDefineMixedAppend = mixedAppend
			currentDefineOverride = defIsOverride
			currentDefineOp = defOp
			currentDefineSkipQmark = preDefineSkipQmark
			currentDefineLines = nil
			continue
		}
		if undefName, undefIsOverride, ok := parseMakeUndefine(effectiveLine); ok {
			pass2RuleState.exitRule()
			cands, _ := expandMakeTargetCandidatesInEnvs(undefName, t2.envs, t2.overflow, &t2.steps)
			for _, cand := range cands {
				if prev, exists := templateDefs[cand]; exists {
					if undefIsOverride {
						delete(templateDefs, cand)
					} else if !prev.override && !prev.partialOverride {
						delete(templateDefs, cand)
					}
				}
			}
			t2.handleUndefine(effectiveLine)
			if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
				topBT.applyVarMutation([]string{effectiveLine})
			}
			continue
		}
		if lineSetsGOFLAGSForTarget(trimmed, t2.envs, t2.overflow, nil, false) {
			return true, totalSteps()
		}
		if colonIdx := findUnescapedMakeColon(trimmed); colonIdx > 0 && !containsUnescapedCharOutsideMakeVars(trimmed[:colonIdx], '=') {
			rhs := strings.TrimLeft(trimmed[colonIdx+1:], ": \t")
			if isMakeGOFLAGSAssignment(rhs) {
				topLevelTargetGOFLAGSLines = append(topLevelTargetGOFLAGSLines, topLevelTargetGOFLAGSLine{
					trimmed:  trimmed,
					envs:     cloneMakeVarEnvs(t2.envs),
					overflow: t2.overflow,
				})
			}
		}
		varName, varOp, varVal, varIsOverride, isAssign := parseMakeGlobalVarAssign(effectiveLine)
		_, _, inlineRecipe, hasInlineRecipe, _, _, isRuleHeader := parseMakefileTargetHeaderWithState(effectiveLine)
		if isAssign {
			pass2RuleState.exitRule()
			prevDef := templateDefs[varName]
			if prevDef.override && !varIsOverride {
				t2.handleGlobalVarAssign(effectiveLine)
				if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
					topBT.applyVarMutation([]string{effectiveLine})
				}
				continue
			}
			// Per GNU Make §6.5, `?=` is a complete no-op when the variable is
			// already unconditionally defined on the current branch.
			if varOp == "?=" && !t2.overflow && makeVarAlwaysDefined(t2.envs, varName) {
				t2.handleGlobalVarAssign(effectiveLine)
				if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
					topBT.applyVarMutation([]string{effectiveLine})
				}
				continue
			}
			immediate := isMakeImmediateAssignOp(varOp, t2.envs, varName)
			mixedRecursiveAppend := immediate && varOp == "+=" && makeVarCanBeRecursive(t2.envs, varName)
			snap := cloneMakeTemplateDefs(templateDefs)
			var immCalls []makeTemplateCall
			var immDyn bool
			if immediate && varVal != "" {
				var evalBodies []string
				immCalls, evalBodies, immDyn = scanMakeTemplateInvocationsEx(varVal, false, true, false, t2.envs, t2.overflow, &t2.steps)
				branchSnap, branchOv := topBTSnap()
				recordEvalSite(immCalls, evalBodies, immDyn, false, t2.envs, t2.overflow, false, snap, branchSnap, branchOv)
			}
			canReplace := varOp != "+=" && varOp != "?=" && (!prevDef.partialOverride || varIsOverride)
			if canReplace {
				delete(templateDefs, varName)
			}
			if varVal != "" {
				// Record template references held in global wrapper variables
				// (e.g. `WRAPPER = $(PROD_FLAGS)`, `WRAPPER := $(value PROD_FLAGS)`,
				// `apply = $(eval $(1))`, or `enable_fast = $(eval GOFLAGS := -short)`),
				// freezing expanded lines on immediate assignments (`:=`/`::=`/
				// `:::=`/simple `+=`) so later redefinitions cannot erase them.
				if immediate {
					frozen := freezeImmediateTemplateDef([]string{varVal}, snap, t2.envs, t2.overflow, &t2.steps)
					if varOp == "!=" && makeShellBangRHSMayEmitEval(varVal) {
						frozen.freezeOverflow = true
					}
					if canReplace {
						frozen.override = prevDef.override || varIsOverride
						frozen.partialOverride = false
						templateDefs[varName] = frozen
					} else {
						def := templateDefs[varName]
						if varOp == "+=" && len(def.rawLines) > 0 && len(frozen.rawLines) > 0 {
							nextLines := slices.Clone(def.rawLines)
							last := len(nextLines) - 1
							nextLines[last] = joinMakeSpace(nextLines[last], frozen.rawLines[0])
							if len(frozen.rawLines) > 1 {
								nextLines = append(nextLines, frozen.rawLines[1:]...)
							}
							def.rawLines = nextLines
							frozenMeta := frozen
							frozenMeta.rawLines = nil
							mergeMakeTemplateDef(&def, frozenMeta)
						} else {
							mergeMakeTemplateDef(&def, frozen)
						}
						if mixedRecursiveAppend {
							collectTemplateDefLine(&def, varVal, true, &t2.steps)
						}
						if varIsOverride {
							def.override = true
							def.partialOverride = false
						}
						templateDefs[varName] = def
					}
				} else {
					def := templateDefs[varName]
					if varIsOverride {
						def.override = true
						def.partialOverride = false
					} else {
						def.override = def.override || prevDef.override
					}
					collectTemplateDefLine(&def, varVal, true, &t2.steps)
					templateDefs[varName] = def
				}
			} else if varIsOverride {
				templateDefs[varName] = makeTemplateDef{override: true}
			}
			t2.handleGlobalVarAssign(effectiveLine)
			if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
				topBT.applyVarMutation([]string{effectiveLine})
				topBT.handleIncludeOrEvalSideEffects(effectiveLine)
			}
			if immediate && (len(immCalls) > 0 || immDyn) {
				if immDyn {
					t2.invalidateAllVars()
					if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
						topBT.invalidateAllVars()
					}
				} else {
					visited := map[string]bool{}
					q := slices.Clone(immCalls)
					for len(q) > 0 {
						c := q[0]
						q = q[1:]
						if c.fromValue {
							continue
						}
						if c.isPattern {
							t2.invalidateAllVars()
							if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
								topBT.invalidateAllVars()
							}
							break
						}
						if visited[c.name] {
							continue
						}
						visited[c.name] = true
						def, ok := snap[c.name]
						if !ok {
							if t2.hasDirectEval["*"] && !makeVarAlwaysResolved(t2.envs, c.name) {
								t2.invalidateAllVars()
								if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
									topBT.invalidateAllVars()
								}
								break
							}
							continue
						}
						if def.unresolvedDynamic || def.freezeOverflow || (def.maybeUnresolvedDefine && t2.hasDirectEval["*"]) {
							t2.invalidateAllVars()
							if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
								topBT.invalidateAllVars()
							}
							break
						}
						if def.dynamic {
							subCalls, subEvals, stillDyn := resolveTopLevelDynamicTemplateDef(def, c.args, t2.envs, t2.overflow, &t2.steps)
							if stillDyn {
								t2.invalidateAllVars()
								if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
									topBT.invalidateAllVars()
								}
								break
							}
							for _, eb := range subEvals {
								t2.applyEvalSideEffectsFromText("$(eval " + eb + ")")
								if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
									topBT.handleIncludeOrEvalSideEffects("$(eval " + eb + ")")
								}
							}
							q = append(q, subCalls...)
							continue
						}
						for _, eb := range def.singleEvalBodies {
							t2.applyEvalSideEffectsFromText("$(eval " + eb + ")")
							if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
								topBT.handleIncludeOrEvalSideEffects("$(eval " + eb + ")")
							}
						}
						for _, sub := range def.calls {
							if !sub.fromValue {
								q = append(q, sub)
							}
						}
					}
				}
			}
			continue
		}
		if !t2.inDeadBranch() && isMakeIncludeLine(trimmed) {
			includeSeen = true
			t2.invalidateAllVars()
			if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
				topBT.invalidateAllVars()
			}
			pass2RuleState.exitRule()
			continue
		}
		// Standalone top-level `$(call set_short,test)` or `$(TEST_FLAGS)`
		// without `$(eval)` expands directly into Makefile syntax.
		isStandaloneTopLevel := !isRuleHeader && !isMakeTopLevelDirective(trimmed)
		called, evalBodies, dyn := scanMakeTemplateInvocationsEx(trimmed, false, true, isStandaloneTopLevel, t2.envs, t2.overflow, &t2.steps)
		branchSnap, branchOv := topBTSnap()
		recordEvalSite(called, evalBodies, dyn, isStandaloneTopLevel, t2.envs, t2.overflow, false, cloneMakeTemplateDefs(templateDefs), branchSnap, branchOv)
		t2.handleIncludeOrEvalSideEffects(effectiveLine)
		if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
			topBT.handleIncludeOrEvalSideEffects(effectiveLine)
		}
		if dyn {
			t2.invalidateAllVars()
			if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
				topBT.invalidateAllVars()
			}
		} else if len(called) > 0 {
			visited := map[string]bool{}
			q := slices.Clone(called)
			for len(q) > 0 {
				c := q[0]
				q = q[1:]
				if c.fromValue {
					continue
				}
				if c.isPattern {
					t2.invalidateAllVars()
					if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
						topBT.invalidateAllVars()
					}
					break
				}
				if visited[c.name] {
					continue
				}
				visited[c.name] = true
				def, ok := templateDefs[c.name]
				if !ok {
					if t2.hasDirectEval["*"] && !makeVarAlwaysResolved(t2.envs, c.name) {
						t2.invalidateAllVars()
						if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
							topBT.invalidateAllVars()
						}
						break
					}
					continue
				}
				if def.unresolvedDynamic || def.freezeOverflow || (def.maybeUnresolvedDefine && t2.hasDirectEval["*"]) {
					t2.invalidateAllVars()
					if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
						topBT.invalidateAllVars()
					}
					break
				}
				if def.dynamic {
					subCalls, subEvals, stillDyn := resolveTopLevelDynamicTemplateDef(def, c.args, t2.envs, t2.overflow, &t2.steps)
					if stillDyn {
						t2.invalidateAllVars()
						if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
							topBT.invalidateAllVars()
						}
						break
					}
					for _, eb := range subEvals {
						t2.applyEvalSideEffectsFromText("$(eval " + eb + ")")
						if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
							topBT.handleIncludeOrEvalSideEffects("$(eval " + eb + ")")
						}
					}
					q = append(q, subCalls...)
					continue
				}
				for _, eb := range def.singleEvalBodies {
					t2.applyEvalSideEffectsFromText("$(eval " + eb + ")")
					if trackTopBT && !topBT.overflow && !topBT.inDeadBranch() {
						topBT.handleIncludeOrEvalSideEffects("$(eval " + eb + ")")
					}
				}
				for _, sub := range def.calls {
					if !sub.fromValue {
						q = append(q, sub)
					}
				}
			}
		}
		if isRuleHeader {
			pass2RuleState.enterRule()
		} else {
			pass2RuleState.exitRule()
		}
		if isRuleHeader && hasInlineRecipe {
			pass2InRecipeCont = endsWithUnescapedBackslash(inlineRecipe)
		}
	}
	t2.steps += topBT.steps
	finalBranches, finalBranchesOv := topBTSnap()

	finalTemplateCanReachEval := computeTemplatesReachingEval(templateDefs)

	// Extract rule prerequisite edges emitted by evaluated templates and
	// `$(eval ...)` bodies (while continuing to ignore unused `define` blocks)
	// so rules such as `define QUICK\nci-quick: export GOFLAGS := -short\n
	// ci-quick: test\nendef\n$(eval $(QUICK))` contribute to the prerequisite
	// graph before target-specific GOFLAGS and recipe reachability checks run.
	collectEvaluatedPrereqEdges := func(sites []makeEvalSite) bool {
		edgesAdded := false
		markDepthOverflow := func() {
			if !slices.Contains(parentsOf[target], makeTargetOverflowSentinel) {
				parentsOf[target] = append(parentsOf[target], makeTargetOverflowSentinel)
				edgesAdded = true
			}
		}
		var addLinesWithDepth func(lines []string, callArgs []string, doPrePass bool, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, depth int)
		var addEvalBodyWithDepth func(eb string, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, depth int)
		var addAllDefsWithDepth func(defs map[string]makeTemplateDef, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteOv bool, onlyEvalCapable bool, depth int)
		addLinesWithDepth = func(lines []string, callArgs []string, doPrePass bool, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, depth int) {
			if len(lines) == 0 {
				return
			}
			if depth > 8 {
				markDepthOverflow()
				return
			}
			bt := newEvalBranchTrackerFromBranches(siteBranches, siteEnvs, siteDefs, siteOv)
			if doPrePass {
				bt.bindEntryPreState()
				eagerLines := joinMakeDefineBackslashContinuations(lines)
				for brIdx := range bt.branches {
					for _, rawBodyLine := range eagerLines {
						if !strings.Contains(rawBodyLine, "$") {
							continue
						}
						const maxPass1LineFixpointIters = 8
						converged := false
						addPass1Edges := func(snap evalBranchSnapshot, buckets []pass1CallBucket, eEvals []string, eDyn bool) {
							snapBranches := []evalBranchSnapshot{snap}
							snapEnvs := []makeVarEnv{snap.env}
							for _, neb := range eEvals {
								addEvalBodyWithDepth(neb, snapBranches, snapEnvs, siteDefs, bt.overflow, depth+1)
							}
							anyEval := snap.hasUnresolvedEvalDefine
							if !anyEval {
								for _, d := range snap.defs {
									if len(d.singleEvalBodies) > 0 || d.freezeOverflow {
										anyEval = true
										break
									}
								}
							}
							if eDyn && anyEval {
								addAllDefsWithDepth(siteDefs, snapBranches, snapEnvs, bt.overflow, true, depth+1)
							}
							if (len(snap.defs) > 0 || snap.hasUnresolvedEvalDefine || snap.hasUnresolvedDefine) && len(buckets) > 0 {
								for _, bkt := range buckets {
									visited := map[string]bool{}
									q := make([]makeTemplateCall, 0, len(bkt.calls)+len(bkt.refs))
									for _, ec := range bkt.calls {
										if bkt.activeInEval {
											ec.inEval = true
										}
										q = append(q, ec)
									}
									for _, ref := range bkt.refs {
										q = append(q, makeTemplateCall{name: ref, inEval: bkt.activeInEval})
									}
									handleUnresBodyEval := func(ub []string, c makeTemplateCall) {
										ud := collectUnresolvedBodyEvalDef(ub, &t2.steps)
										for _, eb := range ud.singleEvalBodies {
											substEB := substituteMakeCallArgs(eb, c.args)
											addEvalBodyWithDepth(substEB, snapBranches, snapEnvs, siteDefs, bt.overflow, depth+1)
											ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, snapEnvs, bt.overflow, &t2.steps)
											for _, neb := range ebNested {
												addEvalBodyWithDepth(neb, snapBranches, snapEnvs, siteDefs, bt.overflow, depth+1)
											}
											if ebDyn {
												addAllDefsWithDepth(siteDefs, snapBranches, snapEnvs, bt.overflow, false, depth+1)
											}
											for _, ec := range ebCalls {
												q = append(q, makeTemplateCall{
													name:      ec.name,
													args:      ec.args,
													inEval:    true,
													fromValue: ec.fromValue,
													isPattern: ec.isPattern,
												})
											}
										}
										if ud.dynamic {
											addAllDefsWithDepth(siteDefs, snapBranches, snapEnvs, bt.overflow, true, depth+1)
										}
										for _, sub := range ud.calls {
											if sub.fromValue {
												continue
											}
											resolvedArgs := make([]string, len(sub.args))
											for idx, a := range sub.args {
												resolvedArgs[idx] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), c.args)
											}
											q = append(q, makeTemplateCall{
												name:      sub.name,
												args:      resolvedArgs,
												inEval:    sub.inEval,
												fromValue: sub.fromValue,
												isPattern: sub.isPattern,
											})
										}
									}
									for len(q) > 0 && len(visited) < 64 {
										c := q[0]
										q = q[1:]
										if c.fromValue {
											continue
										}
										hasUnres := snap.hasUnresolvedEvalDefine || (c.inEval && snap.hasUnresolvedDefine)
										if c.isPattern {
											var matched []string
											for defName := range snap.defs {
												if makeUnresolvedTargetCanMatch(c.name, defName) {
													matched = append(matched, defName)
												}
											}
											slices.Sort(matched)
											for _, defName := range matched {
												q = append(q, makeTemplateCall{
													name:      defName,
													args:      c.args,
													inEval:    c.inEval,
													fromValue: c.fromValue,
												})
											}
											if snap.hasUnresolvedDefine {
												for _, ub := range unresolvedDefineBodies {
													if spliced, okSpl := pass1SplicedTemplateLines(bkt.ctxLine, ub); okSpl {
														addLinesWithDepth(preparePass1SplicedLines(spliced, c.args), nil, false, snapBranches, snapEnvs, siteDefs, bt.overflow, depth+1)
													}
													if hasUnres && makeDefineBodyMayInvokeEval(ub) {
														handleUnresBodyEval(ub, c)
													}
												}
											}
											if anyEval {
												addAllDefsWithDepth(siteDefs, snapBranches, snapEnvs, bt.overflow, true, depth+1)
											}
											continue
										}
										if visited[c.name] {
											continue
										}
										visited[c.name] = true
										def, ok := snap.defs[c.name]
										if !ok {
											if snap.hasUnresolvedDefine {
												if siteDef, inSite := siteDefs[c.name]; !inSite || siteDef.maybeUnresolvedDefine {
													if st, inEnv := snap.env[c.name]; !inEnv || st.unresolved {
														for _, ub := range unresolvedDefineBodies {
															if spliced, okSpl := pass1SplicedTemplateLines(bkt.ctxLine, ub); okSpl {
																addLinesWithDepth(preparePass1SplicedLines(spliced, c.args), nil, false, snapBranches, snapEnvs, siteDefs, bt.overflow, depth+1)
															}
															if hasUnres && makeDefineBodyMayInvokeEval(ub) {
																handleUnresBodyEval(ub, c)
															}
														}
													}
												}
											}
											continue
										}
										if spliced, okSpl := pass1SplicedTemplateLines(bkt.ctxLine, def.rawLines); okSpl {
											addLinesWithDepth(preparePass1SplicedLines(spliced, c.args), nil, false, snapBranches, snapEnvs, siteDefs, bt.overflow, depth+1)
										}
										if def.maybeUnresolvedDefine && snap.hasUnresolvedDefine {
											for _, ub := range unresolvedDefineBodies {
												if spliced, okSpl := pass1SplicedTemplateLines(bkt.ctxLine, ub); okSpl {
													addLinesWithDepth(preparePass1SplicedLines(spliced, c.args), nil, false, snapBranches, snapEnvs, siteDefs, bt.overflow, depth+1)
												}
												if hasUnres && makeDefineBodyMayInvokeEval(ub) {
													handleUnresBodyEval(ub, c)
												}
											}
										}
										for _, eb := range def.singleEvalBodies {
											addEvalBodyWithDepth(substituteMakeCallArgs(eb, c.args), snapBranches, snapEnvs, siteDefs, bt.overflow, depth+1)
										}
										if def.dynamic {
											for _, rl := range def.rawLines {
												dCalls, _, _, dRefs := extractEagerPass1MakeInvocations(rl, c.args, snap.env, bt.overflow, &t2.steps)
												for _, dc := range dCalls {
													if !dc.fromValue {
														q = append(q, dc)
													}
												}
												for _, dr := range dRefs {
													q = append(q, makeTemplateCall{name: dr})
												}
											}
										}
										for _, sub := range def.calls {
											if !sub.fromValue {
												resolvedArgs := make([]string, len(sub.args))
												for idx, a := range sub.args {
													resolvedArgs[idx] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), c.args)
												}
												q = append(q, makeTemplateCall{
													name:      sub.name,
													args:      resolvedArgs,
													inEval:    sub.inEval,
													fromValue: sub.fromValue,
													isPattern: sub.isPattern,
												})
											}
										}
									}
								}
							}
						}
						for passIter := 0; passIter < maxPass1LineFixpointIters; passIter++ {
							buckets, eCalls, eEvals, eDyn, eRefs := extractPass1CallBuckets(rawBodyLine, callArgs, bt.branches[brIdx].env, bt.overflow, &t2.steps)
							addPass1Edges(cloneEvalBranchSnapshot(bt.branches[brIdx]), buckets, eEvals, eDyn)
							prevSnap := cloneEvalBranchSnapshot(bt.branches[brIdx])
							if !bt.branches[brIdx].applyPass1EvalSideEffects(eEvals, eCalls, eRefs, eDyn, bt.overflow, &t2.steps) {
								converged = true
								break
							}
							if evalBranchSnapshotEqual(prevSnap, bt.branches[brIdx]) {
								addPass1Edges(cloneEvalBranchSnapshot(bt.branches[brIdx]), buckets, eEvals, eDyn)
								converged = true
								break
							}
						}
						if !converged {
							buckets, _, eEvals, eDyn, _ := extractPass1CallBuckets(rawBodyLine, callArgs, bt.branches[brIdx].env, bt.overflow, &t2.steps)
							addPass1Edges(cloneEvalBranchSnapshot(bt.branches[brIdx]), buckets, eEvals, eDyn)
							for k, st := range bt.branches[brIdx].env {
								st.unresolved = true
								bt.branches[brIdx].env[k] = st
							}
							if bt.branches[brIdx].preEnv != nil {
								bt.branches[brIdx].preEnv = maps.Clone(bt.branches[brIdx].preEnv)
								for k, st := range bt.branches[brIdx].preEnv {
									st.unresolved = true
									bt.branches[brIdx].preEnv[k] = st
								}
							}
							buckets, _, eEvals, eDyn, _ = extractPass1CallBuckets(rawBodyLine, callArgs, bt.branches[brIdx].env, bt.overflow, &t2.steps)
							addPass1Edges(cloneEvalBranchSnapshot(bt.branches[brIdx]), buckets, eEvals, eDyn)
						}
					}
				}
			}
			for _, jl := range makefileLogicalNonRecipeLines(strings.Join(lines, "\n")) {
				if _, okCond, mixedNonCond := bt.handleCondLineForRawLine(jl, callArgs, !doPrePass, siteOv); okCond {
					for _, nl := range mixedNonCond {
						nlTrim := stripUnescapedMakeComment(nl)
						if nlTrim == "" {
							continue
						}
						if isMakeIncludeLine(nlTrim) {
							includeSeen = true
							edgesAdded = true
							bt.invalidateAllVars()
							continue
						}
						if addRulePrereqEdges(nl, bt.envs(), bt.overflow, &t2.steps) {
							edgesAdded = true
						}
						bt.applyVarMutation([]string{nl})
					}
					continue
				}
				perBranchPre, prePassOv := bt.prePassLinesPerBranch(jl, callArgs, !doPrePass, siteOv)
				if prePassOv && !bt.inDeadBranch() {
					bt.overflow = true
					bt.invalidateAllVars()
				}
				preLines := flattenEvalBranchPreLines(perBranchPre)
				if bt.handleCondLinePaired(perBranchPre) {
					continue
				}
				if bt.inDeadBranch() {
					continue
				}
				hasMultilinePre := false
				for _, pl := range preLines {
					if strings.Contains(pl, "\n") {
						hasMultilinePre = true
					}
					if anyMakeSublineIsInclude(pl) {
						includeSeen = true
						edgesAdded = true
						bt.invalidateAllVars()
					}
				}
				if bt.applyVarMutationPaired(perBranchPre) {
					for _, pl := range preLines {
						bt.handleIncludeOrEvalSideEffects(pl)
					}
					if !hasMultilinePre {
						continue
					}
				}
				for _, pl := range preLines {
					bt.handleIncludeOrEvalSideEffects(pl)
				}
				if bt.overflow {
					markedOverflow := false
					for _, pl := range preLines {
						for _, sub := range strings.Split(pl, "\n") {
							if !strings.HasPrefix(sub, "\t") && strings.Contains(stripUnescapedMakeComment(sub), "$") {
								if !slices.Contains(parentsOf[target], makeTargetOverflowSentinel) {
									parentsOf[target] = append(parentsOf[target], makeTargetOverflowSentinel)
									edgesAdded = true
								}
								markedOverflow = true
								break
							}
						}
						if markedOverflow {
							break
						}
					}
				}
				curEnvs := bt.envs()
				for _, rawPL := range expandEvalTemplatePostPassLinesPaired(perBranchPre, &bt) {
					for _, pl := range strings.Split(rawPL, "\n") {
						if addRulePrereqEdges(pl, curEnvs, bt.overflow, &t2.steps) {
							edgesAdded = true
						}
					}
				}
			}
			t2.steps += bt.steps
		}
		addLines := func(lines []string, callArgs []string, doPrePass bool, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool) {
			addLinesWithDepth(lines, callArgs, doPrePass, siteBranches, siteEnvs, siteDefs, siteOv, 0)
		}
		addEvalBodyWithDepth = func(eb string, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, depth int) {
			if isSingleLineNonGOFLAGSAssign(eb) {
				return
			}
			if depth > 8 {
				markDepthOverflow()
				return
			}
			candTexts, genExprs := extractMakeEvalCandidateTexts(eb)
			for _, candText := range candTexts {
				addLinesWithDepth(strings.Split(candText, "\n"), nil, false, siteBranches, siteEnvs, siteDefs, siteOv, depth+1)
			}
			outerHasRuleColon := makeEvalTextAllGenSublinesHaveOuterRuleColon(eb)
			for _, gen := range genExprs {
				if makeGenExprMayEmitRuleSyntax(gen, siteBranches, siteEnvs, siteDefs, siteOv, false, outerHasRuleColon) {
					markDepthOverflow()
					break
				}
			}
		}
		addEvalBody := func(eb string, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool) {
			addEvalBodyWithDepth(eb, siteBranches, siteEnvs, siteDefs, siteOv, 0)
		}
		addAllDefsWithDepth = func(defs map[string]makeTemplateDef, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteOv bool, onlyEvalCapable bool, depth int) {
			if depth > 8 {
				markDepthOverflow()
				return
			}
			addLinesWithDepth(unresolvedDefineLines, nil, true, siteBranches, siteEnvs, defs, siteOv, depth+1)
			var names []string
			for name := range defs {
				names = append(names, name)
			}
			slices.Sort(names)
			for _, name := range names {
				def := defs[name]
				if onlyEvalCapable {
					for _, eb := range def.singleEvalBodies {
						addEvalBodyWithDepth(eb, siteBranches, siteEnvs, defs, siteOv, depth+1)
					}
					continue
				}
				addLinesWithDepth(def.rawLines, nil, true, siteBranches, siteEnvs, defs, siteOv, depth+1)
			}
		}
		addAllDefs := func(defs map[string]makeTemplateDef, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteOv bool, onlyEvalCapable bool) {
			addAllDefsWithDepth(defs, siteBranches, siteEnvs, siteOv, onlyEvalCapable, 0)
		}
		for _, site := range sites {
			siteDefs := site.defsSnapshot
			siteCanReachEval := finalTemplateCanReachEval
			if siteDefs == nil {
				siteDefs = templateDefs
			} else {
				siteCanReachEval = computeTemplatesReachingEval(siteDefs)
			}
			siteOv := site.overflow || site.branchesOverflow
			for _, eb := range site.evalBodies {
				addEvalBody(eb, site.branches, site.envs, siteDefs, siteOv)
			}
			if site.dynamic {
				addAllDefs(siteDefs, site.branches, site.envs, siteOv, !site.dynamicInEval)
			}
			const (
				maxPerTemplateCalls  = 8
				maxTemplateBFSStates = 128
			)
			visited := map[string]bool{}
			perTemplateCount := map[string]int{}
			queue := slices.Clone(site.calls)
			for len(queue) > 0 {
				cur := queue[0]
				queue = queue[1:]
				if cur.isPattern {
					addLines(unresolvedDefineLines, nil, !cur.fromValue, site.branches, site.envs, siteDefs, siteOv)
					var matched []string
					for defName := range siteDefs {
						if makeUnresolvedTargetCanMatch(cur.name, defName) {
							matched = append(matched, defName)
						}
					}
					slices.Sort(matched)
					for _, defName := range matched {
						queue = append(queue, makeTemplateCall{
							name:         defName,
							args:         cur.args,
							inEval:       cur.inEval,
							fromOneShell: cur.fromOneShell,
							fromValue:    cur.fromValue,
						})
					}
					continue
				}
				if cur.fromValue && !cur.inEval {
					continue
				}
				defPre, defPreExists := siteDefs[cur.name]
				mayHitUnresEval := !cur.fromValue && len(unresolvedDefineBodies) > 0 && (!defPreExists || defPre.maybeUnresolvedDefine) && !makeVarAlwaysResolved(site.envs, cur.name)
				if mayHitUnresEval {
					hasUnresEval := false
					for _, ub := range unresolvedDefineBodies {
						if makeDefineBodyMayInvokeEval(ub) {
							hasUnresEval = true
							break
						}
					}
					mayHitUnresEval = hasUnresEval
				}
				if !cur.inEval && !siteCanReachEval[cur.name] && !mayHitUnresEval {
					continue
				}
				key := cur.name + "\x00" + strings.Join(cur.args, "\x00")
				if cur.inEval {
					key = "E\x00" + key
				}
				if cur.fromValue {
					key = "V\x00" + key
				}
				if visited[key] || len(visited) >= maxTemplateBFSStates || perTemplateCount[cur.name] >= maxPerTemplateCalls {
					continue
				}
				visited[key] = true
				perTemplateCount[cur.name]++
				def, defExists := siteDefs[cur.name]
				if len(unresolvedDefineBodies) > 0 && (!defExists || def.maybeUnresolvedDefine) {
					if cur.inEval {
						for _, ub := range unresolvedDefineBodies {
							addLines(ub, cur.args, !cur.fromValue, site.branches, site.envs, siteDefs, siteOv)
						}
					} else if mayHitUnresEval {
						for _, ub := range unresolvedDefineBodies {
							if !makeDefineBodyMayInvokeEval(ub) {
								continue
							}
							ud := collectUnresolvedBodyEvalDef(ub, &t2.steps)
							for _, eb := range ud.singleEvalBodies {
								substEB := substituteMakeCallArgs(eb, cur.args)
								addEvalBody(substEB, site.branches, site.envs, siteDefs, siteOv)
								ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &t2.steps)
								for _, neb := range ebNested {
									addEvalBody(neb, site.branches, site.envs, siteDefs, siteOv)
								}
								if ebDyn {
									addAllDefs(siteDefs, site.branches, site.envs, siteOv, false)
								}
								for _, ec := range ebCalls {
									queue = append(queue, makeTemplateCall{
										name:         ec.name,
										args:         ec.args,
										inEval:       true,
										fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
										fromValue:    ec.fromValue,
										isPattern:    ec.isPattern,
									})
								}
							}
							if ud.dynamic {
								addAllDefs(siteDefs, site.branches, site.envs, siteOv, true)
							}
							for _, sub := range ud.calls {
								if sub.fromValue {
									continue
								}
								resolvedArgs := make([]string, len(sub.args))
								for i, a := range sub.args {
									resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), cur.args)
								}
								queue = append(queue, makeTemplateCall{
									name:         sub.name,
									args:         resolvedArgs,
									inEval:       sub.inEval,
									fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
									fromValue:    sub.fromValue,
									isPattern:    sub.isPattern,
								})
							}
						}
					}
				}
				body := def.rawLines
				for _, eb := range def.singleEvalBodies {
					substEB := substituteMakeCallArgs(eb, cur.args)
					addEvalBody(substEB, site.branches, site.envs, siteDefs, siteOv)
					ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &t2.steps)
					for _, neb := range ebNested {
						addEvalBody(neb, site.branches, site.envs, siteDefs, siteOv)
					}
					if ebDyn {
						addAllDefs(siteDefs, site.branches, site.envs, siteOv, false)
					}
					for _, ec := range ebCalls {
						queue = append(queue, makeTemplateCall{
							name:         ec.name,
							args:         ec.args,
							inEval:       true,
							fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
							fromValue:    ec.fromValue,
							isPattern:    ec.isPattern,
						})
					}
				}
				if cur.inEval {
					if !cur.fromValue {
						for _, eb := range def.doubleEvalBodies {
							substEB := substituteMakeCallArgs(strings.ReplaceAll(eb, "$$", "$"), cur.args)
							addEvalBody(substEB, site.branches, site.envs, siteDefs, siteOv)
							ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &t2.steps)
							for _, neb := range ebNested {
								addEvalBody(neb, site.branches, site.envs, siteDefs, siteOv)
							}
							if ebDyn {
								addAllDefs(siteDefs, site.branches, site.envs, siteOv, false)
							}
							for _, ec := range ebCalls {
								queue = append(queue, makeTemplateCall{
									name:         ec.name,
									args:         ec.args,
									inEval:       true,
									fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
									fromValue:    ec.fromValue,
									isPattern:    ec.isPattern,
								})
							}
						}
					}
					addLines(body, cur.args, !cur.fromValue, site.branches, site.envs, siteDefs, siteOv)
				}
				if def.dynamic {
					stillDynamic := len(body) == 0 || def.unresolvedDynamic
					for _, bodyLine := range body {
						substLine := substituteMakeCallArgs(strings.ReplaceAll(bodyLine, "$$", "$"), cur.args)
						subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substLine, cur.inEval, true, cur.inEval, site.envs, site.overflow, &t2.steps)
						for _, eb := range subEvalBodies {
							addEvalBody(eb, site.branches, site.envs, siteDefs, siteOv)
						}
						if subDyn {
							stillDynamic = true
						}
						for _, sc := range subCalls {
							queue = append(queue, makeTemplateCall{
								name:         sc.name,
								args:         sc.args,
								inEval:       cur.inEval || sc.inEval,
								fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
								fromValue:    sc.fromValue,
								isPattern:    sc.isPattern,
							})
						}
					}
					if stillDynamic {
						addAllDefs(siteDefs, site.branches, site.envs, siteOv, !cur.inEval)
					}
				}
				if len(cur.args) > 0 && len(body) > 0 {
					for _, bodyLine := range body {
						if !cur.inEval && !strings.Contains(bodyLine, "eval") && !strings.Contains(bodyLine, "call") {
							continue
						}
						substLine := substituteMakeCallArgs(strings.ReplaceAll(bodyLine, "$$", "$"), cur.args)
						subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substLine, cur.inEval, true, cur.inEval, site.envs, site.overflow, &t2.steps)
						for _, eb := range subEvalBodies {
							addEvalBody(eb, site.branches, site.envs, siteDefs, siteOv)
						}
						if subDyn {
							addAllDefs(siteDefs, site.branches, site.envs, siteOv, !cur.inEval)
						}
						for _, sc := range subCalls {
							queue = append(queue, makeTemplateCall{
								name:         sc.name,
								args:         sc.args,
								inEval:       cur.inEval || sc.inEval,
								fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
								fromValue:    sc.fromValue,
								isPattern:    sc.isPattern,
							})
						}
					}
				}
				for _, sub := range def.calls {
					resolvedArgs := make([]string, len(sub.args))
					for i, a := range sub.args {
						resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), cur.args)
					}
					queue = append(queue, makeTemplateCall{
						name:         sub.name,
						args:         resolvedArgs,
						inEval:       cur.inEval || sub.inEval,
						fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name] && !sub.inEval,
						fromValue:    sub.fromValue,
						isPattern:    sub.isPattern,
					})
				}
			}
		}
		return edgesAdded
	}

	if collectEvaluatedPrereqEdges(evalSites) {
		if rebuildGraphs() {
			return true, totalSteps()
		}
		for _, tl := range topLevelTargetGOFLAGSLines {
			if lineSetsGOFLAGSForTarget(tl.trimmed, tl.envs, tl.overflow, nil, false) {
				return true, totalSteps()
			}
		}
	}

	// Inspect recipe-time Make `$(eval ...)` across target, its prerequisites,
	// ancestors, and unresolved-target rules. Shell-level `.ONESHELL:` exports
	// (direct `export GOFLAGS=...`, `$(FLAGS)`, `$(value FLAGS)`, and
	// `$(call setup_flags,...)`) only share a shell within target's own recipe
	// (each target runs in its own shell process even under `.ONESHELL:`), so
	// unrelated sibling recipes such as `lint:` never contaminate `test:`.
	recipeEvalStart := len(evalSites)
	if oneShellSeen || len(isDefineTemplate) > 0 || strings.Contains(makefileText, "eval") || strings.Contains(makefileText, "call") || strings.Contains(makefileText, "!=") {
		for _, entry := range extractMakefileRecipeLinesByTarget(makefileText, &t2.steps) {
			isTargetRecipe := entry.unresolved || entry.overflow
			// Fail closed on recipe reachability when `include` is present: this
			// single-file checker does not load external `.mk` files, which could
			// add prerequisite edges such as `test: <target>`.
			reachable := isTargetRecipe || ancestors[makeTargetOverflowSentinel] || includeSeen
			if !isTargetRecipe {
				for _, tgt := range entry.targets {
					// GNU Make runs `.DEFAULT:` for missing prerequisites and for
					// targets without an explicit recipe, so treat `.DEFAULT:` as
					// always reachable (and as target's recipe unless skipped).
					if tgt == ".DEFAULT" {
						reachable = true
						if !skipsImplicitRules[target] {
							isTargetRecipe = true
							break
						}
						continue
					}
					tgtIsPattern := strings.Contains(tgt, "%")
					if makeTargetOrPatternMatches(tgt, target) && (!tgtIsPattern || !skipsImplicitRules[target]) {
						isTargetRecipe = true
						reachable = true
						break
					}
					if reachableRecipeTargets[tgt] || ancestors[tgt] {
						reachable = true
						continue
					}
					for rTgt := range reachableRecipeTargets {
						if rTgt == makeTargetOverflowSentinel {
							continue
						}
						if strings.Contains(rTgt, "$") {
							if makeTargetsCanMatch(rTgt, tgt) {
								reachable = true
								break
							}
							continue
						}
						if !tgtIsPattern && strings.Contains(rTgt, "%") && makeTargetOrPatternMatches(rTgt, tgt) {
							reachable = true
							break
						}
						if tgtIsPattern && !strings.Contains(rTgt, "%") && !skipsImplicitRules[rTgt] && makeTargetOrPatternMatches(tgt, rTgt) {
							reachable = true
							break
						}
					}
					if !reachable {
						for aTgt := range ancestors {
							if aTgt == makeTargetOverflowSentinel {
								continue
							}
							if strings.Contains(aTgt, "$") {
								if makeTargetsCanMatch(aTgt, tgt) {
									reachable = true
									break
								}
								continue
							}
							if !tgtIsPattern && strings.Contains(aTgt, "%") && makeTargetOrPatternMatches(aTgt, tgt) {
								reachable = true
								break
							}
							if tgtIsPattern && !strings.Contains(aTgt, "%") && !skipsImplicitRules[aTgt] && makeTargetOrPatternMatches(tgt, aTgt) {
								reachable = true
								break
							}
						}
					}
				}
			}
			if !reachable {
				continue
			}
			if oneShellSeen && isTargetRecipe {
				strippedRecipe, _ := stripMakeRecipePrefixes(entry.recipeLine)
				for _, sub := range splitShellSimpleCommands(strippedRecipe, true) {
					if shellCommandSetsEnvVar(sub.cmd, "GOFLAGS") {
						return true, totalSteps()
					}
				}
			}
			called, evalBodies, dyn := scanMakeTemplateInvocationsEx(entry.recipeLine, false, true, false, t1.envs, t1.overflow, &t2.steps)
			if isTargetRecipe {
				if oneShellSeen {
					for i := range called {
						if !called[i].inEval {
							called[i].inEval = true
							called[i].fromOneShell = true
						}
					}
				}
				for _, ref := range makeRecipeDirectVarRefs(entry.recipeLine) {
					if isDefineTemplate[ref] || (oneShellSeen && len(templateDefs[ref].rawLines) > 0) {
						called = append(called, makeTemplateCall{name: ref, inEval: true, fromOneShell: oneShellSeen})
					}
				}
				recordEvalSite(called, evalBodies, dyn, false, t1.envs, t1.overflow, true, nil, finalBranches, finalBranchesOv)
			} else {
				for _, ref := range makeRecipeDirectVarRefs(entry.recipeLine) {
					if isDefineTemplate[ref] && finalTemplateCanReachEval[ref] {
						called = append(called, makeTemplateCall{name: ref})
					}
				}
				recordEvalSite(called, evalBodies, dyn, false, t1.envs, t1.overflow, false, nil, finalBranches, finalBranchesOv)
			}
		}
	}
	if len(evalSites) > recipeEvalStart && collectEvaluatedPrereqEdges(evalSites[recipeEvalStart:]) {
		if rebuildGraphs() {
			return true, totalSteps()
		}
		for _, tl := range topLevelTargetGOFLAGSLines {
			if lineSetsGOFLAGSForTarget(tl.trimmed, tl.envs, tl.overflow, nil, false) {
				return true, totalSteps()
			}
		}
	}

	makeTargetCandidateReachability := func(c string) (isTarget bool, reachable bool) {
		// `.DEFAULT:` executes for missing prerequisites and for targets without
		// an explicit recipe; any live `include` makes root-only reachability
		// incomplete because external `.mk` files are not loaded by this checker.
		if c == ".DEFAULT" {
			return !skipsImplicitRules[target], true
		}
		if strings.Contains(c, "$") {
			if makeUnresolvedTargetCanMatch(c, target) {
				return true, true
			}
			if ancestors[makeTargetOverflowSentinel] || includeSeen {
				return false, true
			}
			for rTgt := range reachableRecipeTargets {
				if rTgt != makeTargetOverflowSentinel && makeTargetsCanMatch(c, rTgt) {
					return false, true
				}
			}
			for aTgt := range ancestors {
				if aTgt != makeTargetOverflowSentinel && makeTargetsCanMatch(c, aTgt) {
					return false, true
				}
			}
			return false, false
		}
		cIsPattern := strings.Contains(c, "%")
		if makeTargetOrPatternMatches(c, target) && (!cIsPattern || !skipsImplicitRules[target]) {
			return true, true
		}
		if includeSeen {
			return false, true
		}
		if reachableRecipeTargets[c] || ancestors[c] {
			return false, true
		}
		for rTgt := range reachableRecipeTargets {
			if rTgt == makeTargetOverflowSentinel {
				continue
			}
			if strings.Contains(rTgt, "$") {
				if makeTargetsCanMatch(rTgt, c) {
					return false, true
				}
				continue
			}
			if !cIsPattern && strings.Contains(rTgt, "%") && makeTargetOrPatternMatches(rTgt, c) {
				return false, true
			}
			if cIsPattern && !strings.Contains(rTgt, "%") && !skipsImplicitRules[rTgt] && makeTargetOrPatternMatches(c, rTgt) {
				return false, true
			}
		}
		for aTgt := range ancestors {
			if aTgt == makeTargetOverflowSentinel {
				continue
			}
			if strings.Contains(aTgt, "$") {
				if makeTargetsCanMatch(aTgt, c) {
					return false, true
				}
				continue
			}
			if !cIsPattern && strings.Contains(aTgt, "%") && makeTargetOrPatternMatches(aTgt, c) {
				return false, true
			}
			if cIsPattern && !strings.Contains(aTgt, "%") && !skipsImplicitRules[aTgt] && makeTargetOrPatternMatches(c, aTgt) {
				return false, true
			}
		}
		return false, false
	}

	hasMakeKeywordWord := func(s, kw string) bool {
		isWordByte := func(b byte) bool {
			return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
		}
		for off := 0; off < len(s); {
			idx := strings.Index(s[off:], kw)
			if idx < 0 {
				return false
			}
			start := off + idx
			end := start + len(kw)
			leftOK := start == 0 || !isWordByte(s[start-1])
			rightOK := end == len(s) || !isWordByte(s[end])
			if leftOK && rightOK {
				return true
			}
			off = start + 1
		}
		return false
	}

	overflowLineCanReachGOFLAGS := func(trimmedLine string, bt *evalBranchTracker, siteDefs map[string]makeTemplateDef, currentTemplateName string) bool {
		if strings.Contains(trimmedLine, "GOFLAGS") || hasMakeKeywordWord(trimmedLine, "eval") || hasMakeKeywordWord(trimmedLine, "shell") {
			return true
		}
		// Match Make assignment operators (`:=`, `+=`, `?=`, `!=`) or
		// non-CLI-flag tokens containing `=` so CLI flags (`-count=1`,
		// `-timeout=25m`) and pure non-GOFLAGS-suffix literal env assignments
		// (`CGO_ENABLED=0`, `GOOS=linux`) are not mistaken for GOFLAGS
		// assignments, while colon-glued targets (`-d:$(G)$(F)=-short`),
		// GOFLAGS-suffix LHS (`FLAGS=-short`), `$`-bearing tokens, and any
		// rewritable `=` paired with `subst`/`patsubst`/`findstring` still fail
		// closed.
		sawRewritableEq := false
		sawSubstringFunc := false
		hasMakeSubstRef := func(s string) bool {
			for i := 0; i < len(s); i++ {
				if s[i] != '$' || i+1 >= len(s) {
					continue
				}
				if s[i+1] == '$' {
					i++
					continue
				}
				openCh := s[i+1]
				if openCh != '(' && openCh != '{' {
					continue
				}
				closeCh := byte(')')
				if openCh == '{' {
					closeCh = '}'
				}
				depth := 1
				sawSpace := false
				sawColon := false
				for j := i + 2; j < len(s) && depth > 0; j++ {
					ch := s[j]
					if ch == openCh {
						depth++
						continue
					}
					if ch == closeCh {
						depth--
						continue
					}
					if depth == 1 {
						switch {
						case !sawColon && (ch == ' ' || ch == '\t'):
							sawSpace = true
						case !sawSpace && ch == ':':
							sawColon = true
						case sawColon && ch == '=':
							return true
						}
					}
				}
			}
			return false
		}
		noteSubstringFunc := func(s string) {
			if hasMakeKeywordWord(s, "subst") ||
				hasMakeKeywordWord(s, "patsubst") ||
				hasMakeKeywordWord(s, "findstring") ||
				hasMakeKeywordWord(s, "notdir") ||
				hasMakeKeywordWord(s, "dir") ||
				hasMakeKeywordWord(s, "basename") ||
				hasMakeKeywordWord(s, "suffix") ||
				hasMakeKeywordWord(s, "join") ||
				hasMakeSubstRef(s) {
				sawSubstringFunc = true
			}
		}
		isPureDashCLIFlagEqToken := func(tok string) bool {
			if strings.Contains(tok, "$") {
				return false
			}
			eqIdx := strings.IndexByte(tok, '=')
			if eqIdx < 2 || tok[0] != '-' || strings.IndexByte(tok[eqIdx+1:], '=') >= 0 {
				return false
			}
			for idx := 1; idx < eqIdx; idx++ {
				c := tok[idx]
				isOK := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
				if !isOK {
					return false
				}
			}
			return true
		}
		isSafeNonGOFLAGSIdentEqToken := func(tok string) bool {
			if strings.Contains(tok, "$") || strings.Contains(tok, ":") {
				return false
			}
			eqIdx := strings.IndexByte(tok, '=')
			if eqIdx < 1 || strings.IndexByte(tok[eqIdx+1:], '=') >= 0 {
				return false
			}
			lhs := tok[:eqIdx]
			for idx := 0; idx < len(lhs); idx++ {
				c := lhs[idx]
				isOK := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
				if !isOK {
					return false
				}
			}
			// Never exempt any identifier that is a suffix of "GOFLAGS"
			// because prefix concatenation (`$(A)$(B)`) could build `GOFLAGS=...`.
			const goflagsName = "GOFLAGS"
			return len(lhs) > len(goflagsName) || goflagsName[len(goflagsName)-len(lhs):] != lhs
		}
		hasNonFlagMakeAssignSyntax := func(s string) bool {
			noteSubstringFunc(s)
			if strings.Contains(s, ":=") || strings.Contains(s, "+=") || strings.Contains(s, "?=") || strings.Contains(s, "!=") {
				return true
			}
			if strings.Contains(s, "=") {
				for _, tok := range strings.Fields(s) {
					if !strings.Contains(tok, "=") {
						continue
					}
					if isPureDashCLIFlagEqToken(tok) || isSafeNonGOFLAGSIdentEqToken(tok) {
						sawRewritableEq = true
						continue
					}
					return true
				}
			}
			return false
		}
		// Any non-empty-RHS line containing non-flag assignment syntax or Make
		// directive keywords alongside `$` (e.g. `test: export $(G)$(F) := -short`)
		// can synthesize a GOFLAGS assignment once branch tracking has overflowed.
		noteSubstringFunc(trimmedLine)
		colonIdx := findUnescapedMakeColon(trimmedLine)
		isPureEmptyRHS := colonIdx > 0 &&
			!containsUnescapedCharOutsideMakeVars(trimmedLine[:colonIdx], '=') &&
			strings.TrimLeft(trimmedLine[colonIdx+1:], ": \t") == ""
		if !isPureEmptyRHS && (hasNonFlagMakeAssignSyntax(trimmedLine) ||
			hasMakeKeywordWord(trimmedLine, "export") ||
			hasMakeKeywordWord(trimmedLine, "define") ||
			hasMakeKeywordWord(trimmedLine, "include") ||
			hasMakeKeywordWord(trimmedLine, "sinclude")) {
			return true
		}
		textCanSynthesizeGOFLAGS := func(raw string) bool {
			rt := stripUnescapedMakeComment(raw)
			if rt == "" {
				return false
			}
			if hasMakeKeywordWord(rt, "eval") || hasMakeKeywordWord(rt, "shell") {
				return true
			}
			if strings.Contains(rt, "GOFLAGS") {
				if cIdx := findUnescapedMakeColon(rt); cIdx > 0 && !containsUnescapedCharOutsideMakeVars(rt[:cIdx], '=') {
					rhs := strings.TrimLeft(rt[cIdx+1:], ": \t")
					if isMakeGOFLAGSAssignment(rhs) && makeVarHasPrivateModifier(rhs) {
						for _, rawPat := range splitMakeWords(rt[:cIdx]) {
							if strings.Contains(rawPat, "$") || makeTargetOrPatternMatches(rawPat, target) {
								return true
							}
						}
						return false
					}
				}
				return true
			}
			return hasNonFlagMakeAssignSyntax(rt) ||
				hasMakeKeywordWord(rt, "export") ||
				hasMakeKeywordWord(rt, "define") ||
				hasMakeKeywordWord(rt, "include") ||
				hasMakeKeywordWord(rt, "sinclude")
		}
		for _, ul := range unresolvedDefineLines {
			if textCanSynthesizeGOFLAGS(ul) {
				return true
			}
		}
		seenDefMaps := map[uintptr]bool{}
		checkDefsMap := func(m map[string]makeTemplateDef) bool {
			if len(m) == 0 {
				return false
			}
			ptr := reflect.ValueOf(m).Pointer()
			if seenDefMaps[ptr] {
				return false
			}
			seenDefMaps[ptr] = true
			for name, d := range m {
				if currentTemplateName != "" && name == currentTemplateName && !strings.Contains(trimmedLine, currentTemplateName) {
					// Inspect the currently-executing template's lines using an
					// assignment-RHS-aware check so benign `override V1 := 1`
					// assignments do not false-reject, while post-overflow
					// pruned branches such as `override A := test: export GO`
					// are still caught.
					for _, rl := range d.rawLines {
						rt := stripUnescapedMakeComment(rl)
						if rt == "" || rt == trimmedLine {
							continue
						}
						if vName, _, vVal, _, isAssign := parseMakeGlobalVarAssign(rl); isAssign &&
							vName != "GOFLAGS" && !strings.Contains(vName, "$") && !makeVarHasModifier(rt, "export") {
							if textCanSynthesizeGOFLAGS(vVal) {
								return true
							}
							continue
						}
						if textCanSynthesizeGOFLAGS(rt) {
							return true
						}
					}
					continue
				}
				if d.freezeOverflow || d.dynamic || d.unresolvedDynamic || len(d.singleEvalBodies) > 0 || len(d.doubleEvalBodies) > 0 {
					return true
				}
				for _, rl := range d.rawLines {
					if textCanSynthesizeGOFLAGS(rl) {
						return true
					}
				}
			}
			return false
		}
		if checkDefsMap(siteDefs) {
			return true
		}
		for _, br := range bt.branches {
			if checkDefsMap(br.defs) {
				return true
			}
			for _, st := range br.env {
				if textCanSynthesizeGOFLAGS(st.val) || textCanSynthesizeGOFLAGS(st.cliPattern) {
					return true
				}
			}
		}
		return sawRewritableEq && sawSubstringFunc
	}

	var evalBodySetsGOFLAGSWithBTDepth func(eb string, baseBT *evalBranchTracker, siteDefs map[string]makeTemplateDef, currentTemplateName string, allowFallback bool, depth int) bool
	var checkBranchCallSetsGOFLAGS func(rc makeTemplateCall, bt *evalBranchTracker, siteDefs map[string]makeTemplateDef, currentTemplateName string, allowFallback bool, depth int, skipUnchangedOuter bool, visited map[string]bool) bool

	checkBranchCallSetsGOFLAGS = func(rc makeTemplateCall, bt *evalBranchTracker, siteDefs map[string]makeTemplateDef, currentTemplateName string, allowFallback bool, depth int, skipUnchangedOuter bool, visited map[string]bool) bool {
		if depth > 8 {
			return true
		}
		if rc.fromValue && !rc.inEval {
			return false
		}
		if visited == nil {
			visited = map[string]bool{}
		}
		vKey := makeTemplateCallKey(rc)
		if visited[vKey] {
			return false
		}
		visited[vKey] = true
		checkDef := func(defName string, brDef makeTemplateDef) bool {
			if skipUnchangedOuter {
				if outerDef, inSite := siteDefs[defName]; inSite && makeTemplateDefEqual(outerDef, brDef) {
					return false
				}
			}
			if brDef.freezeOverflow {
				return true
			}
			if !rc.fromValue {
				for _, eb := range brDef.singleEvalBodies {
					substEB := substituteMakeCallArgs(eb, rc.args)
					if evalBodySetsGOFLAGSWithBTDepth(substEB, bt, siteDefs, currentTemplateName, allowFallback, depth+1) {
						return true
					}
				}
			}
			if rc.inEval && !rc.fromValue {
				for _, eb := range brDef.doubleEvalBodies {
					substEB := substituteMakeCallArgs(strings.ReplaceAll(eb, "$$", "$"), rc.args)
					if evalBodySetsGOFLAGSWithBTDepth(substEB, bt, siteDefs, currentTemplateName, allowFallback, depth+1) {
						return true
					}
				}
			}
			if rc.inEval && len(brDef.rawLines) > 0 {
				var lines []string
				for _, rl := range brDef.rawLines {
					if rc.fromValue {
						lines = append(lines, rl)
					} else {
						lines = append(lines, substituteMakeCallArgs(strings.ReplaceAll(rl, "$$", "$"), rc.args))
					}
				}
				if evalBodySetsGOFLAGSWithBTDepth(strings.Join(lines, "\n"), bt, siteDefs, defName, allowFallback, depth+1) {
					return true
				}
			}
			for _, sub := range brDef.calls {
				if sub.fromValue && !rc.inEval {
					continue
				}
				resolvedArgs := make([]string, len(sub.args))
				for i, a := range sub.args {
					resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), rc.args)
				}
				if checkBranchCallSetsGOFLAGS(makeTemplateCall{
					name:      sub.name,
					args:      resolvedArgs,
					inEval:    rc.inEval || sub.inEval,
					fromValue: sub.fromValue,
					isPattern: sub.isPattern,
				}, bt, siteDefs, currentTemplateName, allowFallback, depth+1, false, visited) {
					return true
				}
			}
			return false
		}
		checkUnresolvedDefines := func(br evalBranchSnapshot) bool {
			if currentTemplateName == "__unresolved_define__" || (!br.hasUnresolvedEvalDefine && (!rc.inEval || !br.hasUnresolvedDefine)) {
				return false
			}
			brSlice := []evalBranchSnapshot{br}
			envSlice := []makeVarEnv{br.env}
			subBT := &evalBranchTracker{branches: brSlice, overflow: bt.overflow}
			for _, ub := range unresolvedDefineBodies {
				if rc.inEval {
					var lines []string
					for _, rl := range ub {
						if rc.fromValue {
							lines = append(lines, rl)
						} else {
							lines = append(lines, substituteMakeCallArgs(rl, rc.args))
						}
					}
					if evalBodySetsGOFLAGSWithBTDepth(strings.Join(lines, "\n"), subBT, siteDefs, "__unresolved_define__", allowFallback, depth+1) {
						return true
					}
					continue
				}
				if !rc.fromValue && makeDefineBodyMayInvokeEval(ub) {
					ud := collectUnresolvedBodyEvalDef(ub, &t2.steps)
					for _, eb := range ud.singleEvalBodies {
						substEB := substituteMakeCallArgs(eb, rc.args)
						if evalBodySetsGOFLAGSWithBTDepth(substEB, subBT, siteDefs, "__unresolved_define__", allowFallback, depth+1) {
							return true
						}
						ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, envSlice, bt.overflow, &t2.steps)
						for _, neb := range ebNested {
							if evalBodySetsGOFLAGSWithBTDepth(neb, subBT, siteDefs, "__unresolved_define__", allowFallback, depth+1) {
								return true
							}
						}
						if ebDyn {
							for _, d := range siteDefs {
								if d.freezeOverflow {
									return true
								}
								for _, rl := range d.rawLines {
									if lineSetsGOFLAGSForTarget(rl, envSlice, bt.overflow, t1.envs, t1.overflow) {
										return true
									}
								}
							}
						}
						for _, ec := range ebCalls {
							if checkBranchCallSetsGOFLAGS(makeTemplateCall{
								name:      ec.name,
								args:      ec.args,
								inEval:    true,
								fromValue: ec.fromValue,
								isPattern: ec.isPattern,
							}, subBT, siteDefs, "__unresolved_define__", allowFallback, depth+1, false, visited) {
								return true
							}
						}
					}
					if ud.dynamic {
						for _, d := range siteDefs {
							if d.freezeOverflow {
								return true
							}
							for _, seb := range d.singleEvalBodies {
								if evalBodySetsGOFLAGSWithBTDepth(seb, subBT, siteDefs, "__unresolved_define__", allowFallback, depth+1) {
									return true
								}
							}
						}
					}
					for _, sub := range ud.calls {
						if sub.fromValue {
							continue
						}
						resolvedArgs := make([]string, len(sub.args))
						for i, a := range sub.args {
							resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), rc.args)
						}
						if checkBranchCallSetsGOFLAGS(makeTemplateCall{
							name:      sub.name,
							args:      resolvedArgs,
							inEval:    sub.inEval,
							fromValue: sub.fromValue,
							isPattern: sub.isPattern,
						}, subBT, siteDefs, "__unresolved_define__", allowFallback, depth+1, false, visited) {
							return true
						}
					}
				}
			}
			if rc.inEval {
				for _, bodyLine := range unresolvedDefineLines {
					if lineSetsGOFLAGSForTarget(bodyLine, envSlice, bt.overflow, t1.envs, t1.overflow) {
						return true
					}
					if (strings.Contains(bodyLine, "$(") || strings.Contains(bodyLine, "${")) &&
						evalBodySetsGOFLAGSWithBTDepth(bodyLine, subBT, siteDefs, "__unresolved_define__", allowFallback, depth+1) {
						return true
					}
				}
			}
			return false
		}
		seenDefMaps := map[uintptr]bool{}
		for _, br := range bt.branches {
			hasUnres := br.hasUnresolvedEvalDefine || (rc.inEval && br.hasUnresolvedDefine)
			if len(br.defs) == 0 && !hasUnres {
				continue
			}
			if len(br.defs) > 0 {
				ptr := reflect.ValueOf(br.defs).Pointer()
				if seenDefMaps[ptr] && !hasUnres {
					continue
				}
				seenDefMaps[ptr] = true
			}
			if rc.isPattern {
				var matched []string
				for defName := range br.defs {
					if makeUnresolvedTargetCanMatch(rc.name, defName) {
						matched = append(matched, defName)
					}
				}
				slices.Sort(matched)
				for _, defName := range matched {
					if checkDef(defName, br.defs[defName]) {
						return true
					}
				}
				if checkUnresolvedDefines(br) {
					return true
				}
				continue
			}
			if brDef, ok := br.defs[rc.name]; ok {
				if checkDef(rc.name, brDef) {
					return true
				}
				if brDef.maybeUnresolvedDefine && hasUnres && checkUnresolvedDefines(br) {
					return true
				}
			} else if hasUnres {
				if siteDef, inSite := siteDefs[rc.name]; !inSite || siteDef.maybeUnresolvedDefine {
					if st, inEnv := br.env[rc.name]; !inEnv || st.unresolved {
						if checkUnresolvedDefines(br) {
							return true
						}
					}
				}
			}
		}
		return false
	}

	evalBodySetsGOFLAGSWithBTDepth = func(eb string, baseBT *evalBranchTracker, siteDefs map[string]makeTemplateDef, currentTemplateName string, allowFallback bool, depth int) bool {
		if depth > 8 {
			return true
		}
		if isSingleLineNonGOFLAGSAssign(eb) {
			return false
		}
		candTexts, genExprs := extractMakeEvalCandidateTexts(eb)
		for _, candText := range candTexts {
			localBT := evalBranchTracker{
				branches: cloneEvalBranchSnapshots(baseBT.branches),
				overflow: baseBT.overflow,
			}
			localMutated := !allowFallback
			ebRuleState := newMakeRuleStateTracker()
			ebTargetState := newMakeRuleStateTracker()
			ebReachState := newMakeRuleStateTracker()
			ebInRecipeCont := false
			for _, ebLine := range strings.Split(candText, "\n") {
				ebIsRecipe := ebInRecipeCont || (ebRuleState.canBeInRule && strings.HasPrefix(ebLine, "\t") && (!ebRuleState.canBeNonRecipe || !isTabLineMakeNonRecipeSyntax(ebLine)))
				if ebIsRecipe {
					ebInRecipeCont = endsWithUnescapedBackslash(strings.TrimPrefix(ebLine, "\t"))
				}
				if oneShellSeen && strings.HasPrefix(ebLine, "\t") && ebRuleState.canBeInRule && ebTargetState.canBeInRule && !localBT.inDeadBranch() {
					stripped, _ := stripMakeRecipePrefixes(ebLine)
					for _, sub := range splitShellSimpleCommands(stripped, true) {
						if shellCommandSetsEnvVar(sub.cmd, "GOFLAGS") {
							t2.steps += localBT.steps
							return true
						}
					}
				}
				effectiveEBLine := ebLine
				if !ebIsRecipe && strings.HasPrefix(effectiveEBLine, "\t") {
					effectiveEBLine = strings.TrimLeft(effectiveEBLine, "\t")
				}
				ebTrim := stripUnescapedMakeComment(effectiveEBLine)
				if ebTrim == "" {
					continue
				}
				if !ebIsRecipe {
					if condHeader, okCond, mixedNonCond := localBT.handleCondLineForRawLine(ebTrim, nil, true, localBT.overflow); okCond {
						ebRuleState.syncCondFromEvalBranchTracker(condHeader, &localBT)
						ebTargetState.syncCondFromEvalBranchTracker(condHeader, &localBT)
						ebReachState.syncCondFromEvalBranchTracker(condHeader, &localBT)
						for _, nl := range mixedNonCond {
							nlTrim := stripUnescapedMakeComment(nl)
							if nlTrim == "" {
								continue
							}
							if isMakeIncludeLine(nlTrim) {
								includeSeen = true
								localBT.invalidateAllVars()
								continue
							}
							if lineSetsGOFLAGSForTarget(nlTrim, localBT.envs(), localBT.overflow, nil, false) {
								t2.steps += localBT.steps
								return true
							}
							if localBT.applyVarMutation([]string{nl}) {
								localMutated = true
							}
						}
						continue
					}
				}
				if localBT.inDeadBranch() {
					continue
				}
				if !ebIsRecipe && isMakeIncludeLine(ebTrim) {
					includeSeen = true
					localBT.invalidateAllVars()
					localMutated = true
					ebRuleState.exitRule()
					ebTargetState.exitRule()
					ebReachState.exitRule()
					continue
				}
				if localBT.overflow && !ebIsRecipe && strings.Contains(ebTrim, "$") &&
					overflowLineCanReachGOFLAGS(ebTrim, &localBT, siteDefs, currentTemplateName) {
					t2.steps += localBT.steps
					return true
				}
				var fbEnvs []makeVarEnv
				fbOv := false
				if !localMutated {
					fbEnvs = t1.envs
					fbOv = t1.overflow
				}
				evalLines := expandEvalTemplatePostPassLines([]string{effectiveEBLine}, &localBT)
				curEnvs := localBT.envs()
				// Update rule/target/reachability state from rule headers before
				// scanning inline recipes so unreachable inline `$$(eval ...)`
				// recipes (e.g. `$(eval quick-check: ; $$(eval ...)true)`) are
				// deferred accurately while parse-time prerequisites and eager
				// single-dollar `$(eval ...)` calls still run unconditionally.
				if !ebIsRecipe {
					sawHdr := false
					anyTgt := localBT.overflow
					// Fail closed when `include` is seen because external `.mk`
					// files are not loaded and may attach `test: <target>`.
					anyReach := localBT.overflow || ancestors[makeTargetOverflowSentinel] || includeSeen
					for _, el := range evalLines {
						tgts, _, inlineRec, hasInlineRec, _, _, okHdr := parseMakefileTargetHeaderWithState(el)
						if !okHdr {
							continue
						}
						sawHdr = true
						if hasInlineRec && endsWithUnescapedBackslash(inlineRec) {
							ebInRecipeCont = true
						}
						for _, rt := range tgts {
							cands, ov := expandMakeTargetCandidatesInEnvs(rt, curEnvs, localBT.overflow, &t2.steps)
							if ov {
								anyTgt = true
								anyReach = true
								break
							}
							for _, c := range cands {
								cIsTgt, cReach := makeTargetCandidateReachability(c)
								if cIsTgt {
									anyTgt = true
								}
								if cReach {
									anyReach = true
								}
							}
						}
					}
					if sawHdr {
						ebRuleState.enterRule()
						if anyTgt {
							ebTargetState.enterRule()
						} else {
							ebTargetState.exitRule()
						}
						if anyReach {
							ebReachState.enterRule()
						} else {
							ebReachState.exitRule()
						}
					}
				}
				// Scan raw ebTrim before expandEvalTemplatePostPassLines strips
				// `$(eval ...)` so immediate assignments (`ready := $(eval ...)`)
				// and inline-recipe prerequisite fields (`unused: $(call ...) ; @ok`)
				// never lose their nested eval bodies or parse-time helper calls.
				// Note that scanMakeTemplateInvocationsEx with inDefineBody=false
				// skips `$$(...)` so deferred `$$(eval ...)` in unreachable inline
				// recipes is NOT triggered eagerly here.
				var rawScanTargets []string
				if !ebIsRecipe {
					if hdrPart, inlineRec, okInline := splitMakeInlineRecipeHeader(ebTrim); okInline {
						if hdrPart != "" {
							rawScanTargets = append(rawScanTargets, hdrPart)
						}
						if inlineRec != "" {
							rawScanTargets = append(rawScanTargets, inlineRec)
						}
					} else {
						rawScanTargets = append(rawScanTargets, ebTrim)
					}
				} else {
					rawScanTargets = append(rawScanTargets, ebTrim)
				}
				for idxScan, rawScanTarget := range rawScanTargets {
					scanIsInlineRec := !ebIsRecipe && len(rawScanTargets) > 1 && idxScan == len(rawScanTargets)-1
					rawSkipLazy := false
					rawIsAssign := false
					rawIsRuleHdr := false
					if !ebIsRecipe && !scanIsInlineRec {
						if _, _, _, _, _, _, okHdr := parseMakefileTargetHeaderWithState(rawScanTarget); okHdr {
							rawIsRuleHdr = true
						}
						if aName, aOp, _, _, isA := parseMakeGlobalVarAssign(rawScanTarget); isA {
							rawIsAssign = true
							if aName != "GOFLAGS" && !strings.Contains(aName, "$") &&
								(aOp == "=" || aOp == "?=" || (aOp == "+=" && !makeVarCanBeSimple(curEnvs, aName))) {
								rawSkipLazy = true
							}
						}
					}
					if !rawSkipLazy && (strings.Contains(rawScanTarget, "$(") || strings.Contains(rawScanTarget, "${")) {
						rawIsStandalone := !ebIsRecipe && !scanIsInlineRec && !rawIsAssign && !rawIsRuleHdr && !isMakeTopLevelDirective(rawScanTarget)
						rawCalls, nestedEvals, nestedDyn := scanMakeTemplateInvocationsEx(rawScanTarget, false, true, rawIsStandalone, curEnvs, localBT.overflow, &t2.steps)
						if nestedDyn && overflowLineCanReachGOFLAGS(rawScanTarget, &localBT, siteDefs, currentTemplateName) {
							t2.steps += localBT.steps
							return true
						}
						for _, neb := range nestedEvals {
							if evalBodySetsGOFLAGSWithBTDepth(neb, &localBT, siteDefs, currentTemplateName, allowFallback, depth+1) {
								t2.steps += localBT.steps
								return true
							}
						}
						for _, rc := range rawCalls {
							if checkBranchCallSetsGOFLAGS(rc, &localBT, siteDefs, currentTemplateName, allowFallback, depth+1, !localMutated && depth == 0 && currentTemplateName == "", nil) {
								t2.steps += localBT.steps
								return true
							}
						}
					}
				}
				for _, el := range evalLines {
					elTrim := stripUnescapedMakeComment(el)
					if elTrim == "" {
						continue
					}
					type elScanTarget struct {
						text             string
						isDeferredRecipe bool
					}
					var elScanTargets []elScanTarget
					if !ebIsRecipe {
						if lineSetsGOFLAGSForTarget(elTrim, curEnvs, localBT.overflow, fbEnvs, fbOv) {
							t2.steps += localBT.steps
							return true
						}
						if hdrPart, inlineRec, okInline := splitMakeInlineRecipeHeader(el); okInline {
							if hdrPart != "" {
								elScanTargets = append(elScanTargets, elScanTarget{text: hdrPart})
							}
							if inlineRec != "" && ebReachState.canBeInRule {
								elScanTargets = append(elScanTargets, elScanTarget{text: inlineRec, isDeferredRecipe: true})
							}
						} else {
							elScanTargets = append(elScanTargets, elScanTarget{text: elTrim})
						}
					} else if ebReachState.canBeInRule {
						elScanTargets = append(elScanTargets, elScanTarget{text: elTrim, isDeferredRecipe: true})
					}
					for _, elTarget := range elScanTargets {
						elPart := elTarget.text
						skipLazyAssign := false
						if !ebIsRecipe && !elTarget.isDeferredRecipe {
							if aName, aOp, _, _, isA := parseMakeGlobalVarAssign(elPart); isA &&
								aName != "GOFLAGS" && !strings.Contains(aName, "$") && (aOp == "=" || aOp == "?=") {
								skipLazyAssign = true
							}
						}
						if !skipLazyAssign && (strings.Contains(elPart, "$(") || strings.Contains(elPart, "${")) {
							nestedCalls, nestedEvals, nestedDyn := scanMakeTemplateInvocationsEx(elPart, false, true, false, curEnvs, localBT.overflow, &t2.steps)
							if nestedDyn && overflowLineCanReachGOFLAGS(elPart, &localBT, siteDefs, currentTemplateName) {
								t2.steps += localBT.steps
								return true
							}
							for _, neb := range nestedEvals {
								if evalBodySetsGOFLAGSWithBTDepth(neb, &localBT, siteDefs, currentTemplateName, allowFallback, depth+1) {
									t2.steps += localBT.steps
									return true
								}
							}
							if elTarget.isDeferredRecipe {
								for _, rc := range nestedCalls {
									if checkBranchCallSetsGOFLAGS(rc, &localBT, siteDefs, currentTemplateName, allowFallback, depth+1, false, nil) {
										t2.steps += localBT.steps
										return true
									}
								}
								for _, ref := range makeRecipeDirectVarRefs(elPart) {
									if checkBranchCallSetsGOFLAGS(makeTemplateCall{name: ref}, &localBT, siteDefs, currentTemplateName, allowFallback, depth+1, false, nil) {
										t2.steps += localBT.steps
										return true
									}
								}
							}
						}
					}
				}
				if !ebIsRecipe {
					ebMut := localBT.applyVarMutation([]string{effectiveEBLine})
					if localBT.handleIncludeOrEvalSideEffects(ebTrim) {
						ebMut = true
					}
					if ebMut {
						localMutated = true
						ebRuleState.exitRule()
						ebTargetState.exitRule()
						ebReachState.exitRule()
					}
				}
			}
			t2.steps += localBT.steps
		}
		outerHasRuleColon := makeEvalTextAllGenSublinesHaveOuterRuleColon(eb)
		for _, gen := range genExprs {
			if makeGenExprMayEmitRuleSyntax(gen, baseBT.branches, baseBT.envs(), siteDefs, baseBT.overflow, true, outerHasRuleColon) {
				return true
			}
		}
		return false
	}

	evalBodySetsGOFLAGS := func(eb string, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, allowFallback bool) bool {
		bt := newEvalBranchTrackerFromBranches(siteBranches, siteEnvs, siteDefs, siteOv)
		res := evalBodySetsGOFLAGSWithBTDepth(eb, &bt, siteDefs, "", allowFallback, 0)
		t2.steps += bt.steps
		return res
	}

	bodyLineSetsGOFLAGS := func(bodyLine string, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteDefs map[string]makeTemplateDef, siteOv bool, checkShellExport bool) bool {
		if lineSetsGOFLAGSForTarget(bodyLine, siteEnvs, siteOv, t1.envs, t1.overflow) {
			return true
		}
		if (strings.Contains(bodyLine, "$(") || strings.Contains(bodyLine, "${")) &&
			evalBodySetsGOFLAGS(bodyLine, siteBranches, siteEnvs, siteDefs, siteOv, true) {
			return true
		}
		if !checkShellExport {
			return false
		}
		// Also catch shell-syntax GOFLAGS exports inside `.ONESHELL:` target
		// recipes / `define` / `$(call ...)` expansions (e.g. `export GOFLAGS=-short`,
		// `echo ok; export GOFLAGS=-short`, `GOFLAGS=-short`).
		stripped, _ := stripMakeRecipePrefixes(bodyLine)
		for _, sub := range splitShellSimpleCommands(stripped, true) {
			if shellCommandSetsEnvVar(sub.cmd, "GOFLAGS") {
				return true
			}
		}
		return false
	}

	anyDefineCanSetGOFLAGSAt := func(defs map[string]makeTemplateDef, siteBranches []evalBranchSnapshot, siteEnvs []makeVarEnv, siteOv bool, checkShellExport bool, onlyEvalCapable bool) bool {
		for _, bodyLine := range unresolvedDefineLines {
			if bodyLineSetsGOFLAGS(bodyLine, siteBranches, siteEnvs, defs, siteOv, checkShellExport) {
				return true
			}
		}
		for _, def := range defs {
			if def.freezeOverflow {
				return true
			}
			if onlyEvalCapable {
				for _, eb := range def.singleEvalBodies {
					if evalBodySetsGOFLAGS(eb, siteBranches, siteEnvs, defs, siteOv, true) {
						return true
					}
				}
				continue
			}
			for _, bodyLine := range def.rawLines {
				if bodyLineSetsGOFLAGS(bodyLine, siteBranches, siteEnvs, defs, siteOv, checkShellExport) {
					return true
				}
			}
		}
		return false
	}

	oneShellCapRelevant := func(body []string, args []string) bool {
		for _, s := range body {
			if strings.Contains(s, "GOFLAGS") || strings.Contains(s, "export") || strings.Contains(s, "=") || strings.Contains(s, "eval") {
				return true
			}
		}
		for _, a := range args {
			if strings.Contains(a, "GOFLAGS") || strings.Contains(a, "export") || strings.Contains(a, "=") || strings.Contains(a, "eval") {
				return true
			}
		}
		return false
	}

	for _, site := range evalSites {
		siteDefs := site.defsSnapshot
		siteCanReachEval := finalTemplateCanReachEval
		if siteDefs == nil {
			siteDefs = templateDefs
		} else {
			siteCanReachEval = computeTemplatesReachingEval(siteDefs)
		}
		siteOv := site.overflow || site.branchesOverflow
		for _, eb := range site.evalBodies {
			if evalBodySetsGOFLAGS(eb, site.branches, site.envs, siteDefs, siteOv, true) {
				return true, totalSteps()
			}
		}
		if site.dynamic && anyDefineCanSetGOFLAGSAt(siteDefs, site.branches, site.envs, siteOv, site.checkShellExport, !site.dynamicInEval) {
			return true, totalSteps()
		}
		const (
			maxPerTemplateCalls  = 8
			maxTemplateBFSStates = 128
		)
		visited := map[string]bool{}
		perTemplateCount := map[string]int{}
		queue := slices.Clone(site.calls)
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur.isPattern {
				for _, bodyLine := range unresolvedDefineLines {
					if bodyLineSetsGOFLAGS(bodyLine, site.branches, site.envs, siteDefs, siteOv, site.checkShellExport) {
						return true, totalSteps()
					}
				}
				var matched []string
				for defName := range siteDefs {
					if makeUnresolvedTargetCanMatch(cur.name, defName) {
						matched = append(matched, defName)
					}
				}
				slices.Sort(matched)
				for _, defName := range matched {
					queue = append(queue, makeTemplateCall{
						name:         defName,
						args:         cur.args,
						inEval:       cur.inEval,
						fromOneShell: cur.fromOneShell,
						fromValue:    cur.fromValue,
					})
				}
				continue
			}
			// `$(value VAR)` returns VAR's literal unexpanded text without
			// executing any `$(eval ...)` inside VAR unless already inside `eval`.
			if cur.fromValue && !cur.inEval {
				continue
			}
			// Skip pure value-returning helpers (e.g. recursive `find-root`)
			// that are neither inside `$(eval ...)` nor capable of invoking
			// `$(eval ...)` transitively.
			defPre, defPreExists := siteDefs[cur.name]
			mayHitUnresEval := !cur.fromValue && len(unresolvedDefineBodies) > 0 && (!defPreExists || defPre.maybeUnresolvedDefine) && !makeVarAlwaysResolved(site.envs, cur.name)
			if mayHitUnresEval {
				hasUnresEval := false
				for _, ub := range unresolvedDefineBodies {
					if makeDefineBodyMayInvokeEval(ub) {
						hasUnresEval = true
						break
					}
				}
				mayHitUnresEval = hasUnresEval
			}
			if !cur.inEval && !siteCanReachEval[cur.name] && !mayHitUnresEval {
				continue
			}
			key := cur.name + "\x00" + strings.Join(cur.args, "\x00")
			if cur.inEval {
				key = "E\x00" + key
			}
			if cur.fromValue {
				key = "V\x00" + key
			}
			if visited[key] {
				continue
			}
			def, defExists := siteDefs[cur.name]
			if def.freezeOverflow {
				return true, totalSteps()
			}
			if len(unresolvedDefineBodies) > 0 && (!defExists || def.maybeUnresolvedDefine) {
				if cur.inEval {
					for _, ub := range unresolvedDefineBodies {
						var lines []string
						for _, rl := range ub {
							if cur.fromValue {
								lines = append(lines, rl)
							} else {
								lines = append(lines, substituteMakeCallArgs(rl, cur.args))
							}
						}
						if evalBodySetsGOFLAGS(strings.Join(lines, "\n"), site.branches, site.envs, siteDefs, siteOv, true) {
							return true, totalSteps()
						}
					}
				} else if mayHitUnresEval {
					for _, ub := range unresolvedDefineBodies {
						if !makeDefineBodyMayInvokeEval(ub) {
							continue
						}
						ud := collectUnresolvedBodyEvalDef(ub, &t2.steps)
						subBT := newEvalBranchTrackerFromBranches(site.branches, site.envs, siteDefs, siteOv)
						for _, eb := range ud.singleEvalBodies {
							substEB := substituteMakeCallArgs(eb, cur.args)
							if evalBodySetsGOFLAGSWithBTDepth(substEB, &subBT, siteDefs, "__unresolved_define__", true, 0) {
								t2.steps += subBT.steps
								return true, totalSteps()
							}
							ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &t2.steps)
							for _, neb := range ebNested {
								if evalBodySetsGOFLAGSWithBTDepth(neb, &subBT, siteDefs, "__unresolved_define__", true, 0) {
									t2.steps += subBT.steps
									return true, totalSteps()
								}
							}
							if ebDyn && anyDefineCanSetGOFLAGSAt(siteDefs, site.branches, site.envs, siteOv, site.checkShellExport, false) {
								t2.steps += subBT.steps
								return true, totalSteps()
							}
							for _, ec := range ebCalls {
								queue = append(queue, makeTemplateCall{
									name:         ec.name,
									args:         ec.args,
									inEval:       true,
									fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
									fromValue:    ec.fromValue,
									isPattern:    ec.isPattern,
								})
							}
						}
						t2.steps += subBT.steps
						if ud.dynamic && anyDefineCanSetGOFLAGSAt(siteDefs, site.branches, site.envs, siteOv, site.checkShellExport, true) {
							return true, totalSteps()
						}
						for _, sub := range ud.calls {
							if sub.fromValue {
								continue
							}
							resolvedArgs := make([]string, len(sub.args))
							for i, a := range sub.args {
								resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), cur.args)
							}
							queue = append(queue, makeTemplateCall{
								name:         sub.name,
								args:         resolvedArgs,
								inEval:       sub.inEval,
								fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
								fromValue:    sub.fromValue,
								isPattern:    sub.isPattern,
							})
						}
					}
				}
			}
			body := def.rawLines
			if len(visited) >= maxTemplateBFSStates || perTemplateCount[cur.name] >= maxPerTemplateCalls {
				if cur.fromOneShell && !siteCanReachEval[cur.name] && !oneShellCapRelevant(body, cur.args) {
					continue
				}
				// Fail closed if an eval-capable or GOFLAGS-relevant template exceeds BFS bounds.
				return true, totalSteps()
			}
			visited[key] = true
			perTemplateCount[cur.name]++
			if !cur.fromValue && (!cur.inEval || cur.fromOneShell || len(body) == 0) {
				for _, eb := range def.singleEvalBodies {
					substEB := substituteMakeCallArgs(eb, cur.args)
					if evalBodySetsGOFLAGS(substEB, site.branches, site.envs, siteDefs, siteOv, true) {
						return true, totalSteps()
					}
					ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &t2.steps)
					for _, neb := range ebNested {
						if evalBodySetsGOFLAGS(neb, site.branches, site.envs, siteDefs, siteOv, true) {
							return true, totalSteps()
						}
					}
					if ebDyn && anyDefineCanSetGOFLAGSAt(siteDefs, site.branches, site.envs, siteOv, site.checkShellExport, false) {
						return true, totalSteps()
					}
					for _, ec := range ebCalls {
						queue = append(queue, makeTemplateCall{
							name:         ec.name,
							args:         ec.args,
							inEval:       true,
							fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
							fromValue:    ec.fromValue,
							isPattern:    ec.isPattern,
						})
					}
				}
			}
			if cur.inEval {
				// Only run eager def.doubleEvalBodies when rawLines is empty;
				// otherwise the body loop below evaluates deferred `$$(eval ...)`
				// with exact rule-reachability gating so unreachable generated
				// recipes (e.g. `quick-check`) do not fail `test`.
				if !cur.fromValue && len(body) == 0 {
					for _, eb := range def.doubleEvalBodies {
						substEB := substituteMakeCallArgs(strings.ReplaceAll(eb, "$$", "$"), cur.args)
						if evalBodySetsGOFLAGS(substEB, site.branches, site.envs, siteDefs, siteOv, true) {
							return true, totalSteps()
						}
						ebCalls, ebNested, ebDyn := scanMakeTemplateInvocationsEx(substEB, false, true, true, site.envs, site.overflow, &t2.steps)
						for _, neb := range ebNested {
							if evalBodySetsGOFLAGS(neb, site.branches, site.envs, siteDefs, siteOv, true) {
								return true, totalSteps()
							}
						}
						if ebDyn && anyDefineCanSetGOFLAGSAt(siteDefs, site.branches, site.envs, siteOv, site.checkShellExport, false) {
							return true, totalSteps()
						}
						for _, ec := range ebCalls {
							queue = append(queue, makeTemplateCall{
								name:         ec.name,
								args:         ec.args,
								inEval:       true,
								fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
								fromValue:    ec.fromValue,
								isPattern:    ec.isPattern,
							})
						}
					}
				}
				type ruleReachFrame struct {
					entry               bool
					completed           bool
					entryTarget         bool
					completedTgt        bool
					entryCanBeInRule    bool
					completedCanBeInRul bool
					entryCanBeNonRec    bool
					completedCanBeNonRc bool
					parentDead          bool
					curDead             bool
					mustSkipElse        bool
					sawPlainElse        bool
				}
				var ruleReachStack []ruleReachFrame
				bt := newEvalBranchTrackerFromBranches(site.branches, site.envs, siteDefs, siteOv)
				if !cur.fromValue {
					bt.bindEntryPreState()
				}
				localMutated := false
				curRuleReachable := true
				curRuleIsTarget := site.checkShellExport || cur.fromOneShell
				curRuleCanBeInRule := cur.fromOneShell
				curRuleCanBeNonRecipe := true
				inBodyRecipeCont := false
				scanParseTimeText := func(text string, curEnvs []makeVarEnv, allowStandalone bool) bool {
					if !strings.Contains(text, "$(") && !strings.Contains(text, "${") {
						return false
					}
					rCalls, rEvalBodies, rDyn := scanMakeTemplateInvocationsEx(text, false, true, allowStandalone, curEnvs, bt.overflow, &t2.steps)
					for _, neb := range rEvalBodies {
						if evalBodySetsGOFLAGSWithBTDepth(neb, &bt, siteDefs, cur.name, !localMutated, 0) {
							return true
						}
					}
					if rDyn && anyDefineCanSetGOFLAGSAt(siteDefs, bt.branches, curEnvs, bt.overflow, site.checkShellExport, !site.checkShellExport && !allowStandalone) {
						return true
					}
					for _, rc := range rCalls {
						if checkBranchCallSetsGOFLAGS(rc, &bt, siteDefs, cur.name, !localMutated, 0, !localMutated, nil) {
							return true
						}
						queue = append(queue, makeTemplateCall{
							name:         rc.name,
							args:         rc.args,
							inEval:       rc.inEval,
							fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
							fromValue:    rc.fromValue,
							isPattern:    rc.isPattern,
						})
					}
					return false
				}
				scanRecipeTextForSideEffects := func(recipeText string, curEnvs []makeVarEnv, ruleIsTarget bool) bool {
					rCalls, rEvalBodies, rDyn := scanMakeTemplateInvocationsEx(recipeText, false, true, false, curEnvs, bt.overflow, &t2.steps)
					for _, neb := range rEvalBodies {
						if evalBodySetsGOFLAGSWithBTDepth(neb, &bt, siteDefs, cur.name, !localMutated, 0) {
							return true
						}
					}
					checkShell := site.checkShellExport || (oneShellSeen && ruleIsTarget)
					if rDyn && anyDefineCanSetGOFLAGSAt(siteDefs, bt.branches, curEnvs, bt.overflow, checkShell, !checkShell) {
						return true
					}
					for _, rc := range rCalls {
						if checkBranchCallSetsGOFLAGS(rc, &bt, siteDefs, cur.name, !localMutated, 0, !localMutated, nil) {
							return true
						}
						queue = append(queue, makeTemplateCall{
							name:         rc.name,
							args:         rc.args,
							inEval:       rc.inEval || (oneShellSeen && ruleIsTarget),
							fromOneShell: (cur.fromOneShell && !siteCanReachEval[cur.name]) || (oneShellSeen && ruleIsTarget && !rc.inEval),
							fromValue:    rc.fromValue,
							isPattern:    rc.isPattern,
						})
					}
					for _, ref := range makeRecipeDirectVarRefs(recipeText) {
						if checkBranchCallSetsGOFLAGS(makeTemplateCall{name: ref, inEval: oneShellSeen && ruleIsTarget}, &bt, siteDefs, cur.name, !localMutated, 0, !localMutated, nil) {
							return true
						}
					}
					if checkShell {
						stripped, _ := stripMakeRecipePrefixes(recipeText)
						for _, sub := range splitShellSimpleCommands(stripped, true) {
							if shellCommandSetsEnvVar(sub.cmd, "GOFLAGS") {
								return true
							}
						}
					}
					return false
				}
				// Pass-1 expansion of `$(eval $(call TPL,...))` / `$(eval $(TPL))`
				// (`!cur.fromValue`) eagerly expands single-dollar `$(...)` /
				// `${...}` references across backslash-joined raw template text
				// per entry snapshot BEFORE `$(eval ...)` strips `#` comments,
				// evaluates `ifeq (1,0)` conditionals, or parses lazy `=`/`?=`
				// assignments, while honoring lazy short-circuiting (`$(if ...)`,
				// `$(or ...)`, `$(and ...)`) and literal `$(value ...)`. Escaped
				// `$$(...)` and `$(eval $(value TPL))` remain deferred to Pass 2.
				if !cur.fromValue && !cur.fromOneShell {
					eagerLines := joinMakeDefineBackslashContinuations(body)
					for brIdx := range bt.branches {
						br := cloneEvalBranchSnapshot(bt.branches[brIdx])
						branchMutated := false
						singleBT := evalBranchTracker{
							branches: []evalBranchSnapshot{cloneEvalBranchSnapshot(br)},
							overflow: bt.overflow,
						}
						singleEnvs := singleBT.envs()
						for _, rawBodyLine := range eagerLines {
							if !strings.Contains(rawBodyLine, "$") {
								continue
							}
							const maxPass1LineFixpointIters = 8
							converged := false
							runEagerCheck := func(buckets []pass1CallBucket, eEvals []string, eDyn bool, enqueueOuter bool) bool {
								for _, neb := range eEvals {
									if evalBodySetsGOFLAGSWithBTDepth(neb, &singleBT, siteDefs, cur.name, !branchMutated, 0) {
										return true
									}
								}
								if eDyn && anyDefineCanSetGOFLAGSAt(siteDefs, singleBT.branches, singleEnvs, singleBT.overflow, site.checkShellExport, !site.checkShellExport) {
									return true
								}
								checkSplicedForCall := func(ctxLine string, callRC makeTemplateCall) bool {
									visitedSpl := map[string]bool{}
									q := []makeTemplateCall{callRC}
									for len(q) > 0 && len(visitedSpl) < 32 {
										c := q[0]
										q = q[1:]
										if c.fromValue {
											continue
										}
										ck := makeTemplateCallKey(c)
										if visitedSpl[ck] {
											continue
										}
										visitedSpl[ck] = true
										if c.isPattern {
											var matched []string
											for defName := range br.defs {
												if makeUnresolvedTargetCanMatch(c.name, defName) {
													matched = append(matched, defName)
												}
											}
											slices.Sort(matched)
											for _, defName := range matched {
												q = append(q, makeTemplateCall{
													name:      defName,
													args:      c.args,
													inEval:    c.inEval,
													fromValue: c.fromValue,
												})
											}
											if br.hasUnresolvedDefine {
												for _, ub := range unresolvedDefineBodies {
													if spliced, okSpl := pass1SplicedTemplateLines(ctxLine, ub); okSpl {
														if evalBodySetsGOFLAGSWithBTDepth(strings.Join(preparePass1SplicedLines(spliced, c.args), "\n"), &singleBT, siteDefs, cur.name, !branchMutated, 1) {
															return true
														}
													}
												}
											}
											continue
										}
										if brDef, ok := br.defs[c.name]; ok {
											if len(brDef.rawLines) > 1 {
												if spliced, okSpl := pass1SplicedTemplateLines(ctxLine, brDef.rawLines); okSpl {
													if evalBodySetsGOFLAGSWithBTDepth(strings.Join(preparePass1SplicedLines(spliced, c.args), "\n"), &singleBT, siteDefs, cur.name, !branchMutated, 1) {
														return true
													}
												}
											}
											if brDef.dynamic {
												for _, rl := range brDef.rawLines {
													dCalls, _, _, dRefs := extractEagerPass1MakeInvocations(rl, c.args, br.env, singleBT.overflow, &t2.steps)
													for _, dc := range dCalls {
														if !dc.fromValue {
															q = append(q, dc)
														}
													}
													for _, dr := range dRefs {
														q = append(q, makeTemplateCall{name: dr})
													}
												}
											}
											for _, sub := range brDef.calls {
												if sub.fromValue {
													continue
												}
												resolvedArgs := make([]string, len(sub.args))
												for idx, a := range sub.args {
													resolvedArgs[idx] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), c.args)
												}
												q = append(q, makeTemplateCall{
													name:      sub.name,
													args:      resolvedArgs,
													inEval:    sub.inEval,
													fromValue: sub.fromValue,
													isPattern: sub.isPattern,
												})
											}
											if !brDef.maybeUnresolvedDefine {
												continue
											}
										} else if st, inEnv := br.env[c.name]; inEnv && !st.unresolved {
											continue
										}
										if br.hasUnresolvedDefine {
											for _, ub := range unresolvedDefineBodies {
												if spliced, okSpl := pass1SplicedTemplateLines(ctxLine, ub); okSpl {
													if evalBodySetsGOFLAGSWithBTDepth(strings.Join(preparePass1SplicedLines(spliced, c.args), "\n"), &singleBT, siteDefs, cur.name, !branchMutated, 1) {
														return true
													}
												}
											}
										}
									}
									return false
								}
								resolveDynamicBranchDef := func(brDef makeTemplateDef, callRC makeTemplateCall) bool {
									if !brDef.dynamic {
										return false
									}
									stillDynamic := len(brDef.rawLines) == 0 || brDef.unresolvedDynamic
									for _, bodyLine := range brDef.rawLines {
										substLine := substituteMakeCallArgs(strings.ReplaceAll(bodyLine, "$$", "$"), callRC.args)
										subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substLine, callRC.inEval, true, callRC.inEval, singleEnvs, singleBT.overflow, &t2.steps)
										for _, neb := range subEvalBodies {
											if evalBodySetsGOFLAGSWithBTDepth(neb, &singleBT, siteDefs, cur.name, !branchMutated, 1) {
												return true
											}
										}
										if subDyn {
											stillDynamic = true
										}
										for _, sc := range subCalls {
											scCall := sc
											if callRC.inEval {
												scCall.inEval = true
											}
											if checkBranchCallSetsGOFLAGS(scCall, &singleBT, siteDefs, cur.name, !branchMutated, 1, false, nil) {
												return true
											}
										}
									}
									return stillDynamic && anyDefineCanSetGOFLAGSAt(br.defs, singleBT.branches, singleEnvs, singleBT.overflow, site.checkShellExport, !site.checkShellExport && !callRC.inEval)
								}
								for _, bkt := range buckets {
									for _, rc := range bkt.calls {
										callRC := rc
										if bkt.activeInEval {
											callRC.inEval = true
										}
										if checkBranchCallSetsGOFLAGS(callRC, &singleBT, siteDefs, cur.name, !branchMutated, 0, false, nil) {
											return true
										}
										if checkSplicedForCall(bkt.ctxLine, callRC) {
											return true
										}
										if singleBT.overflow || rc.isPattern {
											if enqueueOuter {
												queue = append(queue, makeTemplateCall{
													name:         rc.name,
													args:         rc.args,
													inEval:       callRC.inEval,
													fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
													fromValue:    rc.fromValue,
													isPattern:    rc.isPattern,
												})
											}
										} else if brDef, ok := br.defs[rc.name]; !ok {
											if enqueueOuter {
												queue = append(queue, makeTemplateCall{
													name:         rc.name,
													args:         rc.args,
													inEval:       callRC.inEval,
													fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
													fromValue:    rc.fromValue,
													isPattern:    rc.isPattern,
												})
											}
										} else if resolveDynamicBranchDef(brDef, callRC) {
											return true
										}
									}
									for _, ref := range bkt.refs {
										refRC := makeTemplateCall{name: ref, inEval: bkt.activeInEval}
										if checkBranchCallSetsGOFLAGS(refRC, &singleBT, siteDefs, cur.name, !branchMutated, 0, false, nil) {
											return true
										}
										if checkSplicedForCall(bkt.ctxLine, refRC) {
											return true
										}
										if singleBT.overflow {
											if enqueueOuter && siteCanReachEval[ref] {
												queue = append(queue, makeTemplateCall{
													name:         ref,
													fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
												})
											}
										} else if brDef, ok := br.defs[ref]; !ok {
											if enqueueOuter && siteCanReachEval[ref] {
												queue = append(queue, makeTemplateCall{
													name:         ref,
													fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
												})
											}
										} else if resolveDynamicBranchDef(brDef, refRC) {
											return true
										}
									}
								}
								return false
							}
							for passIter := 0; passIter < maxPass1LineFixpointIters; passIter++ {
								buckets, eCalls, eEvals, eDyn, eRefs := extractPass1CallBuckets(rawBodyLine, cur.args, bt.branches[brIdx].env, bt.overflow, &t2.steps)
								if runEagerCheck(buckets, eEvals, eDyn, passIter == 0) {
									t2.steps += singleBT.steps
									return true, totalSteps()
								}
								prevSnap := cloneEvalBranchSnapshot(bt.branches[brIdx])
								if !bt.branches[brIdx].applyPass1EvalSideEffects(eEvals, eCalls, eRefs, eDyn, bt.overflow, &t2.steps) {
									converged = true
									break
								}
								br = cloneEvalBranchSnapshot(bt.branches[brIdx])
								singleBT.branches = []evalBranchSnapshot{cloneEvalBranchSnapshot(br)}
								singleEnvs = singleBT.envs()
								branchMutated = true
								localMutated = true
								if evalBranchSnapshotEqual(prevSnap, bt.branches[brIdx]) {
									if runEagerCheck(buckets, eEvals, eDyn, false) {
										t2.steps += singleBT.steps
										return true, totalSteps()
									}
									converged = true
									break
								}
							}
							if !converged {
								buckets, _, eEvals, eDyn, _ := extractPass1CallBuckets(rawBodyLine, cur.args, bt.branches[brIdx].env, bt.overflow, &t2.steps)
								if runEagerCheck(buckets, eEvals, eDyn, false) {
									t2.steps += singleBT.steps
									return true, totalSteps()
								}
								for k, st := range bt.branches[brIdx].env {
									st.unresolved = true
									bt.branches[brIdx].env[k] = st
								}
								if bt.branches[brIdx].preEnv != nil {
									bt.branches[brIdx].preEnv = maps.Clone(bt.branches[brIdx].preEnv)
									for k, st := range bt.branches[brIdx].preEnv {
										st.unresolved = true
										bt.branches[brIdx].preEnv[k] = st
									}
								}
								br = cloneEvalBranchSnapshot(bt.branches[brIdx])
								singleBT.branches = []evalBranchSnapshot{cloneEvalBranchSnapshot(br)}
								singleEnvs = singleBT.envs()
								branchMutated = true
								localMutated = true
								buckets, _, eEvals, eDyn, _ = extractPass1CallBuckets(rawBodyLine, cur.args, bt.branches[brIdx].env, bt.overflow, &t2.steps)
								if runEagerCheck(buckets, eEvals, eDyn, false) {
									t2.steps += singleBT.steps
									return true, totalSteps()
								}
							}
						}
						t2.steps += singleBT.steps
					}
				}
				for _, bodyLine := range body {
					// A tab-indented line is exclusively a recipe line when a rule
					// header is active on all paths (`!curRuleCanBeNonRecipe`) or
					// continuing a backslash-terminated recipe line; when a
					// conditional leaves BOTH `curRuleCanBeInRule` and
					// `curRuleCanBeNonRecipe` true, a tab-indented Make line such
					// as `\texport "GOFLAGS=-short"` runs as Make syntax on one
					// arm and as a `.ONESHELL:` recipe command on the other, so
					// scan both interpretations.
					isTabLine := strings.HasPrefix(bodyLine, "\t")
					isRecipeLine := !cur.fromOneShell && (inBodyRecipeCont || (isTabLine && curRuleCanBeInRule && (!curRuleCanBeNonRecipe || !isTabLineMakeNonRecipeSyntax(bodyLine))))
					dualBranchRecipe := !cur.fromOneShell && !isRecipeLine && isTabLine && curRuleCanBeInRule
					if isRecipeLine {
						inBodyRecipeCont = endsWithUnescapedBackslash(strings.TrimPrefix(bodyLine, "\t"))
					}
					effectiveBodyLine := bodyLine
					if !isRecipeLine && strings.HasPrefix(effectiveBodyLine, "\t") {
						effectiveBodyLine = strings.TrimLeft(effectiveBodyLine, "\t")
					}
					syncRuleReachCond := func(condLine string) {
						switch classifyMakefileConditionalLine(strings.TrimSpace(condLine)) {
						case makeCondOpen:
							if len(bt.condStack) > 0 {
								vf := bt.condStack[len(bt.condStack)-1]
								ruleReachStack = append(ruleReachStack, ruleReachFrame{
									entry:            curRuleReachable,
									entryTarget:      curRuleIsTarget,
									entryCanBeInRule: curRuleCanBeInRule,
									entryCanBeNonRec: curRuleCanBeNonRecipe,
									parentDead:       vf.parentDead,
									curDead:          vf.curDead,
									mustSkipElse:     vf.mustSkipElse,
								})
							}
						case makeCondElse:
							if len(ruleReachStack) > 0 && len(bt.condStack) > 0 {
								rf := &ruleReachStack[len(ruleReachStack)-1]
								vf := bt.condStack[len(bt.condStack)-1]
								if !rf.curDead {
									rf.completed = rf.completed || curRuleReachable
									rf.completedTgt = rf.completedTgt || curRuleIsTarget
									rf.completedCanBeInRul = rf.completedCanBeInRul || curRuleCanBeInRule
									rf.completedCanBeNonRc = rf.completedCanBeNonRc || curRuleCanBeNonRecipe
								}
								curRuleReachable = rf.entry
								curRuleIsTarget = rf.entryTarget
								curRuleCanBeInRule = rf.entryCanBeInRule
								curRuleCanBeNonRecipe = rf.entryCanBeNonRec
								rf.curDead = vf.curDead
								rf.mustSkipElse = vf.mustSkipElse
								rf.sawPlainElse = vf.sawPlainElse
							}
						case makeCondClose:
							if len(ruleReachStack) > 0 {
								rf := ruleReachStack[len(ruleReachStack)-1]
								ruleReachStack = ruleReachStack[:len(ruleReachStack)-1]
								if rf.parentDead {
									curRuleReachable = rf.entry
									curRuleIsTarget = rf.entryTarget
									curRuleCanBeInRule = rf.entryCanBeInRule
									curRuleCanBeNonRecipe = rf.entryCanBeNonRec
								} else {
									curRuleReachable = rf.completed ||
										(!rf.curDead && curRuleReachable) ||
										(!rf.sawPlainElse && !rf.mustSkipElse && rf.entry)
									curRuleIsTarget = rf.completedTgt ||
										(!rf.curDead && curRuleIsTarget) ||
										(!rf.sawPlainElse && !rf.mustSkipElse && rf.entryTarget)
									curRuleCanBeInRule = rf.completedCanBeInRul ||
										(!rf.curDead && curRuleCanBeInRule) ||
										(!rf.sawPlainElse && !rf.mustSkipElse && rf.entryCanBeInRule)
									curRuleCanBeNonRecipe = rf.completedCanBeNonRc ||
										(!rf.curDead && curRuleCanBeNonRecipe) ||
										(!rf.sawPlainElse && !rf.mustSkipElse && rf.entryCanBeNonRec)
								}
							}
						case makeCondNone:
						}
					}
					if !isRecipeLine {
						if condHeader, okCond, mixedNonCond := bt.handleCondLineForRawLine(effectiveBodyLine, cur.args, cur.fromValue, siteOv); okCond {
							syncRuleReachCond(condHeader)
							if len(mixedNonCond) > 0 {
								mEnvs := bt.envs()
								for _, nl := range mixedNonCond {
									nlTrim := stripUnescapedMakeComment(nl)
									if nlTrim == "" {
										continue
									}
									if isMakeIncludeLine(nlTrim) {
										includeSeen = true
										bt.invalidateAllVars()
										localMutated = true
										continue
									}
									if lineSetsGOFLAGSForTarget(nlTrim, mEnvs, bt.overflow, nil, false) {
										t2.steps += bt.steps
										return true, totalSteps()
									}
									if hdrPart, inlineRec, okInline := splitMakeInlineRecipeHeader(nl); okInline {
										if scanParseTimeText(hdrPart, mEnvs, false) {
											t2.steps += bt.steps
											return true, totalSteps()
										}
										if scanRecipeTextForSideEffects(inlineRec, mEnvs, curRuleIsTarget) {
											t2.steps += bt.steps
											return true, totalSteps()
										}
									} else {
										aName, aOp, _, _, isA := parseMakeGlobalVarAssign(nlTrim)
										if !isA || aName == "GOFLAGS" || strings.Contains(aName, "$") || (aOp != "=" && aOp != "?=" && (aOp != "+=" || makeVarCanBeSimple(mEnvs, aName))) {
											_, _, _, _, _, _, isRuleHdr := parseMakefileTargetHeaderWithState(nlTrim)
											isStandalone := !isA && !isRuleHdr && !isMakeTopLevelDirective(nlTrim)
											if scanParseTimeText(nlTrim, mEnvs, isStandalone) {
												t2.steps += bt.steps
												return true, totalSteps()
											}
										}
									}
									for _, expNL := range expandEvalTemplatePostPassLines([]string{nl}, &bt) {
										expTrim := stripUnescapedMakeComment(expNL)
										if expTrim == "" {
											continue
										}
										if lineSetsGOFLAGSForTarget(expTrim, mEnvs, bt.overflow, nil, false) {
											t2.steps += bt.steps
											return true, totalSteps()
										}
										if targets, _, inlineRec, hasInlineRec, _, _, okHdr := parseMakefileTargetHeaderWithState(expNL); okHdr {
											curRuleCanBeInRule = true
											if hasInlineRec && endsWithUnescapedBackslash(inlineRec) {
												inBodyRecipeCont = true
											}
											for _, rawTgt := range targets {
												cands, ov := expandMakeTargetCandidatesInEnvs(rawTgt, mEnvs, bt.overflow, &t2.steps)
												if ov {
													curRuleReachable = true
													curRuleIsTarget = true
													break
												}
												for _, c := range cands {
													cIsTgt, cReach := makeTargetCandidateReachability(c)
													if cIsTgt {
														curRuleIsTarget = true
													}
													if cReach {
														curRuleReachable = true
													}
												}
											}
										}
									}
									if bt.applyVarMutation([]string{nl}) {
										localMutated = true
									}
								}
							}
							continue
						}
					}
					perBranchPre, prePassOv := bt.prePassLinesPerBranch(effectiveBodyLine, cur.args, cur.fromValue, siteOv)
					if prePassOv && !bt.inDeadBranch() {
						bt.overflow = true
						bt.invalidateAllVars()
						localMutated = true
					}
					preLines := flattenEvalBranchPreLines(perBranchPre)
					if len(preLines) == 0 {
						continue
					}
					hasNonEmptyPreLine := false
					for _, pl := range preLines {
						if stripMakeCommentsMultiline(pl) != "" {
							hasNonEmptyPreLine = true
							break
						}
					}
					if !hasNonEmptyPreLine {
						continue
					}
					if !isRecipeLine && bt.handleCondLinePaired(perBranchPre) {
						syncRuleReachCond(preLines[0])
						continue
					}
					if bt.inDeadBranch() {
						continue
					}
					if !isRecipeLine {
						sawInclude := false
						anyMultilinePre := false
						for _, pl := range preLines {
							if strings.Contains(pl, "\n") {
								anyMultilinePre = true
							}
							if anyMakeSublineIsInclude(pl) {
								sawInclude = true
							}
						}
						if sawInclude {
							includeSeen = true
							bt.invalidateAllVars()
							localMutated = true
							curRuleCanBeInRule = false
							curRuleCanBeNonRecipe = true
							if !anyMultilinePre {
								continue
							}
						}
					}
					if bt.overflow && !isRecipeLine {
						for _, pl := range preLines {
							for _, sub := range strings.Split(pl, "\n") {
								plTrim := stripUnescapedMakeComment(sub)
								if !strings.HasPrefix(sub, "\t") && strings.Contains(plTrim, "$") &&
									overflowLineCanReachGOFLAGS(plTrim, &bt, siteDefs, cur.name) {
									t2.steps += bt.steps
									return true, totalSteps()
								}
							}
						}
					}
					evalLines := expandEvalTemplatePostPassLinesPaired(perBranchPre, &bt)
					curEnvs := bt.envs()
					if !isRecipeLine {
						sawHeader := false
						// Fail closed when `include` is seen because external `.mk`
						// files are not loaded and may attach `test: <target>`.
						anyHeaderReachable := bt.overflow || ancestors[makeTargetOverflowSentinel] || includeSeen
						anyHeaderIsTarget := bt.overflow
						for _, rawSubst := range evalLines {
							for _, substLine := range strings.Split(rawSubst, "\n") {
								if strings.HasPrefix(substLine, "\t") {
									continue
								}
								targets, _, inlineRec, hasInlineRec, _, _, okHdr := parseMakefileTargetHeaderWithState(substLine)
								if !okHdr {
									continue
								}
								sawHeader = true
								if hasInlineRec && endsWithUnescapedBackslash(inlineRec) {
									inBodyRecipeCont = true
								}
								for _, rawTgt := range targets {
									cands, ov := expandMakeTargetCandidatesInEnvs(rawTgt, curEnvs, bt.overflow, &t2.steps)
									if ov {
										anyHeaderReachable = true
										anyHeaderIsTarget = true
										break
									}
									for _, c := range cands {
										cIsTgt, cReach := makeTargetCandidateReachability(c)
										if cIsTgt {
											anyHeaderIsTarget = true
										}
										if cReach {
											anyHeaderReachable = true
										}
										if anyHeaderReachable && anyHeaderIsTarget {
											break
										}
									}
									if anyHeaderReachable && anyHeaderIsTarget {
										break
									}
								}
							}
						}
						if sawHeader {
							curRuleReachable = anyHeaderReachable
							curRuleIsTarget = anyHeaderIsTarget
							curRuleCanBeInRule = true
							curRuleCanBeNonRecipe = false
						}
					}
					// Scan preLines (and raw effectiveBodyLine with callArgs
					// substituted so unresolved define refs like `WRAPPER = $(PROD_FLAGS)`
					// are still enqueued even when pre-pass turns them into
					// `$(__FROZEN_CLI__)`) before expandEvalTemplatePostPassLines
					// strips `$(eval ...)`.
					scanPreCandidates := preLines
					if !cur.fromValue && !isRecipeLine && strings.Contains(effectiveBodyLine, "$") &&
						(strings.Contains(effectiveBodyLine, "$$") ||
							(!strings.Contains(effectiveBodyLine, "$(if") && !strings.Contains(effectiveBodyLine, "${if") &&
								!strings.Contains(effectiveBodyLine, "$(or") && !strings.Contains(effectiveBodyLine, "${or") &&
								!strings.Contains(effectiveBodyLine, "$(and") && !strings.Contains(effectiveBodyLine, "${and") &&
								!strings.Contains(effectiveBodyLine, "$(value") && !strings.Contains(effectiveBodyLine, "${value"))) {
						rawSubst := strings.ReplaceAll(substituteMakeCallArgs(effectiveBodyLine, cur.args), "$$", "$")
						if rawSubst != "" && !slices.Contains(scanPreCandidates, rawSubst) {
							scanPreCandidates = append(slices.Clone(scanPreCandidates), rawSubst)
						}
					}
					for _, pl := range scanPreCandidates {
						plSubLines := []string{pl}
						if strings.Contains(pl, "\n") {
							plSubLines = strings.Split(pl, "\n")
						}
						subInRule := false
						for _, sub := range plSubLines {
							if isRecipeLine || (subInRule && strings.HasPrefix(sub, "\t")) {
								if curRuleReachable && scanRecipeTextForSideEffects(sub, curEnvs, curRuleIsTarget) {
									t2.steps += bt.steps
									return true, totalSteps()
								}
								continue
							}
							plTrim := stripUnescapedMakeComment(sub)
							if plTrim == "" {
								continue
							}
							if dualBranchRecipe && curRuleReachable && scanRecipeTextForSideEffects(sub, curEnvs, curRuleIsTarget) {
								t2.steps += bt.steps
								return true, totalSteps()
							}
							if hdrPart, inlineRec, okInline := splitMakeInlineRecipeHeader(sub); okInline {
								subInRule = true
								if scanParseTimeText(hdrPart, curEnvs, false) {
									t2.steps += bt.steps
									return true, totalSteps()
								}
								if curRuleReachable && scanRecipeTextForSideEffects(inlineRec, curEnvs, curRuleIsTarget) {
									t2.steps += bt.steps
									return true, totalSteps()
								}
								continue
							}
							aName, aOp, _, _, isA := parseMakeGlobalVarAssign(plTrim)
							if isA {
								subInRule = false
								if aName != "GOFLAGS" && !strings.Contains(aName, "$") &&
									(aOp == "=" || aOp == "?=" || (aOp == "+=" && !makeVarCanBeSimple(curEnvs, aName))) {
									continue
								}
							}
							_, _, _, _, _, _, isRuleHdr := parseMakefileTargetHeaderWithState(plTrim)
							if isRuleHdr {
								subInRule = true
							}
							isStandalone := !isA && !isRuleHdr && !isMakeTopLevelDirective(plTrim)
							if scanParseTimeText(plTrim, curEnvs, isStandalone) {
								t2.steps += bt.steps
								return true, totalSteps()
							}
						}
					}
					for _, rawSubst := range evalLines {
						substLines := []string{rawSubst}
						if strings.Contains(rawSubst, "\n") {
							substLines = strings.Split(rawSubst, "\n")
						}
						subInRule := false
						for _, substLine := range substLines {
							if isRecipeLine || (subInRule && strings.HasPrefix(substLine, "\t")) {
								if !curRuleReachable {
									continue
								}
								// Recipe lines execute in the command's shell, never as global
								// Make assignments; scan only for Make expansion side effects
								// (`$(eval ...)`, eval-capable template calls) and target-only
								// `.ONESHELL:` shell GOFLAGS exports.
								if scanRecipeTextForSideEffects(substLine, curEnvs, curRuleIsTarget) {
									t2.steps += bt.steps
									return true, totalSteps()
								}
								continue
							}
							trimmedSubst := stripUnescapedMakeComment(substLine)
							if trimmedSubst == "" {
								continue
							}
							if dualBranchRecipe && curRuleReachable && scanRecipeTextForSideEffects(substLine, curEnvs, curRuleIsTarget) {
								t2.steps += bt.steps
								return true, totalSteps()
							}
							if hdrPart, inlineRec, okInline := splitMakeInlineRecipeHeader(substLine); okInline {
								subInRule = true
								if scanParseTimeText(hdrPart, curEnvs, false) {
									t2.steps += bt.steps
									return true, totalSteps()
								}
								if curRuleReachable && scanRecipeTextForSideEffects(inlineRec, curEnvs, curRuleIsTarget) {
									t2.steps += bt.steps
									return true, totalSteps()
								}
								continue
							}
							if _, _, _, _, _, _, isRuleHdr := parseMakefileTargetHeaderWithState(trimmedSubst); isRuleHdr {
								subInRule = true
							} else if _, _, _, _, isA := parseMakeGlobalVarAssign(trimmedSubst); isA {
								subInRule = false
							}
							if localMutated {
								if lineSetsGOFLAGSForTarget(trimmedSubst, curEnvs, bt.overflow, nil, false) {
									t2.steps += bt.steps
									return true, totalSteps()
								}
								if (strings.Contains(trimmedSubst, "$(") || strings.Contains(trimmedSubst, "${")) &&
									evalBodySetsGOFLAGSWithBTDepth(trimmedSubst, &bt, siteDefs, cur.name, false, 0) {
									t2.steps += bt.steps
									return true, totalSteps()
								}
								if site.checkShellExport {
									stripped, _ := stripMakeRecipePrefixes(substLine)
									for _, sub := range splitShellSimpleCommands(stripped, true) {
										if shellCommandSetsEnvVar(sub.cmd, "GOFLAGS") {
											t2.steps += bt.steps
											return true, totalSteps()
										}
									}
								}
							} else if bodyLineSetsGOFLAGS(substLine, bt.branches, curEnvs, siteDefs, bt.overflow, site.checkShellExport) {
								t2.steps += bt.steps
								return true, totalSteps()
							}
						}
					}
					if !isRecipeLine {
						mutated := bt.applyVarMutationPaired(perBranchPre)
						for _, pl := range preLines {
							if bt.handleIncludeOrEvalSideEffects(pl) {
								mutated = true
							}
						}
						if mutated {
							localMutated = true
							curRuleCanBeInRule = false
							curRuleCanBeNonRecipe = true
						}
					}
				}
				t2.steps += bt.steps
			}
			if def.dynamic && (!cur.inEval || cur.fromOneShell || len(body) == 0 || def.unresolvedDynamic) {
				stillDynamic := len(body) == 0 || def.unresolvedDynamic
				if !cur.inEval || cur.fromOneShell {
					for _, bodyLine := range body {
						substLine := substituteMakeCallArgs(strings.ReplaceAll(bodyLine, "$$", "$"), cur.args)
						subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substLine, cur.inEval, true, cur.inEval, site.envs, site.overflow, &t2.steps)
						for _, eb := range subEvalBodies {
							if evalBodySetsGOFLAGS(eb, site.branches, site.envs, siteDefs, siteOv, true) {
								return true, totalSteps()
							}
						}
						if subDyn {
							stillDynamic = true
						}
						for _, sc := range subCalls {
							queue = append(queue, makeTemplateCall{
								name:         sc.name,
								args:         sc.args,
								inEval:       cur.inEval || sc.inEval,
								fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
								fromValue:    sc.fromValue,
								isPattern:    sc.isPattern,
							})
						}
					}
				}
				if stillDynamic && anyDefineCanSetGOFLAGSAt(siteDefs, site.branches, site.envs, siteOv, site.checkShellExport, !cur.inEval) {
					return true, totalSteps()
				}
			}
			// Substitute `$(call ...)` arguments into template bodies so
			// wrappers like `apply = $(eval $(1))` called via
			// `$(call apply,$(CI_FLAGS))` or `.ONESHELL` `$(call wrap,$(FLAGS))`
			// evaluate cleanly. When `cur.inEval && !cur.fromOneShell`, the
			// body loop above already evaluated every non-recipe line and every
			// reachable recipe line with `cur.args` substituted.
			if (!cur.inEval || cur.fromOneShell) && len(cur.args) > 0 && len(body) > 0 {
				for _, bodyLine := range body {
					if !cur.inEval && !strings.Contains(bodyLine, "eval") && !strings.Contains(bodyLine, "call") {
						continue
					}
					substLine := substituteMakeCallArgs(strings.ReplaceAll(bodyLine, "$$", "$"), cur.args)
					subCalls, subEvalBodies, subDyn := scanMakeTemplateInvocationsEx(substLine, cur.inEval, true, cur.inEval, site.envs, site.overflow, &t2.steps)
					for _, eb := range subEvalBodies {
						if evalBodySetsGOFLAGS(eb, site.branches, site.envs, siteDefs, siteOv, true) {
							return true, totalSteps()
						}
					}
					if subDyn && anyDefineCanSetGOFLAGSAt(siteDefs, site.branches, site.envs, siteOv, site.checkShellExport, !cur.inEval) {
						return true, totalSteps()
					}
					for _, sc := range subCalls {
						queue = append(queue, makeTemplateCall{
							name:         sc.name,
							args:         sc.args,
							inEval:       cur.inEval || sc.inEval,
							fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name],
							fromValue:    sc.fromValue,
							isPattern:    sc.isPattern,
						})
					}
				}
			}
			if !cur.inEval || cur.fromOneShell || len(body) == 0 {
				for _, sub := range def.calls {
					resolvedArgs := make([]string, len(sub.args))
					for i, a := range sub.args {
						resolvedArgs[i] = substituteMakeCallArgs(strings.ReplaceAll(a, "$$", "$"), cur.args)
					}
					queue = append(queue, makeTemplateCall{
						name:         sub.name,
						args:         resolvedArgs,
						inEval:       cur.inEval || sub.inEval,
						fromOneShell: cur.fromOneShell && !siteCanReachEval[cur.name] && !sub.inEval,
						fromValue:    sub.fromValue,
						isPattern:    sub.isPattern,
					})
				}
			}
		}
	}
	return false, totalSteps()
}

// makeExprHeadToken returns the leading token of a Make `$(...)` expression
// up to the first unnested whitespace, comma, or colon so callers can detect
// computed variable/function names such as `$($(PROFILE)_FLAGS)`.
func makeExprHeadToken(inner string) string {
	varDepth := 0
	for i := 0; i < len(inner); i++ {
		if inner[i] == '$' && i+1 < len(inner) && (inner[i+1] == '(' || inner[i+1] == '{') {
			varDepth++
			i++
			continue
		}
		if varDepth > 0 {
			if inner[i] == ')' || inner[i] == '}' {
				varDepth--
			}
			continue
		}
		switch inner[i] {
		case ' ', '\t', ',', ':':
			return inner[:i]
		}
	}
	return inner
}

// scanMakeTemplateInvocationsEx scans s for unescaped GNU Make
// `$(call NAME,...)`, `${call NAME,...}`, `$(eval ...)` / `${eval ...}`, and
// (when inside `$(eval)`, inside a `define` template body, or with
// trackDirectRefs enabled) direct variable references `$(NAME)` / `$(value NAME)`
// and computed names `$($(PROFILE)_FLAGS)`. When inDefineBody is true, `$$(...)`
// / `$${...}` forms are also inspected. If envs is non-nil, computed names are
// expanded against envs and set dynamic=true whenever expansion overflows or
// leaves unresolved `$` references.
func scanMakeTemplateInvocationsEx(s string, inDefineBody, trackDirectRefs, initialInEval bool, envs []makeVarEnv, globalOverflow bool, steps *int) (calls []makeTemplateCall, evalBodies []string, dynamic bool) {
	calls, evalBodies, dynOut, dynIn := scanMakeTemplateInvocationsDetailed(s, inDefineBody, trackDirectRefs, initialInEval, envs, globalOverflow, steps)
	return calls, evalBodies, dynOut || dynIn
}

func scanMakeTemplateInvocationsDetailed(s string, inDefineBody, trackDirectRefs, initialInEval bool, envs []makeVarEnv, globalOverflow bool, steps *int) (calls []makeTemplateCall, evalBodies []string, dynamicOutsideEval, dynamicInsideEval bool) {
	markDynamic := func(inEval bool) {
		if inEval {
			dynamicInsideEval = true
		} else {
			dynamicOutsideEval = true
		}
	}
	addCall := func(name string, args []string, inEval, fromValue bool) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if strings.Contains(name, "$") {
			if envs != nil {
				cands, overflow := expandMakeTargetCandidatesInEnvs(name, envs, globalOverflow, steps)
				if !overflow && len(cands) > 0 {
					var cliPatterns []string
					for _, c := range cands {
						if hasUnescapedMakeVarRef(c) {
							if !slices.Contains(cliPatterns, c) {
								cliPatterns = append(cliPatterns, c)
							}
						} else {
							calls = append(calls, makeTemplateCall{name: c, args: args, inEval: inEval, fromValue: fromValue})
						}
					}
					// Also account for command-line overrides of any
					// non-`override` variable referenced in the computed
					// template name (e.g. `PROFILE := FULL` overridden via
					// `make PROFILE=QUICK test` in `$(eval $($(PROFILE)_FLAGS))`).
					for _, env := range envs {
						cliPat := makeCommandLineOverridablePattern(name, env)
						if hasUnescapedMakeVarRef(cliPat) && !slices.Contains(cliPatterns, cliPat) {
							cliPatterns = append(cliPatterns, cliPat)
						}
					}
					for _, pat := range cliPatterns {
						calls = append(calls, makeTemplateCall{name: pat, args: args, inEval: inEval, fromValue: fromValue, isPattern: true})
					}
					return
				}
			}
			markDynamic(inEval)
			return
		}
		calls = append(calls, makeTemplateCall{name: name, args: args, inEval: inEval, fromValue: fromValue})
	}
	var scan func(expr string, insideEval bool)
	scan = func(expr string, insideEval bool) {
		trackRefs := insideEval || inDefineBody || trackDirectRefs
		for i := 0; i < len(expr); i++ {
			if expr[i] != '$' || i+1 >= len(expr) {
				continue
			}
			next := expr[i+1]
			if next == '$' {
				if inDefineBody && i+2 < len(expr) && (expr[i+2] == '(' || expr[i+2] == '{') {
					// Step onto the second `$` so `$$(...)` is scanned as `$(...)`.
					continue
				}
				i++
				continue
			}
			if next != '(' && next != '{' {
				if trackRefs && next != ' ' && next != '\t' {
					addCall(string(next), nil, insideEval, false)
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
			case (strings.HasPrefix(inner, "call ") || strings.HasPrefix(inner, "call\t")):
				argRest := strings.TrimLeft(inner[len("call"):], " \t")
				parts := splitMakeTopLevelCommas(argRest)
				callee := strings.TrimSpace(parts[0])
				var callArgs []string
				if len(parts) > 1 {
					callArgs = parts[1:]
				}
				// Per GNU Make §8.6, `$(call eval,BODY,ignored...)` invokes the built-in
				// `eval` on `callArgs[0]` only (while `call` still expands all arguments).
				calleeCanBeEval := callee == "eval"
				if !calleeCanBeEval && !inDefineBody && strings.Contains(callee, "$") && len(callArgs) > 0 {
					if envs == nil || globalOverflow {
						calleeCanBeEval = true
					} else {
						for _, env := range envs {
							if hasUnescapedMakeVarRef(makeCommandLineOverridablePattern(callee, env)) {
								calleeCanBeEval = true
								break
							}
							if expC, uC, ovC := expandMakeVarsChecked(callee, env, 0, false); uC || ovC || strings.TrimSpace(expC) == "eval" {
								calleeCanBeEval = true
								break
							}
							if defC, uD, ovD := expandMakeVarsChecked(callee, env, 0, true); uD || ovD || strings.TrimSpace(defC) == "eval" {
								calleeCanBeEval = true
								break
							}
						}
					}
				}
				if calleeCanBeEval && len(callArgs) > 0 {
					evalBody := callArgs[0]
					if strings.TrimSpace(evalBody) != "" {
						evalBodies = append(evalBodies, evalBody)
					}
					scan(evalBody, true)
					for _, extra := range callArgs[1:] {
						scan(extra, false)
					}
					if callee != "eval" {
						addCall(callee, callArgs, insideEval, false)
						scan(callee, insideEval)
					}
				} else {
					addCall(callee, callArgs, insideEval, false)
					scan(argRest, insideEval)
				}
			case (strings.HasPrefix(inner, "eval ") || strings.HasPrefix(inner, "eval\t")):
				evalBody := strings.TrimLeft(inner[len("eval"):], " \t")
				if evalBody != "" {
					evalBodies = append(evalBodies, evalBody)
				}
				scan(evalBody, true)
			case strings.HasPrefix(inner, "value ") || strings.HasPrefix(inner, "value\t"):
				// GNU Make expands the name argument of `$(value ...)` even
				// though the variable's value itself is returned unexpanded.
				valArg := strings.TrimSpace(inner[len("value"):])
				if strings.Contains(valArg, "$") {
					scan(valArg, false)
				}
				if trackRefs {
					addCall(valArg, nil, insideEval, true)
				}
			default:
				head := makeExprHeadToken(inner)
				if trackRefs && inner != "" {
					isSubstRef := head != "" && strings.HasPrefix(inner[len(head):], ":") && !strings.ContainsAny(head, " \t,")
					if head != "" && (!strings.ContainsAny(inner, " \t,:$") || strings.Contains(head, "$") || isSubstRef) {
						addCall(head, nil, insideEval, false)
					}
				}
				nestedEval := insideEval
				if len(head) < len(inner) && (inner[len(head)] == ' ' || inner[len(head)] == '\t') {
					rest := strings.TrimLeft(inner[len(head):], " \t")
					switch head {
					case "info", "warning", "error":
						nestedEval = false
					case "if":
						if envs != nil {
							parts := splitMakeTopLevelCommas(rest)
							if len(parts) >= 1 {
								scan(parts[0], false)
								canBeTruthy, canBeEmpty := evalMakeCondTruthiness(parts[0], envs, globalOverflow)
								if canBeTruthy && len(parts) >= 2 {
									scan(parts[1], nestedEval)
								}
								if canBeEmpty && len(parts) >= 3 {
									scan(parts[2], nestedEval)
								}
							}
							i = j
							continue
						}
					case "and":
						if envs != nil {
							for _, p := range splitMakeTopLevelCommas(rest) {
								scan(p, nestedEval)
								canBeTruthy, _ := evalMakeCondTruthiness(p, envs, globalOverflow)
								if !canBeTruthy {
									break
								}
							}
							i = j
							continue
						}
					case "or":
						if envs != nil {
							for _, p := range splitMakeTopLevelCommas(rest) {
								scan(p, nestedEval)
								_, canBeEmpty := evalMakeCondTruthiness(p, envs, globalOverflow)
								if !canBeEmpty {
									break
								}
							}
							i = j
							continue
						}
					case "foreach":
						parts := splitMakeTopLevelCommas(rest)
						if len(parts) >= 3 {
							scan(parts[0], false)
							scan(parts[1], false)
							if expandedBodies, okForeach := expandConcreteMakeForeach("$"+string(next)+inner+string(closeCh), envs, globalOverflow); okForeach {
								for _, eb := range expandedBodies {
									scan(eb, nestedEval)
								}
							} else {
								vName := strings.TrimSpace(parts[0])
								bodyExpr := strings.Join(parts[2:], ",")
								if vName != "" && !strings.ContainsAny(vName, " \t,$") {
									scan(substituteSingleMakeLoopVar(bodyExpr, vName, "$(__FOREACH_VAR__)"), nestedEval)
								} else {
									markDynamic(nestedEval)
									scan(bodyExpr, nestedEval)
								}
							}
							i = j
							continue
						}
					}
				}
				scan(inner, nestedEval)
			}
			i = j
		}
	}
	scan(s, initialInEval)
	return calls, evalBodies, dynamicOutsideEval, dynamicInsideEval
}
